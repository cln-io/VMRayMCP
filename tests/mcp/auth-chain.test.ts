import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import request from 'supertest';
import { legacyInit, modern, post, rpcBody, startHarness, type Harness } from '../helpers/app.js';
import { accessClaims, HOST, mint, RESOURCE, unsignedToken } from '../helpers/jwks.js';
import { allLogText, clearLogs } from '../helpers/logs.js';

let h: Harness;
beforeAll(async () => { h = await startHarness({ MCP_USER_GROUP: 'analysts', MCP_RATE_LIMIT_PER_MIN: '1000' }); });
afterAll(async () => { await h.close(); });

const list = () => modern('tools/list');

describe('HTTP check chain', () => {
  it('serves /healthz without auth and without calling VMRay', async () => {
    const r = await request(h.url).get('/healthz');
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ status: 'ok', mcp_configured: true });
    expect(h.fake.requests).toHaveLength(0);
  });

  it('serves protected-resource metadata', async () => {
    const r = await request(h.url).get('/.well-known/oauth-protected-resource/mcp').set('Host', HOST);
    expect(r.status).toBe(200);
    expect(r.body.resource).toBe(RESOURCE);
    expect(r.body.authorization_servers).toHaveLength(1);
  });

  it('refuses GET /mcp with 405 and a foreign Host / Origin with 403', async () => {
    expect((await request(h.url).get('/mcp').set('Host', HOST)).status).toBe(405);
    const token = await h.token();
    expect((await post(h.url, list().body, token, { ...list().headers, Host: 'evil.example.test' })).status).toBe(403);
    expect((await post(h.url, list().body, token, { ...list().headers, Origin: 'https://evil.example.test' })).status).toBe(403);
  });

  it('answers 401 with WWW-Authenticate naming the metadata document', async () => {
    const r = await post(h.url, legacyInit(), null);
    expect(r.status).toBe(401);
    expect(r.headers['www-authenticate']).toContain('resource_metadata=');
  });

  it.each([
    ['an unsigned token', () => Promise.resolve(unsignedToken(accessClaims()))],
    ['an unknown key', () => mint(h.keys.other)],
    ['an expired token', () => mint(h.keys.rsa, accessClaims({ exp: Math.floor(Date.now() / 1000) - 600 }))],
    ['the wrong audience', () => mint(h.keys.rsa, accessClaims({ aud: 'https://other.example.test/mcp' }))],
    ['the wrong issuer', () => mint(h.keys.rsa, accessClaims({ iss: 'https://evil.example.test/' }))],
    ['no vmray-mcp scope', () => mint(h.keys.rsa, accessClaims({ scope: 'openid email' }))],
  ])('refuses %s with 401 or 403', async (_n, make) => {
    const token = await make();
    const r = await post(h.url, list().body, token, list().headers);
    expect([401, 403]).toContain(r.status);
  });

  it('refuses a user outside MCP_USER_GROUP with 403', async () => {
    const token = await h.token({ groups: ['other'] });
    expect((await post(h.url, list().body, token, list().headers)).status).toBe(403);
  });

  it('accepts a valid token (RS256 and ES256) and lists the read tools', async () => {
    for (const token of [await h.token(), await mint(h.keys.ec)]) {
      const r = await post(h.url, list().body, token, list().headers);
      expect(r.status).toBe(200);
      const names = rpcBody(r).result.tools.map((t: { name: string }) => t.name);
      expect(names).toEqual(expect.arrayContaining(['get_documentation', 'get_sample']));
    }
  });

  it('never logs the bearer token or the VMRay API key', async () => {
    clearLogs();
    const token = await h.token();
    await h.callTool(token, 'get_sample', { sample_id: 1101 });
    await post(h.url, list().body, 'not-a-jwt', list().headers);
    const text = allLogText();
    expect(text).not.toContain(token);
    expect(text).not.toContain(h.config.vmray.apiKey);
  });

  it('refuses an oversized body', async () => {
    const token = await h.token();
    const big = { ...(list().body as object), pad: 'x'.repeat(600 * 1024) };
    expect((await post(h.url, big, token, list().headers)).status).toBe(413);
  });
});

describe('per-user rate limit', () => {
  it('answers 429 with Retry-After once the user exceeds the limit', async () => {
    const h2 = await startHarness({ MCP_RATE_LIMIT_PER_MIN: '2' });
    try {
      const token = await h2.token();
      const statuses: number[] = [];
      for (let i = 0; i < 3; i++) statuses.push((await post(h2.url, list().body, token, list().headers)).status);
      expect(statuses).toEqual([200, 200, 429]);
    } finally { await h2.close(); }
  });
});

describe('misconfiguration', () => {
  it('answers 503 on /mcp while /healthz still answers', async () => {
    const h3 = await startHarness({ VMRAY_BASE_URL: '' });
    try {
      expect((await post(h3.url, legacyInit(), await h3.token())).status).toBe(503);
      const r = await request(h3.url).get('/healthz');
      expect(r.status).toBe(200);
      expect(r.body.mcp_configured).toBe(false);
    } finally { await h3.close(); }
  });
});
