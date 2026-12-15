/**
 * GET /skills.md, /skills, /skills/download: access (same bearer token as /mcp, Host allow-list, briefing gate,
 * self-test token = deployment view), URL sanitisation (a hostile Host / X-Forwarded-* never reaches the text), and
 * every download format parses (zip structure + CRCs + frontmatter, LibreChat YAML parsed back).
 */
import zlib from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import request from 'supertest';
import { parse as parseYaml } from 'yaml';
import { SKILLS_FORMATS } from '../../src/tools/briefing/skills-formats.js';
import { chooseMcpUrl, requestOrigin } from '../../src/tools/briefing/skills-url.js';
import { startHarness, type Harness } from '../helpers/app.js';
import { HOST, RESOURCE } from '../helpers/jwks.js';

const SELFTEST = 'selftest-secret-token-0123456789';
const HOSTILE = 'evil.example.invalid';

function get(h: Harness, path: string, token: string | null, headers: Record<string, string> = {}): request.Test {
  let r = request(h.url).get(path).set('Host', HOST);
  if (token) r = r.set('Authorization', `Bearer ${token}`);
  for (const [k, v] of Object.entries(headers)) r = r.set(k, v);
  return r.buffer(true).parse((res, cb) => {
    const chunks: Buffer[] = [];
    res.on('data', (c: Buffer) => chunks.push(c));
    res.on('end', () => cb(null, Buffer.concat(chunks)));
  });
}

interface ZipEntry { name: string; data: Buffer }

/** Minimal reader: walks the central directory, checks each local header, method and CRC. */
function readZip(buf: Buffer): ZipEntry[] {
  const eocd = buf.length - 22;
  expect(buf.readUInt32LE(eocd)).toBe(0x06054b50);
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  expect(p + buf.readUInt32LE(eocd + 12)).toBe(eocd);
  const out: ZipEntry[] = [];
  for (let i = 0; i < count; i++) {
    expect(buf.readUInt32LE(p)).toBe(0x02014b50);
    const method = buf.readUInt16LE(p + 10);
    const crc = buf.readUInt32LE(p + 16);
    const size = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const local = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    expect(buf.readUInt32LE(local)).toBe(0x04034b50);
    expect(buf.readUInt16LE(local + 8)).toBe(method);
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    expect(method).toBe(0);
    const data = buf.subarray(start, start + size);
    expect(zlib.crc32(data)).toBe(crc);
    out.push({ name, data });
    p += 46 + nameLen + buf.readUInt16LE(p + 30) + buf.readUInt16LE(p + 32);
  }
  return out;
}

describe('skills routes: access', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness({ VMRAY_MCP_SELFTEST_TOKEN: SELFTEST }); });
  afterAll(async () => { await h.close(); });

  it('401 without a token, 401 for a bad one, 403 for a foreign Host', async () => {
    const none = await get(h, '/skills.md', null);
    expect(none.status).toBe(401);
    expect(String(none.headers['www-authenticate'])).toContain('resource_metadata=');
    expect((await get(h, '/skills.md', 'not.a.token')).status).toBe(401);
    const foreign = await request(h.url).get('/skills.md').set('Host', HOSTILE).set('Authorization', `Bearer ${await h.token()}`);
    expect(foreign.status).toBe(403);
    expect(foreign.text).not.toContain(HOSTILE);
  });

  it('403 when the caller is outside MCP_USER_GROUP or the briefing group is off', async () => {
    const g = await startHarness({ MCP_USER_GROUP: 'vmray-users' });
    try {
      expect((await get(g, '/skills.md', await g.token())).status).toBe(403);
      expect((await get(g, '/skills.md', await g.token({ groups: ['vmray-users'] }))).status).toBe(200);
    } finally { await g.close(); }
    const off = await startHarness({ VMRAY_MCP_ENABLE_BRIEFING: 'false' });
    try {
      expect((await get(off, '/skills.md', await off.token())).status).toBe(403);
    } finally { await off.close(); }
  });

  it('serves the caller view with a user token and the deployment view with the self-test token', async () => {
    const user = await get(h, '/skills', await h.token());
    expect(user.status).toBe(200);
    expect(user.headers['cache-control']).toBe('no-store');
    const body = JSON.parse(user.body.toString('utf8'));
    expect(body).toMatchObject({ audience: 'caller', mcp_url: RESOURCE, mcp_url_source: 'config', reference_available: true, missing_guidance: [] });
    expect(body.formats.map((f: { key: string }) => f.key)).toEqual(SKILLS_FORMATS.map(f => f.key));
    const op = JSON.parse((await get(h, '/skills', SELFTEST)).body.toString('utf8'));
    expect(op.audience).toBe('deployment');
    expect(op.markdown).toContain('for this deployment');
    expect(h.fake.requests).toHaveLength(0);
  });

  it('refuses an unknown format', async () => {
    expect((await get(h, '/skills/download?format=exe', await h.token())).status).toBe(400);
  });
});

describe('skills routes: URL sanitisation', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_SELFTEST_TOKEN: SELFTEST }); });
  afterAll(async () => { await h.close(); });

  it('hostile forwarded headers never reach the document or any download', async () => {
    const token = await h.token();
    const hostile = { 'X-Forwarded-Host': `${HOSTILE}`, 'X-Forwarded-Proto': 'javascript', Forwarded: `host=${HOSTILE}` };
    for (const f of SKILLS_FORMATS) {
      const r = await get(h, `/skills/download?format=${f.key}`, token, hostile);
      expect(r.status).toBe(200);
      const text = r.body.toString('latin1');
      expect(text.includes(HOSTILE) ? `${f.key} echoed the header` : 'clean').toBe('clean');
      expect(text).toContain(RESOURCE);
      for (const v of [h.config.vmray.apiKey, SELFTEST, h.config.vmray.baseUrl, h.config.mcp.jwksUrl]) {
        expect(text.includes(v) ? `${f.key} leaked a setting` : 'clean').toBe('clean');
      }
    }
  });

  it('requestOrigin accepts only a plain http(s) origin, else the fallback', () => {
    const fb = 'http://localhost:3000';
    expect(requestOrigin({ host: 'mcp.example.test:8443' }, 'https', fb)).toBe('https://mcp.example.test:8443');
    expect(requestOrigin({ 'x-forwarded-host': 'a.example.test, b.example.test', 'x-forwarded-proto': 'https' }, 'http', fb)).toBe('https://a.example.test');
    for (const host of ['evil.example.test/path', 'user@evil.example.test', 'evil.example.test?x=1', 'evil.example.test#a', '<script>', 'a b', 'evil.example.test\r\nX: y', '']) {
      expect(requestOrigin({ host }, 'https', fb)).toBe(fb);
    }
    expect(requestOrigin({ host: 'ok.example.test', 'x-forwarded-proto': 'javascript' }, 'https', fb)).toBe(fb);
    expect(requestOrigin({ host: 'ok.example.test' }, 'ftp', fb)).toBe(fb);
    expect(chooseMcpUrl(RESOURCE, { host: HOSTILE }, 'https', 3000)).toEqual({ mcpUrl: RESOURCE, source: 'config' });
    expect(chooseMcpUrl('', { host: 'evil.example.test/x' }, 'http', 3000)).toEqual({ mcpUrl: 'http://localhost:3000/mcp', source: 'request' });
  });
});

describe('skills routes: download formats parse', () => {
  let h: Harness;
  let token: string;
  beforeAll(async () => { h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true' }); token = await h.token(); });
  afterAll(async () => { await h.close(); });

  it('md and txt are the document verbatim', async () => {
    const md = await get(h, '/skills.md', token);
    expect(md.headers['content-type']).toMatch(/^text\/markdown/);
    const dl = await get(h, '/skills/download?format=txt', token);
    expect(dl.headers['content-disposition']).toBe('attachment; filename="vmray-mcp-system-prompt.txt"');
    const strip = (s: string): string => s.replace(/Generated \S+/, 'Generated X');
    expect(strip(dl.body.toString('utf8'))).toBe(strip(md.body.toString('utf8')));
  });

  it('the Agent Skill zip has SKILL.md (frontmatter, < 500 lines), REFERENCE.md and README.md with valid CRCs', async () => {
    for (const key of ['skill-zip', 'skill']) {
      const r = await get(h, `/skills/download?format=${key}`, token);
      expect(r.headers['content-type']).toBe('application/zip');
      const entries = readZip(r.body);
      expect(entries.map(e => e.name)).toEqual(['vmray-mcp/SKILL.md', 'vmray-mcp/REFERENCE.md', 'vmray-mcp/README.md']);
      const skill = entries[0].data.toString('utf8');
      const m = /^---\n([\s\S]*?)\n---\n/.exec(skill);
      expect(m).not.toBeNull();
      const front = parseYaml(m![1]) as { name: string; description: string };
      expect(front.name).toBe('vmray-mcp');
      expect(front.description.length).toBeLessThanOrEqual(1024);
      expect(front.description).toMatch(/^Looks up/);
      expect(skill.split('\n').length).toBeLessThan(500);
      expect(skill).toContain('`submit_url`');
      expect(skill).not.toContain('## 13. Reference (generated');
      expect(entries[1].data.toString('utf8')).toContain('### submit_url');
    }
  });

  it('the LibreChat YAML parses back to an mcpServers block carrying the document', async () => {
    const r = await get(h, '/skills/download?format=librechat-yaml', token);
    const text = r.body.toString('utf8');
    const y = parseYaml(text) as { mcpServers: Record<string, Record<string, any>> };
    const e = y.mcpServers.vmray;
    expect(e).toMatchObject({ type: 'streamable-http', url: RESOURCE, requiresOAuth: true, startup: false });
    expect(e.oauth.client_id).toBe(RESOURCE);
    expect(e.oauth.authorization_url).toBe('https://auth.example.test/application/o/authorize/');
    expect(e.oauth.scope.split(' ')).toContain('vmray-mcp');
    expect(e.oauth.client_secret).toBe('${LIBRECHAT_VMRAY_CLIENT_SECRET}');
    expect(e.serverInstructions).toContain('# VMRay MCP server: briefing');
    expect(e.serverInstructions).toContain('## 13. Reference (generated from the live server)');
  });
});
