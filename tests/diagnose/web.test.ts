/**
 * /diagnose access control and page safety: off by default, fail closed, the token (Bearer / login form → session
 * cookie), the diagnose user group, the login rate limit, cookie flags, the same-origin rule on POSTs, the security
 * headers, the request id, and the JSON content type of every API reply.
 */
import { afterAll, beforeAll, describe, expect, test } from '@jest/globals';
import fs from 'node:fs';
import request from 'supertest';
import { escapeHtml } from '../../src/diagnose/redact.js';
import { SECURITY_HEADERS } from '../../src/diagnose/web/routes.js';
import { loginPage } from '../../src/diagnose/web/login-page.js';
import { startHarness, type Harness } from '../helpers/app.js';

export const DIAG_TOKEN = 'diag-token-0123456789abcdef0123456789';
const ENABLED = { VMRAY_MCP_DIAGNOSE_ENABLED: 'true', VMRAY_MCP_DIAGNOSE_TOKEN: DIAG_TOKEN };

function cookieOf(res: request.Response): string {
  const set = res.headers['set-cookie'] as unknown as string[] | undefined;
  return (set?.[0] ?? '').split(';')[0];
}

describe('diagnose: the sign-in form works in a browser', () => {
  test('the referrer policy keeps the Origin of a same-origin form POST (no-referrer makes browsers send Origin: null)', () => {
    // Found by the browser test: under no-referrer Chromium posts the login form with `Origin: null`, which the
    // same-origin rule refuses (403), so nobody could sign in from the page
    expect(SECURITY_HEADERS['Referrer-Policy']).toBe('same-origin');
  });
});

async function login(h: Harness, token = DIAG_TOKEN): Promise<request.Response> {
  return request(h.url).post('/diagnose/login').set('Origin', h.url).type('form').send({ token });
}

describe('diagnose: off by default', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness(); });
  afterAll(async () => { await h.close(); });

  test('every /diagnose path answers the plain JSON 404, with or without a token', async () => {
    for (const p of ['/diagnose', '/diagnose/api/summary', '/diagnose/assets/diagnose.js', '/diagnose/login']) {
      const r = await request(h.url).get(p).set('Authorization', `Bearer ${DIAG_TOKEN}`);
      expect(r.status).toBe(404);
      expect(r.body).toEqual({ error: 'not_found' });
    }
    expect((await request(h.url).post('/diagnose/login').type('form').send({ token: DIAG_TOKEN })).status).toBe(404);
  });

  test('every response carries a fresh X-Request-Id, never the client\'s', async () => {
    const a = await request(h.url).get('/healthz').set('X-Request-Id', 'client-chosen-id');
    const b = await request(h.url).get('/healthz');
    expect(a.headers['x-request-id']).toMatch(/^[0-9a-f]{16}$/);
    expect(a.headers['x-request-id']).not.toBe('client-chosen-id');
    expect(a.headers['x-request-id']).not.toBe(b.headers['x-request-id']);
  });
});

describe('diagnose: fail closed', () => {
  test('enabled without a token or a user group is a configuration error and nothing is served', async () => {
    const h = await startHarness({ VMRAY_MCP_DIAGNOSE_ENABLED: 'true' });
    try {
      expect(h.config.errors.join(' ')).toMatch(/VMRAY_MCP_DIAGNOSE_ENABLED=true needs/);
      expect((await request(h.url).get('/diagnose')).status).toBe(404);
    } finally { await h.close(); }
  });

  test('a short token is refused as a configuration error', async () => {
    const h = await startHarness({ VMRAY_MCP_DIAGNOSE_ENABLED: 'true', VMRAY_MCP_DIAGNOSE_TOKEN: 'short' });
    try {
      expect(h.config.errors.join(' ')).toMatch(/at least 32/);
      expect((await request(h.url).get('/diagnose/api/summary').set('Authorization', 'Bearer short')).status).toBe(404);
    } finally { await h.close(); }
  });
});

describe('diagnose: token access', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness(ENABLED); });
  afterAll(async () => { await h.close(); });

  test('without credentials: the page is the login form, the API is 401', async () => {
    const page = await request(h.url).get('/diagnose');
    expect(page.status).toBe(200);
    expect(page.text).toContain('action="/diagnose/login"');
    expect(page.text).not.toContain('diagnose.js');
    const api = await request(h.url).get('/diagnose/api/summary?network=0');
    expect(api.status).toBe(401);
    expect(api.headers['content-type']).toMatch(/^application\/json/);
  });

  test('a wrong token is refused (Bearer and form)', async () => {
    expect((await request(h.url).get('/diagnose/api/summary?network=0').set('Authorization', `Bearer ${DIAG_TOKEN}x`)).status).toBe(401);
    const r = await login(h, `${DIAG_TOKEN.slice(0, -1)}X`);
    expect(r.status).toBe(401);
    expect(r.headers['set-cookie']).toBeUndefined();
  });

  test('the token as Bearer opens the API; every reply is JSON with the security headers', async () => {
    const r = await request(h.url).get('/diagnose/api/summary?network=0').set('Authorization', `Bearer ${DIAG_TOKEN}`);
    expect(r.status).toBe(200);
    expect(r.headers['content-type']).toBe('application/json; charset=utf-8');
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) expect(r.headers[k.toLowerCase()]).toBe(v);
    expect(r.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(r.headers['content-security-policy']).not.toContain('unsafe-inline');
    expect(r.body.areas.map((a: { area: string }) => a.area)).toEqual(['config', 'vmray', 'oauth', 'store', 'activity']);
    for (const p of ['env', 'logs', 'events', 'activity', 'refusals']) {
      const x = await request(h.url).get(`/diagnose/api/${p}`).set('Authorization', `Bearer ${DIAG_TOKEN}`);
      expect([p, x.status, x.headers['content-type']]).toEqual([p, 200, 'application/json; charset=utf-8']);
    }
  });

  test('the login form sets an HttpOnly, SameSite=Strict, Secure, __Host- session cookie that opens the page', async () => {
    const r = await login(h);
    expect(r.status).toBe(303);
    expect(r.headers.location).toBe('/diagnose');
    const raw = (r.headers['set-cookie'] as unknown as string[])[0];
    expect(raw).toMatch(/^__Host-vmray_diag=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=28800; HttpOnly; SameSite=Strict; Secure$/);
    const page = await request(h.url).get('/diagnose').set('Cookie', cookieOf(r));
    expect(page.status).toBe(200);
    expect(page.text).toContain('/diagnose/assets/diagnose.js');
    expect(page.text).not.toMatch(/<script>|on(click|load|error)=/i); // no inline script anywhere
    expect((await request(h.url).get('/diagnose/api/logs').set('Cookie', cookieOf(r))).status).toBe(200);
    // sign out ends the session
    const out = await request(h.url).post('/diagnose/logout').set('Cookie', cookieOf(r)).set('Origin', h.url);
    expect(out.status).toBe(303);
    expect((await request(h.url).get('/diagnose/api/logs').set('Cookie', cookieOf(r))).status).toBe(401);
  });

  test('a cross-site login or explain is refused; a cookie POST needs an Origin', async () => {
    const x = await request(h.url).post('/diagnose/login').set('Origin', 'https://attacker.example.test').type('form').send({ token: DIAG_TOKEN });
    expect(x.status).toBe(403);
    const y = await request(h.url).post('/diagnose/login').set('Sec-Fetch-Site', 'cross-site').type('form').send({ token: DIAG_TOKEN });
    expect(y.status).toBe(403);
    const cookie = cookieOf(await login(h));
    const noOrigin = await request(h.url).post('/diagnose/api/token/explain').set('Cookie', cookie).send({ token: 'abc' });
    expect(noOrigin.status).toBe(403);
    const cross = await request(h.url).post('/diagnose/api/token/explain').set('Cookie', cookie).set('Origin', 'https://attacker.example.test').send({ token: 'abc' });
    expect(cross.status).toBe(403);
    const same = await request(h.url).post('/diagnose/api/token/explain').set('Cookie', cookie).set('Origin', h.url).send({ token: 'abc' });
    expect(same.status).toBe(200);
    expect(same.body.shape).toBe('opaque');
  });

  test('GET is the only method on the API (except the explainer)', async () => {
    const r = await request(h.url).delete('/diagnose/api/logs').set('Authorization', `Bearer ${DIAG_TOKEN}`);
    expect(r.status).toBe(404);
  });

  test('the Host must be an allowed one (DNS rebinding)', async () => {
    const r = await request(h.url).get('/diagnose/api/summary?network=0').set('Host', 'rebound.example.test').set('Authorization', `Bearer ${DIAG_TOKEN}`);
    expect(r.status).toBe(403);
  });
});

describe('diagnose: login rate limit', () => {
  test('the sixth attempt in a minute is refused with Retry-After, even with the right token', async () => {
    const h = await startHarness(ENABLED);
    try {
      for (let i = 0; i < 5; i++) expect((await login(h, `wrong-token-${i}-0123456789abcdef0123456789`)).status).toBe(401);
      const r = await login(h);
      expect(r.status).toBe(429);
      expect(Number(r.headers['retry-after'])).toBeGreaterThan(0);
      expect(r.headers['set-cookie']).toBeUndefined();
    } finally { await h.close(); }
  });
});

describe('diagnose: user-group access', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness({ VMRAY_MCP_DIAGNOSE_ENABLED: 'true', VMRAY_MCP_DIAGNOSE_USER_GROUP: 'vmray-ops' }); });
  afterAll(async () => { await h.close(); });

  test('an MCP token of a caller in the group opens the API; another caller does not', async () => {
    const ops = await h.token({ groups: ['analysts', 'vmray-ops'] });
    expect((await request(h.url).get('/diagnose/api/logs').set('Authorization', `Bearer ${ops}`)).status).toBe(200);
    const other = await h.token();
    expect((await request(h.url).get('/diagnose/api/logs').set('Authorization', `Bearer ${other}`)).status).toBe(401);
  });

  test('without a diagnose token there is no browser sign-in', async () => {
    const page = await request(h.url).get('/diagnose');
    expect(page.text).not.toContain('<form');
    expect((await login(h)).status).toBe(401);
  });
});

describe('diagnose: XSS', () => {
  test('escapeHtml escapes the five HTML metacharacters', () => {
    expect(escapeHtml(`<script>alert("x")</script>&'`)).toBe('&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&amp;&#39;');
  });

  test('the login page escapes its message', () => {
    expect(loginPage({ tokenLogin: true, message: '<img src=x onerror=alert(1)>' })).not.toContain('<img');
  });

  test('the page script never writes HTML', () => {
    const js = fs.readFileSync(new URL('../../src/diagnose/public/diagnose.js', import.meta.url), 'utf8');
    expect(js).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/);
    const html = fs.readFileSync(new URL('../../src/diagnose/public/diagnose.html', import.meta.url), 'utf8');
    expect(html).not.toMatch(/<script>|<script(?![^>]*\bsrc=)|\son[a-z]+=|style=/i);
  });

  test('a <script> log line comes back as JSON data, never as HTML', async () => {
    const h = await startHarness(ENABLED);
    try {
      await request(h.url).get('/healthz?<script>alert(1)</script>');
      // a refused /mcp request logs its reason; plant markup in a header-derived place: a bad bearer
      await request(h.url).post('/mcp').set('Host', 'vmray-mcp.example.test').set('Authorization', 'Bearer <script>alert(1)</script>').send('{}');
      const r = await request(h.url).get('/diagnose/api/logs?q=refused').set('Authorization', `Bearer ${DIAG_TOKEN}`);
      expect(r.headers['content-type']).toBe('application/json; charset=utf-8');
      expect(r.headers['x-content-type-options']).toBe('nosniff');
      expect(r.text).not.toContain('<script>alert(1)</script>'); // never echoed; only fixed messages are logged
    } finally { await h.close(); }
  });
});
