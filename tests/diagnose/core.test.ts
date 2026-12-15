/**
 * The diagnosis core against the fake VMRay and the local JWKS: each failure mode gives its finding. Plus the token
 * explainer, the ring buffer and events table bounds, the request id on log lines and events.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from '@jest/globals';
import request from 'supertest';
import { readConfig } from '../../src/config.js';
import { checkConfig, envTable } from '../../src/diagnose/config-check.js';
import { EventStore } from '../../src/diagnose/events.js';
import { checkOAuth } from '../../src/diagnose/oauth-check.js';
import { classifyRefusal } from '../../src/diagnose/refusal-codes.js';
import { LogRing, RING_MAX_LINE_BYTES } from '../../src/diagnose/ring.js';
import { runDiagnosis } from '../../src/diagnose/run.js';
import { checkStore } from '../../src/diagnose/store-check.js';
import type { Finding } from '../../src/diagnose/types.js';
import { explainToken } from '../../src/diagnose/token-explain.js';
import { checkVmray } from '../../src/diagnose/vmray-check.js';
import { openDb } from '../../src/cache/db.js';
import { log, safe, type LogRecord } from '../../src/log.js';
import { scrubText } from '../../src/diagnose/redact.js';
import { VmrayClient } from '../../src/vmray/client.js';
import { startHarness, testEnv, type Harness } from '../helpers/app.js';
import { ok, REPLIES } from '../helpers/fake-vmray.js';
import { HOST, mint, accessClaims } from '../helpers/jwks.js';

const byId = (fs: Finding[], id: string): Finding | undefined => fs.find(f => f.id === id);

describe('vmray area', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness(); });
  afterAll(async () => { await h.close(); });
  afterEach(() => h.fake.reset());

  const run = () => checkVmray({ config: h.config, client: h.deps.client, submitHold: h.deps.submitHold, env: {} });

  test('healthy: envelope, version, quota pools, no hold', async () => {
    const fs = await run();
    expect(byId(fs, 'vmray.reach')).toMatchObject({ severity: 'ok', data: { version: '2026.1.0' } });
    expect(byId(fs, 'vmray.quota_license')).toMatchObject({ severity: 'ok' });
    expect(byId(fs, 'vmray.quota_key')).toMatchObject({ severity: 'ok' });
    expect(byId(fs, 'vmray.submit_hold')).toMatchObject({ severity: 'ok' });
    expect(byId(fs, 'vmray.dns')).toBeDefined();
    // the target is described, never named
    expect(JSON.stringify(fs)).not.toContain('127.0.0.1');
  });

  test.each([
    ['an HTML page with 200 (SSO / maintenance)', REPLIES.html200, 'not_envelope'],
    ['JSON without the envelope (a proxy)', REPLIES.proxyJson, 'not_envelope'],
    ['401 (the key is refused)', REPLIES.unauthorized, 'auth'],
    ['503', () => REPLIES.serverError(503), 'http'],
  ])('%s → an error finding of its kind', async (_label, reply, kind) => {
    h.fake.route('GET', '/rest/system_info', reply);
    const f = byId(await run(), 'vmray.reach')!;
    expect(f.severity).toBe('error');
    expect(f.data?.kind).toBe(kind);
  });

  test('a drained license pool is an error; an unreadable one a warning', async () => {
    h.fake.route('GET', '/rest/quota_info', () => ok({ quota: 1000, remaining: 0, interval: 'monthly' }));
    expect(byId(await run(), 'vmray.quota_license')?.severity).toBe('error');
    h.fake.route('GET', '/rest/quota_info', () => ok({ weird: true }));
    expect(byId(await run(), 'vmray.quota_license')?.severity).toBe('warn');
  });

  test('the local submission hold is reported with its reason and when it lifts', async () => {
    const adm = h.deps.submitHold.admit();
    if (!adm.ok) throw new Error('unexpected hold');
    adm.settle({ kind: 'quota', pool: 'license' });
    const f = byId(await run(), 'vmray.submit_hold')!;
    expect(f.severity).toBe('warn');
    expect(f.title).toMatch(/on hold \(quota refusal\)/);
    expect(f.detail).toMatch(/license pool/);
    expect(typeof f.data?.seconds_left).toBe('number');
  });

  test('unreachable VMRay (closed port) → error', async () => {
    const cfg = readConfig(testEnv(h.keys, 'http://127.0.0.1:9', {}));
    const client = new VmrayClient(cfg.vmray, { retryPauseMs: 0 });
    try {
      const f = byId(await checkVmray({ config: cfg, client, env: {} }), 'vmray.reach');
      expect(f?.severity).toBe('error');
    } finally { await client.close(); }
  });
});

describe('oauth area', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness(); });
  afterAll(async () => { await h.close(); });

  test('JWKS reachable with usable keys; resource and audience consistent', async () => {
    const events = new EventStore(null, { maxRows: 0, retentionDays: 14 });
    const fs = await checkOAuth({ config: h.config, events, network: true });
    expect(byId(fs, 'oauth.jwks')?.severity).toBe('ok');
    expect(fs.filter(f => f.severity === 'error')).toEqual([]);
  });

  test('JWKS unreachable → error', async () => {
    const cfg = readConfig({ ...testEnv(h.keys, h.fake.url), MCP_JWKS_URL: 'http://127.0.0.1:9/jwks' });
    const fs = await checkOAuth({ config: cfg, events: new EventStore(null, { maxRows: 0, retentionDays: 14 }), network: true });
    expect(byId(fs, 'oauth.jwks')?.severity).toBe('error');
  });

  test('refusals are counted by reason code (an expired token behind a gateway)', async () => {
    const expired = await mint(h.keys.rsa, accessClaims({ exp: Math.floor(Date.now() / 1000) - 600 }));
    for (let i = 0; i < 3; i++) {
      await request(h.url).post('/mcp').set('Host', HOST).set('Authorization', `Bearer ${expired}`).set('Content-Type', 'application/json').send('{}');
    }
    const r = await runDiagnosis({ config: h.config, env: {}, db: h.store.db, events: new EventStore(h.store.db, { maxRows: 1000, retentionDays: 14 }) }, { areas: ['oauth'], network: false });
    const f = r.areas[0].findings.find(x => x.id === 'oauth.refusal.expired');
    expect(f).toBeDefined();
    expect(f).toMatchObject({ data: { count: 3 } });
    expect(f?.detail).toMatch(/LLM gateway/);
  });
});

describe('config area', () => {
  test('values never appear; secrets show only their source; URLs a class and a tag', () => {
    const env = { MCP_RESOURCE_URL: 'https://vmray-mcp.example.test/mcp', MCP_ISSUER: 'https://auth.example.test/o/x/', MCP_JWKS_URL: 'https://auth.example.test/o/x/jwks/', VMRAY_BASE_URL: 'https://vmray.example.test', VMRAY_API_KEY: 'planted-api-key-abcdef123456', VMRAY_MCP_DB_PATH: ':memory:', SECRETS_DIR: '/nonexistent' };
    const rows = envTable(env);
    const text = JSON.stringify(rows);
    expect(text).not.toContain('planted-api-key');
    expect(text).not.toContain('vmray.example.test');
    expect(text).not.toContain('auth.example.test');
    expect(rows.find(r => r.name === 'VMRAY_API_KEY')).toMatchObject({ state: 'secret-set' });
  });

  test('unknown VMRAY_MCP_ names, a config error and an open sensitive group are findings', () => {
    const env = { ...testEnv({ jwksUrl: 'https://auth.example.test/jwks' } as never, 'https://vmray.example.test'), VMRAY_MCP_ENABLE_SUBMT: 'true', VMRAY_MCP_ENABLE_DOWNLOADS: 'true' };
    const fs = checkConfig(readConfig(env), env);
    expect(fs.some(f => f.severity === 'error' && /VMRAY_MCP_ENABLE_SUBMT/.test(`${f.title} ${f.detail}`))).toBe(true);
    expect(fs.some(f => f.id.startsWith('config.group_open') && /downloads/.test(f.id + f.title))).toBe(true);
  });
});

describe('config area: the body limit finding', () => {
  test('auto names its size once; an explicit limit shows its bytes', () => {
    const env = (extra: Record<string, string>) => testEnv({ jwksUrl: 'https://auth.example.test/jwks' } as never, 'https://vmray.example.test', { VMRAY_MCP_ENABLE_SUBMIT: 'true', ...extra });
    const auto = byId(checkConfig(readConfig(env({})), env({})), 'config.body_limit')!.detail!;
    expect(auto).toMatch(/^MCP_BODY_LIMIT = auto \(\d+ bytes\) carries/);
    expect(auto.match(/bytes\)/g)).toHaveLength(1);
    const fixed = byId(checkConfig(readConfig(env({ MCP_BODY_LIMIT: '20mb' })), env({ MCP_BODY_LIMIT: '20mb' })), 'config.body_limit')!.detail!;
    expect(fixed).toMatch(/^MCP_BODY_LIMIT = 20mb \(\d+ bytes\) carries/);
  });
});

describe('store area', () => {
  test('schema version, rows, an in-memory DB', () => {
    const db = openDb(':memory:');
    try {
      const cfg = readConfig(testEnv({ jwksUrl: 'https://auth.example.test/jwks' } as never, 'https://vmray.example.test'));
      const fs = checkStore({ config: cfg, db, events: new EventStore(db, { maxRows: 10, retentionDays: 1 }) });
      expect(byId(fs, 'store.open')?.severity).toBe('ok');
    } finally { db.close(); }
  });

  test('a closed DB is an error', () => {
    const db = openDb(':memory:');
    db.close();
    const cfg = readConfig(testEnv({ jwksUrl: 'https://auth.example.test/jwks' } as never, 'https://vmray.example.test'));
    expect(checkStore({ config: cfg, db, events: new EventStore(null, { maxRows: 0, retentionDays: 1 }) }).some(f => f.severity === 'error')).toBe(true);
  });
});

describe('token explainer', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness(); });
  afterAll(async () => { await h.close(); });

  test('a valid token passes, with its tool groups', async () => {
    const r = await explainToken(await h.token(), h.config, { verify: true });
    expect(r.verdict).not.toBe('error');
    expect(r.server_check?.accepted).toBe(true);
    expect(r.tool_groups.find(g => g.group === 'samples')?.available).toBe(true);
  });

  test.each([
    ['expired', { exp: Math.floor(Date.now() / 1000) - 600 }, /expired/i],
    ['wrong audience', { aud: 'https://other.example.test/mcp' }, /audience/i],
    ['wrong issuer', { iss: 'https://auth.example.test/application/o/other/' }, /iss/i],
    ['missing scope', { scope: 'openid' }, /scope/i],
  ])('%s is explained', async (_l, claims, re) => {
    const r = await explainToken(await mint(h.keys.rsa, accessClaims(claims)), h.config, { verify: true });
    expect(r.verdict).toBe('error');
    expect(r.checks.filter(c => c.severity === 'error').map(c => `${c.title} ${c.detail}`).join(' ')).toMatch(re);
    expect(r.server_check?.accepted).toBe(false);
  });

  test('a valid token of a caller outside MCP_USER_GROUP: the chain refuses it (403) and no tool group is available', async () => {
    // Found by the browser test: the explainer said "the real check chain accepts this token" next to
    // "Not in MCP_USER_GROUP", and listed tool groups as available, while /mcp answered 403
    const g = await startHarness({ MCP_USER_GROUP: 'analysts' });
    try {
      const r = await explainToken(await mint(g.keys.rsa, accessClaims({ groups: ['interns'] })), g.config, { verify: true });
      expect(r.server_check).toMatchObject({ accepted: false, status: 403, code: 'user_group' });
      expect(r.tool_groups.every(t => !t.available)).toBe(true);
      const ok = await explainToken(await mint(g.keys.rsa, accessClaims({ groups: ['analysts'] })), g.config, { verify: true });
      expect(ok.server_check?.accepted).toBe(true);
    } finally { await g.close(); }
  });

  test('an id token, a JWE, garbage', async () => {
    expect((await explainToken('a.b.c.d.e', h.config)).shape).toBe('jwe');
    expect((await explainToken('not-a-token', h.config)).shape).toBe('opaque');
  });

  test('the explainer never logs the token', async () => {
    const t = await h.token();
    const lines: LogRecord[] = [];
    const before = (globalThis as { __vmrayLogs?: LogRecord[] }).__vmrayLogs!.length;
    await explainToken(t, h.config, { verify: true });
    lines.push(...(globalThis as { __vmrayLogs?: LogRecord[] }).__vmrayLogs!.slice(before));
    expect(JSON.stringify(lines)).not.toContain(t.split('.')[1]);
  });
});

describe('masking: every credential masked, only whole prose words kept', () => {
  test.each([
    ['no bearer token', 'no bearer token'],
    ['VMRay quota refusal (api_key pool); retry', 'VMRay quota refusal (api_key pool); retry'],
    ['Authorization: Bearer abcdefghijklmnopqrstuvwxyz0', 'Authorization: Bearer ***'],
    ['Bearer abcdefghijkl', 'Bearer ***'],
    ['api_key qwerty', 'api_key ***'],
    ['Bearer x', 'Bearer ***'],
    ['Bearer tokenXYZsecret', 'Bearer ***'],
    ['api_key pool.abc', 'api_key ***'],
  ])('log: %s', (text, want) => { expect(safe(text)).toBe(want); });
  test.each([
    ['the token audience is not MCP_AUDIENCE', 'the token audience is not MCP_AUDIENCE'],
    ['fails one token lifetime after connecting', 'fails one token lifetime after connecting'],
    ['the client must refresh the token.', 'the client must refresh the token.'],
    ['token refresh', 'token refresh'],
    ['no bearer token', 'no bearer token'],
    ['token=3f9a0b1c2d4e', 'token=<redacted>'],
    ['token=abcdefghijkl', 'token=<redacted>'],
    ['token: qwerty', 'token: <redacted>'],
    ['token audienceXYZsecret', 'token <redacted>'],
    ['api_key abcdef', 'api_key <redacted>'],
    ['Bearer abcdefghijkl', 'Bearer <redacted>'],
  ])('page / report / CLI: %s', (text, want) => { expect(scrubText(text)).toBe(want); });
});

describe('refusal codes', () => {
  test.each([
    ['no bearer token', 'no_token'],
    ['expired', 'expired'],
    ['aud mismatch', 'audience'],
    ['missing scope vmray-mcp', 'scope'],
    ['a reason nobody wrote yet', 'other'],
  ])('%s → %s', (reason, code) => {
    expect(classifyRefusal(reason).code).toBe(code);
  });
});

describe('bounds', () => {
  test('the ring buffer is bounded by count and by bytes; an oversized line is cut', () => {
    const rec = (i: number, extra = ''): LogRecord => ({ t: new Date(1_800_000_000_000 + i).toISOString(), level: 'info', ch: 'app', msg: `line ${i}${extra}` });
    const byCount = new LogRing(10, 1_000_000);
    for (let i = 0; i < 25; i++) byCount.push(rec(i));
    expect(byCount.stats()).toMatchObject({ lines: 10, dropped: 15 });
    expect(byCount.query().lines[0].msg).toBe('line 15');
    const byBytes = new LogRing(1_000, 2_000);
    for (let i = 0; i < 100; i++) byBytes.push(rec(i, 'x'.repeat(100)));
    expect(byBytes.stats().bytes).toBeLessThanOrEqual(2_000);
    const big = new LogRing();
    big.push({ ...rec(1), blob: 'y'.repeat(RING_MAX_LINE_BYTES * 2) });
    expect(big.query().lines[0]).toMatchObject({ line_cut: true });
    expect(big.stats().bytes).toBeLessThan(RING_MAX_LINE_BYTES);
  });

  test('follow mode never skips lines past a truncated page', () => {
    const r = new LogRing(1000, 10_000_000);
    for (let i = 0; i < 30; i++) r.push({ t: 't', level: 'info', ch: 'app', msg: `m${i}` });
    const a = r.query({ after: 0, limit: 10 });
    const b = r.query({ after: a.last_seq, limit: 10 });
    expect(b.lines[0].msg).toBe('m10');
  });

  test('the events table is bounded by rows and by age', () => {
    const db = openDb(':memory:');
    let now = Date.parse('2026-12-01T00:00:00Z');
    const ev = new EventStore(db, { maxRows: 50, retentionDays: 2, now: () => now });
    for (let i = 0; i < 120; i++) ev.add({ type: 'log', level: 'warn', msg: `e${i}` });
    ev.prune();
    expect(ev.stats().rows).toBe(50);
    now += 3 * 86_400_000;
    ev.add({ type: 'log', level: 'warn', msg: 'fresh' });
    ev.prune();
    expect(ev.stats().rows).toBe(1);
    db.close();
  });

  test('without a DB (or with max rows 0) events stay in a bounded memory ring', () => {
    const ev = new EventStore(null, { maxRows: 0, retentionDays: 1 });
    for (let i = 0; i < 2_500; i++) ev.add({ type: 'log', level: 'warn', msg: `e${i}` });
    expect(ev.query({ limit: 5_000 }).length).toBe(2_000);
  });
});

describe('capture and the request id', () => {
  test('a tool call gives a tool_call event and VMRay calls upstream events, all with the request id of the response', async () => {
    const h = await startHarness();
    try {
      const t = await h.token();
      const r = await h.callTool(t, 'get_sample', { sample_id: 1101 });
      expect(r.isError).toBe(false);
      const events = new EventStore(h.store.db, { maxRows: 1000, retentionDays: 14 });
      const call = events.query({ type: 'tool_call', tool: 'get_sample' })[0];
      expect(call).toMatchObject({ outcome: 'ok', actor: 'alice', source: 'live' });
      expect(call.request_id).toMatch(/^[0-9a-f]{16}$/);
      const ups = events.query({ type: 'upstream', request: call.request_id! });
      expect(ups.length).toBeGreaterThan(0);
      expect(ups[0].endpoint).toMatch(/^GET .*sample.*\{id\}/);
      expect(ups[0].endpoint).not.toContain('1101'); // template, not the id
      // a second call is served from the cache
      await h.callTool(t, 'get_sample', { sample_id: 1101 });
      expect(events.query({ type: 'tool_call', tool: 'get_sample' })[0].source).toBe('cache');
    } finally { await h.close(); }
  });

  test('a request without a token is counted as no_token (the log mask keeps the fixed reason text)', async () => {
    // Found by the browser test: the log mask turned "no bearer token" into "no bearer ***", so every missing-token
    // refusal was counted as `other`
    const h = await startHarness();
    try {
      await request(h.url).post('/mcp').set('Host', HOST).set('Content-Type', 'application/json').send('{}');
      const events = new EventStore(h.store.db, { maxRows: 1000, retentionDays: 14 });
      const ref = events.query({ type: 'auth_refusal' })[0];
      expect(ref).toMatchObject({ code: 'no_token', msg: 'no bearer token' });
    } finally { await h.close(); }
  });

  test('a log line written inside a request carries its request id', async () => {
    const h = await startHarness();
    try {
      const res = await request(h.url).post('/mcp').set('Host', HOST).set('Content-Type', 'application/json').send('{}');
      const id = res.headers['x-request-id'];
      const lines = (globalThis as { __vmrayLogs?: LogRecord[] }).__vmrayLogs!.filter(l => l.request_id === id);
      expect(lines.length).toBeGreaterThan(0);
      log.app.info('outside any request');
      expect((globalThis as { __vmrayLogs?: LogRecord[] }).__vmrayLogs!.at(-1)?.request_id).toBeUndefined();
    } finally { await h.close(); }
  });
});
