/**
 * The CLI commands (via runCli, local and remote) and the redaction promise: a planted API key, bearer token,
 * sample URL and filename never appear in any /diagnose API reply, the page, the report or any CLI output.
 */
import { afterAll, beforeAll, describe, expect, test } from '@jest/globals';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { runCli, type CliIo } from '../../src/cli/commands.js';
import { log } from '../../src/log.js';
import { startHarness, testEnv, type Harness } from '../helpers/app.js';
import { API_KEY } from '../helpers/fake-vmray.js';
import { HOST } from '../helpers/jwks.js';

const DIAG_TOKEN = 'diag-token-0123456789abcdef0123456789';
const SAMPLE_URL = 'https://payload-host.example.test/dropper/stage2.bin';
const FILENAME = 'invoice-q4-planted.docm';
const BAD_BEARER = 'PLANTED-BEARER-0123456789abcdef';
// Short, letters-only credentials after each keyword: masked however short (fail closed)
const SHORT_BEARER = 'qwertyuiop';
const SHORT_API_KEY = 'asdfghjk';
const SHORT_TOKEN = 'zxcvbnml';
const PREFIXED = 'audienceXYZsecret';

let dir: string;
let h: Harness;
let env: NodeJS.ProcessEnv;
let bearer: string;
let tokenFile: string;

function io(extra: Partial<CliIo> = {}): CliIo & { out: () => string } {
  let buf = '';
  return { env, write: t => { buf += t; }, readStdin: async () => '', color: false, out: () => buf, ...extra };
}

async function cli(argv: string[], extra: Partial<CliIo> = {}): Promise<{ code: number; out: string }> {
  const i = io(extra);
  const code = await runCli(argv, i);
  return { code, out: i.out() };
}

beforeAll(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmray-diag-'));
  const extra = { VMRAY_MCP_DB_PATH: path.join(dir, 'store.db'), VMRAY_MCP_DIAGNOSE_ENABLED: 'true', VMRAY_MCP_DIAGNOSE_TOKEN: DIAG_TOKEN };
  h = await startHarness(extra);
  env = testEnv(h.keys, h.fake.url, extra);
  bearer = await h.token();
  tokenFile = path.join(dir, 'token');
  fs.writeFileSync(tokenFile, `${bearer}\n`);
  // activity with planted values: a sample URL and a filename as arguments, a refused garbage bearer
  await h.callTool(bearer, 'get_sample', { sample_id: 1101 });
  await h.callTool(bearer, 'get_sample_by_url', { url: SAMPLE_URL });
  await h.callTool(bearer, 'search_local_history', { text: FILENAME });
  await request(h.url).post('/mcp').set('Host', HOST).set('Authorization', `Bearer ${BAD_BEARER}`).set('Content-Type', 'application/json').send('{}');
  // a warn line that carries credentials in a message and a field (persisted as an event, kept in the ring)
  log.vmray.warn(`planted: Authorization Bearer ${SHORT_BEARER}`, { detail: `api_key ${SHORT_API_KEY} token=${SHORT_TOKEN} token ${PREFIXED}` });
});

afterAll(async () => {
  await h.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

const PLANTED = (): string[] => [API_KEY, bearer, bearer.split('.')[1], bearer.split('.')[2], SAMPLE_URL, 'payload-host', FILENAME, BAD_BEARER, DIAG_TOKEN, SHORT_BEARER, SHORT_API_KEY, SHORT_TOKEN, PREFIXED];

function expectClean(label: string, text: string): void {
  for (const p of PLANTED()) expect(`${label}: ${text.includes(p) ? `LEAKS ${p.slice(0, 12)}…` : 'clean'}`).toBe(`${label}: clean`);
}

describe('redaction', () => {
  test('no API reply or page of /diagnose carries a planted value', async () => {
    const auth = { Authorization: `Bearer ${DIAG_TOKEN}` };
    const paths = ['/diagnose', '/diagnose/api/summary?network=1', '/diagnose/api/env', '/diagnose/api/logs?limit=5000', '/diagnose/api/events?limit=5000',
      '/diagnose/api/activity', '/diagnose/api/refusals', '/diagnose/api/report', '/diagnose/assets/diagnose.js'];
    for (const p of paths) {
      const r = await request(h.url).get(p).set(auth);
      expect([p, r.status]).toEqual([p, 200]);
      expectClean(p, r.text);
    }
    const ex = await request(h.url).post('/diagnose/api/token/explain').set(auth).send({ token: bearer, verify: true });
    expect(ex.status).toBe(200);
    expectClean('explain', JSON.stringify(ex.body));
    // the refusals did get recorded (so "clean" means redacted, not empty)
    const ref = await request(h.url).get('/diagnose/api/refusals').set(auth);
    expect(ref.body.by_code.length).toBeGreaterThan(0);
    // the planted credential line is there, masked
    const logs = await request(h.url).get('/diagnose/api/logs?q=planted').set(auth);
    expect(logs.text).toMatch(/planted: Authorization Bearer <redacted>/);
    expect(logs.text).toMatch(/api_key <redacted> token=<redacted> token <redacted>/);
  });

  test('no CLI command output carries a planted value (local and remote)', async () => {
    const runs: string[][] = [
      ['doctor', '--quick'], ['doctor', '--quick', '--json'], ['doctor'], ['config', '--all'], ['config', '--json'],
      ['vmray', 'ping'], ['vmray', 'quota', '--json'], ['logs', '--limit', '1000'], ['logs', '--json'], ['calls'], ['calls', '--json'],
      ['audit'], ['report'], ['report', '--json'],
      ['doctor', '--url', h.url], ['logs', '--url', h.url, '--limit', '1000'], ['calls', '--url', h.url], ['report', '--url', h.url], ['config', '--url', h.url],
      ['token', 'explain', '-'], ['token', 'explain', '-', '--json'],
    ];
    for (const argv of runs) {
      const r = await cli(argv, { readStdin: async () => bearer });
      expect([argv.join(' '), r.code === 2]).toEqual([argv.join(' '), false]);
      expectClean(argv.join(' '), r.out);
    }
    for (const argv of [['logs', '--q', 'planted', '--json'], ['logs', '--url', h.url, '--q', 'planted']]) {
      expect((await cli(argv)).out).toMatch(/Bearer (<redacted>|\*\*\*)/);
    }
  });
});

describe('cli', () => {
  test('doctor --quick: exit 0 on a sound configuration, JSON with every area', async () => {
    const r = await cli(['doctor', '--quick', '--json']);
    const j = JSON.parse(r.out);
    expect(j.areas.map((a: { area: string }) => a.area)).toEqual(['config', 'vmray', 'oauth', 'store', 'activity']);
    expect(r.code).toBe(j.verdict === 'error' ? 1 : 0);
    expect(j.verdict).not.toBe('error');
  });

  test('doctor exits 1 on an error finding (a configuration error)', async () => {
    const r = await cli(['doctor', '--quick'], { env: { ...env, MCP_ISSUER: '' } });
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/OVERALL ERROR/);
  });

  test('vmray ping against a VMRay that answers with an SSO page → exit 1', async () => {
    h.fake.route('GET', '/rest/system_info', () => ({ status: 200, headers: { 'Content-Type': 'text/html' }, body: '<html>sign in</html>' }));
    try {
      const r = await cli(['vmray', 'ping']);
      expect(r.code).toBe(1);
      expect(r.out).toMatch(/not.*VMRay|envelope/i);
    } finally { h.fake.reset(); }
  });

  test('token explain reads stdin and never echoes the token', async () => {
    const r = await cli(['token', 'explain', '-'], { readStdin: async () => `Bearer ${bearer}\n` });
    expect(r.code).toBe(0);
    expect(r.out).toContain('alice');
    expect(r.out).not.toContain(bearer);
  });

  test('logs, calls and audit read the events table read-only', async () => {
    const calls = await cli(['calls', '--json']);
    const j = JSON.parse(calls.out);
    expect(j.calls.some((c: { tool: string }) => c.tool === 'get_sample')).toBe(true);
    expect(j.tools.find((t: { tool: string }) => t.tool === 'get_sample').calls).toBeGreaterThan(0);
    const logs = await cli(['logs', '--type', 'auth_refusal']);
    expect(logs.out).toMatch(/auth_refusal/);
    const filtered = await cli(['logs', '--tool', 'get_sample', '--json']);
    for (const l of filtered.out.trim().split('\n')) expect(JSON.parse(l).tool).toBe('get_sample');
    expect((await cli(['audit'])).code).toBe(0);
  });

  test('remote: a wrong diagnose token, a server with the page off', async () => {
    const wrong = path.join(dir, 'wrong');
    fs.writeFileSync(wrong, 'x'.repeat(40));
    const r = await cli(['logs', '--url', h.url, '--token-file', wrong]);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/refused the token/);
    const off = await startHarness();
    try {
      const o = await cli(['doctor', '--url', off.url]);
      expect(o.out).toMatch(/VMRAY_MCP_DIAGNOSE_ENABLED is off/);
    } finally { await off.close(); }
  });

  test('logs --follow (remote) prints lines written after it started, and stops on abort', async () => {
    const ac = new AbortController();
    let buf = '';
    const p = runCli(['logs', '--url', h.url, '--follow', '--q', 'login failed'], { env, color: false, readStdin: async () => '', write: t => { buf += t; }, signal: ac.signal, followIntervalMs: 20 });
    await new Promise(r => setTimeout(r, 80));
    expect(buf).toBe('');
    // a failed sign-in logs a fixed line
    await request(h.url).post('/diagnose/login').set('Origin', h.url).type('form').send({ token: 'w'.repeat(40) });
    for (let i = 0; i < 50 && !buf.includes('login failed'); i++) await new Promise(r => setTimeout(r, 20));
    ac.abort();
    expect(await p).toBe(0);
    expect(buf).toMatch(/WARN +diagnose +diagnose login failed/);
  });

  test('mcp list / call: read tools only, mutating ones refused', async () => {
    const list = await cli(['mcp', 'list', '--token-file', tokenFile, '--json']);
    expect(list.code).toBe(0);
    expect(JSON.parse(list.out).some((t: { name: string }) => t.name === 'get_sample')).toBe(true);
    const call = await cli(['mcp', 'call', 'get_sample', '{"sample_id":1101}', '--token-file', tokenFile]);
    expect(call.code).toBe(0);
    expect(call.out).toContain('1101');
    const sub = await cli(['mcp', 'call', 'submit_url', '{"url":"https://x.example.test"}', '--token-file', tokenFile]);
    expect(sub.code).toBe(1);
    expect(sub.out).toMatch(/not in this caller's tool list|group submit/);
    const http = await cli(['mcp', 'call', 'get_sample', '{"sample_id":1101}', '--url', h.url, '--token-file', tokenFile]);
    // the harness's Host is 127.0.0.1, not an allowed /mcp host: the refusal is reported, not a crash
    expect([0, 1]).toContain(http.code);
  });

  test('mcp call refuses a mutating tool without --allow-mutating even when its group is on', async () => {
    const on = await startHarness({ VMRAY_MCP_ENABLE_TAGS: 'true', VMRAY_MCP_DB_PATH: path.join(dir, 'tags.db') });
    try {
      const t = path.join(dir, 'tok2');
      fs.writeFileSync(t, await on.token());
      const e2 = testEnv(on.keys, on.fake.url, { VMRAY_MCP_ENABLE_TAGS: 'true', VMRAY_MCP_DB_PATH: path.join(dir, 'tags.db') });
      const r = await cli(['mcp', 'call', 'add_tag', '{}', '--token-file', t], { env: e2 });
      expect(r.code).toBe(1);
      expect(r.out).toMatch(/manage tool.*--allow-mutating/);
    } finally { await on.close(); }
  });

  test('usage errors exit 2; tokens are never read from flags', async () => {
    expect((await cli([])).code).toBe(2);
    expect((await cli(['frobnicate'])).code).toBe(2);
    expect((await cli(['logs', '--since', 'yesterday'])).code).toBe(2);
    expect((await cli(['mcp', 'list'])).code).toBe(2);
  });
});
