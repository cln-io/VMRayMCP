/**
 * Local container smoke test: `npm run smoke` (docs/LOCAL-SMOKE.md).
 *
 * Builds the image `vmraymcp:smoke` from a clean context (only files git tracks or would track: never node_modules,
 * dist, .env, worktrees), starts it as a real container next to two fake containers on a private network, and
 * drives it from the host over HTTP like an MCP client would:
 *
 *   vmraymcp-smoke-server  the image under test (non-root, read-only root fs, named volume on /data)
 *   vmraymcp-smoke-vmray   fake VMRay (scripts/smoke/fake-vmray-server.ts) over TLS from the smoke's own CA
 *   vmraymcp-smoke-idp     fake identity provider (scripts/smoke/fake-idp-server.ts): JWKS over TLS + token minting
 *
 * The server trusts the smoke CA the way a deployment with a private CA would: VMRAY_CA_FILE for VMRay and
 * NODE_EXTRA_CA_CERTS for the JWKS. Nothing in the product is relaxed for the smoke.
 *
 * Every Docker object is named vmraymcp-smoke-*; only those are ever stopped or removed. Host ports: 39300-39304,
 * on 127.0.0.1 only. Flags: --no-build (reuse the image), --keep (leave the containers running at the end).
 * Prints a PASS/FAIL table; exit code 1 on any FAIL. Needs docker and openssl on the host.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TOOL_GROUPS } from '../../src/groups.js';
import { ALL_TOOLS } from '../../src/tools/index.js';
import { API_KEY, KNOWN_URL, PENDING_SHA256, SAMPLE_SHA256, UNKNOWN_SHA256 } from '../../tests/helpers/fake-vmray.js';
import { HOST, ISSUER, RESOURCE } from '../../tests/helpers/jwks.js';
import { JWKS_PATH, MARKED_SUBMISSION, SMOKE_MARKER, TAG_SUBMISSION, UNMARKED_SUBMISSION } from './world.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const WORK = join(ROOT, 'scripts/smoke/.work');
const IMAGE = 'vmraymcp:smoke';
const N = {
  net: 'vmraymcp-smoke-net', vol: 'vmraymcp-smoke-data',
  server: 'vmraymcp-smoke-server', vmray: 'vmraymcp-smoke-vmray', idp: 'vmraymcp-smoke-idp',
  badcfg: 'vmraymcp-smoke-badcfg', live: 'vmraymcp-smoke-livecheck',
  diag: 'vmraymcp-smoke-diag', diagcli: 'vmraymcp-smoke-diagcli',
};
const P = { server: 39300, vmrayTls: 39301, vmrayCtl: 39302, idpCtl: 39303, badcfg: 39304, diag: 39305 };
const TOOL_TIMEOUT_MS = 20_000;

const args = new Set(process.argv.slice(2));
const noBuild = args.has('--no-build');
const keep = args.has('--keep');

// ---------------------------------------------------------------- results

interface Row { run: string; id: string; name: string; ok: boolean; detail: string }
const rows: Row[] = [];
let run = 'setup';

class Fail extends Error {}
function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Fail(msg);
}

async function check(id: string, name: string, fn: () => Promise<string | void> | string | void): Promise<boolean> {
  try {
    const detail = (await fn()) ?? '';
    rows.push({ run, id, name, ok: true, detail });
    process.stdout.write(`  PASS ${id} ${name}${detail ? ` (${detail})` : ''}\n`);
    return true;
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    rows.push({ run, id, name, ok: false, detail });
    process.stdout.write(`  FAIL ${id} ${name}: ${detail}\n`);
    return false;
  }
}

// ---------------------------------------------------------------- docker

function docker(argv: string[], opts: { input?: Buffer; allowFail?: boolean } = {}): string {
  const r = spawnSync('docker', argv, { input: opts.input, maxBuffer: 256 * 1024 * 1024 });
  if (r.status !== 0 && !opts.allowFail) {
    throw new Error(`docker ${argv.slice(0, 3).join(' ')} … failed: ${(r.stderr?.toString() ?? '').trim().slice(-800)}`);
  }
  return `${r.stdout?.toString() ?? ''}`;
}

/** Removes only this smoke's own objects (every name starts with vmraymcp-smoke). */
function cleanup(opts: { volume: boolean }): void {
  for (const c of [N.server, N.vmray, N.idp, N.badcfg, N.live, N.diag, N.diagcli]) docker(['rm', '-f', c], { allowFail: true });
  docker(['network', 'rm', N.net], { allowFail: true });
  if (opts.volume) docker(['volume', 'rm', N.vol], { allowFail: true });
}

async function portFree(port: number): Promise<boolean> {
  return new Promise(res => {
    const s = net.createServer();
    s.once('error', () => res(false));
    s.listen(port, '127.0.0.1', () => s.close(() => res(true)));
  });
}

const sleep = (ms: number): Promise<void> => new Promise(r => setTimeout(r, ms));

async function waitFor(what: string, fn: () => Promise<boolean>, timeoutMs: number): Promise<number> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try { if (await fn()) return Date.now() - start; } catch { /* not yet */ }
    await sleep(500);
  }
  throw new Fail(`${what} not ready after ${timeoutMs} ms`);
}

// ---------------------------------------------------------------- HTTP

interface Res { status: number; headers: http.IncomingHttpHeaders; text: string; body: Buffer }

function request(port: number, method: string, path: string, headers: Record<string, string> = {}, body?: string): Promise<Res> {
  return new Promise((resolveP, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers: { ...(body !== undefined ? { 'Content-Length': String(Buffer.byteLength(body)) } : {}), ...headers } }, res => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => { const b = Buffer.concat(chunks); resolveP({ status: res.statusCode ?? 0, headers: res.headers, text: b.toString('utf8'), body: b }); });
      res.on('error', reject);
    });
    req.on('error', reject);
    req.setTimeout(60_000, () => req.destroy(new Error('request timeout')));
    if (body !== undefined) req.write(body);
    req.end();
  });
}

const json = <T = any>(r: Res): T => JSON.parse(r.text) as T; // eslint-disable-line @typescript-eslint/no-explicit-any

const MODERN = '2026-07-28';
const LEGACY = '2025-11-25';
let rpcId = 1;

interface Rpc { status: number; msg: any; res: Res } // eslint-disable-line @typescript-eslint/no-explicit-any

function parseRpc(r: Res): any { // eslint-disable-line @typescript-eslint/no-explicit-any
  if (String(r.headers['content-type'] ?? '').includes('text/event-stream')) {
    const line = r.text.split('\n').find(l => l.startsWith('data:'));
    return line ? JSON.parse(line.slice(5)) : null;
  }
  try { return JSON.parse(r.text); } catch { return null; }
}

async function mcp(port: number, method: string, params: Record<string, unknown>, token: string | null, extraHeaders: Record<string, string> = {}): Promise<Rpc> {
  const body = {
    jsonrpc: '2.0', id: rpcId++, method,
    params: { ...params, _meta: { 'io.modelcontextprotocol/protocolVersion': MODERN, 'io.modelcontextprotocol/clientInfo': { name: 'vmraymcp-smoke', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} } },
  };
  const name = typeof params.name === 'string' ? params.name : typeof params.uri === 'string' ? params.uri : null;
  const headers: Record<string, string> = {
    Host: HOST, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json',
    'MCP-Protocol-Version': MODERN, 'Mcp-Method': method, ...(name ? { 'Mcp-Name': name } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...extraHeaders,
  };
  const res = await request(port, 'POST', '/mcp', headers, JSON.stringify(body));
  return { status: res.status, msg: parseRpc(res), res };
}

interface ToolResult { status: number; isError: boolean; json: any; content: any[]; ms: number } // eslint-disable-line @typescript-eslint/no-explicit-any

async function tool(token: string, name: string, a: Record<string, unknown> = {}, port = P.server): Promise<ToolResult> {
  const t0 = Date.now();
  const r = await mcp(port, 'tools/call', { name, arguments: a }, token);
  const content = r.msg?.result?.content ?? [];
  let parsed: unknown;
  const text = content.find((c: { type: string }) => c.type === 'text')?.text;
  try { parsed = text ? JSON.parse(text) : r.msg?.error ?? null; } catch { parsed = text; }
  return { status: r.status, isError: r.msg?.result?.isError === true || !!r.msg?.error, json: parsed, content, ms: Date.now() - t0 };
}

// ---------------------------------------------------------------- fakes' control planes

const minted: string[] = [];
async function mint(spec: { key?: 'rsa' | 'ec' | 'other'; claims?: Record<string, unknown>; expSec?: number } = {}): Promise<string> {
  const r = await request(P.idpCtl, 'POST', '/mint', { 'Content-Type': 'application/json' }, JSON.stringify(spec));
  expect(r.status === 200, `mint failed: ${r.text}`);
  const t = json<{ token: string }>(r).token;
  minted.push(t);
  return t;
}

interface Logged { seq: number; method: string; path: string }
async function fakeSeq(): Promise<number> { return json<{ seq: number }>(await request(P.vmrayCtl, 'GET', '/requests?since=999999999')).seq; }
async function fakeSince(seq: number): Promise<Logged[]> { return json<{ requests: Logged[] }>(await request(P.vmrayCtl, 'GET', `/requests?since=${seq}`)).requests; }
async function fakeMode(mode: 'normal' | 'html200' | 'oversized' | 'quota'): Promise<void> {
  const r = await request(P.vmrayCtl, 'POST', `/mode/${mode}`);
  expect(r.status === 200, `mode ${mode}: ${r.text}`);
}

// ---------------------------------------------------------------- logs

interface LogLine { level: string; ch: string; msg: string; [k: string]: unknown }
function logsOf(container: string): { raw: string; lines: LogLine[] } {
  const r = spawnSync('docker', ['logs', container], { maxBuffer: 64 * 1024 * 1024 });
  const raw = `${r.stdout?.toString() ?? ''}${r.stderr?.toString() ?? ''}`;
  const lines: LogLine[] = [];
  for (const l of raw.split('\n')) {
    if (!l.trim()) continue;
    try { lines.push(JSON.parse(l) as LogLine); } catch { lines.push({ level: 'raw', ch: 'raw', msg: l }); }
  }
  return { raw, lines };
}

/** The refusal line logged after `since` lines, whose reason contains `needle`. */
function refusalLogged(container: string, since: number, needle: string): string {
  const { lines } = logsOf(container);
  const hit = lines.slice(since).find(l => l.msg === 'request refused' && String(l.reason ?? '').includes(needle));
  expect(hit, `no 'request refused' log line with "${needle}"`);
  return String(hit.reason).slice(0, 90);
}

function secretsIn(raw: string, extra: string[]): string[] {
  const leaked: string[] = [];
  if (raw.includes(API_KEY)) leaked.push('VMRAY_API_KEY');
  for (const s of extra) if (s && raw.includes(s)) leaked.push(`secret#${extra.indexOf(s)}`);
  for (const t of minted) {
    if (raw.includes(t)) leaked.push('a bearer token');
    const sig = t.split('.')[2];
    if (sig && raw.includes(sig)) leaked.push('a token signature');
  }
  return [...new Set(leaked)];
}

// ---------------------------------------------------------------- setup

function makeTls(): void {
  const dir = join(WORK, 'tls');
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  const o = (a: string[]): void => { execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' }); };
  o(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca-key.pem', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=vmraymcp-smoke throwaway CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  o(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server-key.pem', '-out', 'server.csr', '-subj', '/CN=vmraymcp-smoke']);
  writeFileSync(join(dir, 'ext.cnf'), [
    `subjectAltName=DNS:${N.vmray},DNS:${N.idp},DNS:localhost,IP:127.0.0.1`,
    'basicConstraints=CA:FALSE', 'keyUsage=critical,digitalSignature,keyEncipherment', 'extendedKeyUsage=serverAuth', '',
  ].join('\n'));
  o(['x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca-key.pem', '-CAcreateserial', '-out', 'server.pem', '-days', '2', '-extfile', 'ext.cnf']);
  rmSync(join(dir, 'ca-key.pem'));
  // Read by the containers' non-root user; throwaway test keys only
  for (const f of ['ca.pem', 'server.pem', 'server-key.pem']) chmodSync(join(dir, f), 0o644);
  chmodSync(dir, 0o755);
}

let selftestToken = '';
let diagToken = '';
function makeSecrets(): void {
  const dir = join(WORK, 'secrets');
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  selftestToken = randomBytes(24).toString('hex');
  diagToken = randomBytes(24).toString('hex');
  writeFileSync(join(dir, 'vmray_api_key'), `${API_KEY}\n`);
  writeFileSync(join(dir, 'selftest_token'), `${selftestToken}\n`);
  writeFileSync(join(dir, 'diagnose_token'), `${diagToken}\n`);
  for (const f of ['vmray_api_key', 'selftest_token', 'diagnose_token']) chmodSync(join(dir, f), 0o644);
  chmodSync(dir, 0o755);
}

/** Tar of the files git tracks or would track (deleted ones skipped): a clean build context. */
function cleanContext(): Buffer {
  const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { cwd: ROOT }).toString('utf8')
    .split('\0').filter(f => f && existsSync(join(ROOT, f)));
  return execFileSync('tar', ['-cf', '-', '--null', '-T', '-'], { cwd: ROOT, input: files.join('\0'), maxBuffer: 512 * 1024 * 1024 });
}

const SERVER_ENV: Record<string, string> = {
  MCP_RESOURCE_URL: RESOURCE,
  MCP_ISSUER: ISSUER,
  MCP_JWKS_URL: `https://${N.idp}:8443${JWKS_PATH}`,
  MCP_USER_GROUP: 'analysts',
  MCP_RATE_LIMIT_PER_MIN: '1000',
  MCP_TOOL_TIMEOUT_MS: String(TOOL_TIMEOUT_MS),
  NODE_EXTRA_CA_CERTS: '/smoke-tls/ca.pem',
  VMRAY_BASE_URL: `https://${N.vmray}:8443`,
  VMRAY_API_KEY: '/run/secrets/vmray_api_key',
  VMRAY_CA_FILE: '/smoke-tls/ca.pem',
  VMRAY_TIMEOUT_MS: '5000',
  VMRAY_MCP_SELFTEST_TOKEN: '/run/secrets/selftest_token',
};

const envArgs = (env: Record<string, string>): string[] => Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]);

function startServer(name: string, port: number, env: Record<string, string>, opts: { volume?: boolean } = {}): void {
  docker(['run', '-d', '--name', name, '--network', N.net, '-p', `127.0.0.1:${port}:3000`,
    ...(opts.volume === false ? [] : ['-v', `${N.vol}:/data`]),
    '-v', `${join(WORK, 'secrets')}:/run/secrets:ro`, '-v', `${join(WORK, 'tls')}:/smoke-tls:ro`,
    '--read-only', '--tmpfs', '/tmp', '--security-opt', 'no-new-privileges:true', '--cap-drop', 'ALL',
    ...envArgs(env), IMAGE]);
}

function startFake(name: string, script: string, ports: string[]): void {
  docker(['run', '-d', '--name', name, '--network', N.net, '--no-healthcheck', ...ports.flatMap(p => ['-p', p]),
    '-v', `${join(WORK, 'build')}:/app/smoke-build:ro`, '-v', `${join(WORK, 'tls')}:/smoke-tls:ro`,
    '--read-only', '--security-opt', 'no-new-privileges:true', '--cap-drop', 'ALL',
    IMAGE, 'node', `/app/smoke-build/scripts/smoke/${script}`]);
}

async function healthz(port: number): Promise<any> { // eslint-disable-line @typescript-eslint/no-explicit-any
  const r = await request(port, 'GET', '/healthz');
  return r.status === 200 ? json(r) : null;
}

async function waitVmray(): Promise<void> {
  await waitFor('fake VMRay', async () => (await request(P.vmrayCtl, 'GET', '/healthz')).status === 200, 30_000);
}

// ---------------------------------------------------------------- scenarios

const READ_TOOLS = ALL_TOOLS.filter(t => TOOL_GROUPS[t.group].kind === 'read' && TOOL_GROUPS[t.group].default).map(t => t.name).sort();
const ALL_ON = ALL_TOOLS.filter(t => TOOL_GROUPS[t.group].default || ['submit', 'tags', 'delete'].includes(t.group)).map(t => t.name).sort();
const MUTATING = ALL_TOOLS.filter(t => TOOL_GROUPS[t.group].kind !== 'read').map(t => t.name);

const isPng = (b: Buffer): boolean => b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
const isJpeg = (b: Buffer): boolean => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;

async function runOne(): Promise<void> {
  run = 'run 1 (read groups, defaults)';
  process.stdout.write(`\n== ${run}\n`);
  startServer(N.server, P.server, SERVER_ENV);

  await check('C1', 'HEALTHCHECK turns healthy (image\'s own check)', async () => {
    const ms = await waitFor('health=healthy', async () => docker(['inspect', '-f', '{{.State.Health.Status}}', N.server]).trim() === 'healthy', 75_000);
    return `${Math.round(ms / 1000)} s`;
  });
  await check('C2', 'runs as non-root', () => {
    const uid = docker(['exec', N.server, 'id', '-u']).trim();
    const user = docker(['image', 'inspect', '-f', '{{.Config.User}}', IMAGE]).trim();
    expect(uid !== '0', `uid ${uid}`);
    return `uid ${uid}, image USER ${user}`;
  });
  await check('C3', '/healthz ok, MCP configured', async () => {
    const h = await healthz(P.server);
    expect(h?.status === 'ok' && h.mcp_configured === true, `healthz ${JSON.stringify(h)}`);
    return `groups_enabled=${(h.groups_enabled as string[]).length}`;
  });
  await check('C4', 'one startup line listing the groups', () => {
    const { lines } = logsOf(N.server);
    const start = lines.filter(l => l.msg === 'vmray-mcp listening');
    expect(start.length === 1, `${start.length} startup lines`);
    const en = start[0].groups_enabled as string[] | undefined;
    expect(Array.isArray(en) && en.includes('samples') && !en.includes('submit'), `groups_enabled ${JSON.stringify(en)}`);
    expect(start[0].mcp_active === true && start[0].vmray_api_key === 'file', `mcp_active ${String(start[0].mcp_active)}, key source ${String(start[0].vmray_api_key)}`);
    return `enabled: ${en.join(',')}`;
  });

  // ---- auth chain
  const nLogs = (): number => logsOf(N.server).lines.length;
  await check('A1', 'no token → 401 + WWW-Authenticate → metadata', async () => {
    const r = await mcp(P.server, 'tools/list', {}, null);
    const www = String(r.res.headers['www-authenticate'] ?? '');
    const want = 'https://vmray-mcp.example.test/.well-known/oauth-protected-resource/mcp';
    expect(r.status === 401, `status ${r.status}`);
    expect(www.includes(`resource_metadata="${want}"`), `WWW-Authenticate: ${www}`);
    return www.slice(0, 100);
  });
  await check('A2', 'protected-resource metadata document', async () => {
    const r = await request(P.server, 'GET', '/.well-known/oauth-protected-resource/mcp', { Host: HOST });
    const m = json(r);
    expect(r.status === 200, `status ${r.status}`);
    expect(m.resource === RESOURCE, `resource ${m.resource}`);
    expect(JSON.stringify(m.authorization_servers) === JSON.stringify([ISSUER]), `authorization_servers ${JSON.stringify(m.authorization_servers)}`);
    expect((m.scopes_supported as string[]).includes('vmray-mcp'), 'scope vmray-mcp missing');
    return `resource ${m.resource}`;
  });
  const refusals: Array<[string, string, () => Promise<string>, number, string]> = [
    ['A3', 'wrong audience', () => mint({ claims: { aud: 'https://other.example.test/mcp' } }), 401, 'aud mismatch'],
    ['A4', 'expired', () => mint({ expSec: -600 }), 401, 'expired'],
    ['A5', 'wrong issuer', () => mint({ claims: { iss: 'https://other-idp.example.test/' } }), 401, 'issuer mismatch'],
    ['A6', 'missing scope', () => mint({ claims: { scope: 'openid email' } }), 403, 'missing scope vmray-mcp'],
    ['A7', 'missing group', () => mint({ claims: { groups: ['interns'] } }), 403, 'not in group analysts'],
    ['A8', 'key not in JWKS', () => mint({ key: 'other' }), 401, 'not in JWKS'],
    ['A9', 'ID token (no scope / azp)', () => mint({ claims: { scope: null, azp: null } }), 401, 'not an access token'],
  ];
  for (const [id, what, make, status, reason] of refusals) {
    await check(id, `${what} → ${status}, reason logged`, async () => {
      const before = nLogs();
      const r = await mcp(P.server, 'tools/list', {}, await make());
      expect(r.status === status, `status ${r.status}`);
      return refusalLogged(N.server, before, reason);
    });
  }
  const token = await mint();
  await check('A10', 'bad Host header → 403', async () => {
    const before = nLogs();
    const r = await mcp(P.server, 'tools/list', {}, token, { Host: 'evil.example.test' });
    expect(r.status === 403, `status ${r.status}`);
    return refusalLogged(N.server, before, 'host');
  });
  await check('A11', 'GET /selftest with the operator token: every check passes', async () => {
    const r = await request(P.server, 'GET', '/selftest', { Authorization: `Bearer ${selftestToken}` });
    const b = json(r);
    const failed = (b.checks as Array<{ name: string; ok: boolean }> | undefined)?.filter(c => !c.ok).map(c => c.name) ?? ['no checks'];
    expect(r.status === 200 && failed.length === 0, `status ${r.status}, failed: ${failed.join(', ')}`);
    return `${(b.checks as unknown[]).length} checks`;
  });

  // ---- MCP basics
  await check('M1', 'initialize (2025 handshake, stateless)', async () => {
    const body = { jsonrpc: '2.0', id: rpcId++, method: 'initialize', params: { protocolVersion: LEGACY, capabilities: {}, clientInfo: { name: 'vmraymcp-smoke', version: '1' } } };
    const res = await request(P.server, 'POST', '/mcp', { Host: HOST, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, JSON.stringify(body));
    const msg = parseRpc(res);
    expect(res.status === 200 && msg?.result?.serverInfo, `status ${res.status} ${res.text.slice(0, 200)}`);
    return `${msg.result.serverInfo.name} ${msg.result.protocolVersion}`;
  });
  await check('M2', `tools/list = exactly the ${READ_TOOLS.length} read tools`, async () => {
    const r = await mcp(P.server, 'tools/list', {}, token);
    const names = ((r.msg?.result?.tools ?? []) as Array<{ name: string }>).map(t => t.name).sort();
    expect(JSON.stringify(names) === JSON.stringify(READ_TOOLS), `got ${names.length}: extra [${names.filter(n => !READ_TOOLS.includes(n))}] missing [${READ_TOOLS.filter(n => !names.includes(n))}]`);
    expect(!names.some(n => MUTATING.includes(n)), 'a mutating tool is listed');
    return `${names.length} tools, no submit/tag/delete`;
  });
  await check('M3', 'resources/list and prompts/list', async () => {
    const r = await mcp(P.server, 'resources/list', {}, token);
    const p = await mcp(P.server, 'prompts/list', {}, token);
    const nr = (r.msg?.result?.resources as unknown[] | undefined)?.length;
    const np = (p.msg?.result?.prompts as unknown[] | undefined)?.length;
    expect(typeof nr === 'number' && nr > 0, `resources/list: ${JSON.stringify(r.msg).slice(0, 200)}`);
    expect(typeof np === 'number', `prompts/list: ${JSON.stringify(p.msg).slice(0, 200)}`);
    return `${nr} resources, ${np} prompts`;
  });

  // ---- read tools end to end
  await check('R1', 'get_sample by sha256: live, then cache (no upstream request)', async () => {
    const a = await tool(token, 'get_sample', { hash: SAMPLE_SHA256 });
    expect(!a.isError && a.json.source === 'live' && a.json.sample?.verdict === 'malicious', `first: ${JSON.stringify(a.json).slice(0, 200)}`);
    const s = await fakeSeq();
    const b = await tool(token, 'get_sample', { hash: SAMPLE_SHA256 });
    const sent = await fakeSince(s);
    expect(!b.isError && b.json.source === 'cache', `second source ${b.json?.source}`);
    expect(sent.length === 0, `fake saw ${sent.length} requests on the cached call`);
    return `sample ${a.json.sample.sample_id} malicious, live → cache, 0 upstream requests`;
  });
  await check('R2', 'unknown hash → not_found, not cached', async () => {
    const a = await tool(token, 'get_sample', { hash: UNKNOWN_SHA256 });
    expect(a.isError && a.json.error === 'not_found', `first: ${JSON.stringify(a.json).slice(0, 200)}`);
    const s = await fakeSeq();
    const b = await tool(token, 'get_sample', { hash: UNKNOWN_SHA256 });
    expect(b.json.error === 'not_found' && (await fakeSince(s)).length > 0, 'second lookup did not reach VMRay (cached?)');
  });
  await check('R3', 'in-progress sample marked not final', async () => {
    const a = await tool(token, 'get_sample', { hash: PENDING_SHA256 });
    expect(!a.isError && a.json.verdict_final === false && a.json.pending === true, JSON.stringify(a.json).slice(0, 300));
    const s = await fakeSeq();
    await tool(token, 'get_sample', { hash: PENDING_SHA256 });
    expect((await fakeSince(s)).length > 0, 'an unfinished sample was served from the cache');
    return 'verdict_final=false, pending=true, never cached';
  });
  await check('R4', 'get_sample_tree', async () => {
    const r = await tool(token, 'get_sample_tree', { sample_id: 1101, depth: 3 });
    const txt = JSON.stringify(r.json);
    expect(!r.isError && txt.includes('1302') && txt.includes('1401'), txt.slice(0, 300));
    return `nodes: ${r.json.returned ?? r.json.node_count ?? r.json.nodes?.length ?? '?'}`;
  });
  await check('R5', 'list_submissions + get_analysis', async () => {
    const l = await tool(token, 'list_submissions', { sample_id: 1101 });
    expect(!l.isError && l.json.returned >= 1, `list_submissions ${JSON.stringify(l.json).slice(0, 200)}`);
    const a = await tool(token, 'get_analysis', { analysis_id: 9101 });
    expect(!a.isError && JSON.stringify(a.json).includes('9101'), `get_analysis ${JSON.stringify(a.json).slice(0, 200)}`);
    return `${l.json.returned} submission(s); analysis 9101`;
  });
  await check('R6', 'get_sample_vtis + get_sample_iocs', async () => {
    const v = await tool(token, 'get_sample_vtis', { sample_id: 1101 });
    const i = await tool(token, 'get_sample_iocs', { sample_id: 1101 });
    expect(!v.isError && v.json.returned >= 1, `vtis ${JSON.stringify(v.json).slice(0, 200)}`);
    expect(!i.isError && JSON.stringify(i.json).includes('c2.example.test'), `iocs ${JSON.stringify(i.json).slice(0, 200)}`);
    return `${v.json.returned} VTI(s), IOC c2.example.test`;
  });
  await check('R7', 'get_analysis_summary (summary_v2 digest)', async () => {
    const r = await tool(token, 'get_analysis_summary', { analysis_id: 9101 });
    expect(!r.isError && JSON.stringify(r.json).includes('malicious'), JSON.stringify(r.json).slice(0, 300));
    return `keys: ${Object.keys(r.json).slice(0, 6).join(',')}`;
  });
  await check('R8', 'list/get_analysis_screenshots: real image content', async () => {
    const l = await tool(token, 'list_analysis_screenshots', { analysis_id: 9101 });
    expect(!l.isError && l.json.total >= 1, `list ${JSON.stringify(l.json).slice(0, 200)}`);
    const g = await tool(token, 'get_analysis_screenshots', { analysis_id: 9101, limit: 5 });
    const imgs = g.content.filter((c: { type: string }) => c.type === 'image') as Array<{ data: string; mimeType: string }>;
    expect(!g.isError && imgs.length >= 1, `no image blocks: ${JSON.stringify(g.json).slice(0, 200)}`);
    for (const im of imgs) {
      const b = Buffer.from(im.data, 'base64');
      const okMagic = im.mimeType === 'image/png' ? isPng(b) : im.mimeType === 'image/jpeg' ? isJpeg(b) : false;
      expect(okMagic, `image ${im.mimeType} with bytes ${b.subarray(0, 4).toString('hex')}`);
    }
    return `${l.json.total} listed, ${imgs.length} image block(s): ${imgs.map(i => i.mimeType).join(', ')}, magic bytes valid`;
  });
  await check('R9', 'get_quota', async () => {
    const r = await tool(token, 'get_quota', {});
    expect(!r.isError && r.json.local_hold?.held === false, JSON.stringify(r.json).slice(0, 300));
    return 'pools read, local_hold.held=false';
  });
  await check('R10', 'search_local_history + get_cache_stats', async () => {
    const h = await tool(token, 'search_local_history', { sha256: SAMPLE_SHA256 });
    expect(!h.isError && h.json.returned >= 1, `history ${JSON.stringify(h.json).slice(0, 200)}`);
    const c = await tool(token, 'get_cache_stats', {});
    expect(!c.isError, `cache stats ${JSON.stringify(c.json).slice(0, 200)}`);
    return `${h.json.returned} history row(s); cache: ${JSON.stringify(c.json).slice(0, 80)}`;
  });
  await check('R11', 'get_documentation + get_skills', async () => {
    const d = await tool(token, 'get_documentation', {});
    const s = await tool(token, 'get_skills', {});
    expect(!d.isError && JSON.stringify(d.json).length > 200, 'documentation empty');
    expect(!s.isError && JSON.stringify(s.json).includes('get_sample'), 'skills does not name get_sample');
    return 'ok';
  });
  await check('R12', '/skills.md download (bearer token)', async () => {
    const r = await request(P.server, 'GET', '/skills.md', { Host: HOST, Authorization: `Bearer ${token}` });
    expect(r.status === 200 && String(r.headers['content-type']).includes('markdown') && r.text.includes('get_sample'), `status ${r.status} ${String(r.headers['content-type'])}`);
    const anon = await request(P.server, 'GET', '/skills.md', { Host: HOST });
    expect(anon.status === 401, `anonymous status ${anon.status}`);
    return `${r.body.length} bytes; anonymous 401`;
  });

  // ---- failure modes
  await check('F1', 'HTML page with 200 → "not VMRay" error, nothing cached', async () => {
    await fakeMode('html200');
    let r: ToolResult;
    try { r = await tool(token, 'get_sample', { sample_id: 1201 }); } finally { await fakeMode('normal'); }
    expect(r.isError && r.json.error === 'upstream_unavailable' && /instead of VMRay/.test(r.json.message), JSON.stringify(r.json).slice(0, 300));
    const after = await tool(token, 'get_sample', { sample_id: 1201 });
    expect(!after.isError && after.json.source === 'live', `after: ${JSON.stringify(after.json).slice(0, 200)}`);
    return r.json.message.slice(0, 80);
  });
  await check('F2', 'oversized reply → capped (upstream_too_large)', async () => {
    await fakeMode('oversized');
    let r: ToolResult;
    try { r = await tool(token, 'get_sample', { sample_id: 1401, fresh: true }); } finally { await fakeMode('normal'); }
    expect(r.isError && r.json.error === 'upstream_too_large', JSON.stringify(r.json).slice(0, 300));
    return `${r.ms} ms`;
  });
  await check('F3', 'VMRay down → retryable error within the tool timeout', async () => {
    docker(['stop', '-t', '1', N.vmray]);
    let r: ToolResult;
    try { r = await tool(token, 'get_sample', { sample_id: 1402, fresh: true }); } finally { docker(['start', N.vmray]); await waitVmray(); }
    expect(r.isError && r.json.error === 'upstream_unavailable' && r.json.retryable === true, JSON.stringify(r.json).slice(0, 300));
    expect(r.ms < TOOL_TIMEOUT_MS, `${r.ms} ms`);
    return `${r.json.error}, retryable, ${r.ms} ms (limit ${TOOL_TIMEOUT_MS})`;
  });

  // ---- restart: the cache on the volume survives
  await check('V1', 'container restart: cached sample still served from cache', async () => {
    docker(['restart', '-t', '10', N.server]);
    await waitFor('healthz after restart', async () => !!(await healthz(P.server)), 30_000);
    const t = await mint();
    const s = await fakeSeq();
    const r = await tool(t, 'get_sample', { hash: SAMPLE_SHA256 });
    const sent = await fakeSince(s);
    expect(!r.isError && r.json.source === 'cache', `source ${r.json?.source}`);
    expect(sent.length === 0, `fake saw ${sent.length} requests`);
    return 'source=cache, 0 upstream requests';
  });

  await check('S1', 'no secret value in docker logs', () => {
    const leaked = secretsIn(logsOf(N.server).raw, [selftestToken]);
    expect(leaked.length === 0, `found: ${leaked.join(', ')}`);
    return `${logsOf(N.server).lines.length} lines checked`;
  });
  await check('D1', '/diagnose off by default: every path 404', async () => {
    const paths: Array<[string, string]> = [['GET', '/diagnose'], ['GET', '/diagnose/api/summary'], ['GET', '/diagnose/assets/diagnose.js'], ['POST', '/diagnose/login'], ['GET', '/diagnose/api/report']];
    for (const [m, p] of paths) {
      const r = await request(P.server, m, p, { Authorization: `Bearer ${'x'.repeat(40)}` }, m === 'POST' ? '' : undefined);
      expect(r.status === 404, `${m} ${p} → ${r.status}`);
    }
    return `${paths.length} paths 404`;
  });
}

async function runTwo(): Promise<void> {
  run = 'run 2 (submit + tags + delete on)';
  process.stdout.write(`\n== ${run}\n`);
  docker(['rm', '-f', N.server]);
  startServer(N.server, P.server, { ...SERVER_ENV, VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_ENABLE_TAGS: 'true', VMRAY_MCP_ENABLE_DELETE: 'true', VMRAY_MCP_DEFAULT_TAGS: SMOKE_MARKER });
  await waitFor('healthz', async () => (await healthz(P.server))?.mcp_configured === true, 30_000);
  const token = await mint();

  await check('W1', 'mutating tools appear', async () => {
    const r = await mcp(P.server, 'tools/list', {}, token);
    const names = ((r.msg?.result?.tools ?? []) as Array<{ name: string }>).map(t => t.name).sort();
    expect(JSON.stringify(names) === JSON.stringify(ALL_ON), `got ${names.length}: missing [${ALL_ON.filter(n => !names.includes(n))}] extra [${names.filter(n => !ALL_ON.includes(n))}]`);
    return `${names.length} tools incl. ${MUTATING.filter(n => names.includes(n)).join(', ')}`;
  });
  await check('W2', 'submit_url without confirm → refused, nothing sent', async () => {
    const s = await fakeSeq();
    const r = await tool(token, 'submit_url', { url: 'https://new.example.test/smoke-a' });
    const sent = await fakeSince(s);
    expect(r.isError && r.json.error === 'confirmation_required', JSON.stringify(r.json).slice(0, 200));
    expect(sent.length === 0, `fake saw ${sent.map(x => `${x.method} ${x.path}`).join(', ')}`);
    return 'confirmation_required, 0 upstream requests';
  });
  await check('W3', 'submit_url with confirm → exactly one POST + audit row', async () => {
    const s = await fakeSeq();
    const r = await tool(token, 'submit_url', { url: 'https://new.example.test/smoke-b', confirm: true });
    const posts = (await fakeSince(s)).filter(x => x.method === 'POST');
    expect(!r.isError, JSON.stringify(r.json).slice(0, 300));
    expect(posts.length === 1 && posts[0].path === '/rest/sample/submit', `POSTs: ${JSON.stringify(posts)}`);
    const a = await tool(token, 'list_audit_log', { tool: 'submit_url' });
    const row = (a.json.items as Array<{ outcome: string; detail: Record<string, unknown> | null }> | undefined)?.find(i => i.outcome === 'ok' && i.detail?.submitted === true);
    expect(row && typeof row.detail?.submission_id === 'number', `audit: ${JSON.stringify(a.json).slice(0, 300)}`);
    return `1 POST; audit row ok with submission_id ${String(row.detail?.submission_id)}, sample_id ${String(row.detail?.sample_id)}`;
  });
  await check('W4', 'submit_url of a known URL → existing sample, no POST', async () => {
    const s = await fakeSeq();
    const r = await tool(token, 'submit_url', { url: KNOWN_URL, confirm: true });
    const posts = (await fakeSince(s)).filter(x => x.method === 'POST');
    expect(!r.isError && posts.length === 0, `posts ${posts.length}: ${JSON.stringify(r.json).slice(0, 300)}`);
    return `existing sample ${JSON.stringify(r.json).match(/"sample_id":\d+/)?.[0] ?? '?'}`;
  });
  await check('W5', 'submit_file (small base64 file) → one POST', async () => {
    const s = await fakeSeq();
    const r = await tool(token, 'submit_file', { content_base64: Buffer.from(`vmraymcp smoke file ${Date.now()}\n`).toString('base64'), filename: 'smoke.txt', confirm: true });
    const posts = (await fakeSince(s)).filter(x => x.method === 'POST');
    expect(!r.isError && posts.length === 1, `posts ${posts.length}: ${JSON.stringify(r.json).slice(0, 300)}`);
    return `submission ${JSON.stringify(r.json).match(/"submission_id":\d+/)?.[0] ?? '?'}`;
  });
  await check('W6', 'add_tag / remove_tag', async () => {
    const a = await tool(token, 'add_tag', { submission_id: TAG_SUBMISSION, tag: 'smoke-tag', confirm: true });
    expect(!a.isError && a.json.changed === true, `add ${JSON.stringify(a.json).slice(0, 200)}`);
    const r = await tool(token, 'remove_tag', { submission_id: TAG_SUBMISSION, tag: 'smoke-tag', confirm: true });
    expect(!r.isError && r.json.changed === true, `remove ${JSON.stringify(r.json).slice(0, 200)}`);
    const m = await tool(token, 'add_tag', { submission_id: TAG_SUBMISSION, tag: SMOKE_MARKER, confirm: true });
    expect(m.isError && m.json.error === 'invalid_argument', `marker tag by hand: ${JSON.stringify(m.json).slice(0, 200)}`);
    return 'added, removed; the marker tag refused by hand';
  });
  await check('W7', 'delete_submission: marked finished → deleted; unmarked → refused', async () => {
    let s = await fakeSeq();
    const d = await tool(token, 'delete_submission', { submission_id: MARKED_SUBMISSION, confirm: true });
    let dels = (await fakeSince(s)).filter(x => x.method === 'DELETE');
    expect(!d.isError && d.json.deleted === true && dels.length === 1, `marked: ${dels.length} DELETE, ${JSON.stringify(d.json).slice(0, 200)}`);
    s = await fakeSeq();
    const u = await tool(token, 'delete_submission', { submission_id: UNMARKED_SUBMISSION, confirm: true });
    dels = (await fakeSince(s)).filter(x => x.method === 'DELETE');
    expect(u.isError && u.json.error === 'invalid_argument' && dels.length === 0, `unmarked: ${dels.length} DELETE, ${JSON.stringify(u.json).slice(0, 200)}`);
    return `deleted ${MARKED_SUBMISSION}; ${UNMARKED_SUBMISSION} refused, 0 DELETE`;
  });
  await check('W8', 'quota refusal → quota_exceeded + hold in get_quota; next submit held without a POST', async () => {
    await fakeMode('quota');
    let r: ToolResult;
    try { r = await tool(token, 'submit_url', { url: 'https://new.example.test/smoke-c', confirm: true }); } finally { await fakeMode('normal'); }
    expect(r.isError && r.json.error === 'quota_exceeded', JSON.stringify(r.json).slice(0, 300));
    const q = await tool(token, 'get_quota', {});
    expect(q.json.local_hold?.held === true, `local_hold ${JSON.stringify(q.json.local_hold)}`);
    const s = await fakeSeq();
    const again = await tool(token, 'submit_url', { url: 'https://new.example.test/smoke-d', confirm: true });
    const posts = (await fakeSince(s)).filter(x => x.method === 'POST');
    expect(again.json.error === 'quota_exceeded' && posts.length === 0, `held submit: ${posts.length} POST, ${JSON.stringify(again.json).slice(0, 200)}`);
    return `retry_after_sec ${r.json.retry_after_sec}; hold until ${q.json.local_hold.until}`;
  });
  await check('W9', 'audit log: ok / refused / error rows', async () => {
    const a = await tool(token, 'list_audit_log', { limit: 50 });
    const items = (a.json.items ?? []) as Array<{ tool: string; outcome: string }>;
    const seen = (t: string, o: string): boolean => items.some(i => i.tool === t && i.outcome === o);
    expect(seen('submit_url', 'refused') && seen('submit_url', 'ok') && seen('delete_submission', 'ok') && seen('submit_file', 'ok'), `rows: ${items.map(i => `${i.tool}:${i.outcome}`).join(' ')}`);
    expect(!items.some(i => i.outcome === 'attempt'), 'an audit row stayed at attempt');
    return `${items.length} rows: ${[...new Set(items.map(i => `${i.tool}:${i.outcome}`))].join(' ')}`;
  });
  await check('S2', 'no secret value in docker logs', () => {
    const leaked = secretsIn(logsOf(N.server).raw, [selftestToken]);
    expect(leaked.length === 0, `found: ${leaked.join(', ')}`);
  });
}

/** The diagnose CLI in a container: exit code + stdout/stderr. */
function cliIn(args: string[], opts: { input?: string } = {}): { code: number; out: string } {
  const r = spawnSync('docker', args, { input: opts.input, maxBuffer: 64 * 1024 * 1024 });
  return { code: r.status ?? -1, out: `${r.stdout?.toString() ?? ''}${r.stderr?.toString() ?? ''}` };
}

async function runDiagnose(): Promise<void> {
  run = 'diagnose (page, API, CLI)';
  process.stdout.write(`\n== ${run}\n`);
  const env = {
    ...SERVER_ENV, VMRAY_MCP_DIAGNOSE_ENABLED: 'true', VMRAY_MCP_DIAGNOSE_TOKEN: '/run/secrets/diagnose_token',
    VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_DB_PATH: '/tmp/diag.db',
  };
  startServer(N.diag, P.diag, env, { volume: false });
  await waitFor('healthz', async () => (await healthz(P.diag))?.mcp_configured === true, 30_000);
  const exec = (cmd: string[], input?: string) => cliIn(['exec', ...(input !== undefined ? ['-i'] : []), N.diag, 'node', 'dist/cli/index.js', ...cmd], { input });
  const auth = { Authorization: `Bearer ${diagToken}` };
  const token = await mint();
  const secrets = (): string[] => [selftestToken, diagToken];

  await check('D2', 'sign-in form → session cookie: __Host-, HttpOnly, SameSite=Strict, Secure; a wrong token 401', async () => {
    const page = await request(P.diag, 'GET', '/diagnose');
    expect(page.status === 200 && page.text.includes('action="/diagnose/login"'), `login page ${page.status}`);
    const origin = `http://127.0.0.1:${P.diag}`;
    const form = (t: string) => request(P.diag, 'POST', '/diagnose/login', { Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded' }, `token=${encodeURIComponent(t)}`);
    const bad = await form('w'.repeat(40));
    expect(bad.status === 401 && !bad.headers['set-cookie'], `wrong token ${bad.status}`);
    const good = await form(diagToken);
    const cookie = String((good.headers['set-cookie'] as string[] | undefined)?.[0] ?? '');
    expect(good.status === 303, `login ${good.status}`);
    for (const flag of ['__Host-vmray_diag=', 'HttpOnly', 'SameSite=Strict', 'Secure', 'Path=/']) expect(cookie.includes(flag), `cookie lacks ${flag}: ${cookie.replace(/=[^;]+/, '=…')}`);
    expect(!cookie.includes(diagToken), 'cookie carries the token');
    const api = await request(P.diag, 'GET', '/diagnose/api/summary?network=0', { Cookie: cookie.split(';')[0] });
    expect(api.status === 200, `summary with the cookie ${api.status}`);
    const csp = String(page.headers['content-security-policy'] ?? '');
    expect(csp.includes("script-src 'self'") && csp.includes("frame-ancestors 'none'"), `CSP ${csp}`);
    return 'wrong 401; 303 + __Host- cookie with HttpOnly, SameSite=Strict, Secure; CSP set';
  });

  let okId = '';
  await check('D3', 'X-Request-Id on /mcp responses; the same id on that request\'s log lines', async () => {
    const r = await mcp(P.diag, 'tools/call', { name: 'get_sample', arguments: { hash: SAMPLE_SHA256 } }, token);
    okId = String(r.res.headers['x-request-id'] ?? '');
    expect(/^[0-9a-f]{16}$/.test(okId), `X-Request-Id ${okId}`);
    const refused = await mcp(P.diag, 'tools/list', {}, null, { 'X-Request-Id': 'client-chosen' });
    const rid = String(refused.res.headers['x-request-id'] ?? '');
    expect(/^[0-9a-f]{16}$/.test(rid) && rid !== 'client-chosen', `refused request id ${rid}`);
    const mine = logsOf(N.diag).lines.filter(l => l.request_id === okId);
    expect(mine.some(l => l.msg === 'request') && mine.some(l => l.ch === 'audit'), `lines with ${okId}: ${mine.map(l => `${l.ch}:${l.msg}`).join(', ')}`);
    expect(logsOf(N.diag).lines.some(l => l.request_id === rid && l.msg === 'request refused'), 'refusal line without the id');
    return `${mine.length} log lines carry ${okId}; refusal ${rid} too; a client's id is never adopted`;
  });

  await check('D4', 'CLI in the container: doctor --quick exits 0 on a healthy server', () => {
    const r = exec(['doctor', '--quick']);
    expect(r.code === 0, `exit ${r.code}: ${r.out.slice(-400)}`);
    return r.out.split('\n').find(l => l.includes('OVERALL'))?.trim() ?? 'exit 0';
  });

  // traffic for the diagnosis: not found, refused sign-ins, an HTML page with 200, a quota refusal
  await mcp(P.diag, 'tools/call', { name: 'get_sample', arguments: { hash: UNKNOWN_SHA256 } }, token);
  await mcp(P.diag, 'tools/list', {}, await mint({ expSec: -600 }));
  await mcp(P.diag, 'tools/list', {}, await mint({ claims: { groups: ['interns'] } }));
  await fakeMode('html200');
  try { await mcp(P.diag, 'tools/call', { name: 'get_sample', arguments: { sample_id: 1201 } }, token); } finally { await fakeMode('normal'); }
  await fakeMode('quota');
  try { await mcp(P.diag, 'tools/call', { name: 'submit_url', arguments: { url: 'https://new.example.test/smoke-diag', confirm: true } }, token); } finally { await fakeMode('normal'); }

  await check('D5', 'summary / logs / events / activity / refusals / report / env answer, with none of the planted secrets', async () => {
    const paths = ['/diagnose/api/summary?network=1', '/diagnose/api/logs?limit=5000', '/diagnose/api/events?limit=5000', '/diagnose/api/activity', '/diagnose/api/refusals', '/diagnose/api/report', '/diagnose/api/env'];
    const got: Record<string, Res> = {};
    for (const p of paths) {
      const r = await request(P.diag, 'GET', p, auth);
      expect(r.status === 200, `${p} → ${r.status}`);
      const leaked = secretsIn(r.text, secrets());
      expect(leaked.length === 0, `${p} leaks ${leaked.join(', ')}`);
      got[p] = r;
    }
    const sum = json(got[paths[0]]);
    expect(sum.areas?.length === 5, `areas ${sum.areas?.length}`);
    const ids = (sum.areas as Array<{ findings: Array<{ id: string }> }>).flatMap(a => a.findings.map(f => f.id));
    for (const id of ['activity.not_envelope', 'vmray.submit_hold', 'oauth.refusal.expired', 'oauth.refusal.user_group']) expect(ids.includes(id), `no finding ${id}`);
    const ev = json(got[paths[2]]).events as Array<{ type: string; request_id: string | null }>;
    expect(ev.some(e => e.type === 'auth_refusal') && ev.some(e => e.request_id === okId), 'events lack a refusal or the request id');
    expect(got['/diagnose/api/report'].text.includes('OVERALL'), 'report without OVERALL');
    return `${paths.length} endpoints 200; findings not_envelope, submit_hold, refusal.expired, refusal.user_group; verdict ${sum.verdict}`;
  });

  await check('D6', 'CLI in the container: config, vmray ping, logs, report, mcp list — answer, no secret', () => {
    const runs: Array<[string, string[], string | undefined, RegExp]> = [
      ['config', ['config'], undefined, /VMRAY_API_KEY/],
      ['vmray ping', ['vmray', 'ping'], undefined, /envelope|VMRay/],
      ['logs', ['logs', '--limit', '200'], undefined, /tool_call|auth_refusal/],
      ['logs --request', ['logs', '--request', okId], undefined, new RegExp(okId)],
      ['report', ['report', '--quick'], undefined, /OVERALL/],
      ['mcp list', ['mcp', 'list', '--token-file', '-'], token, /get_sample/],
    ];
    const done: string[] = [];
    for (const [name, argv, input, want] of runs) {
      const r = exec(argv, input);
      expect(r.code === 0, `${name}: exit ${r.code}: ${r.out.slice(-300)}`);
      expect(want.test(r.out), `${name}: output lacks ${want}`);
      const leaked = secretsIn(r.out, secrets());
      expect(leaked.length === 0, `${name} leaks ${leaked.join(', ')}`);
      done.push(name);
    }
    return `exit 0: ${done.join(', ')}`;
  });

  await check('D9', 'CLI inspection in the container: store, cache stats / list / probe, history, version, vmray get, unknown command', () => {
    const runs: Array<[string, string[], number, RegExp]> = [
      ['store', ['store'], 0, /journal +wal[\s\S]*rows +cache_objects +\d+/],
      ['cache stats', ['cache', 'stats'], 0, /cache +on · TTL/],
      ['cache list', ['cache', 'list', '--limit', '5'], 0, /^type +object id/m],
      ['cache probe', ['cache', 'probe', 'get_sample', JSON.stringify({ hash: SAMPLE_SHA256 })], 0, /call 2 +cache/],
      ['history', ['history', '--limit', '5'], 0, /get_sample/],
      ['version', ['version'], 0, /^node +v\d+/m],
      ['vmray get', ['vmray', 'get', '/rest/system_info'], 0, /status +200 · ok/],
      ['vmray get refused', ['vmray', 'get', '/rest/analysis/1/archive'], 1, /download/],
      ['unknown command', ['stor'], 2, /did you mean: store/],
    ];
    const cacheRows = (): string => JSON.stringify((JSON.parse(exec(['cache', 'list', '--json']).out) as Array<Record<string, unknown>>).map(r => [r.type, r.object_id, r.fetched_at, r.hits]));
    const before = cacheRows();
    const done: string[] = [];
    for (const [name, argv, code, want] of runs) {
      const r = exec(argv);
      expect(r.code === code, `${name}: exit ${r.code} (want ${code}): ${r.out.slice(-300)}`);
      expect(want.test(r.out), `${name}: output lacks ${want}`);
      expect(r.out.split('\n').every(l => l.length <= 120 || l.startsWith('{')), `${name}: a line over 120 columns`);
      const leaked = secretsIn(r.out, secrets());
      expect(leaked.length === 0, `${name} leaks ${leaked.join(', ')}`);
      done.push(name);
    }
    // the probe ran on an in-memory store: the server's cache (hits included) is what it was
    expect(cacheRows() === before, 'the CLI changed the server\'s cache');
    return `as expected: ${done.join(', ')}`;
  });

  await check('D7', 'CLI doctor exits 1 with a broken VMRay URL (--quick: malformed; full: unreachable)', () => {
    const run1 = (over: Record<string, string>, args: string[]) => cliIn(['run', '--rm', '--name', N.diagcli, '--network', N.net, '--no-healthcheck', '--read-only', '--tmpfs', '/tmp',
      '-v', `${join(WORK, 'secrets')}:/run/secrets:ro`, '-v', `${join(WORK, 'tls')}:/smoke-tls:ro`,
      ...envArgs({ ...env, ...over }), IMAGE, 'node', 'dist/cli/index.js', ...args]);
    const quick = run1({ VMRAY_BASE_URL: 'not a url' }, ['doctor', '--quick']);
    expect(quick.code === 1, `--quick exit ${quick.code}: ${quick.out.slice(-300)}`);
    const full = run1({ VMRAY_BASE_URL: 'https://vmraymcp-smoke-nowhere:8443' }, ['doctor']);
    expect(full.code === 1, `full exit ${full.code}: ${full.out.slice(-300)}`);
    return 'doctor --quick (malformed URL) exit 1; doctor (unreachable host) exit 1';
  });

  await check('D8', 'no secret value in the diagnose server\'s docker logs', () => {
    const leaked = secretsIn(logsOf(N.diag).raw, secrets());
    expect(leaked.length === 0, `found: ${leaked.join(', ')}`);
    return `${logsOf(N.diag).lines.length} lines checked`;
  });
  docker(['rm', '-f', N.diag]);
}

interface LiveReport { ok: boolean; items: Array<{ id: string; outcome: string }> }
/** live-check's stdout is the report alone (its log lines go to stderr): the whole of it must parse. */
function parseLiveReport(out: string): LiveReport {
  try {
    return JSON.parse(out) as LiveReport;
  } catch {
    throw new Fail(`stdout is not one JSON document: ${out.slice(0, 200)}`);
  }
}

async function runConfigAndLiveCheck(): Promise<void> {
  run = 'config failure + live-check';
  process.stdout.write(`\n== ${run}\n`);
  startServer(N.badcfg, P.badcfg, { ...SERVER_ENV, VMRAY_MCP_ENABEL_DELETE: 'true', VMRAY_MCP_DB_PATH: '/tmp/vmraymcp.db' }, { volume: false });
  await check('K1', 'typo VMRAY_MCP_ENABEL_DELETE → /mcp 503, /healthz says so, log names it', async () => {
    await waitFor('healthz', async () => !!(await healthz(P.badcfg)), 30_000);
    const h = await healthz(P.badcfg);
    expect(h.mcp_configured === false, `healthz ${JSON.stringify(h)}`);
    const r = await mcp(P.badcfg, 'tools/list', {}, await mint());
    expect(r.status === 503, `status ${r.status}`);
    const { lines } = logsOf(N.badcfg);
    const line = lines.find(l => l.msg.startsWith('MCP endpoint NOT available'));
    const named = JSON.stringify(line?.problems ?? '').includes('VMRAY_MCP_ENABEL_DELETE');
    expect(named, `startup line: ${JSON.stringify(line).slice(0, 300)}`);
    return `503 "${String(json(r.res).error_description ?? '').slice(0, 60)}"; healthz mcp_configured=false; startup line names the variable`;
  });
  docker(['rm', '-f', N.badcfg]);
  await check('K2', 'VMRAY_MCP_DIAGNOSE_ENABLED=true without a credential → config error, /mcp 503, /diagnose 404', async () => {
    startServer(N.badcfg, P.badcfg, { ...SERVER_ENV, VMRAY_MCP_DIAGNOSE_ENABLED: 'true', VMRAY_MCP_DB_PATH: '/tmp/vmraymcp.db' }, { volume: false });
    try {
      await waitFor('healthz', async () => !!(await healthz(P.badcfg)), 30_000);
      expect((await healthz(P.badcfg)).mcp_configured === false, 'healthz says configured');
      const r = await mcp(P.badcfg, 'tools/list', {}, await mint());
      expect(r.status === 503, `/mcp ${r.status}`);
      const d = await request(P.badcfg, 'GET', '/diagnose');
      expect(d.status === 404, `/diagnose ${d.status}`);
      const line = logsOf(N.badcfg).lines.find(l => l.msg.startsWith('MCP endpoint NOT available'));
      expect(JSON.stringify(line?.problems ?? '').includes('VMRAY_MCP_DIAGNOSE_ENABLED'), `startup line: ${JSON.stringify(line).slice(0, 300)}`);
      return '/mcp 503, /diagnose 404, startup line names VMRAY_MCP_DIAGNOSE_ENABLED';
    } finally { docker(['rm', '-f', N.badcfg]); }
  });

  const liveEnv = { ...SERVER_ENV, VMRAY_MCP_DB_PATH: ':memory:' };
  await check('L1', 'live-check (node dist/live-check.js in the image) against the fake', () => {
    const out = docker(['run', '--rm', '--name', N.live, '--network', N.net, '--no-healthcheck',
      '-v', `${join(WORK, 'secrets')}:/run/secrets:ro`, '-v', `${join(WORK, 'tls')}:/smoke-tls:ro`, '--read-only', '--tmpfs', '/tmp',
      ...envArgs(liveEnv), IMAGE, 'node', 'dist/live-check.js'], { allowFail: true });
    const report = parseLiveReport(out);
    expect(Array.isArray(report.items) && report.items.length > 0, `no items: ${out.slice(0, 300)}`);
    const bad = report.items.filter(i => i.outcome === 'error');
    expect(bad.length === 0, `error items: ${bad.map(i => i.id).join(',')}`);
    return `stdout = one JSON report; ok=${report.ok}; ${report.items.map(i => `${i.id}:${i.outcome}`).join(' ')}`;
  });
  await check('L2', '`npm run live-check` on the host against the fake', () => {
    const env = {
      ...process.env, ...liveEnv,
      MCP_JWKS_URL: 'https://localhost:1/unused', NODE_EXTRA_CA_CERTS: '', SECRETS_DIR: '/nonexistent-secrets-dir',
      VMRAY_BASE_URL: `https://localhost:${P.vmrayTls}`, VMRAY_API_KEY: join(WORK, 'secrets', 'vmray_api_key'),
      VMRAY_CA_FILE: join(WORK, 'tls', 'ca.pem'), VMRAY_MCP_SELFTEST_TOKEN: '',
    };
    const r = spawnSync('npm', ['run', '--silent', 'live-check'], { cwd: ROOT, env, maxBuffer: 16 * 1024 * 1024 });
    const out = r.stdout.toString('utf8');
    const report = parseLiveReport(out);
    const bad = report.items.filter(i => i.outcome === 'error');
    expect(bad.length === 0, `error items: ${bad.map(i => i.id).join(',')}`);
    return `exit ${r.status}; stdout = one JSON report; ok=${report.ok}; ${report.items.map(i => `${i.id}:${i.outcome}`).join(' ')}`;
  });
}

// ---------------------------------------------------------------- main

async function main(): Promise<void> {
  process.stdout.write(`vmraymcp local smoke — image ${IMAGE}\n`);
  for (const [k, p] of Object.entries(P)) {
    if (!(await portFree(p))) {
      // A previous smoke run left its containers: those are ours to remove
      cleanup({ volume: false });
      if (!(await portFree(p))) throw new Error(`host port ${p} (${k}) is in use; free it or change P in scripts/smoke/smoke.ts`);
    }
  }
  cleanup({ volume: true });
  mkdirSync(WORK, { recursive: true });

  await check('B1', noBuild ? 'image present (--no-build)' : 'image builds from a clean context', () => {
    if (noBuild) { docker(['image', 'inspect', IMAGE]); return 'reused'; }
    const t0 = Date.now();
    const sha = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT }).toString().trim();
    docker(['build', '-q', '-t', IMAGE, '--build-arg', `VMRAY_MCP_GIT_SHA=${sha}`, '-'], { input: cleanContext() });
    return `${Math.round((Date.now() - t0) / 1000)} s`;
  });
  await check('B2', 'image size', () => {
    const bytes = Number(docker(['image', 'inspect', '-f', '{{.Size}}', IMAGE]).trim());
    return `${(bytes / 1e6).toFixed(0)} MB (docker image inspect .Size)`;
  });

  makeTls();
  makeSecrets();
  rmSync(join(WORK, 'build'), { recursive: true, force: true });
  execFileSync(join(ROOT, 'node_modules/.bin/tsc'), ['-p', join(ROOT, 'scripts/smoke/tsconfig.json')], { cwd: ROOT, stdio: 'inherit' });
  docker(['network', 'create', N.net]);
  docker(['volume', 'create', N.vol]);
  startFake(N.vmray, 'fake-vmray-server.js', [`127.0.0.1:${P.vmrayTls}:8443`, `127.0.0.1:${P.vmrayCtl}:9000`]);
  startFake(N.idp, 'fake-idp-server.js', [`127.0.0.1:${P.idpCtl}:9000`]);
  await waitVmray();
  await waitFor('fake IdP', async () => (await request(P.idpCtl, 'GET', '/healthz')).status === 200, 30_000);

  try {
    await runOne();
    await runTwo();
    await runDiagnose();
    await runConfigAndLiveCheck();
  } finally {
    if (!keep) cleanup({ volume: true });
  }

  const pass = rows.filter(r => r.ok).length;
  process.stdout.write(`\n| run | id | check | result | detail |\n|---|---|---|---|---|\n`);
  for (const r of rows) process.stdout.write(`| ${r.run} | ${r.id} | ${r.name} | ${r.ok ? 'PASS' : '**FAIL**'} | ${r.detail.replace(/\|/g, '\\|').replace(/\n/g, ' ')} |\n`);
  process.stdout.write(`\n${pass}/${rows.length} passed${keep ? ' (containers kept: --keep)' : '; smoke containers, network and volume removed (image kept)'}\n`);
  process.exitCode = pass === rows.length ? 0 : 1;
}

main().catch(e => {
  process.stderr.write(`smoke aborted: ${e instanceof Error ? e.stack ?? e.message : String(e)}\n`);
  if (!keep) cleanup({ volume: true });
  process.exitCode = 1;
});
