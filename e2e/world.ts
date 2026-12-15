/**
 * The e2e world for the /diagnose page (`npm run test:e2e`, docs/DIAGNOSE.md "Browser test").
 *
 * Starts, all on 127.0.0.1: the test suite's fake VMRay (every group's routes), its JWKS helper, and the BUILT server
 * (`node dist/index.js`, so `npm run build` first) as a child process with /diagnose on and a fresh SQLite file.
 * Then it can drive MCP traffic the way a client does (Host = the resource host) so the page has something to show.
 *
 * Failure modes are fixed inputs: HTML_SHA256 (an HTML page with 200 in front of VMRay), QUOTA_URL (a quota refusal).
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { JWTPayload } from 'jose';
import { API_KEY, FakeVmray, ok, REPLIES, sampleRecord, SAMPLE_SHA256, UNKNOWN_SHA256 } from '../tests/helpers/fake-vmray.js';
import { installSampleWorld } from '../tests/helpers/fake-vmray-samples.js';
import { installAnalysesRoutes } from '../tests/helpers/fake-vmray-analyses.js';
import { installMediaRoutes } from '../tests/helpers/fake-vmray-media.js';
import { installMutateRoutes } from '../tests/helpers/fake-vmray-mutate.js';
import { accessClaims, HOST, ISSUER, mint, RESOURCE, startJwks, type Keys } from '../tests/helpers/jwks.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const E2E_PORT = Number(process.env.VMRAY_MCP_E2E_PORT ?? 39310);

/** get_sample of this hash meets an HTML sign-in page answered with 200. */
export const HTML_SHA256 = 'd'.repeat(64);
/** submit_url of this URL meets VMRay's quota refusal. */
export const QUOTA_URL = 'https://quota.example.test/e2e';

export interface World {
  base: string;
  diagnoseToken: string;
  keys: Keys;
  fake: FakeVmray;
  /** Every line the server wrote (stdout + stderr). */
  output: () => string;
  token: (claims?: JWTPayload) => Promise<string>;
  /** Every token minted through `token` (to check none leaks). */
  minted: string[];
  /** tools/call with the 2026 transport headers; returns the HTTP status, the X-Request-Id and the parsed result. */
  callTool: (token: string | null, name: string, args?: Record<string, unknown>, headers?: Record<string, string>) => Promise<ToolReply>;
  close: () => Promise<void>;
}

/** One tools/call as the client saw it; `json` is the parsed first text block (or the JSON-RPC error). */
export interface ToolReply { status: number; requestId: string; json: Record<string, unknown> | null; isError: boolean }

interface RawRes { status: number; headers: http.IncomingHttpHeaders; text: string }

export function rawRequest(port: number, method: string, path: string, headers: Record<string, string>, body?: string): Promise<RawRes> {
  return new Promise((res, rej) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers: { ...(body !== undefined ? { 'Content-Length': String(Buffer.byteLength(body)) } : {}), ...headers } }, r => {
      const chunks: Buffer[] = [];
      r.on('data', (c: Buffer) => chunks.push(c));
      r.on('end', () => res({ status: r.statusCode ?? 0, headers: r.headers, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', rej);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

const sleep = (ms: number): Promise<void> => new Promise(r => setTimeout(r, ms));

export async function startWorld(opts: { diagnose?: boolean; extraEnv?: Record<string, string>; port?: number } = {}): Promise<World> {
  const port = opts.port ?? E2E_PORT;
  const fake = new FakeVmray();
  await fake.start();
  installSampleWorld(fake);
  installAnalysesRoutes(fake);
  installMediaRoutes(fake);
  installMutateRoutes(fake);
  // Failure modes on paths of their own (test overrides win over every route): an HTML page with 200 for one hash,
  // and VMRay's quota refusal for one submitted URL
  fake.route('GET', `/rest/sample/sha256/${HTML_SHA256}`, () => REPLIES.html200());
  // The group route files overlap on the hash lookup (the last plugged wins): the known sample answers here
  fake.route('GET', `/rest/sample/sha256/${SAMPLE_SHA256}`, () => ok([sampleRecord(1101)]));
  const realSubmit = fake.routeFor('POST', '/rest/sample/submit');
  fake.route('POST', '/rest/sample/submit', req => (req.form?.sample_url === QUOTA_URL ? REPLIES.quota400() : realSubmit(req)));
  const keys = await startJwks();
  const dir = mkdtempSync(join(tmpdir(), 'vmraymcp-e2e-'));
  const diagnoseToken = randomBytes(24).toString('hex');
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    PORT: String(port),
    MCP_RESOURCE_URL: RESOURCE,
    MCP_ISSUER: ISSUER,
    MCP_JWKS_URL: keys.jwksUrl,
    MCP_USER_GROUP: 'analysts',
    MCP_RATE_LIMIT_PER_MIN: '1000',
    VMRAY_BASE_URL: fake.url,
    VMRAY_API_KEY: API_KEY,
    VMRAY_TIMEOUT_MS: '3000',
    VMRAY_MCP_DB_PATH: join(dir, 'e2e.db'),
    VMRAY_MCP_ENABLE_SUBMIT: 'true',
    SECRETS_DIR: '/nonexistent-secrets-dir',
    ...(opts.diagnose === false ? {} : { VMRAY_MCP_DIAGNOSE_ENABLED: 'true', VMRAY_MCP_DIAGNOSE_TOKEN: diagnoseToken }),
    ...opts.extraEnv,
  };
  const child: ChildProcess = spawn(process.execPath, [join(ROOT, 'dist/index.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout?.on('data', (c: Buffer) => { out += c.toString('utf8'); });
  child.stderr?.on('data', (c: Buffer) => { out += c.toString('utf8'); });
  const base = `http://127.0.0.1:${port}`;
  const t0 = Date.now();
  for (;;) {
    try { if ((await rawRequest(port, 'GET', '/healthz', {})).status === 200) break; } catch { /* starting */ }
    if (child.exitCode !== null) throw new Error(`server exited: ${out.slice(-2000)}`);
    if (Date.now() - t0 > 20_000) throw new Error(`server not up: ${out.slice(-2000)}`);
    await sleep(150);
  }
  const minted: string[] = [];
  let id = 1;
  const world: World = {
    base, diagnoseToken, keys, fake, minted,
    output: () => out,
    token: async claims => { const t = await mint(keys.rsa, accessClaims(claims)); minted.push(t); return t; },
    callTool: async (token, name, args = {}, headers = {}) => {
      const body = {
        jsonrpc: '2.0', id: id++, method: 'tools/call',
        params: { name, arguments: args, _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientInfo': { name: 'vmraymcp-e2e', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} } },
      };
      const r = await rawRequest(port, 'POST', '/mcp', {
        Host: HOST, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json',
        'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/call', 'Mcp-Name': name,
        ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers,
      }, JSON.stringify(body));
      type Rpc = { result?: { isError?: boolean; content?: Array<{ type: string; text?: string }> }; error?: Record<string, unknown> } | null;
      const type = String(r.headers['content-type'] ?? '');
      const parse = <T>(text: string | undefined): T | null => { try { return text ? JSON.parse(text) as T : null; } catch { return null; } };
      const msg = parse<Rpc>(type.includes('text/event-stream') ? r.text.split('\n').find(l => l.startsWith('data:'))?.slice(5) : r.text);
      const text = msg?.result?.content?.find(c => c.type === 'text')?.text;
      const json = parse<Record<string, unknown>>(text) ?? msg?.error ?? null;
      return { status: r.status, requestId: String(r.headers['x-request-id'] ?? ''), json, isError: msg?.result?.isError === true || !!msg?.error };
    },
    close: async () => {
      child.kill('SIGTERM');
      await new Promise<void>(r => { if (child.exitCode !== null) r(); else child.once('exit', () => r()); });
      await fake.stop();
      await keys.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
  return world;
}

/** Traffic for the page: ok calls (live + cache), not found, refusals (incl. hostile claimed names), an HTML page with
 * 200 in front of VMRay, a quota refusal on submit. Returns the request id of the first ok call. */
export async function generateActivity(w: World): Promise<{ okRequestId: string }> {
  const token = await w.token();
  const first = await w.callTool(token, 'get_sample', { hash: SAMPLE_SHA256 });
  if (first.isError) throw new Error(`get_sample failed: ${JSON.stringify(first.json)}`);
  await w.callTool(token, 'get_sample', { hash: SAMPLE_SHA256 });
  await w.callTool(token, 'get_sample', { hash: UNKNOWN_SHA256 });
  await w.callTool(token, 'get_quota', {});
  // refused sign-ins: no token, expired, wrong audience, and two hostile claimed user names (missing group → 403)
  await w.callTool(null, 'get_quota', {});
  await w.callTool(await w.token({ exp: Math.floor(Date.now() / 1000) - 600 }), 'get_quota', {});
  await w.callTool(await w.token({ aud: 'https://other.example.test/mcp' }), 'get_quota', {});
  await w.callTool(await w.token({ preferred_username: '<script>alert(1)</script>', groups: ['interns'] }), 'get_quota', {});
  await w.callTool(await w.token({ preferred_username: '<img src=x onerror=alert(2)>', groups: ['interns'] }), 'get_quota', {});
  // something in front of VMRay answers HTML with 200
  await w.callTool(token, 'get_sample', { hash: HTML_SHA256 });
  // a quota refusal on submit
  await w.callTool(token, 'submit_url', { url: QUOTA_URL, confirm: true });
  return { okRequestId: first.requestId };
}
