/**
 * The diagnose CLI's commands (docs/DIAGNOSE.md "CLI"). Each runs against either
 *   - LOCAL: the configuration in the environment and the SQLite file it names, opened READ-ONLY (no migration, no
 *     prune), so it is safe next to the running server (`docker exec … node dist/cli/index.js doctor`); or
 *   - REMOTE (`--url <base>`): a running server's /diagnose API, with the diagnose token from `--token-file <path|->`
 *     or VMRAY_MCP_DIAGNOSE_TOKEN (Docker-secret capable). Remote sees what local cannot: the in-memory log buffer and
 *     the submission hold.
 * Tokens are never taken from argv except `token explain <jwt>` (which accepts `-` for stdin) and are never printed.
 */
import { existsSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import type { JWTVerifyGetKey } from 'jose';
import { openStore } from '../cache/index.js';
import type { Db } from '../cache/db.js';
import { readConfig, type Config } from '../config.js';
import { activityData, recentAudit } from '../diagnose/activity.js';
import { checkConfig, envTable } from '../diagnose/config-check.js';
import { EventStore, EVENT_TYPES, type DiagEvent, type EventQuery, type EventType } from '../diagnose/events.js';
import { buildReport } from '../diagnose/report.js';
import { runDiagnosis, type DiagnosisResult } from '../diagnose/run.js';
import { explainToken, type TokenExplanation } from '../diagnose/token-explain.js';
import { worst, type Finding } from '../diagnose/types.js';
import { checkVmray } from '../diagnose/vmray-check.js';
import { TOOL_GROUPS } from '../groups.js';
import { createTokenVerifier } from '../mcp/auth.js';
import type { AnyTool } from '../mcp/registry.js';
import { readSecret } from '../secrets.js';
import { inProcessRpc, MODERN_PROTOCOL } from '../selftest.js';
import { VmrayClient } from '../vmray/client.js';
import { findings, line, newOut, paint, plain, table, type Out } from './output.js';

export interface CliIo {
  env: NodeJS.ProcessEnv;
  write: (text: string) => void;
  readStdin: () => Promise<string>;
  color: boolean;
  fetch?: typeof fetch;
  /** Test seams. */
  keys?: JWTVerifyGetKey;
  tools?: readonly AnyTool[];
  now?: () => number;
  /** Stops `logs --follow`. */
  signal?: AbortSignal;
  followIntervalMs?: number;
}

export const USAGE = `vmray-mcp diagnose: troubleshooting from a shell

usage: npm run diagnose -- <command> [options]      (or: vmray-mcp-diagnose / node dist/cli/index.js)

commands
  doctor [--quick]           every check; exit 1 on an error (--quick: no network)
  config                     configuration findings and the environment table (names and states only)
  vmray ping                 DNS / TLS / reach / API key / version / latency (read-only, one call)
  vmray quota                license and API-key quota pools, and the submission hold (remote only)
  token explain <jwt|->      how this server judges an access token (- reads stdin; never echoed)
  logs                       log lines / events: --level --component --tool --caller --outcome --request --since --q --limit --follow
  calls                      tool calls with per-tool statistics (--tool --caller --outcome --since --limit)
  audit                      recent audit rows (submit / manage / audited groups)
  report                     the paste-safe report (redacted; for chats and tickets)
  mcp list                   the tools a caller gets (--token-file)
  mcp call <tool> [json]     calls ONE read tool as the caller of --token-file; other kinds need --allow-mutating

options
  --json                     machine-readable output (every command)
  --url <base>               use a running server's /diagnose API (token: --token-file or VMRAY_MCP_DIAGNOSE_TOKEN);
                             for mcp: the server whose /mcp to call
  --token-file <path|->      the bearer token (diagnose token for --url, MCP access token for mcp)
  --no-verify                token explain: skip the signature check against the JWKS
`;

interface Args { cmd: string[]; flags: Map<string, string | true> }

const VALUE_FLAGS = new Set(['level', 'component', 'tool', 'caller', 'outcome', 'request', 'since', 'until', 'q', 'limit', 'url', 'token-file', 'type', 'code']);

export function parseArgs(argv: string[]): Args {
  const cmd: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq > 0 ? a.slice(2, eq) : a.slice(2);
      if (eq > 0) flags.set(name, a.slice(eq + 1));
      else if (VALUE_FLAGS.has(name)) {
        const v = argv[i + 1];
        if (v === undefined) throw new UsageError(`--${name} needs a value`);
        flags.set(name, v);
        i++;
      } else flags.set(name, true);
    } else cmd.push(a);
  }
  return { cmd, flags };
}

class UsageError extends Error {}

const flag = (a: Args, n: string): string | undefined => { const v = a.flags.get(n); return typeof v === 'string' ? v : undefined; };
const has = (a: Args, n: string): boolean => a.flags.has(n);

function since(v: string | undefined, now: number): string | undefined {
  if (!v) return undefined;
  const m = /^(\d{1,5})([smhd])$/.exec(v);
  if (m) return new Date(now - Number(m[1]) * { s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2] as 's' | 'm' | 'h' | 'd']).toISOString();
  if (Number.isFinite(Date.parse(v))) return new Date(Date.parse(v)).toISOString();
  throw new UsageError('--since takes 15m / 2h / 3d or an ISO time');
}

// ------------------------------------------------------------------ local sources

interface Local { config: Config; db: Db | null; dbNote: string | null; events: EventStore; close: () => void }

/** Opens the store file read-only (no migration, no prune); null with a reason when there is none to read. */
export function openReadOnly(path: string): { db: Db | null; note: string | null } {
  if (path === ':memory:') return { db: null, note: 'VMRAY_MCP_DB_PATH is :memory: (nothing persisted to read)' };
  if (!existsSync(path)) return { db: null, note: 'the database file does not exist yet (the server never started here?)' };
  try {
    const db = new DatabaseSync(path, { readOnly: true });
    db.exec('PRAGMA busy_timeout = 3000');
    return { db, note: null };
  } catch (e) {
    return { db: null, note: `the database file cannot be opened read-only (${(e as { code?: string }).code ?? (e instanceof Error ? e.name : 'error')})` };
  }
}

function hasEventsTable(db: Db | null): boolean {
  if (!db) return false;
  try { return !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'diag_events'").get(); } catch { return false; }
}

function openLocal(io: CliIo): Local {
  const config = readConfig(io.env);
  const { db, note } = openReadOnly(config.cache.dbPath);
  const withEvents = hasEventsTable(db);
  const events = new EventStore(withEvents ? db : null, { maxRows: withEvents ? config.diagnose.eventsMaxRows : 0, retentionDays: config.diagnose.eventsRetentionDays, ...(io.now ? { now: io.now } : {}) });
  return { config, db, dbNote: note ?? (db && !withEvents ? 'the database has no events table yet (older schema; start the new server once)' : null), events, close: () => { if (db?.isOpen) db.close(); } };
}

// ------------------------------------------------------------------ remote

function remoteToken(a: Args, io: CliIo, raw: string | null): string {
  if (raw !== null) return raw;
  const s = readSecret(io.env, 'VMRAY_MCP_DIAGNOSE_TOKEN');
  if (!s.value) throw new UsageError('no token: pass --token-file <path|-> or set VMRAY_MCP_DIAGNOSE_TOKEN');
  void a;
  return s.value;
}

async function readTokenFile(a: Args, io: CliIo): Promise<string | null> {
  const f = flag(a, 'token-file');
  if (!f) return null;
  const raw = f === '-' ? await io.readStdin() : readFileSync(f, 'utf8');
  const t = raw.trim().replace(/^Bearer\s+/i, '');
  if (!t) throw new UsageError('the token file is empty');
  return t;
}

async function remote(a: Args, io: CliIo, path: string): Promise<{ status: number; body: unknown; text: string }> {
  const base = flag(a, 'url')!.replace(/\/+$/, '');
  const token = remoteToken(a, io, await readTokenFile(a, io));
  const res = await (io.fetch ?? fetch)(`${base}${path}`, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' }, signal: AbortSignal.timeout(30_000) });
  const text = await res.text();
  if (res.status === 404) throw new RemoteError('the server answers 404 on /diagnose: VMRAY_MCP_DIAGNOSE_ENABLED is off there (or the URL is wrong)');
  if (res.status === 401) throw new RemoteError('the server refused the token (401): wrong diagnose token, or not in VMRAY_MCP_DIAGNOSE_USER_GROUP');
  if (res.status === 403) throw new RemoteError('the server refused the request (403): the host name of --url is not an allowed host there (MCP_RESOURCE_URL / MCP_ALLOWED_HOSTS / loopback)');
  if (!res.ok) throw new RemoteError(`the server answered HTTP ${res.status}`);
  let body: unknown = null;
  if ((res.headers.get('content-type') ?? '').includes('json')) body = JSON.parse(text);
  return { status: res.status, body, text };
}

class RemoteError extends Error {}

// ------------------------------------------------------------------ printing

function printDiagnosis(o: Out, r: DiagnosisResult, verbose: boolean): void {
  line(o, `${paint(o, 'bold', 'vmray-mcp')} ${r.build.version}${r.build.git_sha ? ` (${r.build.git_sha})` : ''} · node ${r.node}${r.uptime_sec !== null ? ` · up ${r.uptime_sec} s` : ''}`);
  line(o, `groups on: ${r.groups_enabled.join(', ') || '-'} · off: ${r.groups_disabled.join(', ') || '-'}`);
  for (const a of r.areas) {
    line(o);
    line(o, `${paint(o, 'bold', `== ${a.area}`)} ${paint(o, 'gray', `(${a.ms} ms)`)}`);
    findings(o, a.findings, { hideOk: !verbose });
    if (!verbose && a.findings.every(f => f.severity === 'ok')) line(o, `${paint(o, 'green', 'OK   ')} all checks passed`);
  }
  line(o);
  line(o, `${paint(o, r.verdict === 'error' ? 'red' : r.verdict === 'warn' ? 'yellow' : 'green', `OVERALL ${r.verdict.toUpperCase()}`)}  errors ${r.counts.error} · warnings ${r.counts.warn} · info ${r.counts.info} · ok ${r.counts.ok}`);
}

function eventLine(e: DiagEvent): string {
  const head = `${e.at} ${e.level.toUpperCase().padEnd(5)} ${e.type.padEnd(12)}`;
  const parts: string[] = [];
  if (e.type === 'tool_call') parts.push(`${e.tool} ${e.outcome}${e.code ? ` ${e.code}` : ''} ${e.ms} ms${e.source ? ` (${e.source})` : ''}${e.actor ? ` by ${e.actor}` : ''}`);
  else if (e.type === 'upstream') parts.push(`${e.endpoint} ${e.status ?? '-'} ${e.outcome} ${e.ms} ms ${e.bytes ?? 0} B`);
  else if (e.type === 'auth_refusal') parts.push(`${e.status} ${e.code}: ${e.msg ?? ''}`);
  else parts.push(`${typeof e.detail?.ch === 'string' ? `${e.detail.ch} ` : ''}${e.msg ?? ''}${e.code ? ` code=${e.code}` : ''}`);
  return `${head} ${plain(parts.join(' '))}${e.request_id ? `  req=${e.request_id}` : ''}`;
}

function ringLine(l: Record<string, unknown>): string {
  const extra = ['tool', 'code', 'status', 'outcome', 'endpoint', 'user', 'ms'].filter(k => l[k] !== undefined && l[k] !== null).map(k => `${k}=${plain(l[k])}`).join(' ');
  return `${plain(l.t)} ${plain(l.level).toUpperCase().padEnd(5)} ${plain(l.ch).padEnd(8)} ${plain(l.msg)}${extra ? `  ${extra}` : ''}${l.request_id ? `  req=${plain(l.request_id)}` : ''}`;
}

function eventQuery(a: Args, now: number, type?: EventType): EventQuery {
  const t = flag(a, 'type');
  if (t && !(EVENT_TYPES as readonly string[]).includes(t)) throw new UsageError(`--type is one of ${EVENT_TYPES.join(', ')}`);
  const limit = flag(a, 'limit') ? Number(flag(a, 'limit')) : 200;
  if (!Number.isInteger(limit) || limit < 1) throw new UsageError('--limit takes a positive whole number');
  return {
    ...(type ? { type } : t ? { type: t as EventType } : {}),
    ...(flag(a, 'level') ? { level: flag(a, 'level') } : {}), ...(flag(a, 'tool') ? { tool: flag(a, 'tool') } : {}),
    ...(flag(a, 'caller') ? { caller: flag(a, 'caller') } : {}), ...(flag(a, 'outcome') ? { outcome: flag(a, 'outcome') } : {}),
    ...(flag(a, 'code') ? { code: flag(a, 'code') } : {}), ...(flag(a, 'request') ? { request: flag(a, 'request') } : {}),
    ...(flag(a, 'component') ? { component: flag(a, 'component') } : {}), ...(since(flag(a, 'since'), now) ? { since: since(flag(a, 'since'), now) } : {}),
    ...(since(flag(a, 'until'), now) ? { until: since(flag(a, 'until'), now) } : {}), ...(flag(a, 'q') ? { q: flag(a, 'q') } : {}),
    limit,
  };
}

function queryString(a: Args, keys: string[]): string {
  const p = new URLSearchParams();
  for (const k of keys) { const v = flag(a, k); if (v) p.set(k, v); }
  return p.toString();
}

const sleep = (ms: number, signal?: AbortSignal): Promise<void> => new Promise(resolve => {
  const t = setTimeout(resolve, ms);
  signal?.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
});

// ------------------------------------------------------------------ commands

type Handler = (a: Args, io: CliIo, o: Out, json: boolean) => Promise<number>;

const emit = (io: CliIo, o: Out, json: boolean, data: unknown): void => {
  if (json) io.write(`${JSON.stringify(data, null, 2)}\n`);
  else if (o.lines.length) io.write(`${o.lines.join('\n')}\n`);
  o.lines = [];
};

const doctor: Handler = async (a, io, o, json) => {
  let r: DiagnosisResult;
  if (flag(a, 'url')) {
    r = (await remote(a, io, `/diagnose/api/summary?network=${has(a, 'quick') ? '0' : '1'}`)).body as DiagnosisResult;
  } else {
    const L = openLocal(io);
    const client = L.config.vmray.baseUrl && !has(a, 'quick') ? new VmrayClient(L.config.vmray) : null;
    try {
      r = await runDiagnosis({ config: L.config, env: io.env, db: L.db, events: L.events, client, ...(io.now ? { now: io.now } : {}) }, { network: !has(a, 'quick') });
      if (L.dbNote) r.areas.find(x => x.area === 'store')?.findings.push({ id: 'store.cli_note', severity: 'info', title: 'Read-only view of the store', detail: L.dbNote, fix: '' });
    } finally {
      L.close();
      await client?.close();
    }
  }
  printDiagnosis(o, r, has(a, 'verbose'));
  emit(io, o, json, r);
  return r.verdict === 'error' ? 1 : 0;
};

const config: Handler = async (a, io, o, json) => {
  if (flag(a, 'url')) {
    const [s, e] = await Promise.all([remote(a, io, '/diagnose/api/summary?network=0'), remote(a, io, '/diagnose/api/env')]);
    const fs = ((s.body as DiagnosisResult).areas.find(x => x.area === 'config')?.findings) ?? [];
    const rows = (e.body as { rows: ReturnType<typeof envTable> }).rows;
    findings(o, fs); line(o); table(o, ['variable', 'state', 'note'], rows.filter(r => r.state !== 'default').map(r => [r.name, r.state, r.note]));
    emit(io, o, json, { findings: fs, env: rows });
    return worst(fs) === 'error' ? 1 : 0;
  }
  const cfg = readConfig(io.env);
  const fs = checkConfig(cfg, io.env);
  const rows = envTable(io.env);
  findings(o, fs, { hideOk: false });
  line(o);
  table(o, ['variable', 'state', 'note'], rows.filter(r => has(a, 'all') || r.state !== 'default').map(r => [r.name, r.state, r.note]));
  if (!has(a, 'all')) line(o, paint(o, 'gray', '(variables at their default not shown; --all shows them)'));
  emit(io, o, json, { findings: fs, env: rows });
  return worst(fs) === 'error' ? 1 : 0;
};

const PING_IDS = /^vmray\.(target|dns|tls|reach|slow|not_configured|no_key|no_client)/;
const QUOTA_IDS = /^vmray\.(quota_|submit_hold|reach$|not_configured|no_key)/;

const vmray: Handler = async (a, io, o, json) => {
  const sub = a.cmd[1];
  if (sub !== 'ping' && sub !== 'quota') throw new UsageError('vmray ping | vmray quota');
  let fs: Finding[];
  if (flag(a, 'url')) {
    const r = (await remote(a, io, '/diagnose/api/summary?network=1')).body as DiagnosisResult;
    fs = r.areas.find(x => x.area === 'vmray')?.findings ?? [];
  } else {
    const cfg = readConfig(io.env);
    const client = cfg.vmray.baseUrl ? new VmrayClient(cfg.vmray) : null;
    try {
      fs = client ? await checkVmray({ config: cfg, client, env: io.env, ...(io.now ? { now: io.now } : {}) }) : [{ id: 'vmray.not_configured', severity: 'error', title: 'VMRAY_BASE_URL is not set', detail: '', fix: 'Set VMRAY_BASE_URL (and VMRAY_API_KEY).' }];
    } finally { await client?.close(); }
  }
  fs = fs.filter(f => (sub === 'ping' ? PING_IDS : QUOTA_IDS).test(f.id));
  findings(o, fs);
  emit(io, o, json, { findings: fs, verdict: worst(fs) });
  return worst(fs) === 'error' ? 1 : 0;
};

const token: Handler = async (a, io, o, json) => {
  if (a.cmd[1] !== 'explain' || !a.cmd[2]) throw new UsageError('token explain <jwt|->   (- reads the token from stdin)');
  const raw = a.cmd[2] === '-' ? await io.readStdin() : a.cmd[2];
  const cfg = readConfig(io.env);
  const r: TokenExplanation = await explainToken(raw, cfg, { verify: !has(a, 'no-verify'), ...(io.keys ? { keys: io.keys } : {}), ...(io.now ? { now: io.now() } : {}) });
  line(o, `shape ${r.shape}${r.header ? ` · alg ${plain(r.header.alg)} · kid ${r.header.kid ? 'present' : 'none'}` : ''}`);
  if (r.claims) {
    const c = r.claims;
    table(o, ['claim', 'value'], [
      ['sub', c.sub], ['preferred_username', c.preferred_username], ['azp', c.azp], ['iss', c.iss], ['aud', c.aud.join(' ')],
      ['scope', c.scope?.join(' ') ?? '(none)'], ['groups', c.groups?.join(' ') ?? '(none)'], ['exp', `${c.exp ?? '-'}${c.expires_in_sec !== null ? ` (${c.expires_in_sec} s)` : ''}`],
      ['lifetime', c.lifetime_sec !== null ? `${c.lifetime_sec} s` : '-'],
    ]);
    line(o);
  }
  findings(o, r.checks);
  if (r.tool_groups.length) { line(o); table(o, ['group', 'available', 'why'], r.tool_groups.map(g => [g.group, g.available ? 'yes' : 'no', g.why])); }
  line(o);
  line(o, `verdict ${r.verdict.toUpperCase()}`);
  emit(io, o, json, r);
  return r.verdict === 'error' ? 1 : 0;
};

const logs: Handler = async (a, io, o, json) => {
  const now = (io.now ?? Date.now)();
  const follow = has(a, 'follow');
  const every = io.followIntervalMs ?? 2_000;
  if (flag(a, 'url')) {
    const qs = queryString(a, ['level', 'component', 'tool', 'caller', 'outcome', 'request', 'since', 'until', 'q', 'limit']);
    let after: number | undefined;
    for (;;) {
      const r = (await remote(a, io, `/diagnose/api/logs?${qs}${after !== undefined ? `&after=${after}` : ''}`)).body as { lines: Array<Record<string, unknown>>; last_seq: number };
      if (json) for (const l of r.lines) io.write(`${JSON.stringify(l)}\n`);
      else for (const l of r.lines) io.write(`${ringLine(l)}\n`);
      after = r.last_seq;
      if (!follow || io.signal?.aborted) return 0;
      await sleep(every, io.signal);
      if (io.signal?.aborted) return 0;
    }
  }
  const L = openLocal(io);
  try {
    if (L.dbNote) io.write(`${paint(o, 'gray', `note: ${L.dbNote}`)}\n`);
    const q = eventQuery(a, now);
    let rows = L.events.query(q).reverse();
    const print = (rs: DiagEvent[]): void => { for (const e of rs) io.write(json ? `${JSON.stringify(e)}\n` : `${eventLine(e)}\n`); };
    print(rows);
    if (!follow) return 0;
    let last = rows.at(-1)?.id ?? (L.events.query({ ...q, limit: 1 })[0]?.id ?? 0);
    while (!io.signal?.aborted) {
      await sleep(every, io.signal);
      rows = L.events.query({ ...q, afterId: last, limit: 500 });
      print(rows);
      last = rows.at(-1)?.id ?? last;
    }
    return 0;
  } finally { L.close(); }
};

const calls: Handler = async (a, io, o, json) => {
  const now = (io.now ?? Date.now)();
  let data: { tools: ReturnType<typeof activityData>['tools']; calls: DiagEvent[] };
  if (flag(a, 'url')) {
    const [act, ev] = await Promise.all([remote(a, io, '/diagnose/api/activity'), remote(a, io, `/diagnose/api/events?type=tool_call&${queryString(a, ['tool', 'caller', 'outcome', 'since', 'limit'])}`)]);
    data = { tools: (act.body as ReturnType<typeof activityData>).tools, calls: (ev.body as { events: DiagEvent[] }).events };
  } else {
    const L = openLocal(io);
    try {
      if (L.dbNote) line(o, paint(o, 'gray', `note: ${L.dbNote}`));
      data = { tools: activityData(L.events, now).tools, calls: L.events.query(eventQuery(a, now, 'tool_call')) };
    } finally { L.close(); }
  }
  line(o, paint(o, 'bold', 'per tool, last 24 h'));
  table(o, ['tool', 'calls', 'errors', 'refused', 'p50 ms', 'p95 ms', 'max ms', 'cache/live', 'codes'],
    data.tools.map(t => [t.tool, t.calls, t.errors, t.refused, t.p50_ms, t.p95_ms, t.max_ms, `${t.cache}/${t.live}`, Object.entries(t.codes).map(([k, v]) => `${k}:${v}`).join(' ')]));
  line(o);
  line(o, paint(o, 'bold', 'recent calls'));
  table(o, ['time', 'tool', 'caller', 'outcome', 'code', 'ms', 'source', 'request'], data.calls.map(c => [c.at, c.tool, c.actor, c.outcome, c.code, c.ms, c.source, c.request_id]));
  emit(io, o, json, data);
  return 0;
};

const audit: Handler = async (a, io, o, json) => {
  let rows: ReturnType<typeof recentAudit>;
  if (flag(a, 'url')) rows = ((await remote(a, io, '/diagnose/api/activity')).body as { audit: ReturnType<typeof recentAudit> }).audit;
  else {
    const L = openLocal(io);
    try {
      if (L.dbNote) line(o, paint(o, 'gray', `note: ${L.dbNote}`));
      rows = recentAudit(L.db, flag(a, 'limit') ? Number(flag(a, 'limit')) : 50);
    } finally { L.close(); }
  }
  table(o, ['id', 'time', 'actor', 'tool', 'kind', 'outcome', 'code', 'ms', 'args digest'], rows.map(r => [r.id, r.at, r.actor, r.tool, r.kind, r.outcome, r.code, r.ms, r.args_digest]));
  emit(io, o, json, rows);
  return 0;
};

const report: Handler = async (a, io, _o, json) => {
  let text: string;
  if (flag(a, 'url')) text = (await remote(a, io, `/diagnose/api/report?network=${has(a, 'quick') ? '0' : '1'}`)).text;
  else {
    const L = openLocal(io);
    const client = L.config.vmray.baseUrl && !has(a, 'quick') ? new VmrayClient(L.config.vmray) : null;
    try {
      const r = await runDiagnosis({ config: L.config, env: io.env, db: L.db, events: L.events, client, ...(io.now ? { now: io.now } : {}) }, { network: !has(a, 'quick') });
      text = buildReport(r, L.config, io.env, L.events, (io.now ?? Date.now)());
    } finally { L.close(); await client?.close(); }
  }
  io.write(json ? `${JSON.stringify({ report: text })}\n` : text);
  return 0;
};

// ------------------------------------------------------------------ mcp

async function httpRpc(io: CliIo, base: string, bearer: string, method: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
  const res = await (io.fetch ?? fetch)(`${base.replace(/\/+$/, '').replace(/\/mcp$/, '')}/mcp`, {
    method: 'POST',
    signal: AbortSignal.timeout(120_000),
    headers: { Authorization: `Bearer ${bearer}`, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': MODERN_PROTOCOL, 'Mcp-Method': method },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 1, method,
      params: { ...params, _meta: { 'io.modelcontextprotocol/protocolVersion': MODERN_PROTOCOL, 'io.modelcontextprotocol/clientInfo': { name: 'vmray-mcp-diagnose', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} } },
    }),
  });
  const text = await res.text();
  if (res.status === 401 || res.status === 403) throw new RemoteError(`/mcp refused the token (HTTP ${res.status}); run \`token explain -\` on it`);
  if (res.status === 503) throw new RemoteError('/mcp answers 503: the server has a configuration error (run `doctor` there)');
  const body = res.headers.get('content-type')?.includes('text/event-stream') ? text.split('\n').find(l => l.startsWith('data:'))?.slice(5) ?? '' : text;
  let msg: { result?: Record<string, unknown>; error?: { message?: string } };
  try { msg = JSON.parse(body) as typeof msg; } catch { throw new RemoteError(`/mcp answered HTTP ${res.status} without JSON-RPC`); }
  if (!msg.result) throw new RemoteError(`JSON-RPC error: ${plain(msg.error?.message ?? 'unknown')}`);
  return msg.result;
}

const mcp: Handler = async (a, io, o, json) => {
  const sub = a.cmd[1];
  if (sub !== 'list' && sub !== 'call') throw new UsageError('mcp list | mcp call <tool> [json-arguments]');
  const bearer = await readTokenFile(a, io);
  if (!bearer) throw new UsageError('mcp needs the caller\'s access token: --token-file <path|->');
  const cfg = readConfig(io.env);
  const url = flag(a, 'url');
  const { ALL_TOOLS } = await import('../tools/index.js');
  const all = io.tools ?? ALL_TOOLS;
  let rpc: (method: string, params?: Record<string, unknown>) => Promise<Record<string, unknown>>;
  let close = async (): Promise<void> => {};
  if (url) rpc = (m, p = {}) => httpRpc(io, url, bearer, m, p);
  else {
    if (cfg.errors.length) throw new RemoteError(`the configuration has errors (run \`config\`): ${cfg.errors.length} problem(s)`);
    const verifier = createTokenVerifier(cfg.mcp, { ...(io.keys ? { keys: io.keys } : {}), ...(io.now ? { now: io.now } : {}) });
    let caller;
    try {
      caller = ((await verifier.verifyAccessToken(bearer)).extra as { caller: Parameters<typeof inProcessRpc>[0] }).caller;
    } catch {
      throw new RemoteError('the token is not accepted by this configuration; run `token explain -` on it');
    }
    const { SubmitHold } = await import('../vmray/quota-hold.js');
    const store = openStore(cfg.cache);
    const client = new VmrayClient(cfg.vmray);
    const deps = { config: cfg, client, store, submitHold: new SubmitHold({ baseMs: cfg.features.quotaHoldBaseMs, maxMs: cfg.features.quotaMaxHoldMs, rateLimitMs: cfg.features.rateLimitHoldMs }) };
    rpc = (m, p = {}) => inProcessRpc(caller, deps, m, p, all);
    close = async () => { await client.close(); store.close(); };
  }
  try {
    const list = (await rpc('tools/list')).tools as Array<{ name: string; title?: string; annotations?: { readOnlyHint?: boolean } }>;
    if (sub === 'list') {
      table(o, ['tool', 'group', 'kind', 'title'], list.map(t => { const d = all.find(x => x.name === t.name); return [t.name, d?.group ?? '?', d?.kind ?? '?', t.title ?? '']; }));
      line(o, paint(o, 'gray', `${list.length} tool(s) for this caller`));
      emit(io, o, json, list.map(t => ({ name: t.name, title: t.title ?? null, group: all.find(x => x.name === t.name)?.group ?? null })));
      return 0;
    }
    const name = a.cmd[2];
    if (!name) throw new UsageError('mcp call <tool> [json-arguments]');
    const def = all.find(t => t.name === name);
    if (!list.some(t => t.name === name)) throw new RemoteError(`${name} is not in this caller's tool list (${def ? `group ${def.group}: off, or the caller lacks its scope / user group` : 'no such tool'})`);
    if (def && def.kind !== 'read') {
      if (!has(a, 'allow-mutating')) throw new RemoteError(`${name} is a ${def.kind} tool (changes VMRay state or spends quota); refused without --allow-mutating`);
      if (!cfg.features.groups[def.group].enabled && !url) throw new RemoteError(`group ${def.group} is off here (VMRAY_MCP_ENABLE_${def.group.toUpperCase()})`);
    }
    if (def && TOOL_GROUPS[def.group].audit && !has(a, 'allow-mutating')) throw new RemoteError(`${name} is in the audited group ${def.group} (sensitive bytes); refused without --allow-mutating`);
    let args: Record<string, unknown> = {};
    if (a.cmd[3]) {
      try { args = JSON.parse(a.cmd[3]) as Record<string, unknown>; } catch { throw new UsageError('the arguments must be one JSON object, e.g. \'{"sha256":"…"}\''); }
      if (!args || typeof args !== 'object' || Array.isArray(args)) throw new UsageError('the arguments must be one JSON object');
    }
    const r = await rpc('tools/call', { name, arguments: args });
    const content = (r.content as Array<{ type: string; text?: string }> | undefined) ?? [];
    if (json) io.write(`${JSON.stringify(r, null, 2)}\n`);
    else {
      for (const c of content) io.write(c.type === 'text' ? `${c.text ?? ''}\n` : `[${c.type} content]\n`);
      if (r.isError) io.write(`${paint(o, 'red', 'the tool answered with an error')}\n`);
    }
    return r.isError ? 1 : 0;
  } finally { await close(); }
};

const COMMANDS: Record<string, Handler> = { doctor, config, vmray, token, logs, calls, audit, report, mcp };

/** Runs one command; returns the exit code (0 ok, 1 error finding / failure, 2 usage). */
export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const o = newOut(io.color);
  let a: Args;
  try {
    a = parseArgs(argv);
  } catch (e) {
    io.write(`${(e as Error).message}\n\n${USAGE}`);
    return 2;
  }
  const json = has(a, 'json');
  if (!json) o.color = io.color && !has(a, 'no-color');
  const name = a.cmd[0];
  if (!name || name === 'help' || has(a, 'help')) { io.write(USAGE); return name ? 0 : 2; }
  const h = COMMANDS[name];
  if (!h) { io.write(`unknown command: ${plain(name)}\n\n${USAGE}`); return 2; }
  try {
    return await h(a, io, o, json);
  } catch (e) {
    if (e instanceof UsageError) { io.write(`${e.message}\n`); return 2; }
    if (e instanceof RemoteError) { io.write(json ? `${JSON.stringify({ error: e.message })}\n` : `${paint(o, 'red', 'error:')} ${e.message}\n`); return 1; }
    const msg = e instanceof Error ? `${e.name}${(e as { code?: string }).code ? ` (${(e as { code?: string }).code})` : ''}` : 'unknown';
    io.write(json ? `${JSON.stringify({ error: msg })}\n` : `${paint(o, 'red', 'error:')} ${msg}\n`);
    return 1;
  }
}
