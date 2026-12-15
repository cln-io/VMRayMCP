/**
 * Diagnose CLI commands that talk to VMRay (read-only, free reads only):
 *   cache probe <tool> <json>   ONE read tool run twice in process (first `fresh: true` when the tool has it, then
 *                               normally): source + latency of each call, the speed-up, or why it was not cached
 *   live-check [--only --full]  the live check of docs/LIVE-CHECKS.md (src/live-check.ts), one line per item
 *   vmray get <path>            ONE raw GET under /rest/ with the server's key: HTTP status, outcome, shape
 * cache probe and live-check run with the live check's world (live-check.ts readOnlyDeps): an IN-MEMORY store and the
 * read groups only, so the server's DB is never written and no tool can submit, tag or delete.
 * `vmray get` is audited like a read tool call: one `audit` log line (endpoint TEMPLATE, status, outcome, ms; never
 * the path's values or the query) — on stderr of this process; the DB stays read-only, so there is no audit row.
 */
import { argsDigest, log } from '../log.js';
import { readConfig, type Config } from '../config.js';
import { cappedJson, redactValues } from '../diagnose/redact.js';
import { reportSecrets } from '../diagnose/report.js';
import { TOOL_GROUPS } from '../groups.js';
import { liveCheckOk, readOnlyDeps, runLiveCheck, type LiveItem } from '../live-check.js';
import type { Caller } from '../mcp/auth.js';
import type { AnyTool } from '../mcp/registry.js';
import { inProcessRpc } from '../selftest.js';
import { judgeAnalysisFinal } from '../tools/shared/analysis-state.js';
import { VmrayClient } from '../vmray/client.js';
import { VmrayError } from '../vmray/errors.js';
import { clip, fact, line, paint, plain, WIDTH, wrap, type Out } from './output.js';
import { emit, flag, has, RemoteError, UsageError, type Args, type CliIo } from './common.js';
import { printShape, shapeOf, suggest } from './inspect.js';

const VALUES_MAX_BYTES = 16 * 1024;

function vmrayConfig(io: CliIo): Config {
  const cfg = readConfig(io.env);
  if (!cfg.vmray.baseUrl || !cfg.vmray.apiKey) throw new RemoteError('VMRAY_BASE_URL / VMRAY_API_KEY are not set here (run `config`)');
  return cfg;
}

const probeCaller = (cfg: Config): Caller => ({ username: 'diagnose-cli', sub: 'diagnose-cli', clientId: 'diagnose-cli', groups: [cfg.mcp.userGroup].filter(Boolean), scopes: [cfg.mcp.requiredScope].filter(Boolean) });

// ------------------------------------------------------------------ cache probe

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- tool replies are read field by field
type Json = Record<string, any>;

interface ProbeCall { source: string | null; ms: number; ok: boolean; error: string | null; verdict_final: boolean | null; finished_by: string | null; note: string | null }

export interface ProbeResult {
  tool: string;
  args_digest: string;
  store: 'in-memory';
  ttl_sec: number;
  takes_fresh: boolean;
  first: ProbeCall;
  second: ProbeCall;
  cached: boolean;
  speedup: number | null;
  saved_ms: number | null;
  why_not: string | null;
}

/** The reason an analysis is not cached, from its own record (+ its parent submission): the finish rule's words. */
async function analysisReason(client: VmrayClient, id: number): Promise<string | null> {
  const vm = client.bind(AbortSignal.timeout(20_000));
  try {
    const rec = (await vm.getJson(`/rest/analysis/${id}`, 'object')).data as Json;
    let parent: boolean | null = null;
    if (typeof rec.analysis_job_status !== 'string' && typeof rec.analysis_submission_id === 'number') {
      const s = (await vm.getJson(`/rest/submission/${rec.analysis_submission_id}`, 'object')).data as Json;
      parent = typeof s.submission_finished === 'boolean' ? s.submission_finished : null;
    }
    const j = judgeAnalysisFinal(rec, parent);
    return j.finished === true ? null : `analysis not judged final: ${j.reason}${j.rule ? ` (rule ${j.rule})` : ''}`;
  } catch (e) {
    return `analysis not judged final (its record could not be re-read: ${e instanceof VmrayError ? e.kind : 'error'})`;
  }
}

export async function cacheProbe(a: Args, io: CliIo, o: Out, json: boolean): Promise<number> {
  const name = a.cmd[2];
  if (!name) throw new UsageError('cache probe <tool> <json-arguments>   e.g. cache probe get_analysis \'{"analysis_id":123}\'');
  if (flag(a, 'url')) throw new UsageError('cache probe runs in process only (inside the container)');
  const { ALL_TOOLS } = await import('../tools/index.js');
  const all: readonly AnyTool[] = io.tools ?? ALL_TOOLS;
  const def = all.find(t => t.name === name);
  if (!def) throw new UsageError(`no tool ${plain(name)}${suggest(name, all.map(t => t.name))}`);
  if (def.kind !== 'read') throw new RemoteError(`${name} is a ${def.kind} tool (changes VMRay state or spends quota): cache probe runs read tools only`);
  if (TOOL_GROUPS[def.group].audit) throw new RemoteError(`${name} is in the audited group ${def.group} (sensitive bytes): cache probe refuses it`);
  if (def.group === 'local' || def.group === 'briefing') throw new RemoteError(`${name} reads this server's own records, never VMRay: nothing it returns is cached`);
  let args: Record<string, unknown> = {};
  if (a.cmd[3]) {
    try { args = JSON.parse(a.cmd[3]) as Record<string, unknown>; } catch { throw new UsageError('the arguments must be one JSON object, e.g. \'{"analysis_id":123}\''); }
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw new UsageError('the arguments must be one JSON object');
  }
  delete args.fresh;
  const base = vmrayConfig(io);
  const deps = readOnlyDeps(base);
  const takesFresh = 'fresh' in (def.input.shape as Record<string, unknown>);
  const caller = probeCaller(deps.config);
  const call = async (extra: Record<string, unknown>): Promise<ProbeCall> => {
    const t0 = performance.now();
    let r: Record<string, unknown>;
    try { r = await inProcessRpc(caller, deps, 'tools/call', { name, arguments: { ...args, ...extra } }, all); } catch (e) {
      return { source: null, ms: Math.round(performance.now() - t0), ok: false, error: e instanceof Error ? e.name : 'unknown', verdict_final: null, finished_by: null, note: null };
    }
    const ms = Math.round(performance.now() - t0);
    const text = (r.content as Array<{ type: string; text?: string }> | undefined)?.find(c => c.type === 'text')?.text;
    let j: Json;
    try { j = text ? JSON.parse(text) as Json : {}; } catch { j = {}; }
    return {
      source: typeof j.source === 'string' ? j.source : null, ms, ok: r.isError !== true, error: r.isError === true ? String(j.error ?? 'error') : null,
      verdict_final: typeof j.verdict_final === 'boolean' ? j.verdict_final : null, finished_by: typeof j.finished_by === 'string' ? j.finished_by : null,
      note: typeof j.note === 'string' ? j.note.slice(0, 200) : null,
    };
  };
  let res: ProbeResult;
  try {
    const first = await call(takesFresh ? { fresh: true } : {});
    const second = first.ok ? await call({}) : { source: null, ms: 0, ok: false, error: 'not_run', verdict_final: null, finished_by: null, note: null };
    const cached = first.ok && second.ok && second.source === 'cache';
    let why: string | null = null;
    if (!cached && first.ok) {
      if (deps.config.cache.ttlSec === 0) why = 'the cache is off here (VMRAY_MCP_CACHE_TTL_SEC=0)';
      else if (!takesFresh) why = `${name} takes no \`fresh\` argument: it never uses the object cache (lists, quota, raw files, in-progress data)`;
      else if (first.verdict_final === false && typeof args.analysis_id === 'number') why = await analysisReason(deps.client, args.analysis_id);
      else if (first.verdict_final === false) why = `object not final: ${first.note ?? 'VMRay is still working on it'}`;
      else if (!second.ok) why = `the second call failed (${second.error})`;
      else why = 'VMRay\'s reply was not stored: an empty lookup (never cached), an object over 2 MiB, or not judged final';
    }
    res = {
      tool: name, args_digest: argsDigest(args), store: 'in-memory', ttl_sec: deps.config.cache.ttlSec, takes_fresh: takesFresh, first, second, cached,
      speedup: cached ? Math.round((first.ms / Math.max(second.ms, 1)) * 10) / 10 : null, saved_ms: cached ? first.ms - second.ms : null, why_not: why,
    };
  } finally { await deps.close(); }
  const show = (c: ProbeCall): string => (c.ok ? `${(c.source ?? '?').padEnd(6)} ${String(c.ms).padStart(6)} ms${c.verdict_final !== null ? `  verdict_final ${c.verdict_final}` : ''}${c.finished_by ? ` (by ${c.finished_by})` : ''}` : `failed ${c.error} (${c.ms} ms)`);
  fact(o, 'probe', `${res.tool} · args ${res.args_digest} · TTL ${res.ttl_sec} s`);
  fact(o, 'store', 'in-memory scratch store (the server\'s DB is not read or written)');
  fact(o, 'call 1', `${show(res.first)}${takesFresh ? '  (fresh: true = live read)' : ''}`);
  fact(o, 'call 2', show(res.second));
  if (res.cached) fact(o, 'speed-up', `${res.speedup}x · ${res.saved_ms} ms saved per repeat`);
  if (res.cached) line(o, paint(o, 'green', 'OK          the object was cached and the repeat was served from the cache'));
  else if (res.why_not) line(o, paint(o, 'yellow', clip(`NOT CACHED  ${plain(res.why_not)}`)));
  emit(io, o, json, res);
  return res.first.ok && res.second.ok ? 0 : 1;
}

// ------------------------------------------------------------------ live-check

/** `k=v k=v …` of an item's facts, values as compact JSON. */
const factsLine = (f: Record<string, unknown>): string => Object.entries(f).filter(([, v]) => v !== undefined).map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`).join(' ');

export async function liveCheck(a: Args, io: CliIo, o: Out, json: boolean): Promise<number> {
  if (flag(a, 'url')) throw new UsageError('live-check runs in process only (inside the container)');
  const only = flag(a, 'only')?.split(',').map(s => s.trim().toUpperCase()).filter(Boolean);
  if (only?.some(x => !/^L\d{1,2}$/.test(x))) throw new UsageError('--only takes item ids: --only L3,L8');
  const base = vmrayConfig(io);
  if (base.errors.length) throw new RemoteError(`the configuration has errors (run \`config\`): ${base.errors.length} problem(s)`);
  const deps = readOnlyDeps(base);
  let items: LiveItem[];
  try { items = await runLiveCheck(deps); } finally { await deps.close(); }
  const ok = liveCheckOk(items);
  const shown = only ? items.filter(i => only.includes(i.id)) : items;
  const COL: Record<string, 'green' | 'yellow' | 'red' | 'gray'> = { as_built: 'green', differs: 'yellow', error: 'red', unsupported: 'yellow', skipped: 'gray' };
  for (const i of shown) {
    const head = `${i.id.padEnd(4)} ${i.outcome.padEnd(11)} `;
    if (has(a, 'full')) {
      line(o, `${i.id.padEnd(4)} ${paint(o, COL[i.outcome] ?? 'gray', i.outcome)}`);
      for (const [k, v] of Object.entries(i.facts)) if (v !== undefined) for (const l of wrap(`${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`.match(/.{1,100}/g) ?? [], '     ', '')) line(o, l);
    } else line(o, `${head.replace(i.outcome, paint(o, COL[i.outcome] ?? 'gray', i.outcome))}${clip(plain(factsLine(i.facts)), WIDTH - head.length)}`);
  }
  if (only?.length && only.some(x => !items.some(i => i.id === x))) line(o, paint(o, 'gray', `no such item: ${only.filter(x => !items.some(i => i.id === x)).join(', ')}`));
  line(o, paint(o, ok ? 'green' : 'yellow', `${ok ? 'OK' : 'DIFFERS'}  ${items.length} item(s) run${only ? `, ${shown.length} shown (every item runs; later items reuse what earlier ones found)` : ''} · docs/LIVE-CHECKS.md says what to adjust`));
  emit(io, o, json, { ok, see: 'docs/LIVE-CHECKS.md (item id -> what to adjust)', items: shown });
  return ok ? 0 : 1;
}

// ------------------------------------------------------------------ vmray get

/** Path segments that fetch sample content, archives, reports or files: refused (this command is for shapes). */
const DOWNLOAD_SEGMENT = /^(?:archive|archives|download|downloads|file|files|binary|binaries|report|reports|screenshot|screenshots|memory_dump|memory_dumps|dump|dumps|pcap|pcaps|zip|export|blob|content|raw|submit|logs)$/i;

/** The endpoint template of a path (`GET sample/{id}/iocs`): ids and hashes never reach the audit line. */
export function endpointTemplate(p: string): string {
  return `GET ${p.replace(/^\/rest\//, '').split('/').map(s => (/^\d+$/.test(s) ? '{id}' : /^[0-9a-f]{32,64}$/i.test(s) ? '{hash}' : /^[a-z][a-z0-9_]{0,39}$/.test(s) ? s : '{value}')).join('/')}`;
}

/** Refuses anything but a plain GET of a JSON endpoint under /rest/. Returns the clean path. */
export function checkGetPath(p: string | undefined): string {
  if (!p) throw new UsageError('vmray get <path> [--query k=v …] [--values]   e.g. vmray get /rest/sample/123');
  if (!p.startsWith('/rest/')) throw new RemoteError('vmray get reads paths under /rest/ only');
  if (/[?#\s\\]/.test(p) || p.includes('..') || p.includes('//') || /%2e|%2f/i.test(p)) throw new RemoteError('the path must be plain segments (no query, fragment, .., // or encoded separators; use --query k=v)');
  const segs = p.slice('/rest/'.length).split('/').filter(Boolean);
  if (!segs.length) throw new RemoteError('vmray get needs an endpoint under /rest/');
  const bad = segs.find(s => DOWNLOAD_SEGMENT.test(s) || /\.(?:zip|bin|exe|pdf|pcap|png|jpe?g|eml|7z|gz|tar)$/i.test(s));
  if (bad) throw new RemoteError(`refused: \`${plain(bad)}\` looks like a download of sample content, a file or an archive (use the MCP tools for those)`);
  return p.replace(/\/+$/, '');
}

export async function vmrayGet(a: Args, io: CliIo, o: Out, json: boolean): Promise<number> {
  if (flag(a, 'url')) throw new UsageError('vmray get runs in process only (inside the container)');
  for (const m of ['method', 'X', 'data', 'body', 'post', 'delete']) if (has(a, m)) throw new RemoteError('vmray get sends GET only');
  const p = checkGetPath(a.cmd[2]);
  const query: Record<string, string> = {};
  for (const kv of a.multi.get('query') ?? []) {
    const eq = kv.indexOf('=');
    const k = eq > 0 ? kv.slice(0, eq) : '';
    if (!/^[A-Za-z0-9_]{1,40}$/.test(k)) throw new UsageError('--query takes k=v with a name-shaped key (e.g. --query _limit=2)');
    query[k] = kv.slice(eq + 1).slice(0, 200);
  }
  const cfg = vmrayConfig(io);
  const client = new VmrayClient(cfg.vmray);
  const endpoint = endpointTemplate(p);
  const t0 = performance.now();
  let out: Json;
  try {
    const r = await client.getJson(p, 'object_or_array', AbortSignal.timeout(Math.max(cfg.vmray.timeoutMs, 10_000)), { query, endpoint });
    out = { status: 200, outcome: 'ok', envelope: 'result ok', continuation: r.continuationId !== null, ...shapeOf(r.data), data: r.data };
  } catch (e) {
    if (!(e instanceof VmrayError)) throw e;
    out = { status: e.status ?? null, outcome: e.kind, envelope: e.kind === 'not_envelope' ? 'not VMRay\'s envelope (something else answered)' : e.status ? 'result error (VMRay refused)' : 'no reply' };
  } finally { await client.close(); }
  const ms = Math.round(performance.now() - t0);
  log.audit.info('operator vmray get', { endpoint, query_keys: Object.keys(query), status: out.status, outcome: out.outcome, ms, via: 'diagnose-cli' });
  fact(o, 'endpoint', `${endpoint}${Object.keys(query).length ? ` ?${Object.keys(query).join('&')}` : ''}`);
  fact(o, 'status', `${out.status ?? '-'} · ${out.outcome} · ${ms} ms`);
  fact(o, 'envelope', out.envelope);
  if (out.outcome === 'ok') {
    fact(o, 'continue', out.continuation ? 'yes (continuation_id: more pages)' : 'no');
    printShape(o, { shape: out.shape, keys: out.keys, ...(out.rows !== undefined ? { rows: out.rows, first_row_keys: out.first_row_keys } : {}) });
  }
  const secrets = (() => { try { return reportSecrets(cfg); } catch { return []; } })();
  const values = has(a, 'values') && out.outcome === 'ok' ? redactValues(out.data, { secrets }) : undefined;
  if (values !== undefined) { const c = cappedJson(values, VALUES_MAX_BYTES); line(o); line(o, paint(o, 'gray', `values (redacted like logs; ${VALUES_MAX_BYTES} B cap)`)); for (const l of c.text.split('\n')) line(o, plain(l)); }
  delete out.data;
  emit(io, o, json, { ...out, endpoint, ms, ...(values !== undefined ? { values } : {}) });
  return out.outcome === 'ok' ? 0 : 1;
}
