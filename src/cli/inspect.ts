/**
 * Inspection commands of the diagnose CLI that read the local store (docs/DIAGNOSE.md "The CLI"):
 *   store                         the DB file, its sizes, journal mode, schema, indexes, rows per table, free disk
 *   cache stats|list|show         the object cache: what is stored, how old, how often it answered, how fast
 *   history                       rows of the lookup / submit history table
 *   version                       build, Node, tool groups
 * The DB is opened READ-ONLY (common.ts openReadOnly): no migration, no prune, and never ObjectCache.get() (a read
 * there counts a hit or deletes an expired entry). Output follows the paste-safe report: user names → user#<tag>,
 * no URL (a URL lookup's key is shown as `url#<tag>`), no stored value unless `cache show --body`, which redacts.
 * VMRay ids and sample hashes are object identifiers and are shown.
 */
import fs from 'node:fs';
import path from 'node:path';
import { buildInfo } from '../build-info.js';
import { CACHE_KINDS } from '../cache/cache.js';
import { SCHEMA_VERSION, type Db } from '../cache/db.js';
import { History, type HistoryAction, type HistoryObjectType } from '../cache/history.js';
import { readConfig } from '../config.js';
import type { DiagEvent, EventStore } from '../diagnose/events.js';
import { cappedJson, hostTag, redactValues } from '../diagnose/redact.js';
import { reportSecrets, userTag } from '../diagnose/report.js';
import { cacheHitRate } from '../diagnose/store-check.js';
import { GROUP_NAMES } from '../groups.js';
import { bytes, clip, dur, fact, isoShort, line, paint, plain, table, wrap, WIDTH, type Out } from './output.js';
import { emit, flag, has, hasTable, limitFlag, openLocal, RemoteError, since, UsageError, type Args, type CliIo, type Handler, type Local } from './common.js';

const BODY_MAX_BYTES = 16 * 1024;

function noRemote(a: Args, what: string): void {
  if (flag(a, 'url')) throw new UsageError(`${what} reads the local DB only: run it inside the container (docker exec … node dist/cli/index.js ${what})`);
}

/** Opens the store; a missing or unreadable DB is an error finding (exit 1) with its reason. */
function localDb(io: CliIo): Local & { db: Db } {
  const L = openLocal(io);
  if (!L.db) { L.close(); throw new RemoteError(`no database to read at ${L.config.cache.dbPath}: ${L.dbNote ?? 'unknown reason'}`); }
  return L as Local & { db: Db };
}

const count = (db: Db, sql: string, ...p: Array<string | number>): number => Number((db.prepare(sql).get(...p) as { n: number } | undefined)?.n ?? 0);

/** The newest error line of the `cache` / `audit` channels in the events table (the rule capture.ts uses live). */
function lastWriteError(events: EventStore): DiagEvent | null {
  return events.query({ type: 'log', level: 'error', limit: 200 }).find(e => e.detail?.ch === 'cache' || e.detail?.ch === 'audit') ?? null;
}

// ------------------------------------------------------------------ store

export interface StoreFacts {
  path: string;
  files: Record<'db' | 'wal' | 'shm', number | null>;
  journal_mode: string | null;
  schema: number | null;
  build_schema: number;
  indexes: number;
  tables: Record<string, number>;
  disk: { free: number; total: number; free_pct: number } | null;
  last_write_error: { at: string; channel: string; msg: string } | null;
  verdict: 'ok' | 'warn' | 'error';
  problems: string[];
}

export function storeFacts(L: Local & { db: Db }): StoreFacts {
  const { db } = L;
  const p = L.config.cache.dbPath;
  const size = (f: string): number | null => { try { return fs.statSync(f).size; } catch { return null; } };
  let schema: number | null;
  try { schema = Number((db.prepare('SELECT version FROM schema_version LIMIT 1').get() as { version: number } | undefined)?.version ?? 0); } catch { schema = null; }
  const journal = (db.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined)?.journal_mode ?? null;
  const names = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as Array<{ name: string }>).map(r => r.name);
  const tables: Record<string, number> = {};
  for (const n of names) tables[n] = count(db, `SELECT COUNT(*) AS n FROM "${n.replace(/"/g, '""')}"`);
  let disk: StoreFacts['disk'];
  try {
    const st = fs.statfsSync(path.dirname(p));
    const free = Number(st.bavail) * Number(st.bsize);
    const total = Number(st.blocks) * Number(st.bsize);
    disk = { free, total, free_pct: total ? Math.round((free / total) * 1000) / 10 : 100 };
  } catch { disk = null; }
  const we = lastWriteError(L.events);
  const problems: string[] = [];
  let verdict: StoreFacts['verdict'] = 'ok';
  if (schema === null || schema > SCHEMA_VERSION) { verdict = 'error'; problems.push(schema === null ? 'no schema_version table: not this server\'s DB, or never migrated' : `schema ${schema} is newer than this build (${SCHEMA_VERSION}): run the newer image`); }
  else if (schema < SCHEMA_VERSION) { verdict = 'warn'; problems.push(`schema ${schema} is older than this build (${SCHEMA_VERSION}): the server migrates it at its next start`); }
  if (disk && disk.free_pct < 5) { verdict = 'error'; problems.push('the DB volume is almost full: audit rows fail and audited calls are refused'); }
  if (we && verdict === 'ok') verdict = 'warn';
  return {
    path: p, files: { db: size(p), wal: size(`${p}-wal`), shm: size(`${p}-shm`) }, journal_mode: journal, schema, build_schema: SCHEMA_VERSION,
    indexes: count(db, "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'index'"), tables, disk,
    last_write_error: we ? { at: we.at, channel: String(we.detail?.ch ?? '?'), msg: we.msg ?? '' } : null, verdict, problems,
  };
}

const store: Handler = async (a, io, o, json) => {
  noRemote(a, 'store');
  const L = localDb(io);
  try {
    const f = storeFacts(L);
    fact(o, 'db path', f.path);
    fact(o, 'db file', bytes(f.files.db));
    fact(o, 'wal file', f.files.wal === null ? 'none' : bytes(f.files.wal));
    fact(o, 'shm file', f.files.shm === null ? 'none' : bytes(f.files.shm));
    fact(o, 'journal', `${f.journal_mode ?? '?'}${f.journal_mode === 'wal' ? ' (readers never wait for the writer)' : ''}`);
    fact(o, 'schema', `${f.schema ?? '?'} (this build ${f.build_schema})`);
    fact(o, 'indexes', f.indexes);
    for (const [t, n] of Object.entries(f.tables)) fact(o, 'rows', `${t.padEnd(16)} ${n}`);
    fact(o, 'free disk', f.disk ? `${bytes(f.disk.free)} of ${bytes(f.disk.total)} (${f.disk.free_pct} %)` : 'unknown (statfs not supported)');
    fact(o, 'write err', f.last_write_error ? `${isoShort(f.last_write_error.at)} ${f.last_write_error.channel}: ${f.last_write_error.msg}` : 'none in the events table');
    for (const p of f.problems) line(o, paint(o, f.verdict === 'error' ? 'red' : 'yellow', clip(`${f.verdict.toUpperCase().padEnd(11)} ${p}`)));
    emit(io, o, json, f);
    return f.verdict === 'error' ? 1 : 0;
  } finally { L.close(); }
};

// ------------------------------------------------------------------ cache

/** The object id shown for a cache key: the key minus its kind prefix; a URL lookup as `url#<tag>` (never the URL). */
export function objectIdOf(key: string): string {
  if (key.startsWith('url:')) return `url#${hostTag(key.slice(4)).slice(0, 6)}`;
  const i = key.indexOf(':');
  return i < 0 ? key : key.slice(i + 1);
}

/** A hash id shortened for the screen (`sha256:0123456789abcdef…`); `cache show` takes the short form back. */
export const shortId = (id: string): string => id.replace(/^((?:md5|sha1|sha256):[0-9a-f]{16})[0-9a-f]+$/i, '$1…');

const KEY_PREFIX: Record<string, string> = { hash_lookup: 'hash', url_lookup: 'url' };
const prefixOf = (kind: string): string => KEY_PREFIX[kind] ?? kind;

function kindFlag(a: Args): string | undefined {
  const t = flag(a, 'type');
  if (t !== undefined && !(CACHE_KINDS as readonly string[]).includes(t)) throw new UsageError(`--type is one of ${CACHE_KINDS.join(', ')}`);
  return t;
}

interface PerToolSpeed { tool: string; cache: number; live: number; cache_p50_ms: number | null; live_p50_ms: number | null; speedup: number | null }

function p50(xs: number[]): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((x, y) => x - y);
  return s[Math.ceil(0.5 * s.length) - 1];
}

export function toolSpeeds(events: EventStore, sinceIso: string): PerToolSpeed[] {
  const by = new Map<string, { cache: number[]; live: number[] }>();
  for (const e of events.query({ type: 'tool_call', since: sinceIso, limit: 5_000 })) {
    if (!e.tool || (e.source !== 'cache' && e.source !== 'live')) continue;
    const b = by.get(e.tool) ?? { cache: [], live: [] };
    b[e.source].push(e.ms ?? 0);
    by.set(e.tool, b);
  }
  return [...by.entries()].map(([tool, b]) => {
    const c = p50(b.cache); const l = p50(b.live);
    return { tool, cache: b.cache.length, live: b.live.length, cache_p50_ms: c, live_p50_ms: l, speedup: c !== null && l !== null ? Math.round((l / Math.max(c, 1)) * 10) / 10 : null };
  }).sort((x, y) => (y.cache + y.live) - (x.cache + x.live));
}

export interface CacheStatsFacts {
  enabled: boolean;
  ttl_sec: number;
  objects: number;
  bytes: number;
  past_ttl: number;
  oldest_fetched_at: string | null;
  newest_fetched_at: string | null;
  by_type: Array<{ type: string; objects: number; bytes: number; hits: number }>;
  hit_share: { '1h': ReturnType<typeof cacheHitRate>; '24h': ReturnType<typeof cacheHitRate> };
  tools_24h: PerToolSpeed[];
}

export function cacheStats(L: Local & { db: Db }, now: number): CacheStatsFacts {
  const { db, config } = L;
  const ttl = config.cache.ttlSec;
  const rows = db.prepare('SELECT kind, COUNT(*) AS n, COALESCE(SUM(bytes), 0) AS b, COALESCE(SUM(hits), 0) AS h FROM cache_objects GROUP BY kind ORDER BY n DESC').all() as Array<{ kind: string; n: number; b: number; h: number }>;
  const span = db.prepare('SELECT MIN(fetched_at) AS a, MAX(fetched_at) AS b FROM cache_objects').get() as { a: string | null; b: string | null };
  const iso = (ms: number): string => new Date(now - ms).toISOString();
  return {
    enabled: ttl > 0, ttl_sec: ttl,
    objects: rows.reduce((n, r) => n + Number(r.n), 0), bytes: rows.reduce((n, r) => n + Number(r.b), 0),
    past_ttl: ttl > 0 ? count(db, 'SELECT COUNT(*) AS n FROM cache_objects WHERE fetched_at < ?', iso(ttl * 1000)) : 0,
    oldest_fetched_at: span.a ?? null, newest_fetched_at: span.b ?? null,
    by_type: rows.map(r => ({ type: r.kind, objects: Number(r.n), bytes: Number(r.b), hits: Number(r.h) })),
    hit_share: { '1h': cacheHitRate(L.events, iso(3_600_000)), '24h': cacheHitRate(L.events, iso(86_400_000)) },
    tools_24h: toolSpeeds(L.events, iso(86_400_000)),
  };
}

const share = (h: ReturnType<typeof cacheHitRate>): string => (h.rate === null ? 'no cache/live calls' : `${Math.round(h.rate * 100)} % (${h.cache} cache / ${h.live} live)`);
const ms = (v: number | null): string => (v === null ? '-' : `${v} ms`);

function printStats(o: Out, s: CacheStatsFacts, now: number): void {
  const age = (iso: string | null): string => (iso ? `${isoShort(iso)} (${dur((now - Date.parse(iso)) / 1000)} ago)` : '-');
  fact(o, 'cache', s.enabled ? `on · TTL ${s.ttl_sec} s (${dur(s.ttl_sec)})` : 'OFF (VMRAY_MCP_CACHE_TTL_SEC=0): every call goes to VMRay');
  fact(o, 'objects', `${s.objects} · ${bytes(s.bytes)} · past TTL ${s.past_ttl} (removed at their next read)`);
  fact(o, 'oldest', age(s.oldest_fetched_at));
  fact(o, 'newest', age(s.newest_fetched_at));
  fact(o, 'hit share', `1 h: ${share(s.hit_share['1h'])}`);
  fact(o, 'hit share', `24 h: ${share(s.hit_share['24h'])}`);
  line(o);
  table(o, ['type', 'objects', 'bytes', 'hits'], s.by_type.map(t => [t.type, t.objects, bytes(t.bytes), t.hits]), { max: WIDTH });
  line(o);
  line(o, paint(o, 'bold', 'per tool, last 24 h: answered from the cache vs live, median latency of each'));
  table(o, ['tool', 'cache', 'p50 cache', 'live', 'p50 live', 'faster'],
    s.tools_24h.map(t => [t.tool, t.cache, ms(t.cache_p50_ms), t.live, ms(t.live_p50_ms), t.speedup === null ? '-' : `${t.speedup}x`]), { max: WIDTH });
}

export interface CacheRow { type: string; object_id: string; sample_id: number | null; fetched_at: string; age_sec: number; expires_at: string | null; expired: boolean; bytes: number; hits: number }

function toRow(r: { key: string; kind: string; sample_id: number | null; bytes: number; fetched_at: string; hits: number }, ttl: number, now: number): CacheRow {
  const at = Date.parse(r.fetched_at);
  const exp = ttl > 0 && Number.isFinite(at) ? at + ttl * 1000 : null;
  return {
    type: r.kind, object_id: objectIdOf(r.key), sample_id: r.sample_id === null ? null : Number(r.sample_id), fetched_at: r.fetched_at,
    age_sec: Number.isFinite(at) ? Math.round((now - at) / 1000) : -1, expires_at: exp === null ? null : new Date(exp).toISOString(), expired: exp !== null && exp < now,
    bytes: Number(r.bytes), hits: Number(r.hits),
  };
}

const COLS = 'key, kind, sample_id, bytes, fetched_at, hits';
type RawRow = { key: string; kind: string; sample_id: number | null; bytes: number; fetched_at: string; hits: number };

export function cacheList(db: Db, q: { type?: string; since?: string; limit: number }, ttl: number, now: number): CacheRow[] {
  const where: string[] = []; const params: Array<string | number> = [];
  if (q.type) { where.push('kind = ?'); params.push(q.type); }
  if (q.since) { where.push('fetched_at >= ?'); params.push(q.since); }
  const rows = db.prepare(`SELECT ${COLS} FROM cache_objects ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY fetched_at DESC, key LIMIT ?`).all(...params, q.limit) as RawRow[];
  return rows.map(r => toRow(r, ttl, now));
}

/** The stored key of `<type> <id>`; a URL lookup by its `url#<tag>`; a sample tree by its sample id alone (newest). */
function findKey(db: Db, type: string, id: string): RawRow | null {
  const prefix = prefixOf(type);
  const one = (key: string): RawRow | null => (db.prepare(`SELECT ${COLS} FROM cache_objects WHERE key = ?`).get(key) as RawRow | undefined) ?? null;
  if (type === 'url_lookup') {
    const tag = id.replace(/^url#/, '');
    const rows = db.prepare(`SELECT ${COLS} FROM cache_objects WHERE kind = 'url_lookup'`).all() as RawRow[];
    return rows.find(r => objectIdOf(r.key) === `url#${tag}`) ?? null;
  }
  if (type === 'hash_lookup') {
    // full or shortened (`sha256:0123…` as `cache list` prints it, or a bare hex prefix of 8+)
    const m = /^(?:(md5|sha1|sha256):)?([0-9a-f]{8,64})…?$/i.exec(id);
    if (!m) return null;
    const hex = m[2].toLowerCase();
    const t = m[1]?.toLowerCase() ?? (hex.length === 32 ? 'md5' : hex.length === 40 ? 'sha1' : hex.length === 64 ? 'sha256' : null);
    const full = (t === 'md5' && hex.length === 32) || (t === 'sha1' && hex.length === 40) || (t === 'sha256' && hex.length === 64);
    if (full) return one(`hash:${t}:${hex}`);
    const hits = db.prepare(`SELECT ${COLS} FROM cache_objects WHERE kind = 'hash_lookup' AND key LIKE ? LIMIT 2`).all(`hash:${t ?? '%'}:${hex}%`) as RawRow[];
    if (hits.length > 1) throw new UsageError('that hash prefix matches more than one cached lookup: give more of it');
    return hits[0] ?? null;
  }
  if (type === 'sample_tree' && !id.includes(':')) {
    return (db.prepare(`SELECT ${COLS} FROM cache_objects WHERE kind = 'sample_tree' AND key LIKE ? ESCAPE '\\' ORDER BY fetched_at DESC LIMIT 1`).get(`sample_tree:${id.replace(/[\\%_]/g, c => `\\${c}`)}:%`) as RawRow | undefined) ?? null;
  }
  return one(`${prefix}:${id}`);
}

/** Top-level key names (name-shaped only) or the array length + the first row's key names. Never values. */
export function shapeOf(v: unknown): { shape: string; keys: string[]; rows?: number; first_row_keys?: string[] } {
  const names = (x: unknown): string[] => (x && typeof x === 'object' && !Array.isArray(x) ? Object.keys(x).filter(k => /^[A-Za-z0-9_]{1,60}$/.test(k)).slice(0, 200) : []);
  if (Array.isArray(v)) return { shape: 'array', keys: [], rows: v.length, first_row_keys: names(v[0]) };
  if (v && typeof v === 'object') return { shape: 'object', keys: names(v) };
  return { shape: v === null ? 'null' : typeof v, keys: [] };
}

export function printShape(o: Out, s: ReturnType<typeof shapeOf>): void {
  fact(o, 'shape', s.shape === 'array' ? `array, ${s.rows} row(s)` : s.shape === 'object' ? `object, ${s.keys.length} key(s)` : s.shape);
  if (s.keys.length) { line(o, 'keys'); for (const l of wrap(s.keys, '  ')) line(o, l); }
  if (s.first_row_keys?.length) { line(o, 'first row keys'); for (const l of wrap(s.first_row_keys, '  ')) line(o, l); }
}

const cache: Handler = async (a, io, o, json) => {
  const sub = a.cmd[1];
  if (sub === 'probe') return (await import('./live.js')).cacheProbe(a, io, o, json);
  if (sub !== 'stats' && sub !== 'list' && sub !== 'show') throw new UsageError(`cache stats | cache list [--type --limit --since] | cache show <type> <id> [--body] | cache probe <tool> <json>${sub ? `\nunknown: cache ${plain(sub)}${suggest(sub, ['stats', 'list', 'show', 'probe'])}` : ''}`);
  noRemote(a, `cache ${sub}`);
  const now = (io.now ?? Date.now)();
  const L = localDb(io);
  try {
    if (!hasTable(L.db, 'cache_objects')) throw new RemoteError('the database has no cache_objects table (not this server\'s DB?)');
    const ttl = L.config.cache.ttlSec;
    if (sub === 'stats') {
      const s = cacheStats(L, now);
      printStats(o, s, now);
      emit(io, o, json, s);
      return 0;
    }
    if (sub === 'list') {
      const rows = cacheList(L.db, { ...(kindFlag(a) ? { type: kindFlag(a) } : {}), ...(since(flag(a, 'since'), now) ? { since: since(flag(a, 'since'), now) } : {}), limit: limitFlag(a, 50) }, ttl, now);
      table(o, ['type', 'object id', 'fetched_at', 'age', 'expires', 'bytes', 'hits'],
        rows.map(r => [r.type, shortId(r.object_id), isoShort(r.fetched_at), dur(r.age_sec), r.expires_at === null ? 'never (TTL 0)' : r.expired ? 'expired' : `in ${dur((Date.parse(r.expires_at) - now) / 1000)}`, bytes(r.bytes), r.hits]), { max: WIDTH });
      emit(io, o, json, rows);
      return 0;
    }
    const [type, id] = [a.cmd[2], a.cmd[3]];
    if (!type || !id) throw new UsageError('cache show <type> <id> [--body]   (ids as `cache list` prints them)');
    if (!(CACHE_KINDS as readonly string[]).includes(type)) throw new UsageError(`<type> is one of ${CACHE_KINDS.join(', ')}${suggest(type, CACHE_KINDS)}`);
    const raw = findKey(L.db, type, id);
    if (!raw) throw new RemoteError(`no cached ${type} ${plain(id)} (never cached, expired and removed, or not final)`);
    const meta = toRow(raw, ttl, now);
    const doc = (L.db.prepare('SELECT data FROM cache_objects WHERE key = ?').get(raw.key) as { data: string }).data;
    let data: unknown;
    try { data = JSON.parse(doc); } catch { data = undefined; }
    const shape = data === undefined ? { shape: 'unparseable JSON', keys: [] } : shapeOf(data);
    fact(o, 'type', meta.type);
    fact(o, 'object id', meta.object_id);
    if (meta.sample_id !== null) fact(o, 'sample id', meta.sample_id);
    fact(o, 'fetched_at', `${isoShort(meta.fetched_at)} (${dur(meta.age_sec)} ago)`);
    fact(o, 'expires', meta.expires_at === null ? 'never (TTL 0: not served)' : `${isoShort(meta.expires_at)}${meta.expired ? ' (expired: removed at its next read)' : ''}`);
    fact(o, 'bytes', `${bytes(meta.bytes)} (${meta.bytes} B)`);
    fact(o, 'hits', meta.hits);
    printShape(o, shape);
    const secrets = (() => { try { return reportSecrets(readConfig(io.env)); } catch { return []; } })();
    const body = has(a, 'body') && data !== undefined ? cappedJson(redactValues(data, { secrets }), BODY_MAX_BYTES) : null;
    if (body) { line(o); line(o, paint(o, 'gray', `stored JSON (strings of name / URL / file / path / tag / … keys redacted, URLs replaced; ${BODY_MAX_BYTES} B cap)`)); for (const l of body.text.split('\n')) line(o, plain(l)); }
    emit(io, o, json, { ...meta, ...shape, ...(body ? { body: redactValues(data, { secrets }), body_bytes: body.bytes } : {}) });
    return 0;
  } finally { L.close(); }
};

// ------------------------------------------------------------------ history

const ACTIONS: readonly HistoryAction[] = ['fetch', 'submit', 'manage'];
const OBJECT_TYPES: readonly HistoryObjectType[] = ['sample', 'submission', 'analysis', 'quota', 'other'];

const history: Handler = async (a, io, o, json) => {
  noRemote(a, 'history');
  const now = (io.now ?? Date.now)();
  const action = flag(a, 'action');
  const type = flag(a, 'type');
  if (action !== undefined && !(ACTIONS as readonly string[]).includes(action)) throw new UsageError(`--action is one of ${ACTIONS.join(', ')}`);
  if (type !== undefined && !(OBJECT_TYPES as readonly string[]).includes(type)) throw new UsageError(`--type is one of ${OBJECT_TYPES.join(', ')}`);
  const L = localDb(io);
  try {
    if (!hasTable(L.db, 'history')) throw new RemoteError('the database has no history table (not this server\'s DB?)');
    const s = since(flag(a, 'since'), now);
    const page = new History(L.db).page({ limit: limitFlag(a, 50), ...(action ? { action: action as HistoryAction } : {}), ...(type ? { objectType: type as HistoryObjectType } : {}), ...(s ? { since: s } : {}) });
    // never the URL of a URL sample, never a user name, never the summary (it may carry analyzer words only, but stays out)
    const rows = page.rows.map(r => ({ id: r.id, at: r.at, actor: userTag(r.actor), tool: r.tool, action: r.action, object_type: r.object_type, object_id: r.object_id, sample_id: r.sample_id, sha256: r.sha256, verdict: r.verdict, source: r.source, has_url: r.url !== null }));
    table(o, ['id', 'at', 'actor', 'tool', 'action', 'type', 'object', 'sample', 'verdict', 'src'],
      rows.map(r => [r.id, isoShort(r.at), r.actor, r.tool, r.action, r.object_type, r.object_id ?? (r.sha256 ? `${r.sha256.slice(0, 12)}…` : '-'), r.sample_id ?? '-', r.verdict ?? '-', r.source ?? '-']), { max: WIDTH });
    line(o, paint(o, 'gray', `${rows.length} row(s), newest first${page.hasMore ? '; older rows exist (--limit, --since)' : ''} · total ${page.total}${page.totalIsLowerBound ? '+' : ''}`));
    emit(io, o, json, { total: page.total, total_is_lower_bound: page.totalIsLowerBound, has_more: page.hasMore, rows });
    return 0;
  } finally { L.close(); }
};

// ------------------------------------------------------------------ version

const version: Handler = async (_a, io, o, json) => {
  const b = buildInfo(io.env);
  const cfg = readConfig(io.env);
  const on = GROUP_NAMES.filter(g => cfg.features.groups[g].enabled);
  const off = GROUP_NAMES.filter(g => !cfg.features.groups[g].enabled);
  fact(o, 'version', b.version);
  fact(o, 'git sha', b.git_sha ?? 'unknown (not built with VMRAY_MCP_GIT_SHA)');
  fact(o, 'built', b.build_date ?? 'unknown (not built with VMRAY_MCP_BUILD_DATE)');
  fact(o, 'node', process.version);
  fact(o, 'schema', `${SCHEMA_VERSION} (this build)`);
  fact(o, 'groups on', on.join(', ') || '-');
  fact(o, 'groups off', off.join(', ') || '-');
  emit(io, o, json, { ...b, node: process.version, schema: SCHEMA_VERSION, groups_enabled: on, groups_disabled: off });
  return 0;
};

// ------------------------------------------------------------------ nearest name

/** Edit distance (insert / delete / substitute / swap of neighbours). */
export function distance(x: string, y: string): number {
  const d: number[][] = Array.from({ length: x.length + 1 }, (_, i) => Array.from({ length: y.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)));
  for (let i = 1; i <= x.length; i++) {
    for (let j = 1; j <= y.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (x[i - 1] === y[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && x[i - 1] === y[j - 2] && x[i - 2] === y[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[x.length][y.length];
}

/** The closest candidate, or null when none is close (a prefix of 3+ letters counts as close). */
export function nearest(word: string, candidates: readonly string[]): string | null {
  const w = word.toLowerCase();
  let best: string | null = null; let bestD = Infinity;
  for (const c of candidates) {
    const d = c.startsWith(w) && w.length >= 3 ? 0.5 : distance(w, c);
    if (d < bestD) { best = c; bestD = d; }
  }
  return best !== null && bestD <= Math.max(2, Math.floor(w.length / 3)) ? best : null;
}

export function suggest(word: string, candidates: readonly string[]): string {
  const n = nearest(word, candidates);
  return n ? ` (did you mean \`${n}\`?)` : '';
}

export const INSPECT_COMMANDS: Record<string, Handler> = { store, cache, history, version };
