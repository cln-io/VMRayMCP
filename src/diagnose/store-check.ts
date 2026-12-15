/**
 * Diagnosis area `store`: the local SQLite DB: path, size (+ WAL), free disk, schema version, row counts and time
 * span per table, cache hit rate (tool calls answered from the cache vs. live in the last 24 h), audit rows stuck at
 * `attempt`, and the last write error seen in the log.
 */
import fs from 'node:fs';
import path from 'node:path';
import type { Db } from '../cache/db.js';
import { SCHEMA_VERSION } from '../cache/db.js';
import { localDbStats } from '../cache/stats.js';
import type { Config } from '../config.js';
import type { WriteError } from './capture.js';
import type { EventStore } from './events.js';
import { finding, type Finding } from './types.js';

export interface StoreCheckDeps {
  config: Config;
  db: Db | null;
  events: EventStore;
  lastWriteError?: WriteError | null;
  now?: () => number;
}

export function cacheHitRate(events: EventStore, sinceIso: string): { cache: number; live: number; local: number; rate: number | null } {
  const rows = events.query({ type: 'tool_call', since: sinceIso, limit: 5_000 });
  let cache = 0; let live = 0; let local = 0;
  for (const r of rows) { if (r.source === 'cache') cache++; else if (r.source === 'live') live++; else if (r.source === 'local') local++; }
  return { cache, live, local, rate: cache + live ? Math.round((cache / (cache + live)) * 1000) / 1000 : null };
}

export function checkStore(deps: StoreCheckDeps): Finding[] {
  const { config, db } = deps;
  const now = deps.now ? deps.now() : Date.now();
  const out: Finding[] = [];
  const p = config.cache.dbPath;
  if (!db) {
    out.push(finding('store.open', 'error', 'Local DB cannot be opened', `Path ${p}.`, 'Check that the path exists, is a volume, and is writable by the container user (node).'));
    return out;
  }
  try {
    db.prepare('SELECT 1').get();
  } catch (e) {
    out.push(finding('store.open', 'error', 'Local DB does not answer a query', e instanceof Error ? e.name : 'unknown', 'The file may be corrupt or locked; check the volume.'));
    return out;
  }
  let version: number | null;
  try { version = Number((db.prepare('SELECT version FROM schema_version LIMIT 1').get() as { version: number } | undefined)?.version ?? 0); } catch { version = null; }
  const files: Record<string, number | null> = {};
  if (p !== ':memory:') {
    for (const suffix of ['', '-wal', '-shm']) { try { files[`db${suffix}`] = fs.statSync(p + suffix).size; } catch { files[`db${suffix}`] = null; } }
  }
  out.push(finding('store.open', version === SCHEMA_VERSION ? 'ok' : 'warn', version === SCHEMA_VERSION ? 'Local DB is open and current' : 'Local DB schema differs from this build',
    `${p === ':memory:' ? 'in memory (tests)' : p}; schema ${version ?? '?'} (this build ${SCHEMA_VERSION})${files.db !== undefined && files.db !== null ? `; ${files.db} bytes + WAL ${files['db-wal'] ?? 0}` : ''}.`,
    version === SCHEMA_VERSION ? '' : version !== null && version > SCHEMA_VERSION ? 'The DB was written by a newer build: run the newer image.' : 'The server migrates the DB at start; the CLI opens it read-only.', { path: p, schema: version, build_schema: SCHEMA_VERSION, files }));

  if (p !== ':memory:') {
    try {
      const st = fs.statfsSync(path.dirname(p));
      const free = Number(st.bavail) * Number(st.bsize);
      const total = Number(st.blocks) * Number(st.bsize);
      const pct = total ? free / total : 1;
      if (pct < 0.05) out.push(finding('store.disk', 'error', 'The DB volume is almost full', `${free} bytes free (${(pct * 100).toFixed(1)} %).`, 'Free space or lower VMRAY_MCP_RETENTION_DAYS / VMRAY_MCP_EVENTS_MAX_ROWS; writes (audit rows!) fail when full and audited calls are refused.', { free, total }));
      else out.push(finding('store.disk', 'ok', 'Disk space on the DB volume', `${free} bytes free (${(pct * 100).toFixed(1)} %).`, '', { free, total }));
    } catch { /* statfs not supported: no finding */ }
  }

  try {
    const s = localDbStats(db, config.cache.ttlSec, now);
    const cacheRows = Number((db.prepare('SELECT COUNT(*) AS n FROM cache_objects').get() as { n: number }).n);
    out.push(finding('store.tables', 'info', 'Rows per table',
      `cache ${cacheRows} (${s.cache.expired_entries} past TTL) · history ${s.history.rows} · audit ${s.audit.rows} · events ${deps.events.stats().rows}${s.audit.oldest ? `; audit rows from ${s.audit.oldest} to ${s.audit.newest ?? '?'}` : ''}.`,
      '', { cache_rows: cacheRows, ...s, events: deps.events.stats() }));
    const attempts = s.audit.by_outcome.attempt ?? 0;
    if (attempts > 0) out.push(finding('store.audit_attempts', 'warn', `${attempts} audit row(s) stuck at "attempt"`, 'The process died during the call, or the outcome row could not be written: VMRay may or may not have acted.', 'Check those calls in VMRay (list_audit_log shows the ids); look for "AUDIT OUTCOME NOT RECORDED" log lines.', { attempts }));
  } catch (e) {
    out.push(finding('store.tables', 'warn', 'Table statistics unreadable', e instanceof Error ? e.name : 'unknown', ''));
  }

  const since = new Date(now - 24 * 3_600_000).toISOString();
  const hr = cacheHitRate(deps.events, since);
  out.push(finding('store.cache_hits', 'info', hr.rate === null ? 'No cacheable tool calls in the last 24 h' : `Cache answered ${Math.round(hr.rate * 100)} % of tool calls (24 h)`,
    `${hr.cache} from the cache, ${hr.live} live, ${hr.local} local-only. Cache ${config.cache.ttlSec > 0 ? `on, TTL ${config.cache.ttlSec} s` : 'OFF (VMRAY_MCP_CACHE_TTL_SEC=0)'}.`, '', hr));

  const we = deps.lastWriteError;
  const ee = deps.events.lastError;
  if (we) out.push(finding('store.write_error', 'warn', 'A DB write failed since start', `${we.at}: ${we.ch} – ${we.msg}${we.error ? ` (${we.error})` : ''}.`, 'Check disk space and volume permissions.', { ...we }));
  if (ee) out.push(finding('store.events_error', 'warn', 'A diagnostics event could not be written', `${ee.at}: ${ee.error}.`, 'Check disk space and volume permissions.', { ...ee }));
  if (!we && !ee) out.push(finding('store.write_error', 'ok', 'No DB write errors seen since start'));
  return out;
}
