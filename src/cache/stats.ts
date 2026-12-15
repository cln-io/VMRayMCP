/**
 * Local DB statistics for get_cache_stats: the object cache (ObjectCache.stats() plus the age span and the entries
 * past their TTL that are still stored until their next read), the history and audit row counts with their time
 * span, the retention setting and the database size. Reads only; never a VMRay call.
 */
import type { Db } from './db.js';

export interface TableSpan { rows: number; oldest: string | null; newest: string | null }

export interface LocalDbStats {
  cache: { oldest_fetched_at: string | null; newest_fetched_at: string | null; expired_entries: number };
  history: TableSpan & { by_action: Record<string, number> };
  audit: TableSpan & { by_outcome: Record<string, number> };
  db_bytes: number | null;
}

function span(db: Db, table: 'history' | 'audit'): TableSpan {
  const r = db.prepare(`SELECT COUNT(*) AS n, MIN(at) AS a, MAX(at) AS b FROM ${table}`).get() as { n: number; a: string | null; b: string | null };
  return { rows: Number(r.n), oldest: r.a ?? null, newest: r.b ?? null };
}

function countsBy(db: Db, table: 'history' | 'audit', column: 'action' | 'outcome'): Record<string, number> {
  const rows = db.prepare(`SELECT ${column} AS k, COUNT(*) AS n FROM ${table} GROUP BY ${column}`).all() as Array<{ k: string; n: number }>;
  return Object.fromEntries(rows.map(r => [String(r.k), Number(r.n)]));
}

export function localDbStats(db: Db, ttlSec: number, now: number = Date.now()): LocalDbStats {
  const c = db.prepare('SELECT MIN(fetched_at) AS a, MAX(fetched_at) AS b FROM cache_objects').get() as { a: string | null; b: string | null };
  const cutoff = new Date(now - ttlSec * 1000).toISOString();
  const expired = ttlSec > 0 ? Number((db.prepare('SELECT COUNT(*) AS n FROM cache_objects WHERE fetched_at < ?').get(cutoff) as { n: number }).n) : 0;
  let dbBytes: number | null;
  try {
    const pc = db.prepare('PRAGMA page_count').get() as { page_count: number };
    const ps = db.prepare('PRAGMA page_size').get() as { page_size: number };
    dbBytes = Number(pc.page_count) * Number(ps.page_size);
  } catch { dbBytes = null; }
  return {
    cache: { oldest_fetched_at: c.a ?? null, newest_fetched_at: c.b ?? null, expired_entries: expired },
    history: { ...span(db, 'history'), by_action: countsBy(db, 'history', 'action') },
    audit: { ...span(db, 'audit'), by_outcome: countsBy(db, 'audit', 'outcome') },
    db_bytes: dbBytes,
  };
}
