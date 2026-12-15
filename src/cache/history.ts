/**
 * Local history: what was fetched, submitted or changed through this server, searchable by the `local` tools.
 *
 * A tool records ONE row per object it returned (`ctx.history.record(...)`), never raw VMRay records: ids, hash,
 * the URL of a URL sample, the folded verdict, where the answer came from, and a small summary (≤ 4 KB JSON).
 * Free text (comments, file names given by the caller) is not stored.
 */
import type { Db } from './db.js';

export type HistoryAction = 'fetch' | 'submit' | 'manage';
export type HistoryObjectType = 'sample' | 'submission' | 'analysis' | 'quota' | 'other';

export interface HistoryEntryInput {
  action: HistoryAction;
  objectType: HistoryObjectType;
  objectId?: string | number | null;
  sampleId?: number | null;
  sha256?: string | null;
  url?: string | null;
  verdict?: string | null;
  source?: 'cache' | 'live' | null;
  summary?: Record<string, unknown> | null;
}

export interface HistoryRow {
  id: number;
  at: string;
  actor: string;
  tool: string;
  action: HistoryAction;
  object_type: HistoryObjectType;
  object_id: string | null;
  sample_id: number | null;
  sha256: string | null;
  url: string | null;
  verdict: string | null;
  source: string | null;
  summary: Record<string, unknown> | null;
}

export interface HistoryQuery {
  /** Substring of object_id, sha256 or url. */
  text?: string;
  sampleId?: number;
  sha256?: string;
  actor?: string;
  tool?: string;
  action?: HistoryAction;
  verdict?: string;
  objectType?: HistoryObjectType;
  /** ISO time, inclusive. */
  since?: string;
  /** ISO time, exclusive. */
  until?: string;
  /** Keyset paging: rows with id < beforeId. */
  beforeId?: number;
  limit: number;
}

const MAX_SUMMARY_BYTES = 4096;

/** Matching rows counted at most this far; past it the total is a lower bound (a page never counts the whole table). */
export const MAX_COUNTED_ROWS = 10_000;

/** One keyset page: newest first, `hasMore` = an older matching row exists, `total` counted up to MAX_COUNTED_ROWS. */
export interface Page<T> {
  rows: T[];
  total: number;
  totalIsLowerBound: boolean;
  hasMore: boolean;
}

export class History {
  constructor(private readonly db: Db, private readonly now: () => number = Date.now) {}

  record(actor: string, tool: string, e: HistoryEntryInput): void {
    let summary: string | null = e.summary ? JSON.stringify(e.summary) : null;
    if (summary && Buffer.byteLength(summary, 'utf8') > MAX_SUMMARY_BYTES) summary = JSON.stringify({ truncated: true });
    this.db.prepare(`INSERT INTO history (at, actor, tool, action, object_type, object_id, sample_id, sha256, url, verdict, source, summary)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
      new Date(this.now()).toISOString(), actor, tool, e.action, e.objectType,
      e.objectId === undefined || e.objectId === null ? null : String(e.objectId),
      e.sampleId ?? null, e.sha256 ? e.sha256.toLowerCase() : null, e.url ?? null, e.verdict ?? null, e.source ?? null, summary,
    );
  }

  /** Newest first, keyset-paged; `total` is the count of matching rows. */
  search(q: HistoryQuery): { rows: HistoryRow[]; total: number } {
    const { w, params } = historyWhere(q);
    const total = Number((this.db.prepare(`SELECT COUNT(*) AS n FROM history ${w}`).get(...params) as { n: number }).n);
    const { pageWhere, pageParams } = withBefore(w, params, q.beforeId);
    const rows = this.db.prepare(`SELECT * FROM history ${pageWhere} ORDER BY id DESC LIMIT ?`).all(...pageParams, q.limit) as Array<Record<string, unknown>>;
    return { total, rows: rows.map(toHistoryRow) };
  }

  /**
   * The bounded page the `local` tools serve: the count stops at MAX_COUNTED_ROWS (then `totalIsLowerBound`), and
   * `hasMore` comes from reading one row past the page, so paging never depends on the count.
   */
  page(q: HistoryQuery): Page<HistoryRow> {
    const { w, params } = historyWhere(q);
    const counted = Number((this.db.prepare(`SELECT COUNT(*) AS n FROM (SELECT 1 FROM history ${w} LIMIT ?)`).get(...params, MAX_COUNTED_ROWS + 1) as { n: number }).n);
    const { pageWhere, pageParams } = withBefore(w, params, q.beforeId);
    const rows = (this.db.prepare(`SELECT * FROM history ${pageWhere} ORDER BY id DESC LIMIT ?`).all(...pageParams, q.limit + 1) as Array<Record<string, unknown>>).map(toHistoryRow);
    const hasMore = rows.length > q.limit;
    return { rows: rows.slice(0, q.limit), total: Math.min(counted, MAX_COUNTED_ROWS), totalIsLowerBound: counted > MAX_COUNTED_ROWS, hasMore };
  }
}

function historyWhere(q: HistoryQuery): { w: string; params: Array<string | number> } {
  const where: string[] = [];
  const params: Array<string | number> = [];
  if (q.text) {
    const like = `%${q.text.replace(/[\\%_]/g, m => `\\${m}`)}%`;
    where.push("(object_id LIKE ? ESCAPE '\\' OR sha256 LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\')");
    params.push(like, like, like);
  }
  if (q.sampleId !== undefined) { where.push('sample_id = ?'); params.push(q.sampleId); }
  if (q.sha256) { where.push('sha256 = ?'); params.push(q.sha256.toLowerCase()); }
  if (q.actor) { where.push('actor = ?'); params.push(q.actor); }
  if (q.tool) { where.push('tool = ?'); params.push(q.tool); }
  if (q.action) { where.push('action = ?'); params.push(q.action); }
  if (q.objectType) { where.push('object_type = ?'); params.push(q.objectType); }
  if (q.verdict) { where.push('verdict = ?'); params.push(q.verdict); }
  if (q.since) { where.push('at >= ?'); params.push(q.since); }
  if (q.until) { where.push('at < ?'); params.push(q.until); }
  return { w: where.length ? `WHERE ${where.join(' AND ')}` : '', params };
}

/** Adds the keyset bound (`id < beforeId`) to a WHERE clause. Shared with the audit table. */
export function withBefore(w: string, params: Array<string | number>, beforeId: number | undefined): { pageWhere: string; pageParams: Array<string | number> } {
  if (beforeId === undefined) return { pageWhere: w, pageParams: params };
  return { pageWhere: w ? `${w} AND id < ?` : 'WHERE id < ?', pageParams: [...params, beforeId] };
}

function toHistoryRow(r: Record<string, unknown>): HistoryRow {
  return {
    id: Number(r.id), at: String(r.at), actor: String(r.actor), tool: String(r.tool),
    action: r.action as HistoryAction, object_type: r.object_type as HistoryObjectType,
    object_id: (r.object_id as string | null) ?? null, sample_id: r.sample_id === null ? null : Number(r.sample_id),
    sha256: (r.sha256 as string | null) ?? null, url: (r.url as string | null) ?? null, verdict: (r.verdict as string | null) ?? null,
    source: (r.source as string | null) ?? null, summary: r.summary ? safeJson(String(r.summary)) : null,
  };
}

function safeJson(s: string): Record<string, unknown> | null {
  try { return JSON.parse(s) as Record<string, unknown>; } catch { return null; }
}
