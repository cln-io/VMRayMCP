/**
 * Diagnostics events: what happened, as structured rows (not log text), for the page, the CLI and the report.
 *
 *   tool_call     one per tool call: tool, group, actor + token sub, outcome, error code, ms, source cache/live/local
 *   upstream      one per VMRay call: endpoint TEMPLATE, status, ms, bytes, outcome (ok / VmrayError kind)
 *   auth_refusal  one per refused MCP request: HTTP status, reason CODE (refusal-codes.ts), verified user or
 *                 "claimed" user of an unverified token, reason text (cut, cleaned)
 *   request       one per MCP request that got through: JSON-RPC method, status, outcome, ms
 *   log           every other warn / error log line (message + small scalar fields)
 *
 * Persisted in the `diag_events` table (migration 2) when VMRAY_MCP_EVENTS_MAX_ROWS > 0, else kept in memory only
 * (the newest MEMORY_EVENTS). Bounded by age (VMRAY_MCP_EVENTS_RETENTION_DAYS) and row count; prune() runs at
 * start, every PRUNE_EVERY inserts and on an unref'd timer (capture.ts). Never an argument, a token or a URL.
 */
import type { Db } from '../cache/db.js';

export const EVENT_TYPES = ['tool_call', 'upstream', 'auth_refusal', 'request', 'log'] as const;
export type EventType = typeof EVENT_TYPES[number];
export const MEMORY_EVENTS = 2_000;
const PRUNE_EVERY = 500;
const MAX_DETAIL_BYTES = 2_048;

export interface DiagEvent {
  id: number;
  at: string;
  type: EventType;
  level: string;
  request_id: string | null;
  tool: string | null;
  tool_group: string | null;
  actor: string | null;
  actor_sub: string | null;
  outcome: string | null;
  code: string | null;
  status: number | null;
  ms: number | null;
  bytes: number | null;
  endpoint: string | null;
  source: string | null;
  msg: string | null;
  detail: Record<string, unknown> | null;
}

export type DiagEventInput = Partial<Omit<DiagEvent, 'id' | 'type' | 'level'>> & { type: EventType; level: string };

export interface EventQuery {
  type?: EventType;
  level?: string;
  tool?: string;
  caller?: string;
  outcome?: string;
  code?: string;
  request?: string;
  /** Log channel of `log` events (detail.ch). */
  component?: string;
  since?: string;
  until?: string;
  q?: string;
  /** Rows with id > afterId, oldest first (follow mode); otherwise the newest `limit`, newest first. */
  afterId?: number;
  limit?: number;
}

const COLS = ['at', 'type', 'level', 'request_id', 'tool', 'tool_group', 'actor', 'actor_sub', 'outcome', 'code', 'status', 'ms', 'bytes', 'endpoint', 'source', 'msg', 'detail'] as const;
const LEVEL_RANK: Record<string, number> = { debug: 10, info: 20, warn: 30, error: 40 };

function detailJson(d: Record<string, unknown> | null | undefined): string | null {
  if (!d) return null;
  const s = JSON.stringify(d);
  return Buffer.byteLength(s, 'utf8') > MAX_DETAIL_BYTES ? JSON.stringify({ cut: true }) : s;
}

function fromRow(r: Record<string, unknown>): DiagEvent {
  let detail: Record<string, unknown> | null = null;
  if (typeof r.detail === 'string') { try { detail = JSON.parse(r.detail) as Record<string, unknown>; } catch { detail = null; } }
  const s = (k: string): string | null => (r[k] === null || r[k] === undefined ? null : String(r[k]));
  const n = (k: string): number | null => (r[k] === null || r[k] === undefined ? null : Number(r[k]));
  return {
    id: Number(r.id), at: String(r.at), type: r.type as EventType, level: String(r.level), request_id: s('request_id'), tool: s('tool'),
    tool_group: s('tool_group'), actor: s('actor'), actor_sub: s('actor_sub'), outcome: s('outcome'), code: s('code'), status: n('status'),
    ms: n('ms'), bytes: n('bytes'), endpoint: s('endpoint'), source: s('source'), msg: s('msg'), detail,
  };
}

function inMemoryMatch(e: DiagEvent, q: EventQuery): boolean {
  if (q.type && e.type !== q.type) return false;
  if (q.level && (LEVEL_RANK[e.level] ?? 0) < (LEVEL_RANK[q.level] ?? 0)) return false;
  if (q.tool && e.tool !== q.tool) return false;
  if (q.caller && e.actor !== q.caller && e.actor_sub !== q.caller) return false;
  if (q.outcome && e.outcome !== q.outcome) return false;
  if (q.code && e.code !== q.code) return false;
  if (q.request && e.request_id !== q.request) return false;
  if (q.component && e.detail?.ch !== q.component) return false;
  if (q.since && e.at < q.since) return false;
  if (q.until && e.at >= q.until) return false;
  if (q.afterId !== undefined && e.id <= q.afterId) return false;
  if (q.q && !JSON.stringify(e).toLowerCase().includes(q.q.toLowerCase())) return false;
  return true;
}

export class EventStore {
  private memory: DiagEvent[] = [];
  private memSeq = 0;
  private sinceprune = 0;
  /** The last failure to write an event (name only). */
  lastError: { at: string; error: string } | null = null;

  constructor(private readonly db: Db | null, private readonly opts: { maxRows: number; retentionDays: number; now?: () => number }) {}

  private now(): number { return this.opts.now ? this.opts.now() : Date.now(); }

  get persisted(): boolean {
    return !!this.db && this.opts.maxRows > 0 && this.db.isOpen;
  }

  add(input: DiagEventInput): void {
    const e: DiagEvent = {
      id: 0, at: input.at ?? new Date(this.now()).toISOString(), type: input.type, level: input.level, request_id: input.request_id ?? null,
      tool: input.tool ?? null, tool_group: input.tool_group ?? null, actor: input.actor ?? null, actor_sub: input.actor_sub ?? null,
      outcome: input.outcome ?? null, code: input.code ?? null, status: input.status ?? null, ms: input.ms ?? null, bytes: input.bytes ?? null,
      endpoint: input.endpoint ?? null, source: input.source ?? null, msg: input.msg ?? null, detail: input.detail ?? null,
    };
    if (!this.persisted) {
      e.id = ++this.memSeq;
      this.memory.push(e);
      if (this.memory.length > MEMORY_EVENTS) this.memory.splice(0, this.memory.length - MEMORY_EVENTS);
      return;
    }
    try {
      const vals = COLS.map(c => (c === 'detail' ? detailJson(e.detail) : e[c]));
      this.db!.prepare(`INSERT INTO diag_events (${COLS.join(', ')}) VALUES (${COLS.map(() => '?').join(', ')})`).run(...vals as Array<string | number | null>);
      if (++this.sinceprune >= PRUNE_EVERY) { this.sinceprune = 0; this.prune(); }
    } catch (err) {
      this.lastError = { at: new Date(this.now()).toISOString(), error: err instanceof Error ? err.name : 'unknown' };
    }
  }

  query(q: EventQuery = {}): DiagEvent[] {
    const limit = Math.min(Math.max(q.limit ?? 100, 1), 5_000);
    if (!this.persisted) {
      const hits = this.memory.filter(e => inMemoryMatch(e, q));
      return q.afterId !== undefined ? hits.slice(0, limit) : hits.slice(-limit).reverse();
    }
    const where: string[] = [];
    const params: Array<string | number> = [];
    const eq = (col: string, v: string | number | undefined): void => { if (v !== undefined && v !== '') { where.push(`${col} = ?`); params.push(v); } };
    eq('type', q.type); eq('tool', q.tool); eq('outcome', q.outcome); eq('code', q.code); eq('request_id', q.request);
    if (q.level) { where.push(`CASE level WHEN 'debug' THEN 10 WHEN 'info' THEN 20 WHEN 'warn' THEN 30 WHEN 'error' THEN 40 ELSE 0 END >= ?`); params.push(LEVEL_RANK[q.level] ?? 0); }
    if (q.caller) { where.push('(actor = ? OR actor_sub = ?)'); params.push(q.caller, q.caller); }
    if (q.component) { where.push(`json_extract(detail, '$.ch') = ?`); params.push(q.component); }
    if (q.since) { where.push('at >= ?'); params.push(q.since); }
    if (q.until) { where.push('at < ?'); params.push(q.until); }
    if (q.afterId !== undefined) { where.push('id > ?'); params.push(q.afterId); }
    if (q.q) {
      where.push(`lower(COALESCE(msg, '') || ' ' || COALESCE(detail, '') || ' ' || COALESCE(code, '') || ' ' || COALESCE(endpoint, '') || ' ' || COALESCE(tool, '') || ' ' || COALESCE(actor, '')) LIKE ? ESCAPE '\\'`);
      params.push(`%${q.q.toLowerCase().replace(/[\\%_]/g, c => `\\${c}`)}%`);
    }
    const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const order = q.afterId !== undefined ? 'ASC' : 'DESC';
    try {
      return (this.db!.prepare(`SELECT id, ${COLS.join(', ')} FROM diag_events ${w} ORDER BY id ${order} LIMIT ?`).all(...params, limit) as Array<Record<string, unknown>>).map(fromRow);
    } catch (err) {
      this.lastError = { at: new Date(this.now()).toISOString(), error: err instanceof Error ? err.name : 'unknown' };
      return [];
    }
  }

  /** Deletes rows past the age and the row cap; returns the rows removed. */
  prune(): number {
    if (!this.persisted) return 0;
    try {
      let n = 0;
      if (this.opts.retentionDays > 0) {
        const cutoff = new Date(this.now() - this.opts.retentionDays * 86_400_000).toISOString();
        n += Number(this.db!.prepare('DELETE FROM diag_events WHERE at < ?').run(cutoff).changes);
      }
      const edge = this.db!.prepare('SELECT id FROM diag_events ORDER BY id DESC LIMIT 1 OFFSET ?').get(this.opts.maxRows) as { id: number } | undefined;
      if (edge) n += Number(this.db!.prepare('DELETE FROM diag_events WHERE id <= ?').run(edge.id).changes);
      return n;
    } catch (err) {
      this.lastError = { at: new Date(this.now()).toISOString(), error: err instanceof Error ? err.name : 'unknown' };
      return 0;
    }
  }

  stats(): { persisted: boolean; rows: number; oldest: string | null; newest: string | null; by_type: Record<string, number>; max_rows: number; retention_days: number; last_error: EventStore['lastError'] } {
    const base = { persisted: this.persisted, max_rows: this.opts.maxRows, retention_days: this.opts.retentionDays, last_error: this.lastError };
    if (!this.persisted) {
      const by: Record<string, number> = {};
      for (const e of this.memory) by[e.type] = (by[e.type] ?? 0) + 1;
      return { ...base, rows: this.memory.length, oldest: this.memory[0]?.at ?? null, newest: this.memory.at(-1)?.at ?? null, by_type: by };
    }
    try {
      const r = this.db!.prepare('SELECT COUNT(*) AS n, MIN(at) AS a, MAX(at) AS b FROM diag_events').get() as { n: number; a: string | null; b: string | null };
      const by = Object.fromEntries((this.db!.prepare('SELECT type, COUNT(*) AS n FROM diag_events GROUP BY type').all() as Array<{ type: string; n: number }>).map(x => [x.type, Number(x.n)]));
      return { ...base, rows: Number(r.n), oldest: r.a ?? null, newest: r.b ?? null, by_type: by };
    } catch {
      return { ...base, rows: 0, oldest: null, newest: null, by_type: {} };
    }
  }
}
