/**
 * The audit table: one row per call of a NON-read tool, or a tool of an audited group (src/groups.ts), written by the tool registry
 * (src/mcp/registry.ts) for every outcome, refusals (`confirmation_required`, `forbidden`, quota hold) included.
 * Tools never write here themselves; they return the ids they created/changed and the registry stores those
 * (`detail`). Arguments are stored only as their digest (argsDigest); never the arguments, never a token.
 */
import type { ToolGroup, ToolKind } from '../groups.js';
import type { Db } from './db.js';
import { MAX_COUNTED_ROWS, withBefore, type Page } from './history.js';

/** `attempt`: written before the upstream call, replaced by the outcome after (a row left at attempt = the process died mid-call, or the outcome write failed). */
export type AuditOutcome = 'attempt' | 'ok' | 'error' | 'refused';

export interface AuditInput {
  actor: string;
  actorSub: string;
  tool: string;
  kind: ToolKind;
  group: ToolGroup;
  argsDigest: string;
  outcome: AuditOutcome;
  code?: string | null;
  ms: number;
  /** Ids only: { sample_id, submission_id, analysis_id, ... }. */
  detail?: Record<string, unknown> | null;
}

export interface AuditRow {
  id: number;
  at: string;
  actor: string;
  tool: string;
  kind: string;
  tool_group: string;
  args_digest: string;
  outcome: AuditOutcome;
  code: string | null;
  ms: number;
  detail: Record<string, unknown> | null;
}

export interface AuditQuery {
  actor?: string;
  /** The verified token `sub`: the own-rows rule of list_audit_log filters on this, never on the display name. */
  actorSub?: string;
  tool?: string;
  group?: string;
  outcome?: AuditOutcome;
  since?: string;
  /** ISO time, exclusive. */
  until?: string;
  beforeId?: number;
  limit: number;
}

export class AuditTable {
  constructor(private readonly db: Db, private readonly now: () => number = Date.now) {}

  /** Inserts one row; returns its id. Throws when the DB cannot be written (the caller refuses the call). */
  write(a: AuditInput): number {
    const r = this.db.prepare(`INSERT INTO audit (at, actor, actor_sub, tool, kind, tool_group, args_digest, outcome, code, ms, detail)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
      new Date(this.now()).toISOString(), a.actor, a.actorSub, a.tool, a.kind, a.group, a.argsDigest, a.outcome,
      a.code ?? null, Math.round(a.ms), a.detail ? JSON.stringify(a.detail).slice(0, 4096) : null,
    );
    return Number(r.lastInsertRowid);
  }

  /** Records the outcome of an `attempt` row. Throws on a DB failure (the caller logs it loudly). */
  finish(id: number, outcome: Exclude<AuditOutcome, 'attempt'>, ms: number, code?: string | null, detail?: Record<string, unknown> | null): void {
    const r = this.db.prepare(`UPDATE audit SET outcome = ?, code = ?, ms = ?, detail = ? WHERE id = ? AND outcome = 'attempt'`)
      .run(outcome, code ?? null, Math.round(ms), detail ? JSON.stringify(detail).slice(0, 4096) : null, id);
    if (Number(r.changes) !== 1) throw new Error('audit attempt row not found');
  }

  list(q: AuditQuery): { rows: AuditRow[]; total: number } {
    const { w, params } = auditWhere(q);
    const total = Number((this.db.prepare(`SELECT COUNT(*) AS n FROM audit ${w}`).get(...params) as { n: number }).n);
    const { pageWhere, pageParams } = withBefore(w, params, q.beforeId);
    const rows = this.db.prepare(`SELECT id, at, actor, tool, kind, tool_group, args_digest, outcome, code, ms, detail FROM audit ${pageWhere} ORDER BY id DESC LIMIT ?`)
      .all(...pageParams, q.limit) as Array<Record<string, unknown>>;
    return { total, rows: rows.map(toAuditRow) };
  }

  /** The bounded page list_audit_log serves (count capped at MAX_COUNTED_ROWS, `hasMore` from one extra row). */
  page(q: AuditQuery): Page<AuditRow> {
    const { w, params } = auditWhere(q);
    const counted = Number((this.db.prepare(`SELECT COUNT(*) AS n FROM (SELECT 1 FROM audit ${w} LIMIT ?)`).get(...params, MAX_COUNTED_ROWS + 1) as { n: number }).n);
    const { pageWhere, pageParams } = withBefore(w, params, q.beforeId);
    const rows = (this.db.prepare(`SELECT id, at, actor, tool, kind, tool_group, args_digest, outcome, code, ms, detail FROM audit ${pageWhere} ORDER BY id DESC LIMIT ?`)
      .all(...pageParams, q.limit + 1) as Array<Record<string, unknown>>).map(toAuditRow);
    const hasMore = rows.length > q.limit;
    return { rows: rows.slice(0, q.limit), total: Math.min(counted, MAX_COUNTED_ROWS), totalIsLowerBound: counted > MAX_COUNTED_ROWS, hasMore };
  }
}

function auditWhere(q: AuditQuery): { w: string; params: Array<string | number> } {
  const where: string[] = [];
  const params: Array<string | number> = [];
  if (q.actor) { where.push('actor = ?'); params.push(q.actor); }
  if (q.actorSub) { where.push('actor_sub = ?'); params.push(q.actorSub); }
  if (q.tool) { where.push('tool = ?'); params.push(q.tool); }
  if (q.group) { where.push('tool_group = ?'); params.push(q.group); }
  if (q.outcome) { where.push('outcome = ?'); params.push(q.outcome); }
  if (q.since) { where.push('at >= ?'); params.push(q.since); }
  if (q.until) { where.push('at < ?'); params.push(q.until); }
  return { w: where.length ? `WHERE ${where.join(' AND ')}` : '', params };
}

function toAuditRow(r: Record<string, unknown>): AuditRow {
  return {
    id: Number(r.id), at: String(r.at), actor: String(r.actor), tool: String(r.tool), kind: String(r.kind), tool_group: String(r.tool_group),
    args_digest: String(r.args_digest), outcome: r.outcome as AuditOutcome, code: (r.code as string | null) ?? null,
    ms: Number(r.ms), detail: r.detail ? parse(String(r.detail)) : null,
  };
}

function parse(s: string): Record<string, unknown> | null {
  try { return JSON.parse(s) as Record<string, unknown>; } catch { return null; }
}
