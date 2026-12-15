/**
 * Diagnosis area `activity`: what the server did recently, from the diagnostics events and the audit table:
 * per-tool calls / errors / refusals / latency / cache share, per-endpoint VMRay calls / failures by kind / latency,
 * the slowest calls, and findings for what stands out (a failing tool, answers that were not VMRay's, a refused key,
 * timeouts). No arguments anywhere: tools by name, VMRay by endpoint template.
 */
import type { Db } from '../cache/db.js';
import { AuditTable, type AuditRow } from '../cache/audit.js';
import type { Config } from '../config.js';
import type { DiagEvent, EventStore } from './events.js';
import { finding, type Finding } from './types.js';

export const ACTIVITY_WINDOW_HOURS = 24;

export interface ToolStat { tool: string; calls: number; ok: number; errors: number; refused: number; error_rate: number; p50_ms: number | null; p95_ms: number | null; max_ms: number | null; cache: number; live: number; codes: Record<string, number> }
export interface EndpointStat { endpoint: string; calls: number; failures: number; outcomes: Record<string, number>; p95_ms: number | null; max_ms: number | null; bytes: number }

function pct(sorted: number[], p: number): number | null {
  if (!sorted.length) return null;
  return sorted[Math.min(sorted.length - 1, Math.ceil(p * sorted.length) - 1)];
}

export function toolStats(rows: DiagEvent[]): ToolStat[] {
  const by = new Map<string, DiagEvent[]>();
  for (const r of rows) if (r.tool) by.set(r.tool, [...(by.get(r.tool) ?? []), r]);
  return [...by.entries()].map(([tool, rs]) => {
    const ms = rs.map(r => r.ms ?? 0).sort((a, b) => a - b);
    const codes: Record<string, number> = {};
    for (const r of rs) if (r.code) codes[r.code] = (codes[r.code] ?? 0) + 1;
    const errors = rs.filter(r => r.outcome === 'error').length;
    return {
      tool, calls: rs.length, ok: rs.filter(r => r.outcome === 'ok').length, errors, refused: rs.filter(r => r.outcome === 'refused').length,
      error_rate: Math.round((errors / rs.length) * 1000) / 1000, p50_ms: pct(ms, 0.5), p95_ms: pct(ms, 0.95), max_ms: ms.at(-1) ?? null,
      cache: rs.filter(r => r.source === 'cache').length, live: rs.filter(r => r.source === 'live').length, codes,
    };
  }).sort((a, b) => b.calls - a.calls);
}

export function endpointStats(rows: DiagEvent[]): EndpointStat[] {
  const by = new Map<string, DiagEvent[]>();
  for (const r of rows) if (r.endpoint) by.set(r.endpoint, [...(by.get(r.endpoint) ?? []), r]);
  return [...by.entries()].map(([endpoint, rs]) => {
    const ms = rs.map(r => r.ms ?? 0).sort((a, b) => a - b);
    const outcomes: Record<string, number> = {};
    for (const r of rs) outcomes[r.outcome ?? '?'] = (outcomes[r.outcome ?? '?'] ?? 0) + 1;
    return { endpoint, calls: rs.length, failures: rs.filter(r => r.outcome !== 'ok').length, outcomes, p95_ms: pct(ms, 0.95), max_ms: ms.at(-1) ?? null, bytes: rs.reduce((n, r) => n + (r.bytes ?? 0), 0) };
  }).sort((a, b) => b.calls - a.calls);
}

export interface ActivityData {
  window_hours: number;
  tools: ToolStat[];
  endpoints: EndpointStat[];
  slowest: DiagEvent[];
  recent_errors: DiagEvent[];
}

export function activityData(events: EventStore, now: number): ActivityData {
  const since = new Date(now - ACTIVITY_WINDOW_HOURS * 3_600_000).toISOString();
  const calls = events.query({ type: 'tool_call', since, limit: 5_000 });
  const ups = events.query({ type: 'upstream', since, limit: 5_000 });
  return {
    window_hours: ACTIVITY_WINDOW_HOURS,
    tools: toolStats(calls),
    endpoints: endpointStats(ups),
    slowest: [...calls].sort((a, b) => (b.ms ?? 0) - (a.ms ?? 0)).slice(0, 10),
    recent_errors: calls.filter(c => c.outcome !== 'ok').slice(0, 20),
  };
}

export function recentAudit(db: Db | null, limit = 50): AuditRow[] {
  if (!db) return [];
  try { return new AuditTable(db).list({ limit }).rows; } catch { return []; }
}

export function checkActivity(config: Config, events: EventStore, now: number): Finding[] {
  const a = activityData(events, now);
  const out: Finding[] = [];
  const total = a.tools.reduce((n, t) => n + t.calls, 0);
  out.push(finding('activity.summary', 'info', total ? `${total} tool call(s) in the last ${a.window_hours} h` : `No tool calls in the last ${a.window_hours} h`,
    total ? a.tools.slice(0, 6).map(t => `${t.tool} ${t.calls}${t.errors ? ` (${t.errors} err)` : ''}`).join(' · ') : 'Nothing reached a tool: check the OAuth card for refusals, or the client never connected.', '', { tools: a.tools.length, endpoints: a.endpoints.length }));
  for (const t of a.tools) {
    if (t.calls >= 5 && t.error_rate >= 0.2) {
      const top = Object.entries(t.codes).sort((x, y) => y[1] - x[1])[0];
      out.push(finding(`activity.tool_errors.${t.tool}`, 'warn', `${t.tool} fails often (${Math.round(t.error_rate * 100)} %)`, `${t.errors} of ${t.calls} calls; most frequent code ${top ? `${top[0]} (${top[1]})` : '?'}.`, 'Open the failing calls in the tool-calls table and follow their request id in the log.', { ...t }));
    }
    if (t.max_ms !== null && t.max_ms >= config.mcp.toolTimeoutMs * 0.8) {
      out.push(finding(`activity.tool_slow.${t.tool}`, 'warn', `${t.tool} comes close to the tool time limit`, `Slowest ${t.max_ms} ms; MCP_TOOL_TIMEOUT_MS = ${config.mcp.toolTimeoutMs}.`, 'VMRay is slow for this call; ask for less (smaller limits) or raise MCP_TOOL_TIMEOUT_MS.'));
    }
  }
  const up = a.endpoints.reduce((acc, e) => { for (const [k, v] of Object.entries(e.outcomes)) acc[k] = (acc[k] ?? 0) + v; return acc; }, {} as Record<string, number>);
  if (up.not_envelope) out.push(finding('activity.not_envelope', 'error', `${up.not_envelope} VMRay call(s) were answered by something else`, 'A 2xx without VMRay\'s envelope (SSO page, proxy, maintenance page).', 'See the VMRay card; exempt this server from the SSO / proxy in front of VMRay.'));
  if (up.auth) out.push(finding('activity.upstream_auth', 'error', `${up.auth} VMRay call(s) refused the API key (401)`, '', 'Fix VMRAY_API_KEY.'));
  if (up.timeout || up.network) out.push(finding('activity.upstream_unreachable', 'warn', `${(up.timeout ?? 0) + (up.network ?? 0)} VMRay call(s) timed out or could not connect`, `timeout ${up.timeout ?? 0}, network ${up.network ?? 0}.`, 'See the VMRay card (DNS / TLS / reach).'));
  if (up.quota) out.push(finding('activity.upstream_quota', 'warn', `${up.quota} quota refusal(s) from VMRay`, '', 'See the quota findings of the VMRay card; the local submission hold explains later refusals.'));
  return out;
}
