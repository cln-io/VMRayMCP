/**
 * Log capture for the diagnostics surface: one Diagnostics instance per app (createApp → registerDiagnose).
 *
 * It taps every log line (src/log.ts addLogTap) into the ring buffer and turns the lines the server already writes
 * into structured events (events.ts): the registry's `audit / tool call` line → tool_call (+ the caller's token
 * `sub` and cache/live from the request context), the endpoint's `mcp / request refused` line → auth_refusal (with
 * its reason code), `mcp / request` → request, any other warn/error line → log. VMRay calls come from the client hook
 * (upstream-tap.ts). JWKS fetches are seen on undici's diagnostics channel (no change to the token check).
 */
import dc from 'node:diagnostics_channel';
import { addLogTap, safe, type LogRecord } from '../log.js';
import type { Config } from '../config.js';
import type { Store } from '../cache/index.js';
import { currentRequest } from './context.js';
import { EventStore, type DiagEventInput } from './events.js';
import { classifyRefusal } from './refusal-codes.js';
import { LogRing } from './ring.js';
import { onUpstream } from './upstream-tap.js';

const PRUNE_INTERVAL_MS = 10 * 60_000;
const LOCAL_GROUPS = new Set(['local', 'briefing']);
const SKIP_FIELDS = new Set(['t', 'level', 'ch', 'msg', 'request_id', 'stack']);

export interface JwksObservation {
  fetches: number;
  last_at: string | null;
  last_status: number | null;
  /** When the keys were last fetched with a 200 (jose caches them up to 10 min, re-reads on an unknown kid). */
  last_ok_at: string | null;
}

export interface WriteError { at: string; ch: string; msg: string; error: string | null }

/** Scalar fields of a line, cleaned (strings cut and control characters removed). */
export function scalarFields(rec: LogRecord, max = 12): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (SKIP_FIELDS.has(k) || Object.keys(out).length >= max) continue;
    if (typeof v === 'number' || typeof v === 'boolean' || v === null) out[k] = v;
    else if (typeof v === 'string') out[k] = safe(v, 200);
    else if (Array.isArray(v) && v.every(x => typeof x === 'string')) out[k] = v.slice(0, 10).map(x => safe(x, 200));
  }
  return out;
}

export class Diagnostics {
  readonly ring = new LogRing();
  readonly events: EventStore;
  readonly startedAt = Date.now();
  readonly jwks: JwksObservation = { fetches: 0, last_at: null, last_status: null, last_ok_at: null };
  lastWriteError: WriteError | null = null;
  private readonly disposers: Array<() => void> = [];
  private inTap = false;
  private readonly jwksTarget: string | null;

  constructor(config: Config, store: Store | null, opts: { now?: () => number } = {}) {
    this.events = new EventStore(store?.db ?? null, { maxRows: config.diagnose.eventsMaxRows, retentionDays: config.diagnose.eventsRetentionDays, ...(opts.now ? { now: opts.now } : {}) });
    let target: string | null = null;
    try { if (config.mcp.jwksUrl) { const u = new URL(config.mcp.jwksUrl); target = `${u.origin}${u.pathname}`; } } catch { target = null; }
    this.jwksTarget = target;
  }

  start(): this {
    this.events.prune();
    this.disposers.push(addLogTap(rec => this.onLog(rec)));
    this.disposers.push(onUpstream(e => this.add({
      type: 'upstream', level: e.outcome === 'ok' ? 'info' : 'warn', request_id: e.request_id, endpoint: e.endpoint, status: e.status,
      ms: e.ms, bytes: e.bytes, outcome: e.outcome, ...(e.attempts > 1 ? { detail: { attempts: e.attempts } } : {}),
    })));
    if (this.jwksTarget) {
      const create = (m: unknown): void => {
        const r = (m as { request?: { origin?: string; path?: string } }).request;
        if (r && `${r.origin ?? ''}${(r.path ?? '').split('?')[0]}` === this.jwksTarget) { this.jwks.fetches++; this.jwks.last_at = new Date().toISOString(); this.jwks.last_status = null; }
      };
      const headers = (m: unknown): void => {
        const { request: r, response } = m as { request?: { origin?: string; path?: string }; response?: { statusCode?: number } };
        if (r && `${r.origin ?? ''}${(r.path ?? '').split('?')[0]}` === this.jwksTarget) {
          this.jwks.last_status = response?.statusCode ?? null;
          if (response?.statusCode === 200) this.jwks.last_ok_at = new Date().toISOString();
        }
      };
      dc.subscribe('undici:request:create', create);
      dc.subscribe('undici:request:headers', headers);
      this.disposers.push(() => { dc.unsubscribe('undici:request:create', create); dc.unsubscribe('undici:request:headers', headers); });
    }
    const timer = setInterval(() => this.events.prune(), PRUNE_INTERVAL_MS);
    timer.unref();
    this.disposers.push(() => clearInterval(timer));
    return this;
  }

  dispose(): void {
    for (const d of this.disposers.splice(0)) d();
  }

  private add(e: DiagEventInput): void {
    if (this.inTap) return;
    this.inTap = true;
    try { this.events.add(e); } finally { this.inTap = false; }
  }

  private onLog(rec: LogRecord): void {
    if (this.inTap) return;
    this.ring.push(rec);
    const rid = typeof rec.request_id === 'string' ? rec.request_id : null;
    const str = (k: string): string | null => (typeof rec[k] === 'string' ? safe(rec[k], 120) : null);
    const num = (k: string): number | null => (typeof rec[k] === 'number' ? rec[k] : null);
    if (rec.level === 'error' && (rec.ch === 'cache' || rec.ch === 'audit')) {
      this.lastWriteError = { at: rec.t, ch: rec.ch, msg: safe(rec.msg, 200), error: str('error') };
    }
    if (rec.ch === 'audit' && rec.msg === 'tool call') {
      const ctx = currentRequest();
      const group = str('group');
      const outcome = str('outcome');
      const upstream = ctx?.upstreamSinceTool ?? 0;
      if (ctx) ctx.upstreamSinceTool = 0;
      const source = group && LOCAL_GROUPS.has(group) ? 'local' : upstream > 0 ? 'live' : outcome === 'ok' ? 'cache' : null;
      this.add({
        at: rec.t, type: 'tool_call', level: outcome === 'ok' ? 'info' : outcome === 'refused' ? 'warn' : 'warn', request_id: rid,
        tool: str('tool'), tool_group: group, actor: str('actor'), actor_sub: ctx?.caller()?.sub ? safe(ctx.caller()!.sub, 120) : null,
        outcome, code: str('code'), ms: num('ms'), source, detail: { kind: str('kind'), upstream_calls: upstream },
      });
      return;
    }
    if (rec.ch === 'mcp' && rec.msg === 'request refused') {
      const reason = typeof rec.reason === 'string' ? rec.reason : '';
      const c = classifyRefusal(reason);
      const verified = typeof rec.user === 'string';
      this.add({
        at: rec.t, type: 'auth_refusal', level: rec.level, request_id: rid, status: num('status'), code: c.code, outcome: 'refused',
        actor: verified ? str('user') : str('claimed_user_unverified'), msg: safe(reason, 300),
        detail: { user_verified: verified },
      });
      return;
    }
    if (rec.ch === 'mcp' && rec.msg === 'request') {
      this.add({
        at: rec.t, type: 'request', level: 'info', request_id: rid, tool: str('tool'), actor: str('user'), status: num('status'),
        outcome: str('outcome'), code: str('code'), ms: num('ms'), msg: str('rpc'),
      });
      return;
    }
    if (rec.level === 'warn' || rec.level === 'error') {
      this.add({ at: rec.t, type: 'log', level: rec.level, request_id: rid, tool: str('tool'), msg: safe(rec.msg, 300), detail: { ch: rec.ch, ...scalarFields(rec) } });
    }
  }
}
