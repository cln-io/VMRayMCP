/**
 * Observation of every VMRay call for the diagnostics view: one event per logical call (a read retried once is one
 * event with attempts 2), carrying the endpoint TEMPLATE (never a concrete path or query), method, HTTP status,
 * duration, body bytes and the outcome (`ok` or the VmrayError kind). Never a URL, query, header or body text.
 *
 * Hooked into src/vmray/client.ts: bind() wraps each call in observeUpstream(); send() reports each attempt and
 * the body size of a 2xx (noteAttempt / noteBody).
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { currentRequest } from './context.js';

export interface UpstreamEvent {
  method: string;
  endpoint: string;
  status: number | null;
  ms: number;
  bytes: number | null;
  /** `ok` or a VmrayError kind (network, timeout, not_envelope, auth, quota, ...). */
  outcome: string;
  attempts: number;
  request_id: string | null;
}

type Observer = (e: UpstreamEvent) => void;
const observers = new Set<Observer>();

export function onUpstream(fn: Observer): () => void {
  observers.add(fn);
  return () => { observers.delete(fn); };
}

interface Scope { status: number | null; bytes: number | null; attempts: number }
const scope = new AsyncLocalStorage<Scope>();

const SAFE_SEGMENT = /^(?:\{[a-z_]+\}|[a-z][a-z0-9_]{0,40}|[a-z_]+=?[a-z_]*)$/;

/** The endpoint label reduced to safe segments: anything that is not a template word becomes {value}. */
export function safeEndpoint(label: string): string {
  const [method, ...rest] = label.split(' ');
  const path = rest.join(' ');
  const [p, q] = path.split('?');
  const segs = p.split('/').map(s => (SAFE_SEGMENT.test(s) ? s : '{value}'));
  return `${/^[A-Z]{3,7}$/.test(method) ? method : '?'} ${segs.join('/').slice(0, 120)}${q !== undefined ? `?${/^[a-z_]+$/.test(q) ? q : '{query}'}` : ''}`;
}

/** Called by the client's send(): one more attempt of the current call. */
export function noteAttempt(): void {
  const s = scope.getStore();
  if (s) s.attempts++;
}

/** Called by the client's send() for a 2xx: status and body size. */
export function noteBody(status: number, bytes: number): void {
  const s = scope.getStore();
  if (s) { s.status = status; s.bytes = bytes; }
}

export async function observeUpstream<T>(method: string, endpoint: string, fn: () => Promise<T>): Promise<T> {
  const ctx = currentRequest();
  if (ctx) { ctx.upstream++; ctx.upstreamSinceTool++; }
  const rec: Scope = { status: null, bytes: null, attempts: 0 };
  const t0 = performance.now();
  const emit = (outcome: string, endpointLabel: string, status: number | null): void => {
    if (!observers.size) return;
    const e: UpstreamEvent = {
      method, endpoint: safeEndpoint(endpointLabel), status, ms: Math.round(performance.now() - t0), bytes: rec.bytes,
      outcome, attempts: rec.attempts, request_id: ctx?.requestId ?? null,
    };
    for (const o of observers) { try { o(e); } catch { /* never break a VMRay call */ } }
  };
  try {
    const r = await scope.run(rec, fn);
    emit('ok', endpoint, rec.status ?? 200);
    return r;
  } catch (e) {
    const err = e as { kind?: unknown; status?: unknown; endpoint?: unknown; name?: unknown };
    const kind = err?.name === 'VmrayError' && typeof err.kind === 'string' ? err.kind : 'unexpected';
    emit(kind, typeof err?.endpoint === 'string' ? err.endpoint : endpoint, typeof err?.status === 'number' ? err.status : null);
    throw e;
  }
}
