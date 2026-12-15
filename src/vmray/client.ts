/**
 * The VMRay REST client: the ONLY code that talks to VMRay.
 *
 * Every call:
 *  - sends `Authorization: api_key <key>` (the server's own key; a caller's OAuth token never goes upstream);
 *  - builds the URL from VMRAY_BASE_URL + a `/rest/...` path whose dynamic segments went through `seg()`
 *    (encoded: a caller value can never add `../`, `?` or `#` to a request that carries the API key);
 *  - runs under ONE abort signal = the caller's signal (tool timeout) + its own budget (VMRAY_TIMEOUT_MS or the
 *    call's `timeoutMs`), kept armed until the body is fully read (fetch resolves on headers);
 *  - reads the body with a byte cap (JSON: VMRAY_MAX_RESPONSE_BYTES; errors: 16 KiB; binaries: the call's cap),
 *    aborting mid-stream when exceeded, and always consumes or cancels the body on early exits;
 *  - checks the envelope: a 2xx is a VMRay answer only when it is a JSON object with `result: "ok"` and `data` of
 *    the expected shape (object / array); anything else is `not_envelope` (something in front of VMRay answered);
 *  - classifies failures into VmrayError kinds (errors.ts), with 429 / quota recognition (classify.ts).
 *
 * Retries: READS (GET) are retried ONCE after a short pause on `network` errors and HTTP 502/503/504, if the
 * caller's signal is still live. A POST or DELETE (submit, manage) is never retried: a lost reply may still have spent quota or deleted.
 */
import { readFileSync } from 'node:fs';
import tls from 'node:tls';
import { EnvHttpProxyAgent, fetch as undiciFetch, FormData, type Dispatcher } from 'undici';
import type { VmrayConfig } from '../config.js';
import { log } from '../log.js';
import { parseRetryAfter, quotaPhrase } from './classify.js';
import { VmrayError } from './errors.js';
import { noteAttempt, noteBody, observeUpstream } from '../diagnose/upstream-tap.js';

export type DataShape = 'object' | 'array' | 'object_or_array';

type ShapeOf<S extends DataShape> = S extends 'object' ? Record<string, unknown>
  : S extends 'array' ? unknown[]
    : Record<string, unknown> | unknown[];

declare const verifiedBrand: unique symbol;

/**
 * A reply that passed the envelope check. Only the client creates these, and the cache stores nothing else: a
 * reply that failed the check can never be cached.
 */
export interface VmrayReply<T> {
  readonly data: T;
  /** ISO time the reply was received. */
  readonly fetchedAt: string;
  /**
   * VMRay's top-level `continuation_id` of a list reply (more items: GET /rest/continuation/{id}), else null.
   * List tools MUST follow it only within their own item/request ceiling (src/vmray/api/paging.ts).
   */
  readonly continuationId: string | null;
  readonly [verifiedBrand]: true;
}

declare const validatedFileBrand: unique symbol;

/**
 * A raw (non-envelope) VMRay file, e.g. an analysis-archive JSON, that passed ITS OWN shape check. The envelope check
 * cannot apply to such files, so this is the second (and only other) thing the cache accepts: created only by
 * validatedFile(), which throws `not_envelope` when the check fails, so an HTML page or a proxy's JSON never gets one.
 */
export interface ValidatedFile<T> {
  readonly doc: T;
  readonly bytes: number;
  /** ISO time VMRay answered. */
  readonly fetchedAt: string;
  readonly [validatedFileBrand]: true;
}

/** Brands `doc` after `check` accepts it; otherwise `not_envelope` (= upstream_unavailable, never "empty"). */
export function validatedFile<T>(doc: unknown, check: (d: unknown) => d is T, file: { bytes: number; fetchedAt: string; endpoint: string; what: string }): ValidatedFile<T> {
  if (!check(doc)) throw new VmrayError('not_envelope', `reply is not ${file.what}`, { endpoint: file.endpoint });
  return { doc, bytes: file.bytes, fetchedAt: file.fetchedAt } as ValidatedFile<T>;
}

export interface BinaryReply {
  readonly bytes: Buffer;
  readonly contentType: string;
  readonly fetchedAt: string;
}

export interface CallOptions {
  /** Query parameters (values are encoded by URLSearchParams). */
  query?: Record<string, string | number | boolean | undefined>;
  /** Budget of this call (default VMRAY_TIMEOUT_MS). */
  timeoutMs?: number;
  /** Byte cap of this call (default VMRAY_MAX_RESPONSE_BYTES for JSON). */
  maxBytes?: number;
  /** Values this request sent (URL, file name, comment, tags): stripped from error text before quota matching. */
  echoes?: readonly string[];
  /** Endpoint label for logs and errors, a template like "GET sample/{id}" (default: derived from the path). */
  endpoint?: string;
}

export interface BinaryOptions extends CallOptions {
  accept: string;
  maxBytes: number;
}

/** What tools receive as `ctx.vmray`: the client with the tool call's abort signal bound in. */
export interface Vmray {
  getJson<S extends DataShape>(path: string, shape: S, opts?: CallOptions): Promise<VmrayReply<ShapeOf<S>>>;
  postForm(path: string, form: FormData, opts?: CallOptions): Promise<VmrayReply<Record<string, unknown>>>;
  getBinary(path: string, opts: BinaryOptions): Promise<BinaryReply>;
  /**
   * A POST without a form or a DELETE (manage endpoints: tags, delete). NEVER retried. A 2xx counts only with
   * `{ result: 'ok' }`; `data` may be absent (VMRay's tag endpoints answer `{ result: 'ok' }` alone) and is then null.
   */
  mutate(method: 'POST' | 'DELETE', path: string, opts?: CallOptions): Promise<VmrayReply<unknown>>;
  /** Base URL of the VMRay web UI (for webif links built locally). */
  readonly baseUrl: string;
  /** The default per-request budget (VMRAY_TIMEOUT_MS); slow endpoints pass a multiple of it. */
  readonly timeoutMs: number;
}

/** Encode one dynamic path segment. */
export function seg(value: string | number): string {
  return encodeURIComponent(String(value));
}

export const ERROR_BODY_CAP = 16 * 1024;
const RETRY_PAUSE_MS = 300;
const RETRY_STATUSES = new Set([502, 503, 504]);

export { FormData };

export interface ClientOptions {
  dispatcher?: Dispatcher;
  /** Pause before the single read retry (tests set 0). */
  retryPauseMs?: number;
}

function endpointLabel(method: string, path: string): string {
  const p = path.replace(/^\/rest\//, '').split('/').map(s => (/^\d+$/.test(s) ? '{id}' : /^[0-9a-f]{32,64}$/i.test(s) ? '{hash}' : s)).join('/');
  return `${method} ${p}`;
}

function buildDispatcher(cfg: VmrayConfig): Dispatcher {
  const ca = cfg.caFile ? [...tls.rootCertificates, readFileSync(cfg.caFile, 'utf8')] : undefined;
  const connect = { rejectUnauthorized: !cfg.tlsInsecure, ...(ca ? { ca } : {}) };
  return new EnvHttpProxyAgent({ connect, ...(ca ? { proxyTls: { ca } } : {}) });
}

/** Reads a body up to `max` bytes; throws too_large (and cancels the stream) beyond. */
async function readCapped(body: ReadableStream<Uint8Array> | null, max: number, endpoint: string): Promise<Buffer> {
  if (!body) return Buffer.alloc(0);
  const reader = body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => undefined);
      throw new VmrayError('too_large', `reply larger than ${max} bytes`, { endpoint });
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, total);
}

function continuationOf(body: unknown): string | null {
  const c = (body as { continuation_id?: unknown }).continuation_id;
  return typeof c === 'number' || (typeof c === 'string' && /^[A-Za-z0-9_-]{1,200}$/.test(c)) ? String(c) : null;
}

function parseJson(buf: Buffer): unknown {
  try { return JSON.parse(buf.toString('utf8')); } catch { return undefined; }
}

function vmrayErrorMsg(body: unknown): string | undefined {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return undefined;
  const b = body as Record<string, unknown>;
  if (b.result !== 'error') return undefined;
  const m = typeof b.error_msg === 'string' ? b.error_msg.trim() : '';
  // FULL text (bounded by the error-body byte cap): quota classification must see every echo whole.
  // Only the copy kept for display (vmrayMessage) is truncated, AFTER classifying.
  return m || undefined;
}

/**
 * The reply-origin rule: `data` of the expected shape inside `{ result: "ok", data }`, else not_envelope.
 * Exported for tests and for any code path that receives a VMRay body by other means.
 */
export function requireVmrayData<S extends DataShape>(body: unknown, shape: S, endpoint: string): ShapeOf<S> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new VmrayError('not_envelope', 'reply is not a VMRay JSON envelope (something in front of VMRay answered)', { endpoint });
  }
  const b = body as Record<string, unknown>;
  if (b.result !== 'ok' || !('data' in b)) {
    throw new VmrayError('not_envelope', 'reply has no VMRay `result: ok` + `data` envelope', { endpoint });
  }
  const data = b.data;
  const isArr = Array.isArray(data);
  const isObj = !!data && typeof data === 'object' && !isArr;
  const ok = shape === 'object' ? isObj : shape === 'array' ? isArr : isObj || isArr;
  if (!ok) throw new VmrayError('not_envelope', `VMRay envelope carries data of the wrong shape (expected ${shape})`, { endpoint });
  return data as ShapeOf<S>;
}

/** The envelope rule of manage replies: `{ result: 'ok' }` (data optional → null), else not_envelope. */
export function requireVmrayOk(body: unknown, endpoint: string): unknown {
  if (!body || typeof body !== 'object' || Array.isArray(body) || (body as Record<string, unknown>).result !== 'ok') {
    throw new VmrayError('not_envelope', 'reply is not a VMRay `result: ok` envelope (something in front of VMRay answered)', { endpoint });
  }
  return (body as Record<string, unknown>).data ?? null;
}

export class VmrayClient {
  private readonly dispatcher: Dispatcher;
  private readonly retryPauseMs: number;

  constructor(private readonly cfg: VmrayConfig, opts: ClientOptions = {}) {
    this.dispatcher = opts.dispatcher ?? buildDispatcher(cfg);
    this.retryPauseMs = opts.retryPauseMs ?? RETRY_PAUSE_MS;
  }

  get baseUrl(): string {
    return this.cfg.baseUrl;
  }

  /** The client with `signal` bound in (what a tool gets as ctx.vmray). */
  bind(signal: AbortSignal): Vmray {
    return {
      baseUrl: this.cfg.baseUrl,
      timeoutMs: this.cfg.timeoutMs,
      // observeUpstream: one diagnostics event per call (endpoint template, status, ms, bytes, outcome kind)
      getJson: (path, shape, opts) => observeUpstream('GET', opts?.endpoint ?? endpointLabel('GET', path), () => this.getJson(path, shape, signal, opts)),
      postForm: (path, form, opts) => observeUpstream('POST', opts?.endpoint ?? endpointLabel('POST', path), () => this.postForm(path, form, signal, opts)),
      getBinary: (path, opts) => observeUpstream('GET', opts.endpoint ?? endpointLabel('GET', path), () => this.getBinary(path, signal, opts)),
      mutate: (method, path, opts) => observeUpstream(method, opts?.endpoint ?? endpointLabel(method, path), () => this.mutate(method, path, signal, opts)),
    };
  }

  async close(): Promise<void> {
    await this.dispatcher.close();
  }

  private url(path: string, query?: CallOptions['query']): string {
    if (!path.startsWith('/rest/') || path.includes('..') || /[?#\s]/.test(path)) {
      throw new VmrayError('rejected', 'internal: invalid VMRay path (dynamic segments must go through seg())', { endpoint: 'invalid path', transient: false });
    }
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(query ?? {})) if (v !== undefined) qs.set(k, String(v));
    const q = qs.toString();
    return `${this.cfg.baseUrl}${path}${q ? `?${q}` : ''}`;
  }

  async getJson<S extends DataShape>(path: string, shape: S, signal: AbortSignal, opts: CallOptions = {}): Promise<VmrayReply<ShapeOf<S>>> {
    const endpoint = opts.endpoint ?? endpointLabel('GET', path);
    return this.withReadRetry(endpoint, signal, async () => {
      const buf = await this.send('GET', path, signal, { ...opts, endpoint }, 'application/json', undefined, opts.maxBytes ?? this.cfg.maxResponseBytes);
      const body = parseJson(buf.bytes);
      const data = requireVmrayData(body, shape, endpoint);
      return { data, fetchedAt: buf.fetchedAt, continuationId: continuationOf(body) } as VmrayReply<ShapeOf<S>>;
    });
  }

  async postForm(path: string, form: FormData, signal: AbortSignal, opts: CallOptions = {}): Promise<VmrayReply<Record<string, unknown>>> {
    const endpoint = opts.endpoint ?? endpointLabel('POST', path);
    // Never retried: the request may have reached VMRay and spent quota even when the reply was lost
    const buf = await this.send('POST', path, signal, { ...opts, endpoint }, 'application/json', form, opts.maxBytes ?? this.cfg.maxResponseBytes);
    const body = parseJson(buf.bytes);
    const data = requireVmrayData(body, 'object', endpoint);
    return { data, fetchedAt: buf.fetchedAt, continuationId: continuationOf(body) } as VmrayReply<Record<string, unknown>>;
  }

  async mutate(method: 'POST' | 'DELETE', path: string, signal: AbortSignal, opts: CallOptions = {}): Promise<VmrayReply<unknown>> {
    const endpoint = opts.endpoint ?? endpointLabel(method, path);
    // Never retried: a lost reply may already have changed or deleted something
    const buf = await this.send(method, path, signal, { ...opts, endpoint }, 'application/json', undefined, opts.maxBytes ?? this.cfg.maxResponseBytes);
    const body = parseJson(buf.bytes);
    const data = requireVmrayOk(body, endpoint);
    return { data, fetchedAt: buf.fetchedAt, continuationId: null } as VmrayReply<unknown>;
  }

  async getBinary(path: string, signal: AbortSignal, opts: BinaryOptions): Promise<BinaryReply> {
    const endpoint = opts.endpoint ?? endpointLabel('GET', path);
    return this.withReadRetry(endpoint, signal, async () => {
      const r = await this.send('GET', path, signal, { ...opts, endpoint }, opts.accept, undefined, opts.maxBytes);
      // A JSON envelope on a binary endpoint is VMRay saying no (or a proxy saying something): never "the file"
      if (r.contentType.includes('json') && !opts.accept.includes('json')) {
        const msg = vmrayErrorMsg(parseJson(r.bytes));
        throw new VmrayError(msg ? 'rejected' : 'not_envelope', msg ? 'VMRay answered an error instead of the file' : 'reply is JSON, not the requested file', { endpoint, ...(msg ? { vmrayMessage: msg.slice(0, 1000) } : {}) });
      }
      if (r.contentType.includes('text/html')) {
        throw new VmrayError('not_envelope', 'reply is an HTML page, not the requested file (something in front of VMRay answered)', { endpoint });
      }
      return r;
    });
  }

  private async withReadRetry<T>(endpoint: string, signal: AbortSignal, fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      const retry = e instanceof VmrayError && !signal.aborted
        && (e.kind === 'network' || (e.kind === 'http' && e.status !== undefined && RETRY_STATUSES.has(e.status)));
      if (!retry) throw e;
      log.vmray.info('read failed, retrying once', { endpoint, kind: e.kind, status: e.status ?? null });
      if (this.retryPauseMs > 0) {
        await new Promise<void>(resolve => {
          const t = setTimeout(resolve, this.retryPauseMs);
          signal.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
        });
      }
      if (signal.aborted) throw e;
      return fn();
    }
  }

  private async send(method: 'GET' | 'POST' | 'DELETE', path: string, outer: AbortSignal, opts: CallOptions & { endpoint: string }, accept: string, form: FormData | undefined, maxBytes: number): Promise<BinaryReply> {
    const endpoint = opts.endpoint;
    const url = this.url(path, opts.query);
    if (outer.aborted) throw new VmrayError('aborted', 'the tool call was cancelled before the request was sent', { endpoint });
    const budget = AbortSignal.timeout(opts.timeoutMs ?? this.cfg.timeoutMs);
    const signal = AbortSignal.any([outer, budget]);
    noteAttempt();
    const headers: Record<string, string> = { Authorization: `api_key ${this.cfg.apiKey}`, Accept: accept };
    if (this.cfg.userAgent) headers['User-Agent'] = this.cfg.userAgent;
    const aborted = (cause: unknown): VmrayError => (outer.aborted
      ? new VmrayError('aborted', 'the tool call was cancelled', { endpoint, cause })
      : new VmrayError('timeout', `no complete reply within ${opts.timeoutMs ?? this.cfg.timeoutMs} ms`, { endpoint, cause }));

    let res: Awaited<ReturnType<typeof undiciFetch>>;
    try {
      res = await undiciFetch(url, { method, headers, body: form, signal, dispatcher: this.dispatcher, redirect: 'manual' });
    } catch (e) {
      if (signal.aborted) throw aborted(e);
      // The cause can carry the URL: only its code goes to the log
      const code = (e as { cause?: { code?: string } }).cause?.code ?? 'fetch failed';
      log.vmray.warn('VMRay unreachable', { endpoint, code });
      throw new VmrayError('network', `VMRay unreachable (${code})`, { endpoint, cause: e });
    }

    const fetchedAt = new Date().toISOString();
    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    try {
      if (res.status >= 200 && res.status < 300) {
        const declared = Number(res.headers.get('content-length') ?? '');
        if (Number.isFinite(declared) && declared > maxBytes) {
          await res.body?.cancel().catch(() => undefined);
          throw new VmrayError('too_large', `reply declares ${declared} bytes, over the ${maxBytes} byte cap`, { endpoint });
        }
        const bytes = await readCapped(res.body as ReadableStream<Uint8Array> | null, maxBytes, endpoint);
        noteBody(res.status, bytes.length);
        return { bytes, contentType, fetchedAt };
      }
      // Non-2xx: read a small part for classification, never the whole thing
      let text: Buffer;
      try {
        text = await readCapped(res.body as ReadableStream<Uint8Array> | null, ERROR_BODY_CAP, endpoint);
      } catch (e) {
        if (e instanceof VmrayError && e.kind === 'too_large') text = Buffer.alloc(0); else throw e;
      }
      throw this.classify(res.status, parseJson(text), res.headers.get('retry-after'), opts.echoes ?? [], endpoint);
    } catch (e) {
      if (e instanceof VmrayError) throw e;
      if (signal.aborted) throw aborted(e);
      throw new VmrayError('network', 'VMRay reply could not be read', { endpoint, cause: e });
    }
  }

  private classify(status: number, body: unknown, retryAfter: string | null, echoes: readonly string[], endpoint: string): VmrayError {
    const msg = vmrayErrorMsg(body);
    const q = quotaPhrase(msg, echoes);
    const retryAfterSec = parseRetryAfter(retryAfter);
    const common = { status, endpoint, ...(msg ? { vmrayMessage: msg.slice(0, 1000) } : {}), ...(retryAfterSec !== undefined ? { retryAfterSec } : {}) };
    if (status === 401) return new VmrayError('auth', 'VMRay refused the API key (401): the operator must check VMRAY_API_KEY', common);
    if (status === 402 || q.quota) return new VmrayError('quota', `VMRay quota refusal (HTTP ${status})`, { ...common, pool: q.quota ? q.pool : 'unknown' });
    if (status === 429) return new VmrayError('rate_limited', 'VMRay rate limit (429)', common);
    if (status === 403) return new VmrayError('forbidden', 'VMRay refused the request (403)', common);
    if (status === 404) {
      return msg
        ? new VmrayError('not_found', 'VMRay says the object does not exist (404)', common)
        : new VmrayError('http', 'HTTP 404 without a VMRay error envelope (wrong VMRAY_BASE_URL or a proxy answered)', { ...common, transient: true });
    }
    if (status === 408 || status === 425 || status >= 500) return new VmrayError('http', `VMRay answered HTTP ${status}`, { ...common, transient: true });
    if (status >= 300 && status < 400) return new VmrayError('http', `VMRay answered a redirect (HTTP ${status}): wrong VMRAY_BASE_URL or an SSO in front`, { ...common, transient: true });
    if (msg) return new VmrayError('rejected', `VMRay rejected the request (HTTP ${status})`, common);
    return new VmrayError('http', `HTTP ${status} without a VMRay error envelope`, { ...common, transient: false });
  }
}
