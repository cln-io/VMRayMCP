/**
 * Typed failures of the VMRay client. Decisions are made from `kind` and `status`, never from message text
 * (the one deliberate exception is the quota-phrase match in classify.ts, applied after echo stripping).
 *
 * `vmrayMessage` is VMRay's own `error_msg` (capped). It can echo what the caller submitted, so it may be shown
 * to that caller in an error's `detail` but is NEVER logged.
 */

export type VmrayErrorKind =
  /** Connection refused / reset / DNS / TLS: no HTTP status. */
  | 'network'
  /** The per-request budget (VMRAY_TIMEOUT_MS or the call's own) ran out, headers or body. */
  | 'timeout'
  /** The caller's signal fired (tool timeout or client gone). */
  | 'aborted'
  /** A 2xx that is not VMRay's envelope (HTML page, SSO, proxy, wrong base path, wrong `data` shape). */
  | 'not_envelope'
  /** The reply was larger than the byte cap of the call. */
  | 'too_large'
  /** 401: the API key is wrong or revoked (an operator problem, not a per-item failure). */
  | 'auth'
  /** 403. */
  | 'forbidden'
  /** 404 WITH VMRay's error envelope: the object is gone / never existed. */
  | 'not_found'
  /** Quota refusal (402, quota wording on 4xx / 429 / in-body errors). */
  | 'quota'
  /** 429 without quota wording: per-minute burst limit. */
  | 'rate_limited'
  /** 4xx (other than the above) WITH VMRay's error envelope, or in-body submit errors: a permanent answer. */
  | 'rejected'
  /** 5xx, 408, 425, or a 4xx/404 WITHOUT VMRay's envelope (proxy, wrong base URL): outage-shaped. */
  | 'http';

export class VmrayError extends Error {
  readonly kind: VmrayErrorKind;
  readonly status?: number;
  /** Worth retrying later (the caller decides; the client itself retries reads once, see client.ts). */
  readonly transient: boolean;
  readonly retryAfterSec?: number;
  /** Quota pool named by the refusal, when the text says so. */
  readonly pool?: 'api_key' | 'license' | 'unknown';
  /** VMRay's error_msg (capped; may echo the caller's input: never log it). */
  readonly vmrayMessage?: string;
  /** Endpoint label for logs ("GET sample/{id}"): a template, never a concrete URL. */
  readonly endpoint: string;

  constructor(kind: VmrayErrorKind, message: string, opts: {
    status?: number; transient?: boolean; retryAfterSec?: number; pool?: 'api_key' | 'license' | 'unknown';
    vmrayMessage?: string; endpoint: string; cause?: unknown;
  }) {
    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = 'VmrayError';
    this.kind = kind;
    this.status = opts.status;
    this.transient = opts.transient ?? DEFAULT_TRANSIENT[kind];
    this.retryAfterSec = opts.retryAfterSec;
    this.pool = opts.pool;
    this.vmrayMessage = opts.vmrayMessage;
    this.endpoint = opts.endpoint;
  }
}

const DEFAULT_TRANSIENT: Record<VmrayErrorKind, boolean> = {
  network: true,
  timeout: true,
  aborted: false,
  not_envelope: true,
  too_large: false,
  auth: false,
  forbidden: false,
  not_found: false,
  quota: true,
  rate_limited: true,
  rejected: false,
  http: true,
};

export function isVmrayError(e: unknown): e is VmrayError {
  return e instanceof VmrayError;
}
