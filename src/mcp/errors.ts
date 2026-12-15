/**
 * Tool errors: the closed vocabulary (docs/CONTRACT.md §5.2) and the ONE mapping from client failures to it.
 *
 * A tool error is an `isError: true` result (HTTP 200) whose text is
 *   { error: <code>, message: <sentence naming the next step>, retryable: boolean, retry_after_sec?, detail? }
 * A tool throws `new ToolError(code, message, ...)`, or lets a VmrayError escape: the registry maps it here.
 * Adding a code = one entry in ERROR_CODES + a row in docs/CONTRACT.md §5.2 (tests hold the two equal).
 */
import { VmrayError } from '../vmray/errors.js';

export const ERROR_CODES = {
  invalid_argument: 'an argument is wrong or missing; the message says which (never retry unchanged)',
  not_found: 'the object does not exist in VMRay (unknown hash, purged sample, aged-out submission)',
  confirmation_required: 'a submit/manage tool was called without confirm: true; ask the user, then call again with confirm: true',
  forbidden: 'the caller lacks the scope or group this tool needs',
  unsupported: 'this VMRay deployment does not offer that function (e.g. URL lookup)',
  quota_exceeded: 'VMRay quota is used up (or a local quota hold is active); retry after retry_after_sec',
  rate_limited: 'VMRay asked to slow down (429) or a local rate hold is active; retry after retry_after_sec',
  upstream_unavailable: 'VMRay could not be reached or something in front of it answered (proxy, SSO, maintenance page, wrong base URL)',
  upstream_auth: 'VMRay refused the server\'s API key; an operator must fix the configuration',
  upstream_forbidden: 'VMRay refused this request for this API key (403)',
  upstream_rejected: 'VMRay rejected the request as invalid; do not resend it unchanged',
  upstream_too_large: 'the VMRay reply was larger than this server\'s byte cap; ask for less (a narrower filter or a smaller part)',
  timeout: 'no complete answer in time; retryable',
  audit_unavailable: 'the audit record could not be written, so this change was not attempted (VMRay was not contacted); retry shortly',
  internal_error: 'a bug in this server; not retryable',
} as const;

export type ErrorCode = keyof typeof ERROR_CODES;

/** Codes whose message can quote the caller's arguments or VMRay's echo of them: logged with a fixed text. */
export const ARGUMENT_CODES: ReadonlySet<ErrorCode> = new Set(['invalid_argument', 'not_found', 'upstream_rejected', 'unsupported']);

export class ToolError extends Error {
  constructor(
    readonly code: ErrorCode,
    message: string,
    readonly retryable = false,
    readonly detail?: Record<string, unknown>,
    readonly retryAfterSec?: number,
  ) {
    super(message);
    this.name = 'ToolError';
  }
}

export function isToolError(e: unknown): e is ToolError {
  return e instanceof ToolError;
}

/**
 * A VmrayError → ToolError. `what` names the object for messages ("sample 1101"). VMRay's own error text goes into
 * `detail.vmray_message` (the caller may see what VMRay said about their own input; it is never logged).
 */
/** `holdRetryAfterSec`: a submit tool passes the end of the hold the refusal armed (VMRay gives no time on quota). */
export function fromVmrayError(e: VmrayError, what = 'the object', holdRetryAfterSec?: number): ToolError {
  const detail: Record<string, unknown> = { upstream: e.endpoint, ...(e.status !== undefined ? { status: e.status } : {}), ...(e.vmrayMessage ? { vmray_message: e.vmrayMessage } : {}) };
  switch (e.kind) {
    case 'not_found':
      return new ToolError('not_found', `VMRay has no ${what} (it never existed or was purged)`, false, detail);
    case 'quota':
      return new ToolError('quota_exceeded', `VMRay quota refusal${e.pool && e.pool !== 'unknown' ? ` (${e.pool} pool)` : ''}; check get_quota and retry later`, true, { ...detail, pool: e.pool ?? 'unknown' }, e.retryAfterSec ?? holdRetryAfterSec);
    case 'rate_limited':
      return new ToolError('rate_limited', 'VMRay rate limit (429); wait and retry', true, detail, e.retryAfterSec ?? 60);
    case 'auth':
      return new ToolError('upstream_auth', 'VMRay refused this server\'s API key; tell the operator (nothing the user can fix)', false, detail);
    case 'forbidden':
      return new ToolError('upstream_forbidden', `VMRay refused access to ${what} for this server's API key (403)`, false, detail);
    case 'rejected':
      if (e.status === 400 && /not supported/.test(e.message)) return new ToolError('unsupported', e.message, false, detail);
      return new ToolError('upstream_rejected', `VMRay rejected the request${e.status ? ` (HTTP ${e.status})` : ''}; see detail.vmray_message`, false, detail);
    case 'too_large':
      return new ToolError('upstream_too_large', `the VMRay reply for ${what} is larger than this server accepts; ask for a smaller part`, false, detail);
    case 'timeout':
      return new ToolError('timeout', `VMRay did not answer in time for ${what}; retry`, true, detail);
    case 'aborted':
      return new ToolError('timeout', 'the tool call ran out of time', true, detail);
    case 'not_envelope':
      return new ToolError('upstream_unavailable', 'something in front of VMRay answered instead of VMRay (proxy, SSO or maintenance page); retry later', true, detail);
    case 'network':
    case 'http':
    default:
      return new ToolError('upstream_unavailable', `VMRay is not available right now (${e.message}); retry later`, e.transient, detail);
  }
}
