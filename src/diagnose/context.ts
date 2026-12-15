/**
 * The per-request correlation id: every HTTP request gets a fresh random id (16 hex), answered in the
 * `X-Request-Id` response header, carried on every log line of that request as `request_id` and on every
 * diagnostics event it causes (tool call, upstream call, auth refusal). A client-sent X-Request-Id is never adopted
 * (it would let a caller pick, collide or forge ids in the operator's view).
 *
 * The id lives in an AsyncLocalStorage, so it reaches code deep in the call (the VMRay client, the tool registry)
 * without being passed around.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import type { RequestHandler } from 'express';
import { setLogContext } from '../log.js';
import type { Caller } from '../mcp/auth.js';

export const REQUEST_ID_HEADER = 'X-Request-Id';

export interface RequestContext {
  requestId: string;
  startedAt: number;
  /** Upstream (VMRay) calls started during this request. */
  upstream: number;
  /** Upstream calls since the last tool call ended (decides cache / live of the next one). */
  upstreamSinceTool: number;
  /** The verified MCP caller, once the token check passed (null before / on other paths). */
  caller: () => Caller | null;
}

const als = new AsyncLocalStorage<RequestContext>();

export function newRequestId(): string {
  return crypto.randomBytes(8).toString('hex');
}

export function currentRequest(): RequestContext | undefined {
  return als.getStore();
}

/** Runs `fn` inside a fresh context (the CLI's in-process MCP calls, tests). */
export function withRequestContext<T>(fn: () => T, caller: () => Caller | null = () => null): T {
  return als.run({ requestId: newRequestId(), startedAt: Date.now(), upstream: 0, upstreamSinceTool: 0, caller }, fn);
}

export const REQUEST_ID_RE = /^[0-9a-f]{16}$/;

/** Mounted first in the app: one context per request. */
export const requestContext: RequestHandler = (req, res, next) => {
  const ctx: RequestContext = {
    requestId: newRequestId(),
    startedAt: Date.now(),
    upstream: 0,
    upstreamSinceTool: 0,
    caller: () => ((req as { auth?: { extra?: { caller?: Caller } } }).auth?.extra?.caller ?? null),
  };
  res.setHeader(REQUEST_ID_HEADER, ctx.requestId);
  als.run(ctx, () => next());
};

setLogContext(() => {
  const c = als.getStore();
  return c ? { request_id: c.requestId } : undefined;
});
