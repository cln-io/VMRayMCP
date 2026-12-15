/**
 * Structured log lines: one JSON object per line on stdout (info/debug) or stderr (warn/error).
 *
 * Channels: `app` (startup, config), `mcp` (one access line per request, refusals), `tool` (tool failures),
 * `vmray` (upstream problems), `audit` (one line per tool call: who, which tool, argument HASH, outcome), `cache`.
 *
 * Never logged: the OAuth token, the Authorization header, the VMRay API key, tool arguments, file names, URLs
 * submitted or looked up, error bodies of VMRay (they echo submitted values). Messages are fixed text plus ids,
 * counts, codes and hashes produced by this server (argsDigest), never caller-supplied text. `safe()` cuts and
 * cleans any value that has to appear (header values, user names).
 */
import crypto from 'node:crypto';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';
export type LogChannel = 'app' | 'mcp' | 'tool' | 'vmray' | 'audit' | 'cache' | 'auth' | 'diagnose';

const ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export interface LogRecord {
  t: string;
  level: LogLevel;
  ch: LogChannel;
  msg: string;
  [key: string]: unknown;
}

export type LogSink = (rec: LogRecord) => void;

const defaultSink: LogSink = rec => {
  const line = JSON.stringify(rec);
  if (ORDER[rec.level] >= ORDER.warn) process.stderr.write(`${line}\n`); else process.stdout.write(`${line}\n`);
};

let sink: LogSink = defaultSink;
let minLevel: LogLevel = (['debug', 'info', 'warn', 'error'] as const).find(l => l === (process.env.LOG_LEVEL ?? '').trim().toLowerCase()) ?? 'info';

/** Replace the sink (tests capture lines with this); returns the previous one. */
export function setLogSink(next: LogSink | null): LogSink {
  const prev = sink;
  sink = next ?? defaultSink;
  return prev;
}

export function setLogLevel(level: LogLevel): void {
  minLevel = level;
}

/** Extra observers of every emitted line (src/diagnose: ring buffer, events table); a throwing tap is ignored. */
const taps = new Set<LogSink>();
export function addLogTap(tap: LogSink): () => void {
  taps.add(tap);
  return () => { taps.delete(tap); };
}

/** Fields of the current request added to every line (src/diagnose/context.ts: `request_id`). */
let contextFields: (() => Record<string, unknown> | undefined) | null = null;
export function setLogContext(fn: (() => Record<string, unknown> | undefined) | null): void {
  contextFields = fn;
}

export interface Logger {
  debug(msg: string, fields?: Record<string, unknown>): void;
  info(msg: string, fields?: Record<string, unknown>): void;
  warn(msg: string, fields?: Record<string, unknown>): void;
  error(msg: string, fields?: Record<string, unknown>): void;
  child(fields: Record<string, unknown>): Logger;
}

function emit(level: LogLevel, ch: LogChannel, msg: string, base: Record<string, unknown>, fields?: Record<string, unknown>): void {
  if (ORDER[level] < ORDER[minLevel]) return;
  const rec: LogRecord = { t: new Date().toISOString(), level, ch, msg, ...(contextFields?.() ?? {}), ...base, ...(fields ?? {}) };
  sink(rec);
  for (const tap of taps) { try { tap(rec); } catch { /* a diagnostics tap never breaks logging */ } }
}

export function logger(ch: LogChannel, base: Record<string, unknown> = {}): Logger {
  return {
    debug: (m, f) => emit('debug', ch, m, base, f),
    info: (m, f) => emit('info', ch, m, base, f),
    warn: (m, f) => emit('warn', ch, m, base, f),
    error: (m, f) => emit('error', ch, m, base, f),
    child: f => logger(ch, { ...base, ...f }),
  };
}

export const log = {
  app: logger('app'),
  mcp: logger('mcp'),
  tool: logger('tool'),
  vmray: logger('vmray'),
  audit: logger('audit'),
  cache: logger('cache'),
  auth: logger('auth'),
  diagnose: logger('diagnose'),
};

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]+/g;
/** Credential characters (base64url, base64, JWT, hex, API keys). */
const CRED_CHAR = '[A-Za-z0-9._~+/=-]';
/**
 * The fixed words the server's own prose puts right after `bearer` / `api_key` / `token` ("no bearer token",
 * "api_key pool", "the token audience", "token refresh", …). Only a WHOLE word from this list is left readable;
 * every other value after the keyword is masked, however short (fail closed). A credential that merely starts
 * with a listed word ("audienceXYZ…") is masked: after the word, the run may hold only punctuation ("token.").
 */
export const PROSE_AFTER_KEYWORD: readonly string[] = [
  'a', 'access', 'after', 'against', 'algorithm', 'algorithms', 'an', 'and', 'as', 'at', 'audience', 'be', 'can',
  'cannot', 'carries', 'check', 'checks', 'clock', 'could', 'did', 'does', 'encryption', 'endpoints', 'expired',
  'explain', 'explained', 'explainer', 'failed', 'file', 'for', 'form', 'from', 'given', 'has', 'have', 'header',
  'in', 'instead', 'into', 'is', 'keys', 'lacks', 'lifetime', 'must', 'never', 'not', 'of', 'on', 'only', 'or',
  'pass', 'passes', 'pool', 'realm', 'refresh', 'refused', 'rejected', 'resource_metadata', 'shape', 'string',
  'sub', 'subject', 'that', 'the', 'to', 'token', 'validity', 'values', 'was', 'whose', 'will', 'with', 'without',
  'would',
];
/** Any non-empty run of credential characters that is not exactly one of the prose words. */
export const CREDENTIAL_AFTER = `(?!(?:${PROSE_AFTER_KEYWORD.join('|')})(?!${CRED_CHAR}*[A-Za-z0-9]))${CRED_CHAR}+`;
const BEARER = new RegExp(`\\b(bearer|api_key)\\s+${CREDENTIAL_AFTER}`, 'gi');

/** One printable token of at most `max` characters; credentials after `Bearer` / `api_key` are masked. */
export function safe(value: unknown, max = 200): string {
  const s = String(value ?? '').replace(BEARER, '$1 ***').replace(CONTROL, ' ').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** Stable fingerprint of tool arguments (sorted keys, sha256, 16 hex): "same arguments?" without storing them. */
export function argsDigest(args: unknown): string {
  const canon = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(canon);
    if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v as object).sort().map(k => [k, canon((v as Record<string, unknown>)[k])]));
    return v;
  };
  return crypto.createHash('sha256').update(JSON.stringify(canon(args ?? {}))).digest('hex').slice(0, 16);
}
