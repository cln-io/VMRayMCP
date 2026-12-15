/**
 * Redaction for everything the diagnostics surface shows (page API, CLI, paste-safe report).
 *
 * Layered on top of the logging rules (arguments, tokens and the API key are never logged in the first place):
 *  - scrubText: the configured secrets (VMRay API key, self-test and diagnose tokens) by value, any
 *    `Bearer <x>` / `api_key <x>`, and anything shaped like a JWT are replaced, whatever field they hide in;
 *  - paste-safe mode (the report) also turns every URL into `scheme://<host class#tag>`;
 *  - describeUrl: how a configured URL is SHOWN: scheme, a host class (loopback, private-ip, public-ip,
 *    service-name, internal-name, dns-name), a 6-hex fingerprint of the host (so "is the issuer host the JWKS host?"
 *    can be read without the host), the port and the number of path segments. Never the host itself.
 */
import crypto from 'node:crypto';
import net from 'node:net';
import { CREDENTIAL_AFTER } from '../log.js';

export type HostClass = 'loopback' | 'private-ip' | 'public-ip' | 'service-name' | 'internal-name' | 'dns-name';

const INTERNAL_TLDS = /\.(?:local|internal|lan|corp|home|test|example|invalid|localhost|intranet)$/i;

export function hostClass(hostRaw: string): HostClass {
  const host = hostRaw.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host === '::1' || /^127\./.test(host)) return 'loopback';
  if (net.isIP(host)) {
    if (net.isIPv4(host)) {
      const [a, b] = host.split('.').map(Number);
      if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127)) return 'private-ip';
      return 'public-ip';
    }
    return /^(?:fc|fd|fe80)/.test(host) ? 'private-ip' : 'public-ip';
  }
  if (!host.includes('.')) return 'service-name';
  if (INTERNAL_TLDS.test(host)) return 'internal-name';
  return 'dns-name';
}

export function hostTag(host: string): string {
  return crypto.createHash('sha256').update(host.toLowerCase()).digest('hex').slice(0, 6);
}

export interface UrlView {
  scheme: string;
  host_class: HostClass;
  host_tag: string;
  port: number;
  path_segments: number;
  /** One printable line: `https://<dns-name#a1b2c3>:443 /…(3 segments)`. */
  text: string;
}

export function describeUrl(raw: string): UrlView | null {
  let u: URL;
  try { u = new URL(raw); } catch { return null; }
  const scheme = u.protocol.replace(/:$/, '');
  const port = u.port ? Number(u.port) : scheme === 'https' ? 443 : scheme === 'http' ? 80 : 0;
  const segs = u.pathname.split('/').filter(Boolean).length;
  const cls = hostClass(u.hostname);
  const tag = hostTag(u.hostname);
  return { scheme, host_class: cls, host_tag: tag, port, path_segments: segs, text: `${scheme}://<${cls}#${tag}>:${port}${segs ? ` /…(${segs} segment${segs === 1 ? '' : 's'})` : ' /'}` };
}

// The log rule's credential: any value after the keyword except a whole prose word ("the token audience")
const BEARER = new RegExp(`\\b(bearer|api_key|token)([\\s:=]+)${CREDENTIAL_AFTER}`, 'gi');
const JWT = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g;
const URL_RE = /\b(https?):\/\/([^\s/"'<>?#:]+)(?::\d+)?[^\s"'<>]*/gi;

export interface ScrubOptions {
  /** Literal secret values to remove (shorter than 8 characters are ignored: too likely to hit normal text). */
  secrets?: readonly string[];
  /** Paste-safe: also replace every URL by its scheme + host class. */
  urls?: boolean;
}

export function scrubText(text: string, opts: ScrubOptions = {}): string {
  let s = text;
  for (const secret of opts.secrets ?? []) {
    if (secret && secret.length >= 8) s = s.split(secret).join('<redacted>');
  }
  s = s.replace(JWT, '<jwt>').replace(BEARER, '$1$2<redacted>');
  if (opts.urls) s = s.replace(URL_RE, (_m, scheme: string, host: string) => `${scheme}://<${hostClass(host)}#${hostTag(host)}>`);
  return s;
}

/** A deep copy with every string (keys included) scrubbed. */
export function scrubDeep<T>(value: T, opts: ScrubOptions = {}): T {
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return scrubText(v, opts);
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [scrubText(k, opts), walk(x)]));
    return v;
  };
  return walk(value) as T;
}

/** HTML-escapes text (the page itself renders with textContent; this is for any server-built HTML). */
export function escapeHtml(s: string): string {
  return s.replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c] as string));
}
