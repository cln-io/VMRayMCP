/**
 * The MCP URL written into SKILLS.md and its downloads. Text from here is pasted into a chat bot's system prompt,
 * so it must never echo a hostile header:
 *   1. MCP_RESOURCE_URL (configured; always set when /mcp is active) wins;
 *   2. else the request's origin, but ONLY a plain http/https scheme and a host[:port] made of hostname / IPv4 /
 *      [IPv6] characters that parse as a URL origin; X-Forwarded-Proto / -Host (first value) are considered first,
 *      then the Host header; anything else answers the fallback (http://localhost:<port>).
 * No host name is hard-coded.
 */
import type { IncomingHttpHeaders } from 'node:http';

/** hostname / IPv4 / [IPv6] with an optional port, nothing else. */
const SAFE_HOST_RE = /^[A-Za-z0-9.\-:[\]]{1,255}$/;

function firstValue(v: string | string[] | undefined): string | null {
  const s = Array.isArray(v) ? v[0] : v;
  if (typeof s !== 'string') return null;
  const first = s.split(',')[0].trim();
  return first || null;
}

/** The sanitised origin of a request, or `fallback`. */
export function requestOrigin(headers: IncomingHttpHeaders, protocol: string | undefined, fallback: string): string {
  const proto = (firstValue(headers['x-forwarded-proto']) ?? protocol ?? '').toLowerCase();
  if (proto !== 'https' && proto !== 'http') return fallback;
  const host = firstValue(headers['x-forwarded-host']) ?? firstValue(headers.host);
  if (!host || !SAFE_HOST_RE.test(host)) return fallback;
  try {
    const u = new URL(`${proto}://${host}`);
    if (u.username || u.password || u.pathname !== '/' || u.search || u.hash) return fallback;
    return u.origin;
  } catch {
    return fallback;
  }
}

export interface McpUrlChoice { mcpUrl: string; source: 'config' | 'request' }

/** The endpoint URL for the document: configured first, else the sanitised request origin + /mcp. */
export function chooseMcpUrl(resourceUrl: string, headers: IncomingHttpHeaders, protocol: string | undefined, port: number): McpUrlChoice {
  if (resourceUrl) {
    try {
      const u = new URL(resourceUrl);
      if (u.protocol === 'https:' || u.protocol === 'http:') return { mcpUrl: u.href, source: 'config' };
    } catch { /* fall through to the request */ }
  }
  return { mcpUrl: `${requestOrigin(headers, protocol, `http://localhost:${port}`)}/mcp`, source: 'request' };
}
