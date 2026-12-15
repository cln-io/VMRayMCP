/**
 * Quota / rate-limit recognition, with echo stripping.
 *
 * VMRay error messages echo the submitted value ("Invalid sample_url: https://evil.example/quota/renew"). A hostile
 * URL or file name must not be able to make a refusal look like a quota refusal (which arms a server-wide hold), so
 * every verified echo of what we sent (raw, URL-decoded, URL-encoded and JSON-escaped spellings) is removed from the
 * text BEFORE the quota phrases are matched. A known VMRay phrase outside every echo still counts.
 */

const QUOTA_PHRASES = /api[ _-]?key quota limit reached|quota limit reached|quota (?:exceeded|exhausted)|usage limit (?:reached|exceeded)/i;

function spellings(value: string): string[] {
  const out = new Set<string>([value]);
  try { out.add(decodeURIComponent(value)); } catch { /* not encoded */ }
  out.add(encodeURIComponent(value));
  out.add(JSON.stringify(value).slice(1, -1));
  return [...out].filter(s => s.length > 0).sort((a, b) => b.length - a.length);
}

/** The message with every echo of `echoes` removed. */
export function stripEchoes(message: string, echoes: readonly string[]): string {
  let text = message;
  for (const echo of echoes) {
    if (!echo) continue;
    for (const s of spellings(echo)) text = text.split(s).join(' ');
  }
  return text;
}

/** Shortest echo prefix that counts as "an echo was cut off at the end of the text". */
export const CUT_ECHO_MIN = 16;

/**
 * True when the text ENDS with a prefix (≥ CUT_ECHO_MIN chars) of some spelling of an echo that is not complete
 * there: the message was cut inside an echo (by VMRay or a byte cap), so the remainder cannot be stripped.
 */
export function endsInCutEcho(message: string, echoes: readonly string[]): boolean {
  const tail = message.trimEnd();
  for (const echo of echoes) {
    if (!echo) continue;
    for (const s of spellings(echo)) {
      if (s.length <= CUT_ECHO_MIN) continue;
      for (let n = Math.min(s.length - 1, tail.length); n >= CUT_ECHO_MIN; n--) {
        if (tail.endsWith(s.slice(0, n))) return true;
      }
    }
  }
  return false;
}

/**
 * Quota wording in VMRay's message (after echo stripping), and the pool it names.
 * MUST be called on the FULL, untruncated message (truncate only the copy kept for display). Fails closed:
 * a message ending in a cut echo is never a quota refusal.
 */
export function quotaPhrase(message: string | undefined, echoes: readonly string[] = []): { quota: boolean; pool: 'api_key' | 'license' | 'unknown' } {
  if (!message) return { quota: false, pool: 'unknown' };
  const text = stripEchoes(message, echoes);
  // Whole echoes are gone; what is left at the end may still be a cut one (its rest unstrippable)
  if (endsInCutEcho(text, echoes)) return { quota: false, pool: 'unknown' };
  if (!QUOTA_PHRASES.test(text)) return { quota: false, pool: 'unknown' };
  const pool = /api[ _-]?key/i.test(text) ? 'api_key' : /licen[cs]e/i.test(text) ? 'license' : 'unknown';
  return { quota: true, pool };
}

/** Retry-After (seconds or HTTP date) → whole seconds from now, bounded 1..86400; undefined when absent/unreadable. */
export function parseRetryAfter(header: string | null | undefined, now: number = Date.now()): number | undefined {
  if (!header) return undefined;
  const v = header.trim();
  if (/^\d+$/.test(v)) return Math.min(86_400, Math.max(1, Number(v)));
  const t = Date.parse(v);
  if (!Number.isFinite(t)) return undefined;
  return Math.min(86_400, Math.max(1, Math.ceil((t - now) / 1000)));
}

/**
 * A VMRay timestamp → epoch ms, or null. Zone-less values are UTC (V8 would read them as local time);
 * the "(UTC)" label of `next_reset` is stripped, "YYYY-MM-DD HH:MM" is normalised.
 */
export function parseVmrayTime(raw: unknown): number | null {
  if (typeof raw !== 'string') return null;
  let v = raw.trim().replace(/\s*\(UTC\)\s*$/i, '');
  if (!v) return null;
  v = v.replace(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})(:\d{2}(?:\.\d+)?)?$/, (_m, d: string, hm: string, s?: string) => `${d}T${hm}${s ?? ':00'}`);
  if (/^\d{4}-\d{2}-\d{2}$/.test(v)) v = `${v}T00:00:00`;
  if (!/(?:Z|[+-]\d{2}:?\d{2})$/i.test(v)) v = `${v}Z`;
  const t = Date.parse(v);
  if (!Number.isFinite(t) || Math.abs(t) > 8.64e15) return null;
  return t;
}

/** parseVmrayTime as ISO-8601 UTC, or null. */
export function vmrayTimeIso(raw: unknown): string | null {
  const t = parseVmrayTime(raw);
  return t === null ? null : new Date(t).toISOString();
}
