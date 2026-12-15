/**
 * Helpers of the `local` group: time-window arguments and the literal `next` call of a keyset page.
 * Stored times are `Date#toISOString()` (UTC, fixed width), so a normalised ISO bound compares lexically.
 */
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';

/** An ISO-8601 time argument (a date alone = midnight UTC). */
export const isoTime = (what: string): z.ZodOptional<z.ZodString> => z.string().trim().min(10).max(40).optional()
  .describe(`${what} (ISO-8601, UTC when no offset is given, e.g. 2026-01-31 or 2026-01-31T08:00:00Z).`);

/** Normalises an ISO time argument to toISOString(), or refuses it (invalid_argument). */
export function normTime(name: string, raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw);
  const ms = Date.parse(/^\d{4}-\d{2}-\d{2}$/.test(raw) ? `${raw}T00:00:00Z` : hasZone ? raw : `${raw}Z`);
  if (!Number.isFinite(ms)) throw new ToolError('invalid_argument', `${name} is not an ISO-8601 time (e.g. 2026-01-31T08:00:00Z)`);
  return new Date(ms).toISOString();
}

export function checkWindow(since: string | undefined, until: string | undefined): void {
  if (since && until && since >= until) throw new ToolError('invalid_argument', 'since must be earlier than until');
}

/** `tool { a: 1, b: "x", before_id: 41 }`: the literal next call (same filters, older page). */
export function nextCall(tool: string, args: Record<string, unknown>, beforeId: number): string {
  const parts = Object.entries({ ...args, before_id: beforeId })
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${k}: ${JSON.stringify(v)}`);
  return `${tool} { ${parts.join(', ')} }`;
}
