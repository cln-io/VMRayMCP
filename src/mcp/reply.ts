/**
 * Reply helpers every tool uses (docs/CONTRACT.md §5):
 *   listResult   the list envelope { total, limit, returned, truncated, next, ...extra, items }
 *   paged        a paged section inside one object { offset, returned, total, truncated, next_offset, items }
 *   compact      a bounded copy of an unknown upstream object
 *   fitBudget    shrinks a reply to the byte budget and says how to get the rest (`budget.howToGetMore`)
 *   withContent  a reply that carries extra MCP content blocks (images) beside its JSON
 *   origin       { source: 'cache' | 'live', fetched_at }
 */
import type { ContentBlock } from '@modelcontextprotocol/server';

export type Source = 'cache' | 'live';

export interface Origin {
  source: Source;
  fetched_at: string;
}

export function origin(source: Source, fetchedAt: string): Origin {
  return { source, fetched_at: fetchedAt };
}

/**
 * The list envelope. `next` is the literal follow-up call ("list_x with the same arguments and before_id 41"), or
 * null when there is nothing more. `total` may be a lower bound: say so with `total_is_lower_bound: true` in extra.
 */
export function listResult<T>(items: T[], total: number, limit: number, next: string | null, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { total, limit, returned: items.length, truncated: total > items.length, next, ...extra, items };
}

export interface PagedSection<T = unknown> {
  offset: number;
  returned: number;
  total: number;
  truncated: boolean;
  next_offset: number | null;
  items: T[];
}

/** A paged section: items[offset .. offset+limit) of `all`. */
export function paged<T>(all: readonly T[], offset: number, limit: number): PagedSection<T> {
  const items = all.slice(offset, offset + limit);
  const end = offset + items.length;
  return { offset, returned: items.length, total: all.length, truncated: all.length > end, next_offset: all.length > end ? end : null, items };
}

/**
 * A bounded copy of an unknown upstream object: strings cut at `maxString`, arrays at `maxItems` (with a marker),
 * nesting below `depth` replaced by a short note, null / empty values dropped.
 */
export function compact(value: unknown, depth = 3, maxItems = 10, maxString = 300): unknown {
  if (value === null || value === undefined) return undefined;
  if (typeof value === 'string') return value.length > maxString ? `${value.slice(0, maxString - 1)}…` : value;
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) {
    if (depth <= 0) return `[${value.length} item(s)]`;
    const items = value.slice(0, maxItems).map(v => compact(v, depth - 1, maxItems, maxString)).filter(v => v !== undefined);
    if (value.length > maxItems) items.push(`… ${value.length - maxItems} more`);
    return items;
  }
  if (typeof value === 'object') {
    if (depth <= 0) return '{…}';
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const c = compact(v, depth - 1, maxItems, maxString);
      if (c === undefined || (Array.isArray(c) && c.length === 0) || (typeof c === 'object' && c !== null && !Array.isArray(c) && Object.keys(c).length === 0)) continue;
      out[k] = c;
    }
    return out;
  }
  return undefined;
}

export const bytesOf = (v: unknown): number => Buffer.byteLength(JSON.stringify(v), 'utf8');

const isPaged = (v: unknown): v is PagedSection => !!v && typeof v === 'object' && Array.isArray((v as PagedSection).items) && typeof (v as PagedSection).offset === 'number';
const isList = (v: unknown): v is { items: unknown[]; returned: number; truncated: boolean; total: number } => !!v && typeof v === 'object' && Array.isArray((v as { items?: unknown }).items) && typeof (v as { returned?: unknown }).returned === 'number';

export interface BudgetBlock {
  limitBytes: number;
  bytes: number;
  reduced: true;
  cutSections: string[];
  howToGetMore: string[];
}

/**
 * Keeps `out` under `budget` bytes: halves the item lists of its paged sections (`keys`, largest first; the key
 * `items` of a list envelope counts as one), then shortens strings, then empties the sections. Each cut section
 * keeps a correct next_offset / truncated, and `budget.howToGetMore` lists the exact follow-up calls (`more(key)`).
 * Tools call this themselves when they know their sections; the registry calls it as a last resort on every reply.
 */
export function fitBudget(out: Record<string, unknown>, keys: string[], more: (key: string) => string, budget: number): Record<string, unknown> {
  let size = bytesOf(out);
  if (size <= budget) return out;
  const cut: string[] = [];
  const target = budget - 1024;
  const sections = (): Array<readonly [string, { items: unknown[]; returned: number; truncated: boolean; total: number; offset?: number; next_offset?: number | null }]> => {
    const found: Array<readonly [string, { items: unknown[]; returned: number; truncated: boolean; total: number; offset?: number; next_offset?: number | null }]> = [];
    for (const k of keys) {
      if (k === 'items' && Array.isArray(out.items) && isList(out)) found.push([k, out as never]);
      else if (isPaged(out[k]) || isList(out[k])) found.push([k, out[k] as never]);
    }
    return found;
  };
  const fix = (s: { items: unknown[]; returned: number; truncated: boolean; total: number; offset?: number; next_offset?: number | null }): void => {
    s.returned = s.items.length;
    const end = (s.offset ?? 0) + s.returned;
    s.truncated = s.total > end;
    if ('next_offset' in s || typeof s.offset === 'number') s.next_offset = s.truncated ? end : null;
  };
  while (size > target) {
    const candidates = sections().filter(([, s]) => s.items.length > 1).sort((a, b) => bytesOf(b[1].items) - bytesOf(a[1].items));
    if (!candidates.length) break;
    const [k, s] = candidates[0];
    s.items = s.items.slice(0, Math.max(1, Math.floor(s.items.length / 2)));
    fix(s);
    if (!cut.includes(k)) cut.push(k);
    size = bytesOf(out);
  }
  for (const maxString of [300, 100]) {
    if (size <= target) break;
    for (const [, s] of sections()) s.items = s.items.map(i => compact(i, 4, 10, maxString));
    size = bytesOf(out);
  }
  if (size > target) {
    for (const [k, s] of sections()) {
      s.items = [];
      fix(s);
      if (!cut.includes(k)) cut.push(k);
    }
    size = bytesOf(out);
  }
  if (size > target) {
    // No sections left to cut: shorten every string of the whole reply
    for (const k of Object.keys(out)) out[k] = compact(out[k], 6, 20, 200);
  }
  const block: BudgetBlock = {
    limitBytes: budget, bytes: 0, reduced: true, cutSections: cut,
    howToGetMore: cut.length ? cut.map(more) : ['ask for less: a narrower filter, a smaller limit, or one part at a time'],
  };
  out.budget = block;
  for (let i = 0; i < 4; i++) {
    const n = bytesOf(out);
    if (block.bytes === n) break;
    block.bytes = n;
  }
  return out;
}

export const CONTENT_REPLY = Symbol('vmray-mcp.content-reply');

export interface ContentReply {
  [CONTENT_REPLY]: true;
  json: Record<string, unknown>;
  /** Extra MCP content blocks after the JSON text (images). Bounded by the tool (count and bytes per block). */
  content: ContentBlock[];
}

/** A reply with extra content blocks (e.g. `{ type: 'image', data: <base64>, mimeType: 'image/png' }`). */
export function withContent(json: Record<string, unknown>, content: ContentBlock[]): ContentReply {
  return { [CONTENT_REPLY]: true, json, content };
}

export function isContentReply(v: unknown): v is ContentReply {
  return !!v && typeof v === 'object' && (v as ContentReply)[CONTENT_REPLY] === true;
}
