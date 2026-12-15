/**
 * Bounded list reads (research/vmray-manage-endpoints.md §1.1): VMRay lists accept `_limit` and `_order=asc`, and a
 * reply may carry `continuation_id` (more items at GET /rest/continuation/{id}). A list without `_limit` on a big
 * account can be a continuation chain of the whole table, so every list tool goes through listBounded(): it always
 * sends `_limit`, follows continuations only while under `maxItems` and `maxRequests`, and says whether it stopped
 * early.
 *
 * THE cursor seam (one place for every list). Two spellings exist in client code:
 *   `_last_id=N`  items with id > N (vendor clients; added in 4.0 / 4.0.1)
 *   `_min_id=N`   items with id >= N (the older form; sent here as last id + 1, so the two are the same page)
 * Production (VMRay 2026.4.0, /rest/sample) answered `_last_id` with HTTP 400 "Unknown parameter '_last_id'". So:
 * the first cursor call per endpoint sends `_last_id`; a 400 that names it as unknown is retried ONCE with `_min_id`;
 * the form that worked is remembered per (VMRay base URL, endpoint) for the process lifetime; when both are refused
 * (or a form is accepted but ignored: a returned id not above the cursor) the list has no cursor on this VMRay and
 * the call fails with a ListCapabilityError (→ tool error `unsupported`). Never a retry loop: at most one extra GET.
 *
 * Live-check L15 on VMRay 2026.4.0 (docs/LIVE-CHECKS.md): /rest/sample refuses `_last_id` (400) and honours
 * `_min_id`; /rest/submission accepts and honours both; both lists accept `_order=desc` and return descending ids.
 * Other versions may differ, so the fallback and the runtime checks below stay.
 *
 * Newest first (`order: 'desc'`): `_order=desc` was never seen in client code; proven on 2026.4.0 for /rest/sample
 * and /rest/submission, it is still used only behind a runtime check per endpoint: VMRay must accept it AND return
 * strictly descending ids (checked on the reply; while unknown at least 2 items are asked for so the check can run).
 * Refused or ignored = remembered as unsupported. Newest first is one page only: the meaning of a cursor combined
 * with it is not verified, so a cursor is never combined with it.
 * NOTE: from client code and one production run, not a vendor reference: tools report `truncated` honestly and
 * never claim a total they did not count.
 */
import { seg, type CallOptions, type Vmray, type VmrayReply } from '../client.js';
import { VmrayError } from '../errors.js';

export interface BoundedList {
  items: unknown[];
  /** true: stopped at maxItems / maxRequests while VMRay had more (a continuation or a full page). */
  more: boolean;
  requests: number;
  fetchedAt: string;
}

export type CursorForm = 'last_id' | 'min_id' | 'none';

/** A list capability this VMRay does not offer for that endpoint; maps to the tool error `unsupported`. */
export class ListCapabilityError extends VmrayError {
  constructor(readonly capability: 'cursor' | 'order_desc', message: string, endpoint: string) {
    // 'rejected' + 400 + "not supported" = the registry's `unsupported` mapping (src/mcp/errors.ts)
    super('rejected', message, { status: 400, endpoint, transient: false });
    this.name = 'ListCapabilityError';
  }
}

const cursorForms = new Map<string, CursorForm>();
const descForms = new Map<string, boolean>();
const capKey = (vm: Vmray, endpoint: string): string => `${vm.baseUrl} ${endpoint}`;

/** What this process has learned so far (for diagnostics and tests): endpoint label → form. */
export function listCapabilities(): { cursor: Record<string, CursorForm>; order_desc: Record<string, boolean> } {
  const strip = (k: string): string => k.slice(k.indexOf(' ') + 1);
  return {
    cursor: Object.fromEntries([...cursorForms].map(([k, v]) => [strip(k), v])),
    order_desc: Object.fromEntries([...descForms].map(([k, v]) => [strip(k), v])),
  };
}

/** Tests only: forget every remembered form. */
export function resetListCapabilities(): void {
  cursorForms.clear();
  descForms.clear();
}

/** A VMRay 400 that names `param` as an unknown / invalid parameter (VMRay's text is only tested, never kept). */
export function refusesParam(e: unknown, param: string): boolean {
  if (!(e instanceof VmrayError) || e.kind !== 'rejected' || e.status !== 400 || e instanceof ListCapabilityError) return false;
  const msg = (e.vmrayMessage ?? '').toLowerCase();
  return msg.includes(param.toLowerCase()) && /unknown|invalid|not (allowed|supported|accepted)|unexpected|unsupported/.test(msg);
}

const noCursor = (endpoint: string): ListCapabilityError => new ListCapabilityError('cursor',
  'paging this list is not supported on this VMRay (it refused both the _last_id and the _min_id cursor): only the first page can be read; '
  + 'ask for a bigger limit (max 100) or narrow the list with a filter instead', endpoint);
const noDesc = (endpoint: string): ListCapabilityError => new ListCapabilityError('order_desc',
  'newest-first order is not supported for this list on this VMRay (it refused or ignored _order=desc): call it again without order (oldest first)', endpoint);

const idsOf = (items: unknown[], idKey: string | undefined): number[] => (idKey === undefined ? [] : items
  .map(i => (i && typeof i === 'object' ? (i as Record<string, unknown>)[idKey] : undefined))
  .filter((v): v is number => typeof v === 'number' && Number.isFinite(v)));

export async function listBounded(vm: Vmray, path: string, opts: {
  limit: number; maxRequests?: number; query?: CallOptions['query']; endpoint?: string; lastId?: number;
  /** The id field of a row (`sample_id`, ...): lets the seam check a cursor / an order was honoured. Required for desc. */
  idKey?: string;
  order?: 'asc' | 'desc';
}): Promise<BoundedList> {
  const maxRequests = opts.maxRequests ?? 3;
  const endpoint = opts.endpoint ?? path;
  const key = capKey(vm, endpoint);
  const desc = opts.order === 'desc';
  if (desc && (opts.lastId !== undefined || opts.idKey === undefined)) {
    throw new VmrayError('rejected', 'internal: newest-first lists take no cursor and need an id key', { endpoint, transient: false });
  }
  const descKnown = desc ? descForms.get(key) : undefined;
  if (desc && descKnown === false) throw noDesc(endpoint);
  // While desc is unverified ask for at least 2 items, so the order can be checked on the reply
  const ask = desc && descKnown !== true ? Math.max(opts.limit, 2) : opts.limit;
  const get = (cursor: Record<string, number>): Promise<VmrayReply<unknown[]>> => vm.getJson(path, 'array', {
    query: { ...(opts.query ?? {}), _limit: ask, _order: desc ? 'desc' : 'asc', ...cursor },
    endpoint,
  });

  let reply: VmrayReply<unknown[]>;
  let cursorUsed: CursorForm | null = null;
  if (opts.lastId === undefined) {
    try {
      reply = await get({});
    } catch (e) {
      if (desc && (refusesParam(e, '_order') || refusesParam(e, 'desc'))) { descForms.set(key, false); throw noDesc(endpoint); }
      throw e;
    }
  } else {
    const lastId = opts.lastId;
    const known = cursorForms.get(key);
    if (known === 'none') throw noCursor(endpoint);
    const forms: Array<Exclude<CursorForm, 'none'>> = known === 'min_id' ? ['min_id'] : ['last_id', 'min_id'];
    let got: typeof reply | null = null;
    for (const form of forms) {
      try {
        const r = await get(form === 'last_id' ? { _last_id: lastId } : { _min_id: lastId + 1 });
        // Accepted but ignored (a row at or below the cursor) counts as not offered: never repeat a row
        if (idsOf(r.data, opts.idKey).some(id => id <= lastId)) continue;
        got = r;
        cursorUsed = form;
        break;
      } catch (e) {
        if (refusesParam(e, form === 'last_id' ? '_last_id' : '_min_id')) continue;
        throw e;
      }
    }
    if (!got) { cursorForms.set(key, 'none'); throw noCursor(endpoint); }
    reply = got;
    cursorForms.set(key, cursorUsed as CursorForm);
  }

  const items: unknown[] = [...reply.data];
  let requests = 1;
  while (reply.continuationId && items.length < ask && requests < maxRequests) {
    reply = await vm.getJson(`/rest/continuation/${seg(reply.continuationId)}`, 'array', { endpoint: 'GET continuation/{id}' });
    items.push(...reply.data);
    requests++;
  }
  if (desc) {
    const ids = idsOf(items, opts.idKey);
    if (ids.length >= 2) {
      const descending = ids.every((v, i) => i === 0 || v < ids[i - 1]);
      descForms.set(key, descending);
      if (!descending) throw noDesc(endpoint);
    }
  }
  // `ask` (not `limit`) decides "a full page": an unverified desc call asks for one extra row on purpose
  const more = !!reply.continuationId || items.length > opts.limit || (items.length >= ask && reply.data.length > 0);
  return { items: items.slice(0, opts.limit), more, requests, fetchedAt: reply.fetchedAt };
}
