/**
 * Bounded list reads (research/vmray-manage-endpoints.md §1.1): VMRay lists accept `_limit`, `_order=asc` and a
 * `_last_id` cursor (items with id > value), and a reply may carry `continuation_id` (more items at
 * GET /rest/continuation/{id}). A list without `_limit` on a big account can be a continuation chain of the whole
 * table, so every list tool goes through listBounded(): it always sends `_limit`, follows continuations only while
 * under `maxItems` and `maxRequests`, and says whether it stopped early.
 * NOTE: paging behaviour is from public client code, not verified on a live instance: tools must report
 * `truncated` honestly and never claim a total they did not count.
 */
import { seg, type CallOptions, type Vmray } from '../client.js';

export interface BoundedList {
  items: unknown[];
  /** true: stopped at maxItems / maxRequests while VMRay had more (a continuation or a full page). */
  more: boolean;
  requests: number;
  fetchedAt: string;
}

export async function listBounded(vm: Vmray, path: string, opts: {
  limit: number; maxRequests?: number; query?: CallOptions['query']; endpoint?: string; lastId?: number;
}): Promise<BoundedList> {
  const maxRequests = opts.maxRequests ?? 3;
  const query = { ...(opts.query ?? {}), _limit: opts.limit, _order: 'asc', ...(opts.lastId !== undefined ? { _last_id: opts.lastId } : {}) };
  let reply = await vm.getJson(path, 'array', { query, ...(opts.endpoint ? { endpoint: opts.endpoint } : {}) });
  const items: unknown[] = [...reply.data];
  let requests = 1;
  while (reply.continuationId && items.length < opts.limit && requests < maxRequests) {
    reply = await vm.getJson(`/rest/continuation/${seg(reply.continuationId)}`, 'array', { endpoint: 'GET continuation/{id}' });
    items.push(...reply.data);
    requests++;
  }
  const more = !!reply.continuationId || items.length > opts.limit || (items.length >= opts.limit && reply.data.length > 0);
  return { items: items.slice(0, opts.limit), more, requests, fetchedAt: reply.fetchedAt };
}
