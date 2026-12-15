/**
 * Sample lists and per-sample name reads (all free):
 *  - GET /rest/sample                      list (T confidence: third-party clients); `_limit`, `_order=asc`; the
 *                                          cursor (`_last_id`, else `_min_id`; 2026.4.0 refuses `_last_id`) and
 *                                          newest-first (`_order=desc`, honoured on 2026.4.0) are decided in paging.ts
 *  - GET /rest/sample/type/{sample_type}   the same list filtered by type, path form (T: a third-party client's
 *                                          generic `/rest/sample/{field}/{value}` builder; unverified live)
 *  - GET /rest/sample/{id}/threat_names    `{ sample_threat_names, children_threat_names }` (V)
 *  - GET /rest/sample/{id}/classifications `{ sample_classifications, children_classifications }` (V)
 * Lists always go through listBounded() (paging.ts): `_limit` is always sent, continuations are followed only
 * within a request ceiling. Ranges (`created/{a}~{b}`) are NOT built: unverified (research §1.1).
 */
import { seg, type Vmray, type VmrayReply } from '../client.js';
import { listBounded, type BoundedList } from './paging.js';

export async function listSamples(vm: Vmray, o: { limit: number; lastId?: number; type?: string; order?: 'asc' | 'desc' }): Promise<BoundedList> {
  const path = o.type !== undefined ? `/rest/sample/type/${seg(o.type)}` : '/rest/sample';
  return listBounded(vm, path, {
    limit: o.limit,
    idKey: 'sample_id',
    ...(o.order ? { order: o.order } : {}),
    ...(o.lastId !== undefined ? { lastId: o.lastId } : {}),
    endpoint: o.type !== undefined ? 'GET sample/type/{type}' : 'GET sample',
  });
}

export async function getSampleThreatNames(vm: Vmray, sampleId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/sample/${seg(sampleId)}/threat_names`, 'object', { endpoint: 'GET sample/{id}/threat_names' });
}

export async function getSampleClassifications(vm: Vmray, sampleId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/sample/${seg(sampleId)}/classifications`, 'object', { endpoint: 'GET sample/{id}/classifications' });
}
