/**
 * Reputation lookups (free): GET /rest/reputation_lookup/submission/{id} (V, a vendor integration) and
 * GET /rest/reputation_lookup/sample/{id} (T, one third-party client). Records carry `reputation_lookup_verdict`
 * and `reputation_lookup_severity`; `data` may be an array or one object. A 404 / 405 on the sample form = the
 * deployment does not offer it.
 */
import { seg, type Vmray, type VmrayReply } from '../client.js';

export async function getReputationLookup(vm: Vmray, of: { sampleId: number } | { submissionId: number }): Promise<VmrayReply<Record<string, unknown> | unknown[]>> {
  if ('sampleId' in of) return vm.getJson(`/rest/reputation_lookup/sample/${seg(of.sampleId)}`, 'object_or_array', { endpoint: 'GET reputation_lookup/sample/{id}' });
  return vm.getJson(`/rest/reputation_lookup/submission/${seg(of.submissionId)}`, 'object_or_array', { endpoint: 'GET reputation_lookup/submission/{id}' });
}
