/** GET /rest/analysis/sample/{sample_id}: the analyzer runs of a sample (free; array, ~65 fields each). */
import { seg, type Vmray, type VmrayReply } from '../client.js';

export async function listSampleAnalyses(vm: Vmray, sampleId: number): Promise<VmrayReply<unknown[]>> {
  return vm.getJson(`/rest/analysis/sample/${seg(sampleId)}`, 'array', { endpoint: 'GET analysis/sample/{id}' });
}
