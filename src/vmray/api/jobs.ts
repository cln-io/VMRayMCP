/**
 * Job reads (free; research/vmray-manage-endpoints.md §1.5, confidence V). A job is a PENDING / RUNNING work item:
 * it disappears once the analysis is done, so "No such element" (VMRay-envelope 404) means "finished, or never
 * existed" — not an error for the tools. The lists answer an array (possibly empty).
 */
import { seg, type Vmray, type VmrayReply } from '../client.js';

export async function getJob(vm: Vmray, jobId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/job/${seg(jobId)}`, 'object', { endpoint: 'GET job/{id}' });
}

export async function listJobsOf(vm: Vmray, of: { sampleId: number } | { submissionId: number }): Promise<VmrayReply<unknown[]>> {
  if ('sampleId' in of) return vm.getJson(`/rest/job/sample/${seg(of.sampleId)}`, 'array', { endpoint: 'GET job/sample/{id}' });
  return vm.getJson(`/rest/job/submission/${seg(of.submissionId)}`, 'array', { endpoint: 'GET job/submission/{id}' });
}
