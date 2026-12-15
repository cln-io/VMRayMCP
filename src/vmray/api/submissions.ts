/**
 * Submission reads (free):
 *  - GET /rest/submission/{id}: poll one submission; a 404 within the first hour can be eventual consistency;
 *  - GET /rest/submission/sample/{sample_id}: every submission of a sample (decides "has a final verdict":
 *    ANY finished submission → final; ALL unfinished → pending). 404 on older servers → unknown.
 */
import { seg, type Vmray, type VmrayReply } from '../client.js';
import { normalizeSubmission, type Submission } from '../types.js';

export async function getSubmission(vm: Vmray, submissionId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/submission/${seg(submissionId)}`, 'object', { endpoint: 'GET submission/{id}' });
}

export async function listSampleSubmissions(vm: Vmray, sampleId: number): Promise<VmrayReply<unknown[]>> {
  return vm.getJson(`/rest/submission/sample/${seg(sampleId)}`, 'array', { endpoint: 'GET submission/sample/{id}' });
}

export interface FinishState {
  /** true: some submission finished (the verdict is final); false: all unfinished (pending); null: no submissions listed. */
  finished: boolean | null;
  /** The newest unfinished submission, when pending. */
  pending_submission_id: number | null;
  submissions: Submission[];
}

export function finishState(rows: unknown[], baseUrl: string): FinishState {
  const subs = rows.map(r => normalizeSubmission(r, baseUrl)).filter((s): s is Submission => s !== null);
  if (!subs.length) return { finished: null, pending_submission_id: null, submissions: [] };
  const anyFinished = subs.some(s => s.finished);
  const pending = anyFinished ? null : subs.reduce((a, b) => (b.submission_id > a.submission_id ? b : a)).submission_id;
  return { finished: anyFinished, pending_submission_id: pending, submissions: subs };
}
