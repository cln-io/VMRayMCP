/**
 * Submission lists of the `analyses` group (free; research/vmray-manage-endpoints.md §1.1, §1.3):
 *  - GET /rest/submission[?submission_sample_id= | ?submission_parent_submission_id=]   (V; parent filter ≥ 4.2.0)
 *  - GET /rest/submission/search?query=<expr>   expressions `url like "<v>"` (V) and `url == "<v>"` (T). The query is
 *    ALWAYS built here from a URL value (quotes and backslashes escaped), never taken from a caller;
 *  - GET /rest/submission/finish_time/{from}~{to}[?submission_verdict=]   (T, one third-party client only: a 404 / 405 means
 *    the deployment does not offer it). Times `YYYY-MM-DDTHH:MM:SS`, zone-less = UTC.
 * Every list goes through listBounded (always `_limit`, continuations within a ceiling; the cursor form `_last_id` /
 * `_min_id` and newest-first `_order=desc` are decided there, per endpoint).
 */
import { seg, type Vmray } from '../client.js';
import { listBounded, type BoundedList } from './paging.js';

export async function listSubmissions(vm: Vmray, f: { sampleId?: number; parentSubmissionId?: number }, limit: number, lastId?: number, order?: 'asc' | 'desc'): Promise<BoundedList> {
  const query: Record<string, number> = {};
  if (f.sampleId !== undefined) query.submission_sample_id = f.sampleId;
  if (f.parentSubmissionId !== undefined) query.submission_parent_submission_id = f.parentSubmissionId;
  return listBounded(vm, '/rest/submission', { limit, query, idKey: 'submission_id', ...(order ? { order } : {}), ...(lastId !== undefined ? { lastId } : {}), endpoint: 'GET submission' });
}

/** `url == "<v>"` / `url like "<v>"` with `\` and `"` escaped. The caller has already refused control characters. */
export function submissionUrlQuery(url: string, match: 'exact' | 'like'): string {
  const escaped = url.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `url ${match === 'exact' ? '==' : 'like'} "${escaped}"`;
}

export async function searchSubmissionsByUrl(vm: Vmray, url: string, match: 'exact' | 'like', limit: number, lastId?: number): Promise<BoundedList> {
  const query = submissionUrlQuery(url, match);
  return listBounded(vm, '/rest/submission/search', { limit, query: { query }, idKey: 'submission_id', ...(lastId !== undefined ? { lastId } : {}), endpoint: 'GET submission/search' });
}

export async function listSubmissionsFinishedBetween(vm: Vmray, from: string, to: string, verdict: string | undefined, limit: number, lastId?: number): Promise<BoundedList> {
  return listBounded(vm, `/rest/submission/finish_time/${seg(`${from}~${to}`)}`, {
    limit, idKey: 'submission_id', ...(verdict ? { query: { submission_verdict: verdict } } : {}), ...(lastId !== undefined ? { lastId } : {}), endpoint: 'GET submission/finish_time/{range}',
  });
}
