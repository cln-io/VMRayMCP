/** get_submission: one submission (poll it until finished). GET /rest/submission/{id}; cached only when finished. */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { getSubmission as fetchSubmission } from '../../vmray/api/submissions.js';
import { VmrayError } from '../../vmray/errors.js';
import { bool } from '../../vmray/types.js';
import { normalizeSubmissionRow, verdictNote } from '../shared/analysis-state.js';
import { readThrough } from '../shared/sample-state.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);

export const getSubmission = defineTool({
  name: 'get_submission',
  title: 'Get submission',
  description: 'One VMRay submission (one act of submitting a file or URL) by submission_id: state (finished | running, '
    + 'with or without errors), verdict (malicious | suspicious | clean | unknown; unknown is NOT clean), score (0-100 '
    + 'severity), the sample id, tags, web_url. `verdict_final: false` / `pending: true` = still being analysed: call again '
    + 'later (poll every 30-60 s, not faster); the verdict of a running submission is not final and is never cached. '
    + '`has_errors` while still running is not a failure yet (other analyses may still finish). Unknown or aged-out id = '
    + 'not_found (a just-submitted id can also be not_found for a short while). Args: submission_id, fresh.',
  input: z.object({
    submission_id: ID.describe('VMRay submission id.'),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read VMRay live.'),
  }),
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    const id = args.submission_id;
    let r;
    try {
      r = await readThrough<Record<string, unknown>>(ctx, {
        key: cacheKey.submission(id), kind: 'submission', sampleId: null, fresh: args.fresh === true,
        fetch: () => fetchSubmission(ctx.vmray, id),
        isFinal: d => bool(d.submission_finished) === true,
      });
    } catch (e) {
      if (e instanceof VmrayError && e.kind === 'not_found') {
        throw new ToolError('not_found', `VMRay has no submission ${id} (unknown, aged out, or submitted seconds ago: retry in a minute if you just submitted it)`, false, { submission_id: id });
      }
      throw e;
    }
    const s = normalizeSubmissionRow(r.data, ctx.vmray.baseUrl);
    if (!s) throw new ToolError('upstream_unavailable', 'VMRay answered with something that is not a submission record', true, { submission_id: id });
    ctx.history.record({ action: 'fetch', objectType: 'submission', objectId: id, sampleId: s.sample_id, verdict: s.verdict, source: r.source, summary: { finished: s.finished, has_errors: s.has_errors } });
    const note = !s.finished
      ? (s.has_errors
        ? 'VMRay reports errors while other analyses of this submission still run: not a failure yet, not final; poll again'
        : 'VMRay is still analysing this submission; the verdict and score are not final (not cached)')
      : (s.has_errors ? 'finished with errors: some analyses failed; the verdict covers only the ones that ran' : verdictNote(s.verdict, true));
    const followUp: string[] = s.finished
      ? [
        ...(s.sample_id !== null ? [`get_sample { sample_id: ${s.sample_id}, fresh: true }`] : []),
        `list_analyses { submission_id: ${id} }`,
      ]
      : [`get_submission { submission_id: ${id}, fresh: true } again in 30-60 s`, `get_jobs { submission_id: ${id} } for what is still running`];
    return {
      found: true,
      submission: s,
      verdict_final: s.finished,
      pending: !s.finished,
      ...(note ? { note } : {}),
      source: r.source,
      fetched_at: r.fetched_at,
      follow_up: followUp,
    };
  },
});
