/**
 * list_submissions: a bounded page of submissions, all or filtered by sample / parent submission.
 * GET /rest/submission[?submission_sample_id= | ?submission_parent_submission_id=] via listBounded. Lists are not
 * cached (a new submission changes them); every row says whether its own verdict is final.
 */
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { listSubmissions as fetchList } from '../../vmray/api/submission-lists.js';
import { afterIdReply, normalizeSubmissionRow, notFoundAs, type SubmissionRow } from '../shared/analysis-state.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);

export const listSubmissions = defineTool({
  name: 'list_submissions',
  title: 'List submissions',
  description: 'A bounded page of VMRay submissions. Default order: submission id ascending (oldest first: VMRay\'s only '
    + 'verified order), paged with after_id = the last id returned (`next` is the literal call). THE MOST RECENT N: one '
    + 'call with order: "newest", limit: N (one page only, no after_id; error unsupported = this VMRay cannot sort '
    + 'newest first: then use list_submissions_finished { from, to } over a recent window, e.g. the last 24 hours). '
    + 'Filter by sample_id (every submission of one sample: who is still running) or by parent_submission_id (child '
    + 'submissions, VMRay >= 4.2), or none (the whole account). Each row: state (finished | running, _with_errors), '
    + 'verdict_final, verdict (unknown is NOT clean; a running row\'s verdict is not final), score, sample_id, tags, '
    + 'web_url. Args: sample_id | parent_submission_id, limit (1-100, default 20), order ("oldest" default | "newest"), '
    + 'after_id (oldest-first only).',
  input: z.object({
    sample_id: ID.optional().describe('Only submissions of this sample.'),
    parent_submission_id: ID.optional().describe('Only child submissions of this submission (VMRay >= 4.2).'),
    limit: z.number().int().min(1).max(100).optional().describe('Rows per page (1-100, default 20).'),
    order: z.enum(['oldest', 'newest']).optional().describe('"oldest" (default, pageable) or "newest" (one page, most recent first; only where VMRay supports it).'),
    after_id: z.number().int().min(0).max(2 ** 53 - 1).optional().describe('Continue after this submission id (from `next`; oldest-first only).'),
  }),
  limit: { min: 1, max: 100, default: 20 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    if (args.sample_id !== undefined && args.parent_submission_id !== undefined) throw new ToolError('invalid_argument', 'give at most one of sample_id or parent_submission_id');
    const limit = args.limit ?? 20;
    const newest = args.order === 'newest';
    if (newest && args.after_id !== undefined) throw new ToolError('invalid_argument', 'after_id pages the oldest-first order only; order: "newest" is one page (raise limit, max 100, for more)');
    let page;
    try {
      page = await fetchList(ctx.vmray, { ...(args.sample_id !== undefined ? { sampleId: args.sample_id } : {}), ...(args.parent_submission_id !== undefined ? { parentSubmissionId: args.parent_submission_id } : {}) }, limit, args.after_id, newest ? 'desc' : undefined);
    } catch (e) {
      notFoundAs(e, args.sample_id !== undefined ? `sample ${args.sample_id}` : args.parent_submission_id !== undefined ? `submission ${args.parent_submission_id}` : 'submission list', {});
    }
    const rows = page.items.map(r => normalizeSubmissionRow(r, ctx.vmray.baseUrl)).filter((x): x is SubmissionRow => x !== null);
    const running = rows.filter(r => !r.finished).length;
    const filter = args.sample_id !== undefined ? `sample_id: ${args.sample_id}, ` : args.parent_submission_id !== undefined ? `parent_submission_id: ${args.parent_submission_id}, ` : '';
    const out = afterIdReply(rows, page.more, limit, r => r.submission_id, id => `list_submissions { ${filter}limit: ${limit}, after_id: ${id} }`, {
      order: newest ? 'submission_id descending (newest first; one page, no next)' : 'submission_id ascending (oldest first)',
      running_count: running,
      ...(running ? { note: `${running} submission(s) on this page are still running: their verdicts are not final` } : {}),
      ...(rows.length < page.items.length ? { skipped_unreadable: page.items.length - rows.length } : {}),
      source: 'live', fetched_at: page.fetchedAt,
      follow_up: rows.length ? [`get_submission { submission_id: ${rows[0].submission_id} }`] : [],
    });
    // Newest first is one page: no verified cursor walks back in time, so there is no `next` (truncated stays honest)
    if (newest) {
      out.next = null;
      if (page.more) out.newest_first_note = 'one page only: for older submissions raise limit (max 100) or page oldest first with after_id';
    }
    return out;
  },
});
