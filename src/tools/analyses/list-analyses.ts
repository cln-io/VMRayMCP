/**
 * list_analyses: the analyses of a sample or of a submission (bounded).
 * GET /rest/analysis/sample/{id} | /rest/analysis/submission/{id} via listBounded. Not cached (a re-analysis adds
 * rows); each row carries whether its own job is finished. analysis_user_email is never carried.
 */
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { listAnalysesOf } from '../../vmray/api/analysis-reads.js';
import { normalizeAnalysis, type Analysis } from '../../vmray/types.js';
import { afterIdReply, analysisFinished, notFoundAs } from '../shared/analysis-state.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);

export const listAnalyses = defineTool({
  name: 'list_analyses',
  title: 'List analyses',
  description: 'The analyses (analyzer runs) of one sample or one submission, ordered by analysis id ascending. Each '
    + 'row: analysis_id, analyzer (Dynamic | Web | Static), job type and status, `finished` (true | false | null = '
    + 'unknown), VM, platform, verdict (unknown is NOT clean; a running row\'s verdict is not final), vti_score (0-100 '
    + 'evidence of that run), quota type, recursion-cap flag, web_url. No submitter addresses. Page with after_id. '
    + 'Args: sample_id | submission_id (exactly one), limit (1-100, default 20), after_id.',
  input: z.object({
    sample_id: ID.optional().describe('Analyses of this sample.'),
    submission_id: ID.optional().describe('Analyses of this submission.'),
    limit: z.number().int().min(1).max(100).optional().describe('Rows per page (1-100, default 20).'),
    after_id: z.number().int().min(0).max(2 ** 53 - 1).optional().describe('Continue after this analysis id (from `next`).'),
  }),
  limit: { min: 1, max: 100, default: 20 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    if ((args.sample_id === undefined) === (args.submission_id === undefined)) throw new ToolError('invalid_argument', 'give exactly one of sample_id or submission_id');
    const limit = args.limit ?? 20;
    const of = args.sample_id !== undefined ? { sampleId: args.sample_id } : { submissionId: args.submission_id as number };
    const what = args.sample_id !== undefined ? `sample ${args.sample_id}` : `submission ${args.submission_id}`;
    let page;
    try {
      page = await listAnalysesOf(ctx.vmray, of, limit, args.after_id);
    } catch (e) {
      notFoundAs(e, what, args.sample_id !== undefined ? { sample_id: args.sample_id } : { submission_id: args.submission_id });
    }
    const rows = page.items.map(r => normalizeAnalysis(r, ctx.vmray.baseUrl)).filter((x): x is Analysis => x !== null)
      .map(a => ({ ...a, finished: analysisFinished(a.job_status) }));
    const running = rows.filter(r => r.finished === false).length;
    const unknown = rows.filter(r => r.finished === null).length;
    const filter = args.sample_id !== undefined ? `sample_id: ${args.sample_id}` : `submission_id: ${args.submission_id}`;
    return afterIdReply(rows, page.more, limit, r => r.analysis_id, id => `list_analyses { ${filter}, limit: ${limit}, after_id: ${id} }`, {
      running_count: running,
      ...(running || unknown ? { note: `${running} analysis(es) still running${unknown ? `, ${unknown} with an unknown state` : ''}: their verdicts are not final` } : {}),
      source: 'live', fetched_at: page.fetchedAt,
      follow_up: rows.length ? [`get_analysis_summary { analysis_id: ${rows[0].analysis_id} }`, `get_sample_vtis { analysis_id: ${rows[0].analysis_id} }`] : [],
    });
  },
});
