/**
 * list_analyses: the analyses of a sample or of a submission (bounded).
 * GET /rest/analysis/sample/{id} | /rest/analysis/submission/{id} via listBounded. Not cached (a re-analysis adds
 * rows); each row carries whether it is finished (judgeAnalysisFinal: its own status word, else its parent
 * submission + a result field) and `finished_by`. analysis_user_email is never carried.
 */
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { listAnalysesOf } from '../../vmray/api/analysis-reads.js';
import { listSampleSubmissions } from '../../vmray/api/submissions.js';
import { VmrayError } from '../../vmray/errors.js';
import { bool, int, normalizeAnalysis, obj, type Analysis } from '../../vmray/types.js';
import { afterIdReply, judgeAnalysisFinal, needsSubmissionState, notFoundAs, submissionFinishedOf } from '../shared/analysis-state.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);

export const listAnalyses = defineTool({
  name: 'list_analyses',
  title: 'List analyses',
  description: 'The analyses (analyzer runs) of one sample or one submission, ordered by analysis id ascending. Each '
    + 'row: analysis_id, analyzer (Dynamic | Web | Static), job type and status, `finished` (true | false | null = '
    + 'unknown) and `finished_by` (job_status | submission_finished: VMRay gave no status, the parent submission is '
    + 'finished and the row carries a result), VM, platform, verdict (unknown is NOT clean; a running row\'s verdict is not final), vti_score (0-100 '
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
    // Rows without a status word of their own (VMRay 2026.4.0) are judged by their parent submission: one listing
    // call for a sample, one submission read for a submission; only when some row needs it
    const raws = page.items.map(r => obj(r)).filter((r): r is Record<string, unknown> => r !== null && normalizeAnalysis(r, ctx.vmray.baseUrl) !== null);
    const subFinished = new Map<number, boolean | null>();
    const partial: string[] = [];
    if (raws.some(needsSubmissionState)) {
      if (args.submission_id !== undefined) subFinished.set(args.submission_id, await submissionFinishedOf(ctx, args.submission_id));
      else {
        try {
          const listing = await listSampleSubmissions(ctx.vmray, args.sample_id as number);
          for (const row of listing.data) { const sid = int(obj(row)?.submission_id); if (sid !== null) subFinished.set(sid, bool(obj(row)?.submission_finished)); }
        } catch (e) {
          if (e instanceof VmrayError && (e.kind === 'aborted' || e.kind === 'auth')) throw e;
          partial.push('submissions');
        }
      }
    }
    const rows = raws.map(row => {
      // A submission's own list: its rows belong to it even when a row does not repeat the id
      const r = int(row.analysis_submission_id) === null && args.submission_id !== undefined ? { ...row, analysis_submission_id: args.submission_id } : row;
      const a = normalizeAnalysis(r, ctx.vmray.baseUrl) as Analysis;
      const sid = int(r.analysis_submission_id);
      const judged = judgeAnalysisFinal(r, sid === null ? null : subFinished.get(sid) ?? null);
      return { ...a, finished: judged.finished, finished_by: judged.rule };
    });
    const running = rows.filter(r => r.finished === false).length;
    const unknown = rows.filter(r => r.finished === null).length;
    const filter = args.sample_id !== undefined ? `sample_id: ${args.sample_id}` : `submission_id: ${args.submission_id}`;
    return afterIdReply(rows, page.more, limit, r => r.analysis_id, id => `list_analyses { ${filter}, limit: ${limit}, after_id: ${id} }`, {
      running_count: running,
      ...(partial.length ? { partial } : {}),
      ...(running || unknown ? { note: `${running} analysis(es) still running${unknown ? `, ${unknown} with an unknown state` : ''}: their verdicts are not final` } : {}),
      source: 'live', fetched_at: page.fetchedAt,
      follow_up: rows.length ? [`get_analysis_summary { analysis_id: ${rows[0].analysis_id} }`, `get_sample_vtis { analysis_id: ${rows[0].analysis_id} }`] : [],
    });
  },
});
