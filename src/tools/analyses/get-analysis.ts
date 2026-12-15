/** get_analysis: one analysis (analyzer run). GET /rest/analysis/{id}; cached only when judgeAnalysisFinal says finished. */
import { z } from 'zod';
import { defineTool } from '../../mcp/registry.js';
import { finalFields, loadAnalysis, verdictNote } from '../shared/analysis-state.js';

export const getAnalysis = defineTool({
  name: 'get_analysis',
  title: 'Get analysis',
  description: 'One VMRay analysis (one analyzer run on a sample: Dynamic = a VM run, Web = browsing a URL, Static) by '
    + 'analysis_id: analyzer, job type and status, VM and platform, verdict (malicious | suspicious | clean | unknown; '
    + 'unknown is NOT clean), vti_score (0-100 evidence of this run), YARA match count, result text, quota type, whether '
    + 'the child-sample cap cut the run short, sample_id, submission_id, web_url. `verdict_final: false` = the job is '
    + 'still running or its state is unknown (not cached). `finished_by` says how it was judged: `job_status` (the '
    + 'record\'s own status) or `submission_finished` (VMRay gave no status: its submission is finished and the record '
    + 'carries a result). Args: analysis_id, fresh.',
  input: z.object({
    analysis_id: z.number().int().positive().max(2 ** 53 - 1).describe('VMRay analysis id.'),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read VMRay live.'),
  }),
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    const a = await loadAnalysis(ctx, args.analysis_id, { fresh: args.fresh === true });
    const fin = finalFields(a.finished, null, 'this analysis');
    const vnote = fin.note ?? verdictNote(a.analysis.verdict, true);
    ctx.history.record({
      action: 'fetch', objectType: 'analysis', objectId: a.analysis.analysis_id, sampleId: a.analysis.sample_id, verdict: a.analysis.verdict,
      source: a.source, summary: { analyzer: a.analysis.analyzer, finished: a.finished, vti_score: a.analysis.vti_score },
    });
    const id = a.analysis.analysis_id;
    return {
      found: true,
      analysis: a.analysis,
      ...fin,
      ...(a.finished_by && a.finished_by !== 'cache' ? { finished_by: a.finished_by } : {}),
      ...(vnote ? { note: vnote } : {}),
      source: a.source,
      fetched_at: a.fetched_at,
      follow_up: [
        `get_sample_vtis { analysis_id: ${id} } for the behaviour this run saw`,
        `get_analysis_summary { analysis_id: ${id} } for processes, network, files and MITRE of this run`,
        ...(a.analysis.sample_id !== null ? [`get_sample { sample_id: ${a.analysis.sample_id} }`] : []),
      ],
    };
  },
});
