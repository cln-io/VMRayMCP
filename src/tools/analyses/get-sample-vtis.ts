/**
 * get_sample_vtis: VMRay Threat Indicators (behaviour findings) of a sample or of one analysis.
 * GET /rest/sample/{id}/vtis (fallback /threat_indicators on older servers) | GET /rest/analysis/{id}/vtis; each an
 * array or an object holding it (vtiRows; production 2026.4.0 refused the array-only read of /vtis, shape unverified).
 * Cached only when final (sample: a finished submission; analysis: its job finished). Paged locally.
 */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import type { Source } from '../../mcp/reply.js';
import { getAnalysisVtis, getSampleThreatIndicators, vtiRows } from '../../vmray/api/analysis-reads.js';
import { getSampleVtis as fetchSampleVtis } from '../../vmray/api/samples.js';
import type { VmrayReply } from '../../vmray/client.js';
import { VmrayError } from '../../vmray/errors.js';
import { finalFields, loadAnalysis, normalizeVti, notFoundAs, pageReply, readSampleScoped, type FinalFields, type Vti } from '../shared/analysis-state.js';
import { readThrough } from '../shared/sample-state.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);
type VtiData = Record<string, unknown> | unknown[];

export const getSampleVtis = defineTool({
  name: 'get_sample_vtis',
  title: 'Get VTIs (behaviour findings)',
  description: 'VMRay Threat Indicators (VTIs): the behaviour findings behind a verdict, for a whole sample (sample_id) '
    + 'or one analysis run (analysis_id). Each: category, operation, score (1-5 per finding; 5 = strongest), '
    + 'classifications, threat names, analysis_ids. Sorted by score, strongest first; filter with min_score. '
    + '`verdict_final: false` = still being analysed (findings may grow; not cached). An empty list on a finished '
    + 'sample means no behaviour finding, which is NOT the same as clean (a verdict can come from a child sample). '
    + 'Args: sample_id | analysis_id (exactly one), min_score (1-5), limit (1-100, default 30), offset, fresh.',
  input: z.object({
    sample_id: ID.optional().describe('VTIs of this sample (all its analyses).'),
    analysis_id: ID.optional().describe('VTIs of this one analysis.'),
    min_score: z.number().int().min(1).max(5).optional().describe('Only findings with at least this score.'),
    limit: z.number().int().min(1).max(100).optional().describe('Findings per page (1-100, default 30).'),
    offset: z.number().int().min(0).max(100_000).optional().describe('Skip this many findings (from `next`).'),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read VMRay live.'),
  }),
  limit: { min: 1, max: 100, default: 30 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    if ((args.sample_id === undefined) === (args.analysis_id === undefined)) throw new ToolError('invalid_argument', 'give exactly one of sample_id or analysis_id');
    const limit = args.limit ?? 30;
    const offset = args.offset ?? 0;
    let data: VtiData;
    let fin: FinalFields;
    let source: Source;
    let fetchedAt: string;
    let partial: string[] = [];
    if (args.sample_id !== undefined) {
      const sid = args.sample_id;
      const r = await readSampleScoped<VtiData>(ctx, {
        key: cacheKey.sampleVtis(sid), kind: 'sample_vtis', sampleId: sid, fresh: args.fresh === true, what: 'VTIs',
        fetch: async (): Promise<VmrayReply<VtiData>> => {
          let reply: VmrayReply<VtiData>;
          try {
            reply = await fetchSampleVtis(ctx.vmray, sid);
          } catch (e) {
            // Older servers: /vtis absent → /threat_indicators (its own not_found then means the sample is unknown)
            if (e instanceof VmrayError && (e.kind === 'not_found' || (e.kind === 'http' && (e.status === 404 || e.status === 405)))) reply = await getSampleThreatIndicators(ctx.vmray, sid);
            else throw e;
          }
          // An object without a VTI list is refused BEFORE the cache rule sees it
          if (!vtiRows(reply.data)) throw new ToolError('upstream_unavailable', 'VMRay answered with something that is not a VTI list', true);
          return reply;
        },
      });
      data = r.data; source = r.source; fetchedAt = r.fetched_at; partial = r.state.partial;
      fin = finalFields(r.state.finished, r.state.pending_submission_id, `sample ${sid}`);
    } else {
      const aid = args.analysis_id as number;
      let finished: boolean | null = true;
      let r;
      try {
        r = await readThrough<VtiData>(ctx, {
          key: cacheKey.analysisVtis(aid), kind: 'analysis_vtis', sampleId: null, fresh: args.fresh === true,
          fetch: () => getAnalysisVtis(ctx.vmray, aid),
          isFinal: async () => { finished = (await loadAnalysis(ctx, aid)).finished; return finished === true; },
        });
      } catch (e) {
        notFoundAs(e, `analysis ${aid}`, { analysis_id: aid });
      }
      data = r.data; source = r.source; fetchedAt = r.fetched_at;
      fin = finalFields(finished, null, `analysis ${aid}`);
    }
    const rows = vtiRows(data);
    if (!rows) throw new ToolError('upstream_unavailable', 'VMRay answered with something that is not a VTI list', true);
    const all = rows.map(normalizeVti).filter((v): v is Vti => v !== null)
      .filter(v => args.min_score === undefined || (v.score ?? 0) >= args.min_score)
      .sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
    const target = args.sample_id !== undefined ? `sample_id: ${args.sample_id}` : `analysis_id: ${args.analysis_id}`;
    ctx.history.record({ action: 'fetch', objectType: args.sample_id !== undefined ? 'sample' : 'analysis', objectId: args.sample_id ?? args.analysis_id, sampleId: args.sample_id ?? null, source, summary: { vtis: all.length } });
    return pageReply(all, offset, limit, o => `get_sample_vtis { ${target}${args.min_score ? `, min_score: ${args.min_score}` : ''}, limit: ${limit}, offset: ${o} }`, {
      ...fin,
      max_score: all.length ? all[0].score : null,
      ...(partial.length ? { partial } : {}),
      source, fetched_at: fetchedAt,
      follow_up: args.sample_id !== undefined ? [`get_sample_mitre { sample_id: ${args.sample_id} }`, `get_sample_iocs { sample_id: ${args.sample_id} }`] : [`get_analysis_summary { analysis_id: ${args.analysis_id} }`],
    });
  },
});
