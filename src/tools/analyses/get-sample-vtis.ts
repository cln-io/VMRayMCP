/**
 * get_sample_vtis: VMRay Threat Indicators (behaviour findings) of a sample or of one analysis.
 * GET /rest/sample/{id}/vtis (fallback /threat_indicators on older servers) | GET /rest/analysis/{id}/vtis; each an
 * array or an object holding it (vtiRows; 2026.4.0: /rest/sample/{id}/vtis is `{ status, threat_indicators }`).
 * Per analysis: /rest/analysis/{id}/vtis (vendor code only) first; a 404 for an analysis that exists = the route is
 * absent here (remembered per process): the sample's /vtis, rows whose `analysis_ids` name the analysis (the row shape
 * L14 proved on 2026.4.0). `vti_source` says which served the answer. Cached only when final (sample: a finished
 * submission; analysis: judgeAnalysisFinal). Paged locally.
 */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import type { Source } from '../../mcp/reply.js';
import { analysisVtisRoute, getAnalysisVtis, getSampleThreatIndicators, noteAnalysisVtisRoute, vtiRows, vtiRowsOfAnalysis } from '../../vmray/api/analysis-reads.js';
import { getSampleVtis as fetchSampleVtis } from '../../vmray/api/samples.js';
import type { VmrayReply } from '../../vmray/client.js';
import { VmrayError } from '../../vmray/errors.js';
import { finalFields, loadAnalysis, normalizeVti, notFoundAs, pageReply, readSampleScoped, type FinalFields, type Vti } from '../shared/analysis-state.js';
import type { ToolContext } from '../../mcp/registry.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);
type VtiData = Record<string, unknown> | unknown[];
/** Which read served a per-analysis answer. */
type VtiSource = 'analysis_vtis' | 'sample_vtis_filtered';

/** A 404 / 405 (with or without VMRay's envelope): the route or the object is not there. */
const isAbsent = (e: unknown): boolean => e instanceof VmrayError && (e.kind === 'not_found' || (e.kind === 'http' && (e.status === 404 || e.status === 405)));

/** GET /rest/sample/{id}/vtis, on older servers /threat_indicators (its own not_found then means the sample is unknown). */
async function sampleVtiReply(ctx: ToolContext, sid: number): Promise<VmrayReply<VtiData>> {
  let reply: VmrayReply<VtiData>;
  try {
    reply = await fetchSampleVtis(ctx.vmray, sid);
  } catch (e) {
    if (isAbsent(e)) reply = await getSampleThreatIndicators(ctx.vmray, sid);
    else throw e;
  }
  // An object without a VTI list is refused BEFORE the cache rule sees it
  if (!vtiRows(reply.data)) throw new ToolError('upstream_unavailable', 'VMRay answered with something that is not a VTI list', true);
  return reply;
}

export const getSampleVtis = defineTool({
  name: 'get_sample_vtis',
  title: 'Get VTIs (behaviour findings)',
  description: 'VMRay Threat Indicators (VTIs): the behaviour findings behind a verdict, for a whole sample (sample_id) '
    + 'or one analysis run (analysis_id). Each: category, operation, score (1-5 per finding; 5 = strongest), '
    + 'classifications, threat names, analysis_ids. Sorted by score, strongest first; filter with min_score. '
    + '`verdict_final: false` = still being analysed (findings may grow; not cached). An empty list on a finished '
    + 'sample means no behaviour finding, which is NOT the same as clean (a verdict can come from a child sample). '
    + 'With analysis_id, vti_source says what served it: analysis_vtis (VMRay\'s per-analysis read) or '
    + 'sample_vtis_filtered (the sample\'s VTIs that name this analysis; VMRay versions without the per-analysis read). '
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
    let vtiSource: VtiSource | null = null;
    if (args.sample_id !== undefined) {
      const sid = args.sample_id;
      const r = await readSampleScoped<VtiData>(ctx, {
        key: cacheKey.sampleVtis(sid), kind: 'sample_vtis', sampleId: sid, fresh: args.fresh === true, what: 'VTIs',
        fetch: () => sampleVtiReply(ctx, sid),
      });
      data = r.data; source = r.source; fetchedAt = r.fetched_at; partial = r.state.partial;
      fin = finalFields(r.state.finished, r.state.pending_submission_id, `sample ${sid}`);
    } else {
      const aid = args.analysis_id as number;
      const key = cacheKey.analysisVtis(aid);
      const hit = args.fresh === true ? null : ctx.cache.get<VtiData>(key);
      let finished: boolean | null = true;
      if (hit) {
        data = hit.data; source = 'cache'; fetchedAt = hit.fetchedAt;
        vtiSource = !Array.isArray(hit.data) && hit.data.vti_source === 'sample_vtis_filtered' ? 'sample_vtis_filtered' : 'analysis_vtis';
      } else {
        let reply: VmrayReply<VtiData> | null = null;
        if (analysisVtisRoute(ctx.vmray) !== 'absent') {
          try {
            reply = await getAnalysisVtis(ctx.vmray, aid);
          } catch (e) {
            if (!isAbsent(e)) notFoundAs(e, `analysis ${aid}`, { analysis_id: aid });
          }
        }
        // the record: finality (cache rule), and on the fallback the sample; an unknown analysis is not_found here
        const loaded = await loadAnalysis(ctx, aid);
        finished = loaded.finished;
        let project: ((d: VtiData) => VtiData) | undefined;
        if (reply) {
          noteAnalysisVtisRoute(ctx.vmray, 'present');
          if (!vtiRows(reply.data)) throw new ToolError('upstream_unavailable', 'VMRay answered with something that is not a VTI list', true);
          vtiSource = 'analysis_vtis';
        } else {
          // 404 for an analysis that exists: no per-analysis route on this VMRay (remembered for the process)
          noteAnalysisVtisRoute(ctx.vmray, 'absent');
          const sid = loaded.analysis.sample_id;
          if (sid === null) throw new ToolError('upstream_unavailable', `VMRay has no per-analysis VTI read and the record of analysis ${aid} names no sample; use get_analysis_summary { analysis_id: ${aid} }`, false, { analysis_id: aid });
          reply = await sampleVtiReply(ctx, sid);
          project = d => ({ threat_indicators: vtiRowsOfAnalysis(vtiRows(d) ?? [], aid), vti_source: 'sample_vtis_filtered' });
          vtiSource = 'sample_vtis_filtered';
        }
        ctx.cache.put<VtiData, VtiData>(key, reply, { kind: 'analysis_vtis', sampleId: null, final: finished === true, ...(project ? { project } : {}) });
        data = project ? project(reply.data) : reply.data;
        source = 'live'; fetchedAt = reply.fetchedAt;
      }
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
      ...(vtiSource ? { vti_source: vtiSource } : {}),
      source, fetched_at: fetchedAt,
      follow_up: args.sample_id !== undefined ? [`get_sample_mitre { sample_id: ${args.sample_id} }`, `get_sample_iocs { sample_id: ${args.sample_id} }`] : [`get_analysis_summary { analysis_id: ${args.analysis_id} }`],
    });
  },
});
