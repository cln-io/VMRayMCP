/**
 * get_sample_mitre: MITRE ATT&CK techniques of a sample. GET /rest/sample/{id}/mitre_attack (an array or an object
 * holding it, mitreRows()); cached only when final.
 */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { getSampleMitre as fetchSampleMitre, mitreRows } from '../../vmray/api/samples.js';
import { finalFields, normalizeMitre, pageReply, readSampleScoped, type Mitre } from '../shared/analysis-state.js';

const notAList = (sid: number): ToolError => new ToolError('upstream_unavailable', 'VMRay answered with something that is not a MITRE ATT&CK technique list', true, { sample_id: sid });

export const getSampleMitre = defineTool({
  name: 'get_sample_mitre',
  title: 'Get MITRE ATT&CK techniques',
  description: 'MITRE ATT&CK techniques VMRay mapped from a sample\'s behaviour: technique_id (e.g. T1566.001), '
    + 'technique name, tactic id and name, analysis_ids. Sorted by tactic then technique; `tactics` counts techniques '
    + 'per tactic. `verdict_final: false` = still being analysed (not cached). An empty list is not the same as clean. '
    + 'Args: sample_id, limit (1-100, default 50), offset, fresh.',
  input: z.object({
    sample_id: z.number().int().positive().max(2 ** 53 - 1).describe('VMRay sample id.'),
    limit: z.number().int().min(1).max(100).optional().describe('Techniques per page (1-100, default 50).'),
    offset: z.number().int().min(0).max(100_000).optional().describe('Skip this many techniques (from `next`).'),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read VMRay live.'),
  }),
  limit: { min: 1, max: 100, default: 50 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    const sid = args.sample_id;
    const limit = args.limit ?? 50;
    const r = await readSampleScoped<Record<string, unknown> | unknown[]>(ctx, {
      key: cacheKey.sampleMitre(sid), kind: 'sample_mitre', sampleId: sid, fresh: args.fresh === true, what: 'MITRE ATT&CK techniques',
      // A reply without a technique list is refused BEFORE the cache rule sees it (never cache a shape we cannot read)
      fetch: async () => {
        const reply = await fetchSampleMitre(ctx.vmray, sid);
        if (!mitreRows(reply.data)) throw notAList(sid);
        return reply;
      },
    });
    const rows = mitreRows(r.data);
    if (!rows) throw notAList(sid);
    const all = rows.map(normalizeMitre).filter((m): m is Mitre => m !== null)
      .sort((a, b) => (a.tactic_id ?? '~').localeCompare(b.tactic_id ?? '~') || a.technique_id.localeCompare(b.technique_id));
    const tactics: Record<string, number> = {};
    for (const m of all) { const k = m.tactic_name ?? m.tactic_id ?? 'unknown'; tactics[k] = (tactics[k] ?? 0) + 1; }
    ctx.history.record({ action: 'fetch', objectType: 'sample', objectId: sid, sampleId: sid, source: r.source, summary: { techniques: all.length } });
    return pageReply(all, args.offset ?? 0, limit, o => `get_sample_mitre { sample_id: ${sid}, limit: ${limit}, offset: ${o} }`, {
      sample_id: sid,
      tactics,
      ...finalFields(r.state.finished, r.state.pending_submission_id, `sample ${sid}`),
      ...(r.state.partial.length ? { partial: r.state.partial } : {}),
      source: r.source, fetched_at: r.fetched_at,
      follow_up: [`get_sample_vtis { sample_id: ${sid} }`],
    });
  },
});
