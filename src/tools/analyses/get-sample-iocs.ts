/**
 * get_sample_iocs: indicators of compromise of a sample, grouped by category, filterable by verdict.
 * GET /rest/sample/{id}/iocs (`data.iocs` keyed by category, or the legacy flat shape: read by iocCategories(); cached
 * raw, only when the sample is final, and read through the same reader) or, with all_artifacts,
 * GET /rest/sample/{id}/iocs?all_artifacts=true (IOCs + non-IOC artifacts; always live; same reader).
 * The verdict filter is applied here on VMRay's own per-IOC verdict (same result as /iocs/verdict/{v}, one cache entry).
 */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { paged, type PagedSection, type Source } from '../../mcp/reply.js';
import { getSampleIocsAllArtifacts } from '../../vmray/api/analysis-reads.js';
import { getSampleIocs as fetchSampleIocs, IOC_CATEGORY_RE, iocCategories, type IocShape } from '../../vmray/api/samples.js';
import { obj, type Verdict } from '../../vmray/types.js';
import { finalFields, normalizeIoc, notFoundAs, readSampleScoped, type FinalFields, type Ioc } from '../shared/analysis-state.js';
import { sampleFinal } from '../shared/sample-state.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);
const VERDICTS = ['malicious', 'suspicious', 'unknown', 'clean'] as const;
const RANK: Record<Verdict, number> = { malicious: 0, suspicious: 1, unknown: 2, clean: 3 };
const MAX_CATEGORIES = 20;

export const getSampleIocs = defineTool({
  name: 'get_sample_iocs',
  title: 'Get IOCs',
  description: 'Indicators of compromise VMRay found for a sample, grouped by category (urls, domains, ips, files, '
    + 'emails, filenames, mutexes, registry, processes, ...). Each: value, verdict (malicious | suspicious | '
    + 'unknown | clean — VMRay lists benign infrastructure too, so never present every IOC as malicious; unknown is NOT '
    + 'clean), is_ioc (VMRay\'s flag; false = a plain artifact), severity, classifications, threat names, sha256 '
    + '(files), analysis_ids; URL rows also: methods, content_types, referrers(_count), original_urls(_count), sources '
    + '(e.g. Web Engine, PCAP), categories (e.g. Contacted, Extracted). Filter with `verdicts` (e.g. '
    + '["malicious","suspicious"]) and `category`; `counts_by_verdict` / `counts_by_category` always cover everything. Each category is paged '
    + '(limit per category); page one category with category + offset. all_artifacts: true adds non-IOC artifacts. '
    + '`verdict_final: false` = still being analysed (not cached). Args: sample_id, verdicts, category, all_artifacts, '
    + 'limit (1-100 per category, default 20), offset (needs category), fresh.',
  input: z.object({
    sample_id: ID.describe('VMRay sample id.'),
    verdicts: z.array(z.enum(VERDICTS)).min(1).max(4).optional().describe('Only IOCs with these verdicts (default: all).'),
    category: z.string().trim().regex(IOC_CATEGORY_RE, 'category is a lower-case IOC category such as domains').optional().describe('Only this category (e.g. domains, urls, files).'),
    all_artifacts: z.boolean().optional().describe('true = include non-IOC artifacts (always read live).'),
    limit: z.number().int().min(1).max(100).optional().describe('Items per category (1-100, default 20).'),
    offset: z.number().int().min(0).max(100_000).optional().describe('Skip this many items of `category` (from `next`).'),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read VMRay live.'),
  }),
  limit: { min: 1, max: 100, default: 20 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    if (args.offset !== undefined && args.offset > 0 && args.category === undefined) throw new ToolError('invalid_argument', 'offset pages one category: give category too');
    const sid = args.sample_id;
    const limit = args.limit ?? 20;
    const offset = args.offset ?? 0;
    let data: unknown;
    let fin: FinalFields;
    let source: Source;
    let fetchedAt: string;
    let partial: string[];
    if (args.all_artifacts === true) {
      let r;
      try {
        r = await getSampleIocsAllArtifacts(ctx.vmray, sid);
      } catch (e) {
        notFoundAs(e, `sample ${sid}`, { sample_id: sid });
      }
      const st = await sampleFinal(ctx, sid);
      data = r.data; source = 'live'; fetchedAt = r.fetchedAt; partial = st.partial;
      fin = finalFields(st.finished, st.pending_submission_id, `sample ${sid}`);
    } else {
      const r = await readSampleScoped<unknown>(ctx, {
        key: cacheKey.sampleIocs(sid), kind: 'sample_iocs', sampleId: sid, fresh: args.fresh === true, what: 'IOCs',
        fetch: () => fetchSampleIocs(ctx.vmray, sid),
      });
      data = r.data; source = r.source; fetchedAt = r.fetched_at; partial = r.state.partial;
      fin = finalFields(r.state.finished, r.state.pending_submission_id, `sample ${sid}`);
    }
    const counts: Record<Verdict, number> = { malicious: 0, suspicious: 0, unknown: 0, clean: 0 };
    const wanted = new Set<Verdict>(args.verdicts ?? VERDICTS);
    const categories: Record<string, PagedSection<Ioc>> = {};
    const read: { shape: IocShape; categories: Record<string, unknown[]> } = iocCategories(data);
    const countsByCategory: Record<string, number> = {};
    let total = 0;
    for (const [name, rows] of Object.entries(read.categories)) {
      const all = rows.map(x => normalizeIoc(obj(x), name)).filter((x): x is Ioc => x !== null);
      for (const i of all) counts[i.verdict]++;
      total += all.length;
      if (all.length && Object.keys(countsByCategory).length < 40) countsByCategory[name] = all.length;
      if (args.category !== undefined && args.category !== name) continue;
      const kept = all.filter(i => wanted.has(i.verdict)).sort((a, b) => RANK[a.verdict] - RANK[b.verdict]);
      if (!kept.length) continue;
      if (Object.keys(categories).length >= MAX_CATEGORIES) continue;
      categories[name] = paged(kept, args.category === name ? offset : 0, limit);
    }
    const truncatedCats = Object.entries(categories).filter(([, s]) => s.truncated).map(([k, s]) => `get_sample_iocs { sample_id: ${sid}, category: "${k}"${args.verdicts ? `, verdicts: ${JSON.stringify(args.verdicts)}` : ''}, limit: ${limit}, offset: ${s.next_offset} }`);
    ctx.history.record({ action: 'fetch', objectType: 'sample', objectId: sid, sampleId: sid, source, summary: { iocs: total, malicious: counts.malicious } });
    return {
      sample_id: sid,
      total,
      counts_by_verdict: counts,
      counts_by_category: countsByCategory,
      categories,
      truncated: truncatedCats.length > 0,
      next: truncatedCats.length ? truncatedCats[0] : null,
      ...(truncatedCats.length > 1 ? { more_pages: truncatedCats.slice(1) } : {}),
      ...(total === 0 ? { empty_note: 'no IOCs listed: that is not the same as clean' } : {}),
      ...fin,
      ...(partial.length ? { partial } : {}),
      reply_shape: read.shape,
      source,
      fetched_at: fetchedAt,
      follow_up: [`get_sample_vtis { sample_id: ${sid} }`, `get_sample_mitre { sample_id: ${sid} }`],
    };
  },
});
