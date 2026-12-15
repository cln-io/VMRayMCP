/**
 * get_analysis_summary: a BOUNDED digest of one analysis's summary file, never the raw multi-megabyte document.
 * GET /rest/analysis/{id} (existence + finished?) then GET /rest/analysis/{id}/archive/logs/summary_v2.json
 * (fallback logs/summary.json on a VMRay "not found"). The file is read with VMRAY_MCP_MAX_REPORT_BYTES, parsed into
 * the digest of src/tools/shared/summary-digest.ts, and the digest (not the file) is cached when the analysis is
 * finished. Each section is paged with its own limit and `truncated`; the reply is fitted to the byte budget.
 */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { ToolError, fromVmrayError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { fitBudget, paged, type Source } from '../../mcp/reply.js';
import { getAnalysisSummaryFile, type SummaryFile } from '../../vmray/api/analysis-summary.js';
import type { VmrayReply } from '../../vmray/client.js';
import { VmrayError } from '../../vmray/errors.js';
import { finalFields, loadAnalysis, verdictNote } from '../shared/analysis-state.js';
import { digestSummary, LIST_SECTIONS, SUMMARY_SECTIONS, type SummaryDigest } from '../shared/summary-digest.js';

const isNotFound = (e: unknown): boolean => e instanceof VmrayError && e.kind === 'not_found';

export const getAnalysisSummary = defineTool({
  name: 'get_analysis_summary',
  title: 'Get analysis summary (digest)',
  description: 'A bounded digest of one analysis run\'s summary file (VMRay summary_v2.json, or summary.json on older '
    + 'servers), never the raw file; the one tool for the summary file. Sections (pick with `sections`, default all): overview (verdict: unknown is NOT '
    + 'clean, VTI summary score, classifications, threat names, run metadata), vtis (behaviour findings, strongest first), '
    + 'mitre (ATT&CK techniques with tactics), network (domains / IPs / URLs contacted, malicious first), files (created / '
    + 'dropped / extracted files: name, sha256, verdict, archive_path), processes (image, command line, why monitored), '
    + 'remarks (analyzer errors and warnings). Every list section is paged: { total, returned, truncated, next_offset, '
    + 'items }; page ONE section with sections: ["<name>"] + offset. `verdict_final: false` = the analysis is still '
    + 'running or its state is unknown (not cached). Args: analysis_id, sections, limit (1-50 per section, default 10), '
    + 'offset (needs exactly one list section), fresh.',
  input: z.object({
    analysis_id: z.number().int().positive().max(2 ** 53 - 1).describe('VMRay analysis id (list_analyses gives them).'),
    sections: z.array(z.enum(SUMMARY_SECTIONS)).min(1).max(SUMMARY_SECTIONS.length).optional().describe('Sections to return (default all).'),
    limit: z.number().int().min(1).max(50).optional().describe('Items per list section (1-50, default 10).'),
    offset: z.number().int().min(0).max(100_000).optional().describe('Skip this many items of the ONE list section asked for (from next_offset).'),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read VMRay live.'),
  }),
  limit: { min: 1, max: 50, default: 10 },
  group: 'analyses',
  kind: 'read',
  timeoutMs: 90_000,
  handler: async (ctx, args) => {
    const id = args.analysis_id;
    const wanted = new Set(args.sections ?? SUMMARY_SECTIONS);
    const lists = LIST_SECTIONS.filter(s => wanted.has(s));
    const offset = args.offset ?? 0;
    if (offset > 0 && lists.length !== 1) throw new ToolError('invalid_argument', 'offset pages one section: give sections with exactly one list section, e.g. sections: ["files"]');
    const limit = args.limit ?? 10;

    const a = await loadAnalysis(ctx, id, { fresh: args.fresh === true });
    const key = cacheKey.analysisSummary(id);
    let digest: SummaryDigest | null = null;
    let source: Source = 'live';
    let fetchedAt = '';
    if (args.fresh !== true) {
      const hit = ctx.cache.get<SummaryDigest>(key);
      if (hit) { digest = hit.data; source = 'cache'; fetchedAt = hit.fetchedAt; }
    }
    if (!digest) {
      const maxBytes = ctx.config.features.maxReportBytes;
      let file: SummaryFile;
      try {
        try {
          file = await getAnalysisSummaryFile(ctx.vmray, id, 'v2', maxBytes);
        } catch (e) {
          if (!isNotFound(e)) throw e;
          file = await getAnalysisSummaryFile(ctx.vmray, id, 'v1', maxBytes);
        }
      } catch (e) {
        if (isNotFound(e)) {
          throw new ToolError('not_found', a.finished === false
            ? `analysis ${id} has no summary yet: it is still running; try again when get_analysis says finished`
            : `analysis ${id} has no summary file (some analyzers, e.g. static or reputation-only runs, write none)`, false, { analysis_id: id });
        }
        if (e instanceof VmrayError) throw fromVmrayError(e, `the summary of analysis ${id}`);
        throw e;
      }
      digest = digestSummary(file.doc, file.version, file.bytes);
      fetchedAt = file.fetchedAt;
      if (a.finished === true) {
        // The summary is served raw (no VMRay envelope), so it cannot arrive as a VmrayReply. It passed the summary
        // shape check (isSummary: a proxy page or error envelope is refused there), and only the digest is stored.
        const reply = { data: digest, fetchedAt, continuationId: null } as unknown as VmrayReply<SummaryDigest>;
        ctx.cache.put(key, reply, { kind: 'analysis_summary', sampleId: a.analysis.sample_id, final: true });
      }
    }

    const fin = finalFields(source === 'cache' ? true : a.finished, null, `analysis ${id}`);
    const out: Record<string, unknown> = {
      analysis: {
        analysis_id: id, sample_id: a.analysis.sample_id, submission_id: a.analysis.submission_id,
        analyzer: a.analysis.analyzer_label ?? a.analysis.analyzer, verdict: a.analysis.verdict, vti_score: a.analysis.vti_score, web_url: a.analysis.web_url,
      },
      summary_version: digest.version,
      summary_bytes: digest.bytes,
      ...fin,
    };
    if (wanted.has('overview')) {
      out.overview = digest.overview;
      const note = verdictNote(digest.overview.verdict as never, fin.verdict_final);
      if (note && !fin.note) out.note = note;
    }
    const totals: Record<string, { total: number; skipped: number; stored: number }> = {};
    for (const s of lists) {
      const d = digest[s];
      const sec = paged(d.items, offset, limit);
      // The digest keeps STORE_MAX items: when the file had more, say so and say the total is the file's
      sec.total = Math.max(sec.total, d.total);
      sec.truncated = sec.truncated || d.total > offset + sec.returned;
      sec.next_offset = sec.truncated && offset + sec.returned < d.items.length ? offset + sec.returned : null;
      out[s] = sec;
      totals[s] = { total: d.total, skipped: d.skipped, stored: d.items.length };
    }
    const capped = lists.filter(s => digest[s].total > digest[s].items.length);
    out.section_totals = totals;
    if (capped.length) out.capped_sections = capped.map(s => `${s}: only the first ${digest[s].items.length} of ${digest[s].total} are available here (strongest / malicious first)`);
    out.source = source;
    out.fetched_at = fetchedAt;
    // `next` = the literal call for the next page of the first cut section; the other cut sections in more_pages
    const pages = lists.filter(s => (out[s] as { next_offset: number | null }).next_offset !== null)
      .map(s => `get_analysis_summary { analysis_id: ${id}, sections: ["${s}"], limit: ${limit}, offset: ${(out[s] as { next_offset: number }).next_offset} }`);
    out.next = pages[0] ?? null;
    if (pages.length > 1) out.more_pages = pages.slice(1);
    out.follow_up = [
      `get_sample_vtis { analysis_id: ${id} }`,
      ...(a.analysis.sample_id !== null ? [`get_sample { sample_id: ${a.analysis.sample_id} }`] : []),
    ];
    ctx.history.record({
      action: 'fetch', objectType: 'analysis', objectId: id, sampleId: a.analysis.sample_id, verdict: String(digest.overview.verdict),
      source, summary: { summary_version: digest.version, vtis: digest.vtis.total, files: digest.files.total, network: digest.network.total },
    });
    return fitBudget(out, [...lists], k => `get_analysis_summary { analysis_id: ${id}, sections: ["${k}"], limit: ${Math.max(1, Math.floor(limit / 2))} }`, ctx.budgetBytes);
  },
});

