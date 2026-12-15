/**
 * search_submissions: submissions of a URL. GET /rest/submission/search?query=url == "<v>" | url like "<v>".
 * The query is built here from the URL (escaped), never taken raw from the caller. Not cached.
 */
import { z } from 'zod';
import { defineTool } from '../../mcp/registry.js';
import { searchSubmissionsByUrl } from '../../vmray/api/submission-lists.js';
import { afterIdReply, normalizeSubmissionRow, notFoundAs, type SubmissionRow } from '../shared/analysis-state.js';

export const searchSubmissions = defineTool({
  name: 'search_submissions',
  title: 'Search submissions by URL',
  description: 'VMRay submissions of a URL: match exact (url == "<url>", the default) or like (url like "<url>", '
    + 'VMRay\'s substring/pattern match). The search expression is built by this server from the URL (quotes escaped); '
    + 'you cannot pass a raw query. Rows as in list_submissions (state, verdict_final, verdict: unknown is NOT clean, '
    + 'score, sample_id, web_url). An empty list means VMRay has no submission matching it. For the sample record of an '
    + 'exact URL prefer get_sample_by_url. Args: url (<= 2048 chars), match, limit (1-100, default 20), after_id.',
  input: z.object({
    url: z.string().trim().min(3).max(2048).refine(u => ![...u].some(c => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f), 'url must not contain control characters').describe('The URL (exact) or a fragment of it (like).'),
    match: z.enum(['exact', 'like']).optional().describe('exact (default) or like.'),
    limit: z.number().int().min(1).max(100).optional().describe('Rows per page (1-100, default 20).'),
    after_id: z.number().int().min(0).max(2 ** 53 - 1).optional().describe('Continue after this submission id (from `next`).'),
  }),
  limit: { min: 1, max: 100, default: 20 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    const limit = args.limit ?? 20;
    const match = args.match ?? 'exact';
    let page;
    try {
      page = await searchSubmissionsByUrl(ctx.vmray, args.url, match, limit, args.after_id);
    } catch (e) {
      notFoundAs(e, 'submission search', {});
    }
    const rows = page.items.map(r => normalizeSubmissionRow(r, ctx.vmray.baseUrl)).filter((x): x is SubmissionRow => x !== null);
    const running = rows.filter(r => !r.finished).length;
    return afterIdReply(rows, page.more, limit, r => r.submission_id, id => `search_submissions { url: <same url>, match: "${match}", limit: ${limit}, after_id: ${id} }`, {
      match,
      found: rows.length > 0,
      running_count: running,
      ...(running ? { note: `${running} submission(s) are still running: their verdicts are not final` } : {}),
      source: 'live', fetched_at: page.fetchedAt,
      follow_up: rows.length && rows[0].sample_id !== null ? [`get_sample { sample_id: ${rows[0].sample_id} }`] : [],
    });
  },
});
