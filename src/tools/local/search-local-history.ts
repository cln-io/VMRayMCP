/**
 * search_local_history: what was looked up, submitted or changed THROUGH THIS SERVER (its own history table; no
 * VMRay call). Answers "has anyone here looked at this hash / sample", "what did I submit yesterday", "which
 * malicious samples were fetched this week". Shared team knowledge: every caller sees every row (the audit trail,
 * list_audit_log, is the one with the own-rows rule). Bounded: limit ≤ 100, keyset paging by before_id, the
 * count capped (total_is_lower_bound).
 */
import { z } from 'zod';
import { storeOf } from '../../cache/index.js';
import { defineTool } from '../../mcp/registry.js';
import { ToolError } from '../../mcp/errors.js';
import { listResult } from '../../mcp/reply.js';
import { parseHash } from '../../vmray/hashes.js';
import { sampleWebUrl, submissionWebUrl, analysisWebUrl } from '../../vmray/types.js';
import { checkWindow, isoTime, nextCall, normTime } from './shared.js';

const LIMIT = { min: 1, max: 100, default: 20 };

export const searchLocalHistory = defineTool({
  name: 'search_local_history',
  title: 'Search local history',
  description: 'This server\'s own record of what was fetched, submitted or changed through it (who, when, which tool, '
    + 'sample/submission ids, sha256, URL, verdict as it was then, cache or live). No VMRay call, free; it only knows what '
    + 'went through this server, so "not in the history" says nothing about VMRay: use get_sample for that. Verdicts here '
    + 'are snapshots: read get_sample for the current one. Filters (all optional, combined with AND): text (substring of id, '
    + 'sha256 or URL), sample_id, sha256, actor (username), tool, action (fetch | submit | manage), object_type, verdict, '
    + 'since / until (ISO). Newest first; limit ≤ 100; older rows with `next` (before_id).',
  input: z.object({
    text: z.string().trim().min(3).max(200).optional().describe('Substring of an object id, sha256 or URL.'),
    sample_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('VMRay sample id.'),
    sha256: z.string().trim().length(64).optional().describe('sha256 of the file (64 hex). The history indexes sha256 only.'),
    actor: z.string().trim().min(1).max(100).optional().describe('Username of whoever made the call.'),
    tool: z.string().trim().regex(/^[a-z][a-z0-9_]{1,63}$/).optional().describe('Tool name, e.g. get_sample or submit_url.'),
    action: z.enum(['fetch', 'submit', 'manage']).optional().describe('fetch = a read, submit = a submission, manage = a tag/delete change.'),
    object_type: z.enum(['sample', 'submission', 'analysis', 'quota', 'other']).optional(),
    verdict: z.enum(['malicious', 'suspicious', 'clean', 'unknown']).optional().describe('Verdict recorded at the time of the call.'),
    since: isoTime('Rows at or after this time'),
    until: isoTime('Rows before this time'),
    limit: z.number().int().optional().describe('Rows per page, 1-100 (default 20).'),
    before_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('Paging: only rows older than this row id (from `next`).'),
  }),
  limit: LIMIT,
  group: 'local',
  kind: 'read',
  handler: async (ctx, args) => {
    let sha256: string | undefined;
    if (args.sha256 !== undefined) {
      const h = parseHash(args.sha256);
      if ('error' in h) throw new ToolError('invalid_argument', `sha256: ${h.error}`);
      sha256 = h.hash;
    }
    const since = normTime('since', args.since);
    const until = normTime('until', args.until);
    checkWindow(since, until);
    const limit = args.limit ?? LIMIT.default;
    const page = storeOf(ctx.cache).history.page({
      text: args.text, sampleId: args.sample_id, sha256, actor: args.actor, tool: args.tool, action: args.action,
      objectType: args.object_type, verdict: args.verdict, since, until, beforeId: args.before_id, limit,
    });
    const base = ctx.vmray.baseUrl;
    const items = page.rows.map(r => {
      const id = r.object_id !== null && /^\d+$/.test(r.object_id) ? Number(r.object_id) : null;
      const web = r.object_type === 'submission' && id !== null ? submissionWebUrl(base, id)
        : r.object_type === 'analysis' && id !== null ? analysisWebUrl(base, id)
          : r.sample_id !== null ? sampleWebUrl(base, r.sample_id) : null;
      return { ...r, web_url: web };
    });
    const { limit: _l, before_id: _b, ...filters } = args;
    const last = page.rows.at(-1);
    const next = page.hasMore && last ? nextCall('search_local_history', { ...filters, limit }, last.id) : null;
    const out = listResult(items, page.total, limit, next, {
      source: 'local',
      ...(page.totalIsLowerBound ? { total_is_lower_bound: true } : {}),
      note: 'Only calls made through this server. Verdicts are as recorded then; get_sample { sample_id } reads the current state.',
    });
    out.truncated = page.hasMore;
    ctx.log.debug('history searched', { returned: items.length, has_more: page.hasMore });
    return out;
  },
});
