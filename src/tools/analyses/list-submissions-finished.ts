/**
 * list_submissions_finished: submissions that finished in a UTC time range.
 * GET /rest/submission/finish_time/{from}~{to}[?submission_verdict=] via listBounded. Third-party confidence only
 * (research/vmray-manage-endpoints.md §1.1): a 404/405 without VMRay's envelope = `unsupported`; VMRay's
 * "No such element" = nothing finished in the range (said so, never cached). Not cached.
 */
import { z } from 'zod';
import { ToolError, fromVmrayError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { listSubmissionsFinishedBetween } from '../../vmray/api/submission-lists.js';
import { VmrayError } from '../../vmray/errors.js';
import { afterIdReply, normalizeSubmissionRow, type SubmissionRow } from '../shared/analysis-state.js';

const MAX_RANGE_DAYS = 31;
const TIME = /^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2})?)(?:\.\d+)?)?(Z|\+00:00)?$/;

/** ISO-8601 UTC (date, or date + time, optional Z) → VMRay's zone-less `YYYY-MM-DDTHH:MM:SS`, or null. */
export function vmrayRangeTime(raw: string, endOfDay: boolean): string | null {
  const m = TIME.exec(raw.trim());
  if (!m) return null;
  const time = m[2] ? (m[2].length === 5 ? `${m[2]}:00` : m[2]) : endOfDay ? '23:59:59' : '00:00:00';
  const out = `${m[1]}T${time}`;
  return Number.isFinite(Date.parse(`${out}Z`)) ? out : null;
}

export const listSubmissionsFinished = defineTool({
  name: 'list_submissions_finished',
  title: 'List submissions finished in a time range',
  description: 'VMRay submissions that FINISHED between `from` and `to` (UTC; ISO-8601 date or date-time, e.g. '
    + '2026-03-01 or 2026-03-01T08:00:00Z; a date-only `to` means the end of that day; range <= 31 days), optionally only '
    + 'one verdict. Ordered by submission id ascending; page with after_id. Rows as in list_submissions (all finished, so '
    + 'verdicts are final; unknown is NOT clean). This filter is known only from third-party clients: on a deployment '
    + 'without it the answer is `unsupported`. Args: from, to, verdict, limit (1-100, default 20), after_id.',
  input: z.object({
    from: z.string().trim().min(10).max(40).describe('Start (UTC), e.g. 2026-03-01 or 2026-03-01T08:00:00Z.'),
    to: z.string().trim().min(10).max(40).describe('End (UTC); a date alone = the end of that day.'),
    verdict: z.enum(['malicious', 'suspicious', 'clean']).optional().describe('Only submissions with this verdict.'),
    limit: z.number().int().min(1).max(100).optional().describe('Rows per page (1-100, default 20).'),
    after_id: z.number().int().min(0).max(2 ** 53 - 1).optional().describe('Continue after this submission id (from `next`).'),
  }),
  limit: { min: 1, max: 100, default: 20 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    const from = vmrayRangeTime(args.from, false);
    const to = vmrayRangeTime(args.to, true);
    if (!from || !to) throw new ToolError('invalid_argument', 'from and to must be UTC ISO-8601 dates or date-times, e.g. 2026-03-01 or 2026-03-01T08:00:00Z');
    const a = Date.parse(`${from}Z`);
    const b = Date.parse(`${to}Z`);
    if (a > b) throw new ToolError('invalid_argument', 'from must not be after to');
    if (b - a > MAX_RANGE_DAYS * 86_400_000) throw new ToolError('invalid_argument', `the range must be at most ${MAX_RANGE_DAYS} days; split it`);
    const limit = args.limit ?? 20;
    const nextCall = (id: number): string => `list_submissions_finished { from: "${from}Z", to: "${to}Z"${args.verdict ? `, verdict: "${args.verdict}"` : ''}, limit: ${limit}, after_id: ${id} }`;
    let page;
    try {
      page = await listSubmissionsFinishedBetween(ctx.vmray, from, to, args.verdict, limit, args.after_id);
    } catch (e) {
      if (e instanceof VmrayError && e.kind === 'not_found') {
        return afterIdReply<SubmissionRow>([], false, limit, r => r.submission_id, nextCall, {
          from: `${from}Z`, to: `${to}Z`, note: 'VMRay answered "No such element": no submission finished in this range (or this deployment treats the filter differently)',
          source: 'live', fetched_at: new Date().toISOString(),
        });
      }
      if (e instanceof VmrayError && ((e.kind === 'http' && (e.status === 404 || e.status === 405)) || (e.kind === 'rejected' && e.status === 405))) {
        throw new ToolError('unsupported', 'this VMRay deployment does not offer the finish-time range filter; use list_submissions with after_id instead', false, { upstream: e.endpoint, status: e.status });
      }
      if (e instanceof VmrayError) throw fromVmrayError(e, 'the finished-submissions list');
      throw e;
    }
    const rows = page.items.map(r => normalizeSubmissionRow(r, ctx.vmray.baseUrl)).filter((x): x is SubmissionRow => x !== null);
    const running = rows.filter(r => !r.finished).length;
    return afterIdReply(rows, page.more, limit, r => r.submission_id, nextCall, {
      from: `${from}Z`, to: `${to}Z`, ...(args.verdict ? { verdict: args.verdict } : {}),
      ...(running ? { note: `${running} row(s) are not marked finished: their verdicts are not final` } : {}),
      source: 'live', fetched_at: page.fetchedAt,
      follow_up: rows.length ? [`get_submission { submission_id: ${rows[0].submission_id} }`] : [],
    });
  },
});
