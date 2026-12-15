/**
 * get_reputation: VMRay's reputation lookups of a submission (V) or a sample (T).
 * GET /rest/reputation_lookup/submission/{id} | /rest/reputation_lookup/sample/{id}. Always live (not cached).
 * The sample form is known from one third-party client only: a 404/405 without VMRay's envelope = unsupported.
 */
import { z } from 'zod';
import { ToolError, fromVmrayError } from '../../mcp/errors.js';
import { compact } from '../../mcp/reply.js';
import { defineTool } from '../../mcp/registry.js';
import { getReputationLookup } from '../../vmray/api/reputation.js';
import { VmrayError } from '../../vmray/errors.js';
import { foldVerdict, int, obj, str } from '../../vmray/types.js';
import { pageReply, verdictNote } from '../shared/analysis-state.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);
const DROP = /user|email|password|api_?key|token/i;

function normalizeLookup(raw: unknown): Record<string, unknown> | null {
  const r = obj(raw);
  if (!r) return null;
  const verdict = foldVerdict(r.reputation_lookup_verdict);
  const rest: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(r)) {
    if (DROP.test(k) || k === 'reputation_lookup_verdict' || k === 'reputation_lookup_severity') continue;
    rest[k.replace(/^reputation_lookup_/, '')] = v;
  }
  return {
    id: int(r.reputation_lookup_id),
    verdict,
    verdict_raw: str(r.reputation_lookup_verdict),
    severity: str(r.reputation_lookup_severity),
    ...(verdictNote(verdict, true) ? { verdict_note: verdictNote(verdict, true) } : {}),
    detail: compact(rest, 2, 10, 200) ?? {},
  };
}

export const getReputation = defineTool({
  name: 'get_reputation',
  title: 'Get reputation lookups',
  description: 'VMRay\'s reputation lookups (known-good / known-bad sources consulted before or beside the sandbox) of a '
    + 'submission or a sample: verdict (malicious | suspicious | clean | unknown; unknown is NOT clean), severity, '
    + 'bounded detail. This is NOT the sandbox verdict (get_sample / get_submission). An empty answer = no lookup '
    + 'recorded. The sample form may be `unsupported` on some deployments. Always read live. Args: submission_id | '
    + 'sample_id (exactly one), limit (1-50, default 20), offset.',
  input: z.object({
    submission_id: ID.optional().describe('Reputation lookups of this submission.'),
    sample_id: ID.optional().describe('Reputation lookups of this sample.'),
    limit: z.number().int().min(1).max(50).optional().describe('Lookups per page (1-50, default 20).'),
    offset: z.number().int().min(0).max(100_000).optional().describe('Skip this many lookups (from `next`).'),
  }),
  limit: { min: 1, max: 50, default: 20 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    if ((args.sample_id === undefined) === (args.submission_id === undefined)) throw new ToolError('invalid_argument', 'give exactly one of submission_id or sample_id');
    const of = args.sample_id !== undefined ? { sampleId: args.sample_id } : { submissionId: args.submission_id as number };
    const target = args.sample_id !== undefined ? `sample_id: ${args.sample_id}` : `submission_id: ${args.submission_id}`;
    const limit = args.limit ?? 20;
    let rows: unknown[] = [];
    let fetchedAt = new Date().toISOString();
    try {
      const r = await getReputationLookup(ctx.vmray, of);
      rows = Array.isArray(r.data) ? r.data : [r.data];
      fetchedAt = r.fetchedAt;
    } catch (e) {
      if (e instanceof VmrayError && e.kind === 'not_found') {
        // "No such element": no lookup recorded (rows stays empty)
      } else if (e instanceof VmrayError && args.sample_id !== undefined && ((e.kind === 'http' && (e.status === 404 || e.status === 405)) || (e.kind === 'rejected' && e.status === 405))) {
        throw new ToolError('unsupported', 'this VMRay deployment does not offer reputation lookups per sample; ask per submission (get_reputation { submission_id })', false, { upstream: e.endpoint, status: e.status });
      } else if (e instanceof VmrayError) {
        throw fromVmrayError(e, args.sample_id !== undefined ? `sample ${args.sample_id}` : `submission ${args.submission_id}`);
      } else {
        throw e;
      }
    }
    const all = rows.map(normalizeLookup).filter((x): x is Record<string, unknown> => x !== null);
    return pageReply(all, args.offset ?? 0, limit, o => `get_reputation { ${target}, limit: ${limit}, offset: ${o} }`, {
      found: all.length > 0,
      ...(all.length ? {} : { note: 'no reputation lookup recorded for this object (or the id is unknown)' }),
      source: 'live', fetched_at: fetchedAt,
    });
  },
});
