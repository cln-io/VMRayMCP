/**
 * list_samples: a bounded page of the samples VMRay holds, oldest first (by id), keyset-paged with `after_id`.
 * GET /rest/sample (or /rest/sample/type/{type}) through listBounded(): `_limit` always sent, continuations
 * followed only within a ceiling. Lists are never cached (they change with every submission): `source: 'live'`.
 * The total is never counted: `total_is_lower_bound: true`. The page is trimmed to the reply budget as a PREFIX,
 * so `next` (after_id = last returned id) never skips a sample.
 * Not built: `created_from` / `created_to` (range filters on `created` are unverified, research §1.1).
 */
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { listResult } from '../../mcp/reply.js';
import { VmrayError } from '../../vmray/errors.js';
import { listSamples as listSamplesApi } from '../../vmray/api/sample-lists.js';
import { normalizeSample, type Sample } from '../../vmray/types.js';
import { sampleRow, trimToBudget, type SampleRow } from '../shared/sample-rows.js';

export const LIST_SAMPLES_LIMIT = { min: 1, max: 100, default: 20 };
const TYPE_RE = /^[\p{L}\p{N} ()._,+/-]{1,100}$/u;

export const listSamples = defineTool({
  name: 'list_samples',
  title: 'List samples',
  description: 'A page of the samples VMRay holds, OLDEST FIRST (ascending sample_id), each with verdict, score, vti_score, '
    + 'type, name (URL or file name), sha256, created, child_count, web_url. Page with after_id: `next` is the exact next '
    + 'call (null = no more). The total is not counted (total_is_lower_bound). To find one sample use get_sample (hash or '
    + 'id) or get_sample_by_url instead. Args: limit (1-100, default 20), after_id (return samples with a larger id), '
    + 'type (exact VMRay sample type as shown in a sample record, e.g. "Email (EML)"; not every VMRay accepts this filter: '
    + 'error unsupported then).',
  input: z.object({
    limit: z.number().int().min(LIST_SAMPLES_LIMIT.min).max(LIST_SAMPLES_LIMIT.max).optional().describe('Samples per page (1-100, default 20).'),
    after_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('Cursor: only samples with sample_id greater than this (from the previous page\'s next).'),
    type: z.string().trim().min(1).max(100).optional().describe('Exact VMRay sample_type, e.g. "Email (EML)", "URL", "ZIP Archive".'),
  }),
  limit: LIST_SAMPLES_LIMIT,
  group: 'samples',
  kind: 'read',
  handler: async (ctx, args) => {
    const limit = args.limit ?? LIST_SAMPLES_LIMIT.default;
    if (args.type !== undefined && !TYPE_RE.test(args.type)) throw new ToolError('invalid_argument', 'type may contain only letters, digits, spaces and ( ) . _ , + / -');
    let page;
    try {
      page = await listSamplesApi(ctx.vmray, { limit, ...(args.after_id !== undefined ? { lastId: args.after_id } : {}), ...(args.type !== undefined ? { type: args.type } : {}) });
    } catch (e) {
      // The type filter is a path form seen only in third-party code: a VMRay "no such route/field" answer means
      // this deployment does not offer it (never "no samples of that type")
      if (args.type !== undefined && e instanceof VmrayError && (e.kind === 'not_found' || (e.kind === 'rejected' && (e.status === 400 || e.status === 405)))) {
        throw new ToolError('unsupported', 'this VMRay did not accept the type filter; call list_samples without type', false, { upstream: e.endpoint, status: e.status ?? null });
      }
      throw e;
    }
    const samples = page.items.map(r => normalizeSample(r, ctx.vmray.baseUrl)).filter((s): s is Sample => s !== null);
    const unreadable = page.items.length - samples.length;
    const rows = samples.map(s => sampleRow(s));
    const nextCall = (lastId: number): string => `list_samples { limit: ${limit}, after_id: ${lastId}${args.type !== undefined ? `, type: ${JSON.stringify(args.type)}` : ''} }`;
    const build = (kept: SampleRow[], more: boolean): Record<string, unknown> => {
      const last = kept.length ? kept[kept.length - 1].sample_id : null;
      const next = more && last !== null ? nextCall(last) : null;
      return listResult(kept, kept.length + (more ? 1 : 0), limit, next, {
        total_is_lower_bound: true,
        order: 'sample_id ascending (oldest first)',
        ...(args.after_id !== undefined ? { after_id: args.after_id } : {}),
        ...(args.type !== undefined ? { type: args.type } : {}),
        ...(unreadable ? { skipped_unreadable: unreadable } : {}),
        source: 'live',
        fetched_at: page.fetchedAt,
      });
    };
    const { kept, trimmed } = trimToBudget(rows, k => build(k, page.more || k.length < rows.length), ctx.budgetBytes - 1024);
    const out = build(kept, page.more || trimmed);
    if (trimmed) out.note = `page cut to ${kept.length} of ${rows.length} samples to fit the reply size; next continues after the last one shown`;
    ctx.history.record({ action: 'fetch', objectType: 'other', objectId: null, source: 'live', summary: { list: 'samples', returned: kept.length, more: page.more || trimmed } });
    ctx.log.info('samples listed', { returned: kept.length, requests: page.requests });
    return out;
  },
});
