/**
 * submit_url (reference SUBMIT tool): detonate a URL in VMRay. COSTS QUOTA.
 *
 * Copy this file's shape for new submit tools:
 *  - group 'submit' (registered only with VMRAY_MCP_ENABLE_SUBMIT=true and VMRAY_MCP_SCOPE_SUBMIT / _USER_GROUP_SUBMIT when set; the registry adds
 *    `confirm` and refuses without `confirm: true`, and writes the audit row);
 *  - a free pre-lookup returns the EXISTING sample instead of spending quota, unless `force: true` / `reanalyze: true`;
 *  - the submission goes through runSubmission (shared.ts): ctx.submitHold.admit(), settled exactly once;
 *  - the POST is never retried (the client guarantees it); a quota refusal arms the hold;
 *  - max_recursive_samples is bounded (cap from config) and defaults LOW: each child sample VMRay analyses
 *    (every URL it browses from the page) costs about one report;
 *  - the reply names the ids at top level (sample_id, submission_id: copied into the audit row) and the next call.
 */
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { VmrayError } from '../../vmray/errors.js';
import { lookupSampleByUrl } from '../../vmray/api/samples.js';
import { normalizeSample } from '../../vmray/types.js';
import { commonOptionShape, resolveOptions, runSubmission } from './shared.js';

export const MAX_URL_LENGTH = 2048;

export function checkSubmitUrl(raw: string): string {
  const v = raw.trim();
  if (v.length > MAX_URL_LENGTH) throw new ToolError('invalid_argument', `url is longer than ${MAX_URL_LENGTH} characters`);
  let u: URL;
  try { u = new URL(v); } catch { throw new ToolError('invalid_argument', 'url is not an absolute URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new ToolError('invalid_argument', 'url must be http or https');
  if (!u.hostname) throw new ToolError('invalid_argument', 'url has no host');
  return v;
}

export const submitUrl = defineTool({
  name: 'submit_url',
  title: 'Submit a URL for analysis',
  description: 'Detonate a URL in the VMRay sandbox. COSTS QUOTA: about 1 report plus up to max_recursive_samples more (each '
    + 'page/file VMRay follows from the URL). First looks the URL up (free) and returns the existing sample instead of '
    + 'submitting, unless force: true (or reanalyze: true). Needs confirm: true (ask the user first). Returns sample_id and submission_id: '
    + 'poll get_submission { submission_id } until finished, then get_sample. Args: url, max_recursive_samples (default low), '
    + 'max_jobs, analyzer_mode, tags, comment, force, reanalyze.',
  input: z.strictObject({
    url: z.string().min(1).max(MAX_URL_LENGTH).describe('The http(s) URL to analyse.'),
    ...commonOptionShape,
    force: z.boolean().optional().describe('true = submit even when VMRay already knows this URL (spends quota again; VMRay\'s caching may still answer from cache unless reanalyze: true).'),
  }),
  group: 'submit',
  kind: 'submit',
  idempotent: false,
  handler: async (ctx, args) => {
    const url = checkSubmitUrl(args.url);
    const opts = resolveOptions(ctx, args);
    const skipLookup = args.force === true || opts.reanalyze;

    // 1. Free pre-lookup: an already-known URL is answered without spending quota
    let lookup: 'found' | 'not_found' | 'unsupported' | 'skipped' = 'skipped';
    if (!skipLookup) {
      try {
        const found = await lookupSampleByUrl(ctx.vmray, url);
        const first = found.data.map(r => normalizeSample(r, ctx.vmray.baseUrl)).find(s => s !== null) ?? null;
        if (first) {
          ctx.history.record({ action: 'fetch', objectType: 'sample', objectId: first.sample_id, sampleId: first.sample_id, url, verdict: first.verdict, source: 'live', summary: { via: 'submit_url pre-lookup' } });
          return {
            submitted: false,
            existing_sample_id: first.sample_id,
            sample: first,
            message: 'VMRay already knows this URL: nothing was submitted and no quota was spent. Pass reanalyze: true to analyse it again.',
            follow_up: [`get_sample { sample_id: ${first.sample_id} }`],
          };
        }
        lookup = 'not_found';
      } catch (e) {
        if (e instanceof VmrayError && e.kind === 'rejected' && e.status === 400) lookup = 'unsupported';
        else throw e;
      }
    }

    // 2. The submission: through the hold, settled exactly once, never retried
    return runSubmission(ctx, { kind: 'url', url }, opts, { what: 'url', history: { url }, extra: { url, lookup } });
  },
});
