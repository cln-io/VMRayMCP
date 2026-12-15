/**
 * submit_url (reference SUBMIT tool): detonate a URL in VMRay. COSTS QUOTA.
 *
 * Copy this file's shape for new submit tools:
 *  - group 'submit' (registered only with VMRAY_MCP_ENABLE_SUBMIT=true and VMRAY_MCP_SCOPE_SUBMIT / _USER_GROUP_SUBMIT when set; the registry adds
 *    `confirm` and refuses without `confirm: true`, and writes the audit row);
 *  - a free pre-lookup returns the EXISTING sample instead of spending quota, unless `force: true`;
 *  - the submission goes through ctx.submitHold.admit() and is settled exactly once (try/finally);
 *  - the POST is never retried (the client guarantees it); a quota refusal arms the hold;
 *  - max_recursive_samples is bounded (cap from config) and defaults LOW: each child sample VMRay analyses
 *    (every URL it browses from the page) costs about one report;
 *  - the reply names the ids at top level (sample_id, submission_id: copied into the audit row) and the next call.
 */
import { z } from 'zod';
import { ANALYZER_MODES } from '../../config.js';
import { fromVmrayError, ToolError } from '../../mcp/errors.js';
import { defineTool, type ToolContext } from '../../mcp/registry.js';
import { parseVmrayTime } from '../../vmray/classify.js';
import { VmrayError } from '../../vmray/errors.js';
import { getQuotaInfo, readLicensePool } from '../../vmray/api/quota.js';
import { lookupSampleByUrl } from '../../vmray/api/samples.js';
import { submitSample } from '../../vmray/api/submit.js';
import { normalizeSample, submissionWebUrl } from '../../vmray/types.js';

export const MAX_URL_LENGTH = 2048;
const TAG_RE = /^[A-Za-z0-9_.:-]{1,64}$/;

export function checkSubmitUrl(raw: string): string {
  const v = raw.trim();
  if (v.length > MAX_URL_LENGTH) throw new ToolError('invalid_argument', `url is longer than ${MAX_URL_LENGTH} characters`);
  let u: URL;
  try { u = new URL(v); } catch { throw new ToolError('invalid_argument', 'url is not an absolute URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new ToolError('invalid_argument', 'url must be http or https');
  if (!u.hostname) throw new ToolError('invalid_argument', 'url has no host');
  return v;
}

/** Best effort: VMRay's license-pool reset time, for the quota hold (a free read; failure = unknown). */
async function quotaResetAt(ctx: ToolContext): Promise<number | null> {
  try {
    const pool = readLicensePool((await getQuotaInfo(ctx.vmray)).data);
    return pool?.next_reset ? parseVmrayTime(pool.next_reset) : null;
  } catch {
    return null;
  }
}

export const submitUrl = defineTool({
  name: 'submit_url',
  title: 'Submit a URL for analysis',
  description: 'Detonate a URL in the VMRay sandbox. COSTS QUOTA: about 1 report plus up to max_recursive_samples more (each '
    + 'page/file VMRay follows from the URL). First looks the URL up (free) and returns the existing sample instead of '
    + 'submitting, unless force: true. Needs confirm: true (ask the user first). Returns sample_id and submission_id: '
    + 'poll get_submission { submission_id } until finished, then get_sample. Args: url, max_recursive_samples (default low), '
    + 'analyzer_mode, tags, comment, force.',
  input: z.object({
    url: z.string().min(1).max(MAX_URL_LENGTH).describe('The http(s) URL to analyse.'),
    max_recursive_samples: z.number().int().min(0).max(1000).optional()
      .describe('How many child samples (followed pages / downloaded files) VMRay may analyse; each costs about one report. Default is low; the server caps it.'),
    analyzer_mode: z.enum(ANALYZER_MODES).optional().describe('VMRay analyzer mode; omit for the server/account default.'),
    tags: z.array(z.string().min(1).max(64)).max(10).optional().describe('Tags for the submission (letters, digits, _ . : -).'),
    comment: z.string().max(200).optional().describe('Short note stored with the submission in VMRay.'),
    force: z.boolean().optional().describe('true = submit even when VMRay already knows this URL (spends quota again).'),
  }),
  group: 'submit',
  kind: 'submit',
  idempotent: false,
  handler: async (ctx, args) => {
    const url = checkSubmitUrl(args.url);
    const f = ctx.config.features;
    if (args.max_recursive_samples !== undefined && args.max_recursive_samples > f.maxRecursiveSamplesCap) {
      throw new ToolError('invalid_argument', `max_recursive_samples is capped at ${f.maxRecursiveSamplesCap} on this server`);
    }
    const tags = [...f.defaultTags, ...(args.tags ?? [])];
    const badTag = tags.find(t => !TAG_RE.test(t));
    if (badTag !== undefined) throw new ToolError('invalid_argument', 'tags may contain only letters, digits and _ . : - (1-64 characters)');
    const maxRecursive = args.max_recursive_samples ?? f.defaultMaxRecursiveSamples;
    const analyzerMode = args.analyzer_mode ?? (f.analyzerMode || undefined);

    // 1. Free pre-lookup: an already-known URL is answered without spending quota
    let lookup: 'found' | 'not_found' | 'unsupported' | 'skipped' = 'skipped';
    if (!args.force) {
      try {
        const found = await lookupSampleByUrl(ctx.vmray, url);
        const first = found.data.map(r => normalizeSample(r, ctx.vmray.baseUrl)).find(s => s !== null) ?? null;
        if (first) {
          ctx.history.record({ action: 'fetch', objectType: 'sample', objectId: first.sample_id, sampleId: first.sample_id, url, verdict: first.verdict, source: 'live', summary: { via: 'submit_url pre-lookup' } });
          return {
            submitted: false,
            existing_sample_id: first.sample_id,
            sample: first,
            message: 'VMRay already knows this URL: nothing was submitted and no quota was spent. Pass force: true to analyse it again.',
            next: [`get_sample { sample_id: ${first.sample_id} }`],
          };
        }
        lookup = 'not_found';
      } catch (e) {
        if (e instanceof VmrayError && e.kind === 'rejected' && e.status === 400) lookup = 'unsupported';
        else throw e;
      }
    }

    // 2. The submission: through the hold, settled exactly once, never retried
    const admission = ctx.submitHold.admit();
    if (!admission.ok) {
      throw new ToolError(admission.reason === 'quota' ? 'quota_exceeded' : 'rate_limited',
        admission.trialRunning
          ? 'another submission is testing whether VMRay quota is back; retry shortly'
          : `submissions are on hold after a VMRay ${admission.reason === 'quota' ? 'quota refusal' : 'rate limit'}; retry later (get_quota shows the pools)`,
        true, { hold: admission.reason, ...(admission.pool ? { pool: admission.pool } : {}) }, admission.retryAfterSec);
    }
    let settled = false;
    try {
      const comment = `submitted via vmray-mcp by ${ctx.caller.username}${args.comment ? `: ${args.comment}` : ''}`;
      const result = await submitSample(ctx.vmray, { kind: 'url', url }, {
        comment, tags, ...(analyzerMode ? { analyzerMode } : {}), maxRecursiveSamples: maxRecursive,
      });
      admission.settle({ kind: 'accepted' });
      settled = true;
      const sample = result.samples[0];
      const submission = result.submissions[0];
      ctx.history.record({
        action: 'submit', objectType: 'submission', objectId: submission.submission_id, sampleId: sample.sample_id, url,
        source: 'live', summary: { max_recursive_samples: maxRecursive, analyzer_mode: analyzerMode ?? null },
      });
      ctx.log.info('url submitted', { sample_id: sample.sample_id, submission_id: submission.submission_id, max_recursive_samples: maxRecursive });
      return {
        submitted: true,
        sample_id: sample.sample_id,
        submission_id: submission.submission_id,
        sample_ids: result.samples.map(s => s.sample_id),
        submission_ids: result.submissions.map(s => s.submission_id),
        url,
        lookup,
        max_recursive_samples: maxRecursive,
        analyzer_mode: analyzerMode ?? 'account default',
        cost_estimate: { reports_max: 1 + maxRecursive, note: 'VMRay bills per report: the URL itself plus each child it analyses' },
        web_url: submissionWebUrl(ctx.vmray.baseUrl, submission.submission_id),
        fetched_at: result.fetchedAt,
        next: [`get_submission { submission_id: ${submission.submission_id} } until finished (usually minutes, up to an hour), then get_sample { sample_id: ${sample.sample_id} }`],
      };
    } catch (e) {
      if (!settled && e instanceof VmrayError) {
        if (e.kind === 'quota') {
          admission.settle({ kind: 'quota', pool: e.pool, resetAtMs: await quotaResetAt(ctx) });
          settled = true;
          // Tell the model when the hold this refusal armed ends (VMRay itself gives no time on a quota refusal)
          const until = ctx.submitHold.state().until;
          const wait = until ? Math.max(1, Math.ceil((Date.parse(until) - Date.now()) / 1000)) : undefined;
          throw fromVmrayError(e, 'the submission', wait);
        } else if (e.kind === 'rate_limited') admission.settle({ kind: 'rate_limited', retryAfterSec: e.retryAfterSec });
        else admission.settle({ kind: 'other' });
        settled = true;
      }
      throw e;
    } finally {
      if (!settled) admission.settle({ kind: 'other' });
    }
  },
});
