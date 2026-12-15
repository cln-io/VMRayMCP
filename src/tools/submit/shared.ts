/**
 * What every submit tool shares (group `submit`; owned by this group):
 *  - the bounded, CLOSED option set a caller may send (optionShape) and its checks (resolveOptions);
 *  - runSubmission(): the submission hold (admit → settle exactly once), the never-retried POST, quota refusal →
 *    hold with VMRay's reset time, and the reply (ids, jobs, "no jobs were created", cost, hold state, how to poll).
 *
 * Never exposed to the model, by design: webhook_notification (SSRF + secret headers), shareable (sends the hash
 * to third parties), known_malicious / known_benign (triage switches that change what is analysed), user_config
 * (analysis timeout, network scheme incl. VPN egress), prescript_file, raw jobrule_entries (one job each).
 */
import { z } from 'zod';
import { ANALYZER_MODES } from '../../config.js';
import { fromVmrayError, ToolError } from '../../mcp/errors.js';
import type { ToolContext } from '../../mcp/registry.js';
import { parseVmrayTime } from '../../vmray/classify.js';
import { VmrayError } from '../../vmray/errors.js';
import { getQuotaInfo, readLicensePool } from '../../vmray/api/quota.js';
import { submitSample, type SubmitTarget } from '../../vmray/api/submit.js';
import { submissionWebUrl } from '../../vmray/types.js';

export const TAG_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
/** Hard ceiling of max_jobs a caller may ask for (VMRay's job rules decide when it is omitted). */
export const MAX_JOBS_CEILING = 10;
export const MAX_COMMENT = 200;
export const MAX_PASSWORD = 128;
/* eslint-disable no-control-regex */
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
/* eslint-enable no-control-regex */

const tagsSchema = z.array(z.string().min(1).max(64)).max(10).optional().describe('Tags for the submission (letters, digits, _ . : -; at most 10).');

/** The options every submit tool takes (URL submits leave out the passwords). */
export const commonOptionShape = {
  max_recursive_samples: z.number().int().min(0).max(1000).optional()
    .describe('How many child samples (extracted files, followed URLs) VMRay may analyse; each costs about one report. Default is low; the server caps it. THE main cost lever.'),
  max_jobs: z.number().int().min(1).max(MAX_JOBS_CEILING).optional()
    .describe(`Upper bound on analysis jobs VMRay may create for this submission (1-${MAX_JOBS_CEILING}); omit to let the account's job rules decide.`),
  analyzer_mode: z.enum(ANALYZER_MODES).optional().describe('VMRay analyzer mode; omit for the server/account default. Modes with "dynamic" run the sandbox (report quota).'),
  tags: tagsSchema,
  comment: z.string().max(MAX_COMMENT).optional().describe('Short note stored with the submission in VMRay (the server prefixes who submitted it).'),
  reanalyze: z.boolean().optional()
    .describe('true = analyse again even when VMRay already has this sample (SPENDS QUOTA AGAIN). VMRay marks the field deprecated: the API key\'s Analysis Caching setting may still answer from cache ("no jobs were created").'),
};

export const passwordShape = {
  archive_password: z.string().min(1).max(MAX_PASSWORD).optional().describe('Password of an encrypted archive (zip/7z/rar), if any.'),
  document_password: z.string().min(1).max(MAX_PASSWORD).optional().describe('Password of an encrypted document (Office/PDF), if any.'),
};

export interface CommonArgs {
  max_recursive_samples?: number | undefined;
  max_jobs?: number | undefined;
  analyzer_mode?: typeof ANALYZER_MODES[number] | undefined;
  tags?: string[] | undefined;
  comment?: string | undefined;
  reanalyze?: boolean | undefined;
  archive_password?: string | undefined;
  document_password?: string | undefined;
}

export interface ResolvedOptions {
  maxRecursive: number;
  maxJobs: number | undefined;
  analyzerMode: string | undefined;
  tags: string[];
  comment: string;
  reanalyze: boolean;
  archivePassword: string | undefined;
  documentPassword: string | undefined;
}

/** Checks and fills the options (server defaults, caps). Throws invalid_argument before any VMRay call. */
export function resolveOptions(ctx: ToolContext, args: CommonArgs): ResolvedOptions {
  const f = ctx.config.features;
  if (args.max_recursive_samples !== undefined && args.max_recursive_samples > f.maxRecursiveSamplesCap) {
    throw new ToolError('invalid_argument', `max_recursive_samples is capped at ${f.maxRecursiveSamplesCap} on this server`);
  }
  const tags = [...new Set([...f.defaultTags, ...(args.tags ?? [])])];
  if (tags.some(t => !TAG_RE.test(t))) throw new ToolError('invalid_argument', 'tags may contain only letters, digits and _ . : - (1-64 characters)');
  if (args.comment !== undefined && CONTROL_RE.test(args.comment)) throw new ToolError('invalid_argument', 'comment must not contain control characters (line breaks included)');
  for (const k of ['archive_password', 'document_password'] as const) {
    const v = args[k];
    if (v !== undefined && CONTROL_RE.test(v)) throw new ToolError('invalid_argument', `${k} must not contain control characters`);
  }
  return {
    maxRecursive: args.max_recursive_samples ?? f.defaultMaxRecursiveSamples,
    maxJobs: args.max_jobs,
    analyzerMode: args.analyzer_mode ?? (f.analyzerMode || undefined),
    tags,
    comment: `submitted via vmray-mcp by ${ctx.caller.username}${args.comment ? `: ${args.comment}` : ''}`,
    reanalyze: args.reanalyze === true,
    archivePassword: args.archive_password,
    documentPassword: args.document_password,
  };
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

export interface SubmissionMeta {
  /** What history stores beside the ids (a URL for URL submits; files: sha256 only, never the filename). */
  history: { url?: string; sha256?: string };
  /** 'url' | 'file' | 'email' for the log line. */
  what: 'url' | 'file' | 'email';
  /** Extra top-level reply fields (lookup result, size, sha256). */
  extra: Record<string, unknown>;
}

/**
 * The submission itself: through the hold, settled exactly once, never retried. Returns the reply object.
 * A local hold refuses without contacting VMRay (quota_exceeded / rate_limited with retry_after_sec).
 */
export async function runSubmission(ctx: ToolContext, target: SubmitTarget, o: ResolvedOptions, meta: SubmissionMeta): Promise<Record<string, unknown>> {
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
    const result = await submitSample(ctx.vmray, target, {
      comment: o.comment, tags: o.tags, maxRecursiveSamples: o.maxRecursive,
      ...(o.analyzerMode ? { analyzerMode: o.analyzerMode } : {}),
      ...(o.maxJobs !== undefined ? { maxJobs: o.maxJobs } : {}),
      ...(o.archivePassword ? { archivePassword: o.archivePassword } : {}),
      ...(o.documentPassword ? { documentPassword: o.documentPassword } : {}),
      ...(o.reanalyze ? { reanalyze: true } : {}),
    });
    admission.settle({ kind: 'accepted' });
    settled = true;
    const sample = result.samples[0];
    const submission = result.submissions[0];
    for (const id of result.samples.map(s => s.sample_id)) ctx.cache.invalidateSample(id);
    ctx.history.record({
      action: 'submit', objectType: 'submission', objectId: submission.submission_id, sampleId: sample.sample_id,
      ...(meta.history.url ? { url: meta.history.url } : {}), ...(meta.history.sha256 ? { sha256: meta.history.sha256 } : {}),
      source: 'live', summary: { kind: meta.what, max_recursive_samples: o.maxRecursive, max_jobs: o.maxJobs ?? null, analyzer_mode: o.analyzerMode ?? null, reanalyze: o.reanalyze, jobs: result.jobs?.length ?? null, no_jobs_created: result.noJobsCreated },
    });
    ctx.log.info(`${meta.what} submitted`, { sample_id: sample.sample_id, submission_id: submission.submission_id, max_recursive_samples: o.maxRecursive, jobs: result.jobs?.length ?? null, no_jobs_created: result.noJobsCreated });
    const jobsKnown = result.jobs !== null;
    return {
      submitted: true,
      sample_id: sample.sample_id,
      submission_id: submission.submission_id,
      sample_ids: result.samples.map(s => s.sample_id),
      submission_ids: result.submissions.map(s => s.submission_id),
      ...meta.extra,
      jobs_created: jobsKnown ? result.jobs!.length : null,
      jobs: result.jobs ? result.jobs.slice(0, 20) : null,
      no_jobs_created: result.noJobsCreated,
      ...(result.noJobsCreated ? { cached_note: 'VMRay created no jobs: it already analysed this sample and the API key\'s Analysis Caching answered. Nothing new runs; read the existing results.' } : {}),
      ...(result.notes.length ? { vmray_notes: result.notes } : {}),
      max_recursive_samples: o.maxRecursive,
      max_jobs: o.maxJobs ?? 'job rules decide',
      analyzer_mode: o.analyzerMode ?? 'account default',
      reanalyze: o.reanalyze,
      tags: o.tags,
      cost_estimate: { reports_max: 1 + o.maxRecursive, note: 'VMRay bills per report: the sample itself plus each child it analyses (job rules and max_jobs bound the jobs per sample)' },
      quota: { hold: ctx.submitHold.state(), note: 'get_quota reads the VMRay pools (free)' },
      web_url: submissionWebUrl(ctx.vmray.baseUrl, submission.submission_id),
      fetched_at: result.fetchedAt,
      follow_up: [
        `get_submission { submission_id: ${submission.submission_id} } until finished (usually minutes, up to an hour)`,
        `get_sample { sample_id: ${sample.sample_id} } for the verdict`,
      ],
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
}
