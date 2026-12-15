/**
 * POST /rest/sample/submit (multipart) — COSTS QUOTA (one report per analysis, child samples included).
 *
 * NEVER retried (client.ts). In-body rejection: HTTP 200 with empty `samples`/`submissions` and `errors[]`:
 * quota wording (after echo stripping) → kind `quota`, otherwise kind `rejected` (permanent; do not resend).
 * `max_recursive_samples` is sent as a string, `0` included (tested for undefined, never truthiness).
 * An ACCEPTED submission may still carry `errors[]`: "no jobs were created" = VMRay's analysis caching answered
 * (nothing new analysed). Passwords are echoes too, and are stripped from every message kept for display.
 * Fields this server never sends: webhook_notification, shareable, known_malicious / known_benign, user_config,
 * prescript_file, jobrule_entries (docs/TOOLS-PLAN.md "Not exposed").
 */
import { FormData, type Vmray } from '../client.js';
import { quotaPhrase, stripEchoes } from '../classify.js';
import { VmrayError } from '../errors.js';
import { int, obj, str } from '../types.js';

export type SubmitTarget =
  | { kind: 'url'; url: string }
  /** `filename` travels base64-encoded (`sample_filename_b64enc`, the official client's convention). */
  | { kind: 'file'; bytes: Buffer; filename: string };

export interface SubmitOptions {
  comment?: string;
  tags?: string[];
  analyzerMode?: string;
  maxRecursiveSamples?: number;
  /** Cap on jobs VMRay's job rules may create for this submission (caps spend). */
  maxJobs?: number;
  archivePassword?: string;
  documentPassword?: string;
  /** Sent only when true ("analyse even if analyses exist"; deprecated by VMRay in favour of the key's caching mode). */
  reanalyze?: boolean;
}

export interface SubmitJob {
  job_id: number;
  sample_id: number | null;
  vm_name: string | null;
  analyzer: string | null;
}

export interface SubmitResult {
  samples: Array<{ sample_id: number; sha256: string | null; filename: string | null }>;
  submissions: Array<{ submission_id: number }>;
  /** `data.jobs[]` when VMRay sent it, else null (unknown, not "none"). */
  jobs: SubmitJob[] | null;
  /** In-body `errors[]` of an ACCEPTED submission (e.g. "no jobs were created"), passwords stripped, capped. */
  notes: string[];
  /** VMRay said no jobs were created: the sample was analysed before and the key's caching answered (no new spend). */
  noJobsCreated: boolean;
  fetchedAt: string;
}

/** The multipart name of a file whose real name travels in `sample_filename_b64enc`. */
export const B64_FILENAME_MARKER = '@param=sample_filename_b64enc';

export async function submitSample(vm: Vmray, target: SubmitTarget, opts: SubmitOptions = {}): Promise<SubmitResult> {
  const form = new FormData();
  const echoes: string[] = [];
  const secrets: string[] = [];
  if (target.kind === 'url') {
    form.set('sample_url', target.url);
    echoes.push(target.url);
  } else {
    const b64 = Buffer.from(target.filename, 'utf8').toString('base64');
    form.set('sample_file', new Blob([new Uint8Array(target.bytes)], { type: 'application/octet-stream' }), B64_FILENAME_MARKER);
    form.set('sample_filename_b64enc', b64);
    echoes.push(target.filename, b64);
  }
  if (opts.comment) { form.set('comment', opts.comment); echoes.push(opts.comment); }
  if (opts.tags && opts.tags.length) { const t = opts.tags.join(','); form.set('tags', t); echoes.push(t, ...opts.tags); }
  if (opts.analyzerMode) form.set('analyzer_mode', opts.analyzerMode);
  if (opts.maxRecursiveSamples !== undefined) form.set('max_recursive_samples', String(opts.maxRecursiveSamples));
  if (opts.maxJobs !== undefined) form.set('max_jobs', String(opts.maxJobs));
  if (opts.archivePassword) { form.set('archive_password', opts.archivePassword); secrets.push(opts.archivePassword); }
  if (opts.documentPassword) { form.set('document_password', opts.documentPassword); secrets.push(opts.documentPassword); }
  if (opts.reanalyze === true) form.set('reanalyze', 'true');
  echoes.push(...secrets);

  const reply = await vm.postForm('/rest/sample/submit', form, { echoes, endpoint: 'POST sample/submit' });
  const d = reply.data;
  const samples = (Array.isArray(d.samples) ? d.samples : []).map(obj).filter((x): x is Record<string, unknown> => !!x)
    .map(s => ({ sample_id: int(s.sample_id), sha256: str(s.sample_sha256hash), filename: str(s.sample_filename) }))
    .filter((s): s is SubmitResult['samples'][number] => s.sample_id !== null);
  const submissions = (Array.isArray(d.submissions) ? d.submissions : []).map(obj).filter((x): x is Record<string, unknown> => !!x)
    .map(s => ({ submission_id: int(s.submission_id) }))
    .filter((s): s is { submission_id: number } => s.submission_id !== null);
  const msgs = (Array.isArray(d.errors) ? d.errors : []).map(obj).map(e => str(e?.error_msg)).filter((m): m is string => !!m);
  if (!samples.length || !submissions.length) {
    // Classify the FULL text (echo stripping needs whole echoes); truncate only the display copy afterwards
    const full = msgs.join('; ');
    const q = quotaPhrase(full, echoes);
    const joined = stripEchoes(full, secrets).slice(0, 1000);
    if (q.quota) throw new VmrayError('quota', 'VMRay refused the submission: quota (in-body error)', { status: 200, pool: q.pool, endpoint: 'POST sample/submit', vmrayMessage: joined });
    throw new VmrayError('rejected', msgs.length ? 'VMRay rejected the submission (in-body error)' : 'VMRay accepted the request but returned no sample or submission', {
      status: 200, endpoint: 'POST sample/submit', transient: false, ...(joined ? { vmrayMessage: joined } : {}),
    });
  }
  const jobs = Array.isArray(d.jobs)
    ? d.jobs.map(obj).filter((x): x is Record<string, unknown> => !!x)
      .map(j => ({ job_id: int(j.job_id), sample_id: int(j.job_sample_id), vm_name: str(j.job_vm_name), analyzer: str(j.job_analyzer_name) }))
      .filter((j): j is SubmitJob => j.job_id !== null)
    : null;
  const notes = msgs.slice(0, 5).map(m => stripEchoes(m, secrets).slice(0, 300));
  const noJobsCreated = msgs.some(m => /no jobs were created/i.test(stripEchoes(m, echoes)));
  return { samples, submissions, jobs, notes, noJobsCreated, fetchedAt: reply.fetchedAt };
}
