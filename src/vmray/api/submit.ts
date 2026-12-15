/**
 * POST /rest/sample/submit (multipart) — COSTS QUOTA (one report per analysis, child samples included).
 *
 * NEVER retried (client.ts). In-body rejection: HTTP 200 with empty `samples`/`submissions` and `errors[]`:
 * quota wording (after echo stripping) → kind `quota`, otherwise kind `rejected` (permanent; do not resend).
 * `max_recursive_samples` is sent as a string, `0` included (tested for undefined, never truthiness).
 */
import { FormData, type Vmray } from '../client.js';
import { quotaPhrase } from '../classify.js';
import { VmrayError } from '../errors.js';
import { int, obj, str } from '../types.js';

export type SubmitTarget =
  | { kind: 'url'; url: string }
  | { kind: 'file'; bytes: Buffer; filename: string };

export interface SubmitOptions {
  comment?: string;
  tags?: string[];
  analyzerMode?: string;
  maxRecursiveSamples?: number;
}

export interface SubmitResult {
  samples: Array<{ sample_id: number; sha256: string | null; filename: string | null }>;
  submissions: Array<{ submission_id: number }>;
  fetchedAt: string;
}

export async function submitSample(vm: Vmray, target: SubmitTarget, opts: SubmitOptions = {}): Promise<SubmitResult> {
  const form = new FormData();
  const echoes: string[] = [];
  if (target.kind === 'url') {
    form.set('sample_url', target.url);
    echoes.push(target.url);
  } else {
    form.set('sample_file', new Blob([new Uint8Array(target.bytes)], { type: 'application/octet-stream' }), target.filename);
    echoes.push(target.filename);
  }
  if (opts.comment) { form.set('comment', opts.comment); echoes.push(opts.comment); }
  if (opts.tags && opts.tags.length) { const t = opts.tags.join(','); form.set('tags', t); echoes.push(t, ...opts.tags); }
  if (opts.analyzerMode) form.set('analyzer_mode', opts.analyzerMode);
  if (opts.maxRecursiveSamples !== undefined) form.set('max_recursive_samples', String(opts.maxRecursiveSamples));

  const reply = await vm.postForm('/rest/sample/submit', form, { echoes, endpoint: 'POST sample/submit' });
  const d = reply.data;
  const samples = (Array.isArray(d.samples) ? d.samples : []).map(obj).filter((x): x is Record<string, unknown> => !!x)
    .map(s => ({ sample_id: int(s.sample_id), sha256: str(s.sample_sha256hash), filename: str(s.sample_filename) }))
    .filter((s): s is SubmitResult['samples'][number] => s.sample_id !== null);
  const submissions = (Array.isArray(d.submissions) ? d.submissions : []).map(obj).filter((x): x is Record<string, unknown> => !!x)
    .map(s => ({ submission_id: int(s.submission_id) }))
    .filter((s): s is { submission_id: number } => s.submission_id !== null);
  if (!samples.length || !submissions.length) {
    const msgs = (Array.isArray(d.errors) ? d.errors : []).map(obj).map(e => str(e?.error_msg)).filter((m): m is string => !!m);
    // Classify the FULL text (echo stripping needs whole echoes); truncate only the display copy afterwards
    const full = msgs.join('; ');
    const q = quotaPhrase(full, echoes);
    const joined = full.slice(0, 1000);
    if (q.quota) throw new VmrayError('quota', 'VMRay refused the submission: quota (in-body error)', { status: 200, pool: q.pool, endpoint: 'POST sample/submit', vmrayMessage: joined });
    throw new VmrayError('rejected', msgs.length ? 'VMRay rejected the submission (in-body error)' : 'VMRay accepted the request but returned no sample or submission', {
      status: 200, endpoint: 'POST sample/submit', transient: false, ...(joined ? { vmrayMessage: joined } : {}),
    });
  }
  return { samples, submissions, fetchedAt: reply.fetchedAt };
}
