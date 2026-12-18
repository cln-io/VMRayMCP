/**
 * Shared seams of the `analyses` group (owned by that group; other groups may import):
 *
 *   analysisFinished(status)                 → true / false / null from an analysis or job status string
 *   judgeAnalysisFinal(record, subFinished)  → THE analysis finish rule (below): { finished, rule, reason }
 *   judgeAnalysisRecord(ctx, record)         → the same, reading the parent submission only when needed
 *   loadAnalysis(ctx, id, { fresh })         → the normalised analysis + whether it is finished (cached only when finished)
 *   readSampleScoped(ctx, { ... })           → a per-sample object (VTIs, IOCs, MITRE) through the cache rule, with the
 *                                              sample's finish state (sampleFinal) for the "is it final?" fields
 *   finalFields(finished, pendingId)         → { verdict_final, pending, pending_submission_id, note? }
 *   pageReply / afterIdReply                 → list envelopes for local paging (offset) and VMRay paging (after_id)
 *   normalizeJob / normalizeVti / normalizeMitre / normalizeIoc / normalizeSubmissionRow
 *
 * The "is it finished?" rule (docs/CONTRACT.md §6): a verdict from an in-progress sample, submission or analysis is
 * marked `verdict_final: false` and never cached; when the state cannot be determined it is `null`, the reply says
 * so, and nothing is cached. `unknown` is a verdict of its own and never presented as clean.
 *
 * An ANALYSIS is final (judgeAnalysisFinal) by the first rule that applies:
 *  1. `job_status`: the record carries `analysis_job_status` → its word decides (finished / in progress; a word this
 *     server does not know = null, never final, and no other rule is tried).
 *  2. `submission_finished`: the record carries NO status word (VMRay 2026.4.0: neither the list row nor the record
 *     has one, docs/LIVE-CHECKS.md L8) → final only when ALL of: its parent submission (`analysis_submission_id`)
 *     reads `submission_finished === true`; the record carries a result (a non-empty `analysis_verdict` /
 *     `analysis_severity` / `analysis_result_str`, a numeric `analysis_vti_score`, or an `analysis_result_code`,
 *     each used only when present); no `*_aggregation_state` field names work in progress. A running parent
 *     submission = in progress (false). Anything missing or unreadable = null (not final, never cached).
 *  The same evidence BaitBox's sandbox integration relies on: it never reads an analysis status, it waits for
 *  `submission_finished` and then reads the submission's analyses.
 */
import { cacheKey, type CacheKind } from '../../cache/index.js';
import { ToolError, fromVmrayError } from '../../mcp/errors.js';
import type { ToolContext } from '../../mcp/registry.js';
import { listResult, type Source } from '../../mcp/reply.js';
import { vmrayTimeIso } from '../../vmray/classify.js';
import type { VmrayReply } from '../../vmray/client.js';
import { VmrayError } from '../../vmray/errors.js';
import { getAnalysis } from '../../vmray/api/analysis-reads.js';
import { iocValue } from '../../vmray/api/samples.js';
import { getSubmission } from '../../vmray/api/submissions.js';
import {
  bool, foldVerdict, int, intList, normalizeAnalysis, normalizeSubmission, num, obj, str, strList,
  type Analysis, type Submission, type Verdict,
} from '../../vmray/types.js';
import { readThrough, sampleFinal, type FinalState } from './sample-state.js';

const FINISHED_STATES = new Set(['finished', 'done', 'complete', 'completed', 'success', 'succeeded', 'analysed', 'analyzed']);
const RUNNING_STATES = new Set([
  'queued', 'inwork', 'in_work', 'in work', 'running', 'pending', 'waiting', 'scheduled', 'created', 'new', 'processing',
  'analyzing', 'analysing', 'started', 'starting', 'submitted', 'in_progress', 'in progress',
]);

/** true: a finished state; false: an in-progress state; null: missing or a word this server does not know. */
export function analysisFinished(status: string | null | undefined): boolean | null {
  const s = typeof status === 'string' ? status.trim().toLowerCase() : '';
  if (!s) return null;
  if (FINISHED_STATES.has(s)) return true;
  if (RUNNING_STATES.has(s)) return false;
  return null;
}

export type AnalysisFinalRule = 'job_status' | 'submission_finished';
/** Closed vocabulary: why judgeAnalysisFinal answered what it did. */
export type AnalysisFinalReason =
  | 'job_status_finished' | 'job_status_running' | 'job_status_unknown_word'
  | 'submission_finished_with_result' | 'submission_running' | 'submission_unknown' | 'no_submission_id'
  | 'no_result_field' | 'aggregation_in_progress';

export interface AnalysisFinal {
  finished: boolean | null;
  /** The rule that decided (null: nothing proved either way). */
  rule: AnalysisFinalRule | null;
  reason: AnalysisFinalReason;
}

const AGGREGATION_RUNNING = /progress|pending|running|queued|processing|working|started|waiting|scheduled/;

/** Keys `*_aggregation_state` whose word names work in progress (2026.4.0 carries ioc / mitre_attack ones). */
export function aggregationInProgress(record: Record<string, unknown>): boolean {
  return Object.entries(record).some(([k, v]) => k.endsWith('_aggregation_state') && typeof v === 'string'
    && (RUNNING_STATES.has(v.trim().toLowerCase()) || AGGREGATION_RUNNING.test(v.trim().toLowerCase())));
}

/** Whether the record carries a result of the run; each field is used only when present. */
export function hasResultField(record: Record<string, unknown>): boolean {
  const nonEmpty = (v: unknown): boolean => typeof v === 'string' && v.trim() !== '';
  return nonEmpty(record.analysis_verdict) || nonEmpty(record.analysis_severity) || nonEmpty(record.analysis_result_str)
    || typeof record.analysis_vti_score === 'number'
    || typeof record.analysis_result_code === 'number' || nonEmpty(record.analysis_result_code);
}

/** Whether rule 2 applies, i.e. judging needs the parent submission's finished flag. */
export function needsSubmissionState(record: Record<string, unknown>): boolean {
  return str(record.analysis_job_status) === null;
}

/**
 * THE analysis finish rule (see the header). `submissionFinished` is the parent submission's `submission_finished`
 * (true / false / null = not read or unreadable); ignored when the record has its own status word.
 */
export function judgeAnalysisFinal(record: Record<string, unknown>, submissionFinished: boolean | null): AnalysisFinal {
  const status = str(record.analysis_job_status);
  if (status !== null) {
    const f = analysisFinished(status);
    return f === true ? { finished: true, rule: 'job_status', reason: 'job_status_finished' }
      : f === false ? { finished: false, rule: 'job_status', reason: 'job_status_running' }
        : { finished: null, rule: null, reason: 'job_status_unknown_word' };
  }
  if (int(record.analysis_submission_id) === null) return { finished: null, rule: null, reason: 'no_submission_id' };
  if (submissionFinished === false) return { finished: false, rule: 'submission_finished', reason: 'submission_running' };
  if (submissionFinished !== true) return { finished: null, rule: null, reason: 'submission_unknown' };
  if (aggregationInProgress(record)) return { finished: false, rule: 'submission_finished', reason: 'aggregation_in_progress' };
  if (!hasResultField(record)) return { finished: null, rule: null, reason: 'no_result_field' };
  return { finished: true, rule: 'submission_finished', reason: 'submission_finished_with_result' };
}

/**
 * A submission's `submission_finished` through the cache rule (the submission is stored only when finished, as
 * get_submission does): true / false / null (unknown, purged or unreadable; aborts and auth failures escape).
 */
export async function submissionFinishedOf(ctx: ToolContext, submissionId: number): Promise<boolean | null> {
  try {
    const r = await readThrough<Record<string, unknown>>(ctx, {
      key: cacheKey.submission(submissionId), kind: 'submission', sampleId: null,
      fetch: () => getSubmission(ctx.vmray, submissionId),
      isFinal: d => bool(d.submission_finished) === true,
    });
    return bool(r.data.submission_finished);
  } catch (e) {
    if (e instanceof VmrayError && (e.kind === 'aborted' || e.kind === 'auth')) throw e;
    ctx.log.info('parent submission unreadable; analysis finish state unknown', { submission_id: submissionId, kind: e instanceof VmrayError ? e.kind : 'unknown' });
    return null;
  }
}

/** judgeAnalysisFinal with the parent submission read only when the record has no status word of its own. */
export async function judgeAnalysisRecord(ctx: ToolContext, record: Record<string, unknown>): Promise<AnalysisFinal> {
  if (!needsSubmissionState(record)) return judgeAnalysisFinal(record, null);
  const sid = int(record.analysis_submission_id);
  return judgeAnalysisFinal(record, sid === null ? null : await submissionFinishedOf(ctx, sid));
}

export interface FinalFields {
  verdict_final: boolean;
  pending: boolean;
  pending_submission_id?: number | null;
  note?: string;
}

/** The standard "is it final?" block of a reply. */
export function finalFields(finished: boolean | null, pendingSubmissionId: number | null = null, what = 'this sample'): FinalFields {
  if (finished === true) return { verdict_final: true, pending: false };
  if (finished === false) {
    return {
      verdict_final: false, pending: true, pending_submission_id: pendingSubmissionId,
      note: `VMRay is still analysing ${what}; verdicts, scores and findings are not final (nothing was cached)`,
    };
  }
  return { verdict_final: false, pending: false, note: `whether ${what} is finished could not be determined; treat the result as possibly preliminary (not cached)` };
}

/** One sentence about a verdict that is not a final clean/suspicious/malicious, or null. */
export function verdictNote(verdict: Verdict, final: boolean): string | null {
  if (!final) return 'not final: the analysis is still running';
  if (verdict === 'unknown') return 'unknown = VMRay has no verdict for this; it is NOT clean';
  return null;
}

/** A VmrayError not_found → ToolError not_found naming the object; other VmrayErrors keep the registry mapping. */
export function notFoundAs(e: unknown, what: string, detail: Record<string, unknown>): never {
  if (e instanceof VmrayError && e.kind === 'not_found') throw new ToolError('not_found', `VMRay has no ${what} (it never existed or was purged)`, false, detail);
  if (e instanceof VmrayError) throw fromVmrayError(e, what);
  throw e;
}

export interface LoadedAnalysis {
  analysis: Analysis & { submission_id: number | null };
  finished: boolean | null;
  /** Which rule judged it (judgeAnalysisFinal); `cache` = it was final when stored. */
  finished_by: AnalysisFinalRule | 'cache' | null;
  source: Source;
  fetched_at: string;
}

/** GET /rest/analysis/{id} through the cache rule (cached only when judgeAnalysisFinal says finished). */
export async function loadAnalysis(ctx: ToolContext, analysisId: number, opts: { fresh?: boolean } = {}): Promise<LoadedAnalysis> {
  let r;
  let judged: AnalysisFinal = { finished: null, rule: null, reason: 'submission_unknown' };
  try {
    r = await readThrough<Record<string, unknown>>(ctx, {
      key: cacheKey.analysis(analysisId), kind: 'analysis', sampleId: null, fresh: opts.fresh === true,
      fetch: () => getAnalysis(ctx.vmray, analysisId),
      isFinal: async d => {
        if (normalizeAnalysis(d, ctx.vmray.baseUrl) === null) return false;
        judged = await judgeAnalysisRecord(ctx, d);
        return judged.finished === true;
      },
    });
  } catch (e) {
    notFoundAs(e, `analysis ${analysisId}`, { analysis_id: analysisId });
  }
  const analysis = normalizeAnalysis(r.data, ctx.vmray.baseUrl);
  if (!analysis) throw new ToolError('upstream_unavailable', 'VMRay answered with something that is not an analysis record', true, { analysis_id: analysisId });
  const fromCache = r.source === 'cache';
  return {
    analysis: { ...analysis, submission_id: int(r.data.analysis_submission_id) },
    finished: fromCache ? true : judged.finished, finished_by: fromCache ? 'cache' : judged.rule,
    source: r.source, fetched_at: r.fetched_at,
  };
}

export interface SampleScoped<T> {
  data: T;
  state: FinalState;
  source: Source;
  fetched_at: string;
}

/**
 * A per-sample object (VTIs, IOCs, MITRE) through the cache rule. Live: the sample's submissions decide whether it
 * may be stored (sampleFinal). From the cache: it was final when stored.
 */
export async function readSampleScoped<T>(ctx: ToolContext, o: {
  key: string; kind: CacheKind; sampleId: number; fresh?: boolean; fetch: () => Promise<VmrayReply<T>>; what: string;
}): Promise<SampleScoped<T>> {
  let state: FinalState = { finished: true, pending_submission_id: null, submissions_count: null, partial: [] };
  let r;
  try {
    r = await readThrough<T>(ctx, {
      key: o.key, kind: o.kind, sampleId: o.sampleId, fresh: o.fresh === true, fetch: o.fetch,
      isFinal: async () => { state = await sampleFinal(ctx, o.sampleId); return state.finished === true; },
    });
  } catch (e) {
    notFoundAs(e, `sample ${o.sampleId} (or its ${o.what})`, { sample_id: o.sampleId });
  }
  return { data: r.data, state, source: r.source, fetched_at: r.fetched_at };
}

/** A locally paged list: items[offset .. offset+limit) of `all`, `next` = the literal next call. */
export function pageReply<T>(all: readonly T[], offset: number, limit: number, nextCall: (offset: number) => string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const items = all.slice(offset, offset + limit);
  const end = offset + items.length;
  const more = all.length > end;
  return { ...listResult(items, all.length, limit, more ? nextCall(end) : null, { offset, ...extra }), truncated: more };
}

/**
 * A VMRay-paged list (after_id cursor): `total` is what this page counted; when VMRay had more, `truncated: true`,
 * `total_is_lower_bound: true` and `next` continues after the last id returned.
 */
export function afterIdReply<T>(items: T[], more: boolean, limit: number, lastIdOf: (item: T) => number | null, nextCall: (afterId: number) => string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const lastId = items.length ? lastIdOf(items[items.length - 1]) : null;
  const next = more && lastId !== null ? nextCall(lastId) : null;
  return { ...listResult(items, items.length, limit, next, { total_is_lower_bound: more, ...extra }), truncated: more };
}

const cut = (s: string | null, n = 300): string | null => (s && s.length > n ? `${s.slice(0, n - 1)}…` : s);

export interface Job {
  job_id: number;
  status: string | null;
  finished: boolean | null;
  sample_id: number | null;
  submission_id: number | null;
  analyzer: string | null;
  vm_name: string | null;
  created: string | null;
  status_changed: string | null;
  sample_type: string | null;
}

/** A job record (field names from the vendor's own clients); user fields are not carried. */
export function normalizeJob(raw: unknown): Job | null {
  const r = obj(raw);
  if (!r) return null;
  const id = int(r.job_id);
  if (id === null) return null;
  const status = str(r.job_status);
  return {
    job_id: id,
    status,
    // A job only exists while work is pending; a status this server does not know stays null (never "finished")
    finished: analysisFinished(status),
    sample_id: int(r.job_sample_id),
    submission_id: int(r.job_submission_id),
    analyzer: str(r.job_analyzer_name),
    vm_name: str(r.job_vm_name),
    created: vmrayTimeIso(r.job_created),
    status_changed: vmrayTimeIso(r.job_statuschanged),
    sample_type: str(r.job_jobrule_sampletype),
  };
}

export interface Vti {
  id: number | null;
  category: string | null;
  operation: string | null;
  /** 1..5 per finding. */
  score: number | null;
  classifications: string[];
  threat_names: string[];
  analysis_ids: number[];
}

export function normalizeVti(raw: unknown): Vti | null {
  const r = obj(raw);
  if (!r) return null;
  const v: Vti = {
    id: int(r.id),
    category: cut(str(r.category) ?? str(r.category_desc)),
    operation: cut(str(r.operation) ?? str(r.operation_desc)),
    score: num(r.score) ?? num(r.analysis_score),
    classifications: strList(r.classifications).slice(0, 20),
    threat_names: strList(r.threat_names).slice(0, 20),
    analysis_ids: intList(r.analysis_ids).slice(0, 50),
  };
  return v.category || v.operation ? v : null;
}

export interface Mitre {
  technique_id: string;
  technique_name: string | null;
  tactic_id: string | null;
  tactic_name: string | null;
  analysis_ids: number[];
}

/**
 * A technique row. Known shape (client code): technique_id / technique_name / tactic_id / tactic_name. Also read,
 * UNVERIFIED for /rest/sample/{id}/mitre_attack: the summary file's row shape `{ id: "T1497", technique, tactics: [..] }`.
 */
export function normalizeMitre(raw: unknown): Mitre | null {
  const r = obj(raw);
  if (!r) return null;
  const altId = str(r.id);
  const id = str(r.technique_id) ?? (altId && /^T\d{4}(\.\d{3})?$/.test(altId) ? altId : null);
  if (!id) return null;
  return {
    technique_id: id,
    technique_name: cut(str(r.technique_name) ?? str(r.technique)),
    tactic_id: str(r.tactic_id),
    tactic_name: str(r.tactic_name) ?? str(r.tactic) ?? (strList(r.tactics)[0] ?? null),
    analysis_ids: intList(r.analysis_ids).slice(0, 50),
  };
}

export interface Ioc {
  category: string;
  value: string | null;
  /** VMRay's `ioc` flag (true = an indicator, false = a plain artifact, e.g. with all_artifacts); null when absent. */
  is_ioc: boolean | null;
  type: string | null;
  ioc_type?: string;
  verdict: Verdict;
  verdict_raw: string | null;
  severity: string | null;
  classifications: string[];
  threat_names: string[];
  sha256: string | null;
  analysis_ids: number[];
  /** Request-graph fields of URL rows (VERIFIED names; each only when present). */
  categories?: string[];
  sources?: string[];
  methods?: string[];
  content_types?: string[];
  referrers_count?: number;
  referrers?: string[];
  original_urls_count?: number;
  original_urls?: string[];
}

/** Caps of the request-graph fields: values beside the indicator stay a few short strings. */
const RG_LIST = 10;
const RG_URLS = 3;
const RG_URL_CHARS = 300;

/**
 * One IOC row, plain or nested shape alike (iocCategories() finds the rows). The value comes from iocValue(), never
 * from the boolean `ioc` flag; URL rows also carry their request-graph fields (methods, content types, referrers,
 * original URLs, sources, categories), each only when present and capped.
 */
export function normalizeIoc(raw: unknown, category: string): Ioc | null {
  const r = obj(raw);
  if (!r) return null;
  const hashes = Array.isArray(r.hashes) ? r.hashes.map(obj).filter((x): x is Record<string, unknown> => !!x) : [];
  const value = cut(iocValue(r), 500);
  const sha256 = hashes.map(h => str(h.sha256_hash) ?? str(h.sha256)).find(Boolean) ?? null;
  if (!value && !sha256) return null;
  const out: Ioc = {
    category,
    value,
    is_ioc: bool(r.ioc),
    type: str(r.type),
    verdict: foldVerdict(r.verdict),
    verdict_raw: str(r.verdict),
    severity: str(r.severity),
    classifications: strList(r.classifications).slice(0, 20),
    threat_names: strList(r.threat_names).slice(0, 20),
    sha256,
    analysis_ids: intList(r.analysis_ids).slice(0, 50),
  };
  const iocType = str(r.ioc_type);
  if (iocType) out.ioc_type = iocType;
  const list = (k: string): string[] => strList(r[k]).slice(0, RG_LIST).map(x => cut(x, 80) as string);
  for (const k of ['categories', 'sources', 'methods', 'content_types'] as const) {
    if (Array.isArray(r[k]) || typeof r[k] === 'string') { const v = list(k); if (v.length) out[k] = v; }
  }
  const urls = (k: string): string[] => strList(r[k]).slice(0, RG_URLS).map(x => cut(x, RG_URL_CHARS) as string);
  if (Array.isArray(r.referrers)) { out.referrers_count = r.referrers.length; const v = urls('referrers'); if (v.length) out.referrers = v; }
  if (Array.isArray(r.original_urls)) { out.original_urls_count = r.original_urls.length; const v = urls('original_urls'); if (v.length) out.original_urls = v; }
  return out;
}

export interface SubmissionRow extends Submission {
  /** finished / finished_with_errors / running / running_with_errors */
  state: string;
  verdict_final: boolean;
  finish_time: string | null;
  parent_submission_id: number | null;
  tags: string[];
  type: string | null;
}

/** normalizeSubmission + the fields lists show; a submission user's address is never carried. */
export function normalizeSubmissionRow(raw: unknown, baseUrl: string): SubmissionRow | null {
  const s = normalizeSubmission(raw, baseUrl);
  const r = obj(raw);
  if (!s || !r) return null;
  const state = `${s.finished ? 'finished' : 'running'}${s.has_errors ? '_with_errors' : ''}`;
  return {
    ...s,
    state,
    verdict_final: s.finished,
    finish_time: vmrayTimeIso(r.submission_finish_time),
    parent_submission_id: int(r.submission_parent_submission_id),
    tags: strList(r.submission_tags).slice(0, 20),
    type: str(r.submission_type),
  };
}


