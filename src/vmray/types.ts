/**
 * The VMRay record shapes tools use, and tolerant normalisers: every array field is validated (a string has
 * arrived where an array was expected), unknown verdict strings fold to `unknown` (never `clean`), timestamps
 * become ISO UTC. Raw VMRay records carry many more fields; tools return the normalised view.
 */
import { vmrayTimeIso } from './classify.js';

export type Verdict = 'malicious' | 'suspicious' | 'clean' | 'unknown';

/** VMRay verdict strings → the four-value fold. `not_suspicious`, `whitelisted` = clean; anything else = unknown. */
export function foldVerdict(raw: unknown): Verdict {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (v === 'malicious') return 'malicious';
  if (v === 'suspicious') return 'suspicious';
  if (v === 'clean' || v === 'not_suspicious' || v === 'whitelisted') return 'clean';
  return 'unknown';
}

export const str = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null);
export const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v.trim()) ? Number(v) : null);
export const int = (v: unknown): number | null => { const n = num(v); return n !== null && Number.isInteger(n) ? n : null; };
export const bool = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : null);
export const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.length > 0) : typeof v === 'string' && v ? [v] : []);
export const intList = (v: unknown): number[] => (Array.isArray(v) ? v.map(int).filter((x): x is number => x !== null) : []);
export const obj = (v: unknown): Record<string, unknown> | null => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null);

export interface ChildRelation {
  child_sample_id: number;
  relation_type: string | null;
}

export interface Sample {
  sample_id: number;
  verdict: Verdict;
  /** VMRay's own verdict string (before the fold). */
  verdict_raw: string | null;
  /** 0-100 SEVERITY, what the VMRay UI shows (stays 100 when the verdict came from a child). */
  score: number | null;
  /** 0-100 EVIDENCE from VTIs on this sample itself (20 = one of five chips). */
  vti_score: number | null;
  severity: string | null;
  sha256: string | null;
  md5: string | null;
  sha1: string | null;
  /** For URL samples VMRay stores the literal "sample.url"; use `url`. */
  filename: string | null;
  type: string | null;
  /** The real URL of a URL sample. */
  url: string | null;
  is_url: boolean;
  created: string | null;
  child_sample_ids: number[];
  child_relations: ChildRelation[];
  /** Samples this one was extracted from (`sample_parent_sample_ids`; empty when VMRay does not send it). */
  parent_sample_ids: number[];
  threat_names: string[];
  classifications: string[];
  verdict_reason: string | null;
  web_url: string;
}

export function sampleWebUrl(base: string, id: number): string {
  return `${base}/user/sample/view?id=${id}`;
}
export function analysisWebUrl(base: string, id: number): string {
  return `${base}/user/analysis/view?id=${id}`;
}
export function submissionWebUrl(base: string, id: number): string {
  return `${base}/user/submission/view?id=${id}`;
}

/** A raw sample record → Sample, or null when it has no integer sample_id (not a sample record). */
export function normalizeSample(raw: unknown, baseUrl: string): Sample | null {
  const r = obj(raw);
  if (!r) return null;
  const id = int(r.sample_id);
  if (id === null) return null;
  const url = str(r.sample_url);
  const type = str(r.sample_type);
  const filename = str(r.sample_filename);
  const relations: ChildRelation[] = Array.isArray(r.sample_child_relations)
    ? r.sample_child_relations.map(obj).filter((x): x is Record<string, unknown> => !!x)
      .map(x => ({ child_sample_id: int(x.relation_child_sample_id), relation_type: str(x.relation_type) }))
      .filter((x): x is ChildRelation => x.child_sample_id !== null)
    : [];
  return {
    sample_id: id,
    verdict: foldVerdict(r.sample_verdict),
    verdict_raw: str(r.sample_verdict),
    score: num(r.sample_score),
    vti_score: num(r.sample_vti_score),
    severity: str(r.sample_severity),
    sha256: str(r.sample_sha256hash),
    md5: str(r.sample_md5hash),
    sha1: str(r.sample_sha1hash),
    filename,
    type,
    url,
    is_url: !!url || filename === 'sample.url' || /\burl\b/i.test(type ?? ''),
    created: vmrayTimeIso(r.sample_created),
    child_sample_ids: intList(r.sample_child_sample_ids),
    child_relations: relations,
    parent_sample_ids: intList(r.sample_parent_sample_ids),
    threat_names: strList(r.sample_threat_names),
    classifications: strList(r.sample_classifications),
    verdict_reason: str(r.sample_verdict_reason_description),
    web_url: str(r.sample_webif_url) ?? sampleWebUrl(baseUrl, id),
  };
}

export interface Submission {
  submission_id: number;
  finished: boolean;
  has_errors: boolean;
  sample_id: number | null;
  verdict: Verdict;
  score: number | null;
  severity: string | null;
  created: string | null;
  max_recursive_samples: number | null;
  web_url: string;
}

export function normalizeSubmission(raw: unknown, baseUrl: string): Submission | null {
  const r = obj(raw);
  if (!r) return null;
  const id = int(r.submission_id);
  if (id === null) return null;
  return {
    submission_id: id,
    finished: bool(r.submission_finished) ?? false,
    has_errors: bool(r.submission_has_errors) ?? false,
    sample_id: int(r.submission_sample_id),
    verdict: foldVerdict(r.submission_verdict),
    score: num(r.submission_score),
    severity: str(r.submission_severity),
    created: vmrayTimeIso(r.submission_created),
    max_recursive_samples: int(r.submission_analyzer_mode_max_recursive_samples),
    web_url: str(r.submission_webif_url) ?? submissionWebUrl(baseUrl, id),
  };
}

export const ANALYZER_LABELS: Record<string, string> = { vmray: 'Dynamic', vmray_web: 'Web', vmray_static: 'Static' };

export interface Analysis {
  analysis_id: number;
  sample_id: number | null;
  analyzer: string | null;
  analyzer_label: string | null;
  job_type: string | null;
  job_status: string | null;
  verdict: Verdict;
  severity: string | null;
  vti_score: number | null;
  vm_name: string | null;
  platform: string | null;
  created: string | null;
  job_started: string | null;
  yara_match_count: number | null;
  result: string | null;
  configuration: string | null;
  verdict_reason: string | null;
  quota_type: string | null;
  max_recursive_samples_reached: boolean | null;
  web_url: string;
  /** analysis_user_email is deliberately NOT carried (a person's address). */
}

export function normalizeAnalysis(raw: unknown, baseUrl: string): Analysis | null {
  const r = obj(raw);
  if (!r) return null;
  const id = int(r.analysis_id);
  if (id === null) return null;
  const analyzer = str(r.analysis_analyzer_name);
  return {
    analysis_id: id,
    sample_id: int(r.analysis_sample_id),
    analyzer,
    analyzer_label: analyzer ? ANALYZER_LABELS[analyzer] ?? analyzer : null,
    job_type: str(r.analysis_job_type),
    job_status: str(r.analysis_job_status),
    verdict: foldVerdict(r.analysis_verdict),
    severity: str(r.analysis_severity),
    vti_score: num(r.analysis_vti_score),
    vm_name: str(r.analysis_vm_name),
    platform: str(r.analysis_platform),
    created: vmrayTimeIso(r.analysis_created),
    job_started: vmrayTimeIso(r.analysis_job_started),
    yara_match_count: int(r.analysis_yara_match_count),
    result: str(r.analysis_result_str),
    configuration: str(r.analysis_configuration_name),
    verdict_reason: str(r.analysis_verdict_reason_description),
    quota_type: str(r.analysis_quota_type),
    max_recursive_samples_reached: bool(r.analysis_max_recursive_samples_reached),
    web_url: str(r.analysis_webif_url) ?? analysisWebUrl(baseUrl, id),
  };
}
