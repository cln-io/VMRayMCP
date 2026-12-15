/**
 * The analysis summary: GET /rest/analysis/{id}/archive/logs/summary_v2.json (current) and
 * .../logs/summary.json (v1, older servers) — research/vmray-manage-endpoints.md §1.4, confidence V.
 *
 * The file is served RAW (not inside VMRay's envelope) and can be several megabytes: it is read with the report
 * byte cap (VMRAY_MCP_MAX_REPORT_BYTES) and twice the normal time budget, and parsed only after the shape check
 * below. A 200 that is not JSON, or JSON that does not look like a summary (a proxy's `{"status":"ok"}`, VMRay's
 * error envelope), is `not_envelope` (= upstream_unavailable), never "an empty summary".
 */
import { seg, validatedFile, type ValidatedFile, type Vmray } from '../client.js';
import { VmrayError } from '../errors.js';

export type SummaryVersion = 'v2' | 'v1';

const FILE: Record<SummaryVersion, string> = { v2: 'summary_v2.json', v1: 'summary.json' };

const SUMMARY_KEYS = ['analysis_metadata', 'vti', 'artifacts', 'analysis_details', 'mitre_attack', 'files', 'processes', 'domains'];

/** The summary document, shape-checked (isSummary): the cache may store what is derived from it. */
export interface SummaryFile extends ValidatedFile<Record<string, unknown>> {
  version: SummaryVersion;
}

export async function getAnalysisSummaryFile(vm: Vmray, analysisId: number, version: SummaryVersion, maxBytes: number): Promise<SummaryFile> {
  const endpoint = `GET analysis/{id}/archive/logs/${FILE[version]}`;
  const r = await vm.getBinary(`/rest/analysis/${seg(analysisId)}/archive/logs/${FILE[version]}`, {
    accept: 'application/json', maxBytes, timeoutMs: vm.timeoutMs * 2, endpoint,
  });
  let doc: unknown;
  try {
    doc = JSON.parse(r.bytes.toString('utf8'));
  } catch {
    throw new VmrayError('not_envelope', 'summary reply is not JSON (something in front of VMRay answered)', { endpoint });
  }
  return { ...validatedFile(doc, isSummary, { bytes: r.bytes.length, fetchedAt: r.fetchedAt, endpoint, what: 'an analysis summary (JSON of another shape)' }), version };
}

/** A summary is an object with `_type: "summary"` or at least one of the known top-level sections, and no envelope. */
export function isSummary(doc: unknown): doc is Record<string, unknown> {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
  const d = doc as Record<string, unknown>;
  if ('result' in d && ('error_msg' in d || 'data' in d)) return false;
  if (d._type === 'summary') return true;
  return SUMMARY_KEYS.some(k => d[k] !== undefined && d[k] !== null && typeof d[k] === 'object');
}
