/**
 * Analysis reads of the `analyses` group (all free; research/vmray-manage-endpoints.md §1.2, §1.4, confidence V):
 *  - GET /rest/analysis/{id}: one analysis record (object); VMRay-envelope 404 = no such analysis;
 *  - GET /rest/analysis/sample/{id}, /rest/analysis/submission/{id}: the analyses of a sample / submission (array,
 *    bounded through listBounded);
 *  - GET /rest/analysis/{id}/vtis: the VTIs of one analysis (array, or an object carrying `threat_indicators`). Seen
 *    only in vendor code; when it answers 404 for an analysis that exists, the tool reads the sample's /vtis and keeps
 *    the rows whose `analysis_ids` name the analysis, and remembers per process (per VMRay base URL) that the route
 *    is absent (analysisVtisRoute / noteAnalysisVtisRoute, like the list capabilities in paging.ts);
 *  - GET /rest/sample/{id}/threat_indicators: the older spelling of /vtis (`data.threat_indicators`);
 *  - GET /rest/sample/{id}/iocs?all_artifacts=true: IOCs plus the non-IOC artifacts (read through iocCategories() in
 *    samples.ts like the plain reply; that this flag keeps the nested shape and adds `ioc: false` rows is UNVERIFIED).
 * (GET /rest/sample/{id}/iocs, /vtis, /mitre_attack themselves are in samples.ts.)
 */
import { seg, type Vmray, type VmrayReply } from '../client.js';
import { listBounded, type BoundedList } from './paging.js';

export async function getAnalysis(vm: Vmray, analysisId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/analysis/${seg(analysisId)}`, 'object', { endpoint: 'GET analysis/{id}' });
}

export async function listAnalysesOf(vm: Vmray, of: { sampleId: number } | { submissionId: number }, limit: number, lastId?: number): Promise<BoundedList> {
  const bySample = 'sampleId' in of;
  const path = bySample ? `/rest/analysis/sample/${seg(of.sampleId)}` : `/rest/analysis/submission/${seg(of.submissionId)}`;
  return listBounded(vm, path, { limit, idKey: 'analysis_id', ...(lastId !== undefined ? { lastId } : {}), endpoint: bySample ? 'GET analysis/sample/{id}' : 'GET analysis/submission/{id}' });
}

export async function getAnalysisVtis(vm: Vmray, analysisId: number): Promise<VmrayReply<Record<string, unknown> | unknown[]>> {
  return vm.getJson(`/rest/analysis/${seg(analysisId)}/vtis`, 'object_or_array', { endpoint: 'GET analysis/{id}/vtis' });
}

export async function getSampleThreatIndicators(vm: Vmray, sampleId: number): Promise<VmrayReply<Record<string, unknown> | unknown[]>> {
  return vm.getJson(`/rest/sample/${seg(sampleId)}/threat_indicators`, 'object_or_array', { endpoint: 'GET sample/{id}/threat_indicators' });
}

export async function getSampleIocsAllArtifacts(vm: Vmray, sampleId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/sample/${seg(sampleId)}/iocs`, 'object', { query: { all_artifacts: 'true' }, endpoint: 'GET sample/{id}/iocs?all_artifacts' });
}

/** Whether GET /rest/analysis/{id}/vtis answered on this VMRay: 'absent' = a 404 for an analysis that exists. */
export type AnalysisVtisRoute = 'present' | 'absent';
const analysisVtisRoutes = new Map<string, AnalysisVtisRoute>();

export function analysisVtisRoute(vm: Vmray): AnalysisVtisRoute | null {
  return analysisVtisRoutes.get(vm.baseUrl) ?? null;
}

export function noteAnalysisVtisRoute(vm: Vmray, route: AnalysisVtisRoute): void {
  analysisVtisRoutes.set(vm.baseUrl, route);
}

/** What this process has learned (diagnostics, the live check): `null` = not tried yet. */
export function analysisVtisCapability(): AnalysisVtisRoute | null {
  const all = [...analysisVtisRoutes.values()];
  return all.length ? all[all.length - 1] : null;
}

/** Tests only. */
export function resetAnalysisVtisRoute(): void {
  analysisVtisRoutes.clear();
}

/** The rows of a VTI reply that belong to one analysis (`analysis_ids` lists it; rows without the list are dropped). */
export function vtiRowsOfAnalysis(rows: unknown[], analysisId: number): unknown[] {
  return rows.filter(r => r !== null && typeof r === 'object' && Array.isArray((r as Record<string, unknown>).analysis_ids)
    && ((r as Record<string, unknown>).analysis_ids as unknown[]).some(x => x === analysisId || x === String(analysisId)));
}

/** A VTI reply is an array, or an object whose `threat_indicators` (or `vtis`) is the array. */
export function vtiRows(data: Record<string, unknown> | unknown[]): unknown[] | null {
  if (Array.isArray(data)) return data;
  if (Array.isArray(data.threat_indicators)) return data.threat_indicators;
  if (Array.isArray(data.vtis)) return data.vtis;
  return null;
}
