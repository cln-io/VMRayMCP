/**
 * Analysis reads of the `analyses` group (all free; research/vmray-manage-endpoints.md §1.2, §1.4, confidence V):
 *  - GET /rest/analysis/{id}: one analysis record (object); VMRay-envelope 404 = no such analysis;
 *  - GET /rest/analysis/sample/{id}, /rest/analysis/submission/{id}: the analyses of a sample / submission (array,
 *    bounded through listBounded);
 *  - GET /rest/analysis/{id}/vtis: the VTIs of one analysis (array, or an object carrying `threat_indicators`);
 *  - GET /rest/sample/{id}/threat_indicators: the older spelling of /vtis (`data.threat_indicators`);
 *  - GET /rest/sample/{id}/iocs?all_artifacts=true: IOCs plus the non-IOC artifacts.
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

/** A VTI reply is an array, or an object whose `threat_indicators` (or `vtis`) is the array. */
export function vtiRows(data: Record<string, unknown> | unknown[]): unknown[] | null {
  if (Array.isArray(data)) return data;
  if (Array.isArray(data.threat_indicators)) return data.threat_indicators;
  if (Array.isArray(data.vtis)) return data.vtis;
  return null;
}
