/**
 * Sample reads (all free):
 *  - GET /rest/sample/{md5|sha1|sha256}/{hash}: lookup; NOT FOUND = 200 with `data: []` (not a 404);
 *  - GET /rest/sample?sample_url=<url>: lookup by URL; 400 on deployments without that API = unsupported;
 *  - GET /rest/sample/{id}: the record; VMRay-envelope 404 = gone;
 *  - GET /rest/sample/{id}/iocs (object keyed by category), /vtis, /mitre_attack. The last two were assumed to be
 *    arrays; production (2026.4.0) answered both in a way the array-only check refused (tool error
 *    upstream_unavailable = not_envelope) while /threat_names (an object) worked. So both are read as object OR
 *    array and the rows are found by vtiRows() / mitreRows(): an object carrying the list under a known key
 *    (UNVERIFIED key names, from client code: threat_indicators / vtis, mitre_attack_techniques / techniques).
 */
import { seg, type Vmray, type VmrayReply } from '../client.js';
import { VmrayError } from '../errors.js';
import type { ParsedHash } from '../hashes.js';

export async function lookupSampleByHash(vm: Vmray, h: ParsedHash): Promise<VmrayReply<unknown[]>> {
  return vm.getJson(`/rest/sample/${seg(h.type)}/${seg(h.hash)}`, 'array', { endpoint: `GET sample/${h.type}/{hash}` });
}

/** Lookup by URL; a 400 with VMRay's envelope becomes kind `rejected` with `unsupported: true` semantics for the caller. */
export async function lookupSampleByUrl(vm: Vmray, url: string): Promise<VmrayReply<unknown[]>> {
  try {
    return await vm.getJson('/rest/sample', 'array', { query: { sample_url: url }, echoes: [url], endpoint: 'GET sample?sample_url' });
  } catch (e) {
    if (e instanceof VmrayError && e.kind === 'rejected' && e.status === 400) {
      throw new VmrayError('rejected', 'URL lookup is not supported on this VMRay deployment (HTTP 400)', {
        status: 400, endpoint: 'GET sample?sample_url', transient: false, ...(e.vmrayMessage ? { vmrayMessage: e.vmrayMessage } : {}),
      });
    }
    throw e;
  }
}

export async function getSample(vm: Vmray, sampleId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/sample/${seg(sampleId)}`, 'object', { endpoint: 'GET sample/{id}' });
}

export async function getSampleIocs(vm: Vmray, sampleId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/sample/${seg(sampleId)}/iocs`, 'object', { endpoint: 'GET sample/{id}/iocs' });
}

export async function getSampleVtis(vm: Vmray, sampleId: number): Promise<VmrayReply<Record<string, unknown> | unknown[]>> {
  return vm.getJson(`/rest/sample/${seg(sampleId)}/vtis`, 'object_or_array', { endpoint: 'GET sample/{id}/vtis' });
}

export async function getSampleMitre(vm: Vmray, sampleId: number): Promise<VmrayReply<Record<string, unknown> | unknown[]>> {
  return vm.getJson(`/rest/sample/${seg(sampleId)}/mitre_attack`, 'object_or_array', { endpoint: 'GET sample/{id}/mitre_attack' });
}

/** The technique rows of a /mitre_attack reply: an array, or an object holding the array under a known key; else null. */
export function mitreRows(data: Record<string, unknown> | unknown[]): unknown[] | null {
  if (Array.isArray(data)) return data;
  for (const k of ['mitre_attack_techniques', 'techniques', 'mitre_attack']) if (Array.isArray(data[k])) return data[k] as unknown[];
  return null;
}
