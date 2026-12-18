/**
 * Sample reads (all free):
 *  - GET /rest/sample/{md5|sha1|sha256}/{hash}: lookup; NOT FOUND = 200 with `data: []` (not a 404);
 *  - GET /rest/sample?sample_url=<url>: lookup by URL; 400 on deployments without that API = unsupported;
 *  - GET /rest/sample/{id}: the record; VMRay-envelope 404 = gone;
 *  - GET /rest/sample/{id}/iocs: `data.iocs` keyed by category (VERIFIED nested shape; the legacy flat shape, categories
 *    at the top of `data`, is still read): one reader, iocCategories(), and one value extractor, iocValue();
 *  - GET /rest/sample/{id}/vtis, /mitre_attack. Both were assumed to be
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

/** An IOC category name as this server accepts it (lower-case words, e.g. `urls`, `emails`). */
export const IOC_CATEGORY_RE = /^[a-z_]{1,40}$/;

/** Where the categories of an /iocs reply were found: `nested` = `data.iocs` (VERIFIED, production 2026.4.0), `flat` = top of `data` (legacy). */
export type IocShape = 'nested' | 'flat';

/**
 * THE reader of an /iocs reply (with or without all_artifacts; live or from the cache, which stores the raw reply).
 * VERIFIED from stored production data: `data = { iocs: { <category>: [ rows ] }, status }`. Legacy / documented:
 * the categories at the top of `data`. Rows are the arrays under category-shaped keys (`status` and other scalars are
 * skipped). A bare array (never seen) is one bucket `items`.
 */
export function iocCategories(data: unknown): { shape: IocShape; categories: Record<string, unknown[]> } {
  const top = data && typeof data === 'object' ? data as Record<string, unknown> : {};
  if (Array.isArray(data)) return { shape: 'flat', categories: data.length ? { items: data } : {} };
  const inner = top.iocs;
  const nested = inner && typeof inner === 'object' && !Array.isArray(inner);
  const src = nested ? inner as Record<string, unknown> : top;
  const categories: Record<string, unknown[]> = {};
  for (const k of Object.keys(src).sort()) if (IOC_CATEGORY_RE.test(k) && Array.isArray(src[k])) categories[k] = src[k] as unknown[];
  return { shape: nested ? 'nested' : 'flat', categories };
}

const s = (v: unknown): string | null => (typeof v === 'string' && v.trim().length > 0 ? v : null);

/**
 * The indicator VALUE of one IOC row, never the `ioc` flag. Real rows (2026.4.0) carry `ioc: true|false` and the value
 * in a type-specific field: `url` (VERIFIED), `domain`, an IP field, `hashes[0].sha256_hash` for files (the last three
 * from the vendor's row model, UNVERIFIED live). A string `ioc` (legacy shape) is still taken first.
 */
export function iocValue(row: Record<string, unknown>): string | null {
  const direct = s(row.ioc) ?? s(row.value) ?? s(row.url) ?? s(row.domain) ?? s(row.ip_address) ?? s(row.ip)
    ?? s(row.email_address) ?? s(row.email) ?? s(row.sender) ?? s(row.recipient);
  if (direct) return direct;
  const hashes = Array.isArray(row.hashes) ? row.hashes : [];
  for (const h of hashes) {
    const o = h && typeof h === 'object' ? h as Record<string, unknown> : null;
    const v = o ? s(o.sha256_hash) ?? s(o.sha256) : null;
    if (v) return v;
  }
  return s(row.filename) ?? s(row.mutex_name) ?? s(row.reg_key_name) ?? s(row.process_name) ?? s(row.name)
    ?? (Array.isArray(row.filenames) ? row.filenames.map(s).find(Boolean) ?? null : null);
}

/** The technique rows of a /mitre_attack reply: an array, or an object holding the array under a known key; else null. */
export function mitreRows(data: Record<string, unknown> | unknown[]): unknown[] | null {
  if (Array.isArray(data)) return data;
  for (const k of ['mitre_attack_techniques', 'techniques', 'mitre_attack']) if (Array.isArray(data[k])) return data[k] as unknown[];
  return null;
}
