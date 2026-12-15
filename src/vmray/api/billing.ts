/**
 * Billing and the multi-pool form of the API-key quota (both free reads):
 *  - GET /rest/billing_info (V): `{ verdict_quota, verdict_remaining, report_quota, report_remaining, end_date }`,
 *    two license pools: VERDICTS (verdict-only lookups) and REPORTS (full analyses). May 404/403 on servers or keys
 *    without it: the caller reports "unknown", never headroom.
 *  - readKeyPools: GET /rest/api_key/quota `data` as an object, a one-element list, OR a list of several pools
 *    (each may carry `quota_type`); quota.ts readKeyPool() covers only the first two.
 */
import type { Vmray, VmrayReply } from '../client.js';
import { vmrayTimeIso } from '../classify.js';
import { num, obj, str } from '../types.js';
import { readKeyPool, type KeyPool } from './quota.js';
import { PROBE_MAX_BYTES, PROBE_TIMEOUT_MS } from './system.js';

export async function getBillingInfo(vm: Vmray): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson('/rest/billing_info', 'object', { timeoutMs: Math.min(PROBE_TIMEOUT_MS, vm.timeoutMs), maxBytes: PROBE_MAX_BYTES, endpoint: 'GET billing_info' });
}

export interface BillingPool {
  quota: number;
  remaining: number;
  used: number;
  drained: boolean;
}

export interface Billing {
  verdicts: BillingPool | null;
  reports: BillingPool | null;
  end_date: string | null;
}

function billingPool(quota: unknown, remaining: unknown): BillingPool | null {
  const q = num(quota);
  const r = num(remaining);
  if (q === null || r === null) return null;
  return { quota: q, remaining: r, used: Math.max(0, q - r), drained: q > 0 && r <= 0 };
}

/** null when neither pool is readable (unexpected shape). */
export function readBilling(data: Record<string, unknown>): Billing | null {
  const verdicts = billingPool(data.verdict_quota, data.verdict_remaining);
  const reports = billingPool(data.report_quota, data.report_remaining);
  if (!verdicts && !reports) return null;
  return { verdicts, reports, end_date: vmrayTimeIso(data.end_date) ?? str(data.end_date) };
}

export type TypedKeyPool = KeyPool & { quota_type: string | null };

/** Every readable pool of an api_key/quota reply; null when none is readable. */
export function readKeyPools(data: Record<string, unknown> | unknown[]): TypedKeyPool[] | null {
  const recs = Array.isArray(data) ? data.map(obj).filter((x): x is Record<string, unknown> => !!x) : [data];
  if (!recs.length) return null;
  const pools: TypedKeyPool[] = [];
  for (const r of recs) {
    const p = readKeyPool(r);
    if (!p) return null; // one unreadable pool makes the whole answer unreadable (never partial headroom)
    pools.push({ ...p, quota_type: str(r.quota_type) });
  }
  return pools;
}
