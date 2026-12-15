/**
 * Quota pools (both free reads):
 *  - GET /rest/quota_info: the LICENSE pool (whole account: every key and every human user), with a reset date;
 *  - GET /rest/api_key/quota: THIS key's pool, no reset date; may 404 on older servers (= unknown, never headroom);
 *    `data` has been seen as an object AND as a one-element array.
 * A pool that cannot be read is `null` here, which callers must treat as "unknown", never as headroom.
 */
import type { Vmray, VmrayReply } from '../client.js';
import { vmrayTimeIso } from '../classify.js';
import { num, obj, str } from '../types.js';
import { PROBE_MAX_BYTES, PROBE_TIMEOUT_MS } from './system.js';

export async function getQuotaInfo(vm: Vmray): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson('/rest/quota_info', 'object', { timeoutMs: Math.min(PROBE_TIMEOUT_MS, vm.timeoutMs), maxBytes: PROBE_MAX_BYTES, endpoint: 'GET quota_info' });
}

export async function getApiKeyQuota(vm: Vmray): Promise<VmrayReply<Record<string, unknown> | unknown[]>> {
  return vm.getJson('/rest/api_key/quota', 'object_or_array', { timeoutMs: Math.min(PROBE_TIMEOUT_MS, vm.timeoutMs), maxBytes: PROBE_MAX_BYTES, endpoint: 'GET api_key/quota' });
}

export interface LicensePool {
  quota: number;
  remaining: number;
  used: number;
  interval: string | null;
  next_reset: string | null;
  drained: boolean;
}

export function readLicensePool(data: Record<string, unknown>): LicensePool | null {
  const quota = num(data.quota);
  const remaining = num(data.remaining);
  if (quota === null || remaining === null) return null;
  return {
    quota, remaining, used: Math.max(0, quota - remaining),
    interval: str(data.interval),
    next_reset: vmrayTimeIso(data.next_reset_date) ?? vmrayTimeIso(data.next_reset),
    drained: quota > 0 && remaining <= 0,
  };
}

export interface KeyPool {
  limit: number;
  used: number;
  remaining: number;
  interval: string | null;
  next_reset: string | null;
  drained: boolean;
}

const RESET_KEYS = ['next_reset_date', 'next_reset', 'quota_reset', 'reset_time', 'reset_at', 'valid_until', 'expires'];

export function readKeyPool(data: Record<string, unknown> | unknown[]): KeyPool | null {
  const rec = Array.isArray(data) ? (data.length === 1 ? obj(data[0]) : null) : data;
  if (!rec) return null;
  const limit = num(rec.quota_limit);
  const used = num(rec.used_quota);
  if (limit === null || used === null) return null;
  let next: string | null = null;
  for (const k of RESET_KEYS) { next = vmrayTimeIso(rec[k]); if (next) break; }
  return { limit, used, remaining: Math.max(0, limit - used), interval: str(rec.interval), next_reset: next, drained: limit > 0 && used >= limit };
}
