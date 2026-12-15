/** GET /rest/system_info: connectivity + version probe (free). */
import type { Vmray, VmrayReply } from '../client.js';
import { int, str } from '../types.js';

export const PROBE_TIMEOUT_MS = 5_000;
export const PROBE_MAX_BYTES = 1024 * 1024;

export async function getSystemInfo(vm: Vmray): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson('/rest/system_info', 'object', { timeoutMs: Math.min(PROBE_TIMEOUT_MS, vm.timeoutMs), maxBytes: PROBE_MAX_BYTES, endpoint: 'GET system_info' });
}

export function systemVersion(data: Record<string, unknown>): { version: string | null; version_major: number | null } {
  return { version: str(data.version), version_major: int(data.version_major) };
}
