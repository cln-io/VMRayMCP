/**
 * GET /rest/analysis/{id}/archive[?filenames=<glob>]: the per-analysis ZIP (free; large).
 * `filenames=screenshots/*` returns only the screenshots (screenshots/index.log + <n>.png); 404 = none (normal for
 * clean / static analyses). The caller MUST check the ZIP signature (`PK`), the declared entry count BEFORE parsing,
 * and per-entry declared sizes BEFORE inflating (docs/CONTRACT.md "media"). Budget 2x (filtered) / 3x (full).
 */
import { seg, type BinaryReply, type Vmray } from '../client.js';

export async function getAnalysisArchive(vm: Vmray, analysisId: number, opts: { filenames?: string; maxBytes: number }): Promise<BinaryReply> {
  return vm.getBinary(`/rest/analysis/${seg(analysisId)}/archive`, {
    accept: 'application/zip',
    maxBytes: opts.maxBytes,
    timeoutMs: vm.timeoutMs * (opts.filenames ? 2 : 3),
    ...(opts.filenames ? { query: { filenames: opts.filenames } } : {}),
    endpoint: opts.filenames ? 'GET analysis/{id}/archive?filenames' : 'GET analysis/{id}/archive',
  });
}

/** A body is a ZIP only when it starts with the local-file signature; anything else is a proxy page. */
export function looksLikeZip(bytes: Buffer): boolean {
  return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05) && (bytes[3] === 0x04 || bytes[3] === 0x06);
}
