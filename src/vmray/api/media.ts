/**
 * Media endpoints beyond archives.ts / reports.ts (media group).
 *
 * GET /rest/analysis/{id}/archive/{rel_path}: ONE file out of the analysis archive, no ZIP (research
 * vmray-manage-endpoints.md §1.4, confidence V). `relPath` must come from the caller's closed allow-list
 * (ARCHIVE_FILES in src/tools/media/get-analysis-file.ts); every segment still goes through seg(). Free read; budget 2x.
 */
import { seg, type BinaryReply, type Vmray } from '../client.js';

export async function getAnalysisArchiveFile(vm: Vmray, analysisId: number, relPath: string, opts: { accept: string; maxBytes: number }): Promise<BinaryReply> {
  const path = relPath.split('/').map(s => seg(s)).join('/');
  return vm.getBinary(`/rest/analysis/${seg(analysisId)}/archive/${path}`, {
    accept: opts.accept,
    maxBytes: opts.maxBytes,
    timeoutMs: vm.timeoutMs * 2,
    endpoint: 'GET analysis/{id}/archive/{path}',
  });
}
