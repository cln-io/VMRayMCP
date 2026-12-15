/** GET /rest/sample/{id}/report: the PDF report (free; large; 404 = no report). Budget 2x, byte cap from config. */
import { seg, type BinaryReply, type Vmray } from '../client.js';

export async function getSampleReportPdf(vm: Vmray, sampleId: number, maxBytes: number): Promise<BinaryReply> {
  return vm.getBinary(`/rest/sample/${seg(sampleId)}/report`, { accept: 'application/pdf', maxBytes, timeoutMs: vm.timeoutMs * 2, endpoint: 'GET sample/{id}/report' });
}
