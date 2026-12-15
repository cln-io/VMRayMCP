/**
 * get_sample_report: whether the PDF report of a sample exists, its size and sha256. The PDF is NOT inlined
 * (a model cannot read a 5-30 MB binary through a chat reply); the reply says how a person gets it.
 * Endpoint: GET /rest/sample/{id}/report (free read). Byte cap VMRAY_MCP_MAX_REPORT_BYTES. Not cached (binary).
 */
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { getSampleReportPdf } from '../../vmray/api/reports.js';
import { isVmrayError } from '../../vmray/errors.js';
import { sampleWebUrl } from '../../vmray/types.js';

const isPdf = (b: Buffer): boolean => b.length >= 5 && b.subarray(0, 5).toString('latin1') === '%PDF-';

export const getSampleReport = defineTool({
  name: 'get_sample_report',
  title: 'Get sample PDF report availability',
  description: 'Checks the PDF report VMRay generated for a sample: available, size in bytes, sha256. The PDF itself is '
    + 'never returned to the model; `how_to_get` tells a person where to download it (VMRay web UI, or the REST path with '
    + 'the operator\'s API access). `available: false` = no report (still analysing, or a static-only run). For the report '
    + 'CONTENT use get_analysis_file (summary JSON) or get_sample_vtis / get_sample_iocs. Args: sample_id.',
  input: z.object({
    sample_id: z.number().int().positive().max(2 ** 53 - 1).describe('VMRay sample id.'),
  }),
  group: 'media',
  kind: 'read',
  handler: async (ctx, args) => {
    const id = args.sample_id;
    const webUrl = sampleWebUrl(ctx.vmray.baseUrl, id);
    let reply;
    try {
      reply = await getSampleReportPdf(ctx.vmray, id, ctx.config.features.maxReportBytes);
    } catch (e) {
      if (isVmrayError(e) && e.kind === 'not_found') {
        ctx.history.record({ action: 'fetch', objectType: 'sample', objectId: id, sampleId: id, source: 'live', summary: { report: false } });
        return {
          sample_id: id, available: false,
          note: 'VMRay has no PDF report for this sample (still being analysed, a static-only run, or an unknown sample id: check get_sample)',
          web_url: webUrl, source: 'live', fetched_at: new Date().toISOString(), follow_up: [`get_sample { sample_id: ${id} }`],
        };
      }
      if (isVmrayError(e) && e.kind === 'too_large') {
        throw new ToolError('upstream_too_large', `the PDF report of sample ${id} is larger than VMRAY_MCP_MAX_REPORT_BYTES; download it from the VMRay web UI (web_url in get_sample)`, false, { upstream: e.endpoint });
      }
      throw e;
    }
    if (!isPdf(reply.bytes)) {
      throw new ToolError('upstream_unavailable', 'the reply is not a PDF (something in front of VMRay answered); retry later', true);
    }
    const sha256 = createHash('sha256').update(reply.bytes).digest('hex');
    ctx.history.record({ action: 'fetch', objectType: 'sample', objectId: id, sampleId: id, source: 'live', summary: { report: true, bytes: reply.bytes.length } });
    return {
      sample_id: id,
      available: true,
      mime_type: 'application/pdf',
      bytes: reply.bytes.length,
      sha256,
      inlined: false,
      how_to_get: [
        `VMRay web UI: open web_url and use the report download there`,
        `REST (operator, with the server's API access): GET /rest/sample/${id}/report with Accept: application/pdf; compare the sha256`,
      ],
      web_url: webUrl,
      source: 'live',
      fetched_at: reply.fetchedAt,
      follow_up: [`list_analyses { sample_id: ${id} }`, `get_analysis_summary { analysis_id: <from list_analyses { sample_id: ${id} }> } for the report content`],
    };
  },
});
