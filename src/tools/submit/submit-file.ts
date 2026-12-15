/**
 * submit_file: detonate a file the caller hands over as base64. COSTS QUOTA. Pre-lookup by the local sha256 first.
 * No fetch-by-URL (the server never downloads for the caller: SSRF).
 */
import { z } from 'zod';
import { defineTool } from '../../mcp/registry.js';
import { decodeBase64, effectiveFileCap, MAX_BASE64_CHARS, MAX_FILENAME, submitFileBytes } from './file-submit.js';
import { commonOptionShape, passwordShape } from './shared.js';

export const submitFile = defineTool({
  name: 'submit_file',
  title: 'Submit a file for analysis',
  description: 'Detonate a file in the VMRay sandbox. COSTS QUOTA: about 1 report plus up to max_recursive_samples more (each '
    + 'extracted/dropped child VMRay analyses). The file comes as base64 in content_base64 (hard size cap, see the error when '
    + 'over it); this server never downloads a file from a URL. Computes the sha256 and looks it up first (free): when VMRay '
    + 'already has the file, the existing sample is returned and nothing is spent, unless reanalyze: true. For emails use '
    + 'submit_email. Needs confirm: true (ask the user first). Returns sample_id, submission_id, the jobs created and '
    + 'no_jobs_created (VMRay answered from its cache): poll get_submission { submission_id }, then get_sample.',
  input: z.strictObject({
    content_base64: z.string().min(1).max(MAX_BASE64_CHARS).describe('The file bytes, standard base64.'),
    filename: z.string().min(1).max(MAX_FILENAME).describe('The file name as the user knows it (no path); VMRay uses the extension to pick the analysis.'),
    ...passwordShape,
    ...commonOptionShape,
  }),
  group: 'submit',
  kind: 'submit',
  idempotent: false,
  handler: async (ctx, args) => {
    const bytes = decodeBase64(args.content_base64, effectiveFileCap(ctx), 'content_base64');
    return submitFileBytes(ctx, args, bytes, 'file');
  },
});
