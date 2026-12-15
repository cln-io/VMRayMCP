/**
 * submit_email: detonate an email (EML, RFC 5322) the caller hands over as base64. COSTS QUOTA. The bytes must
 * start with mail headers; the file name gets a `.eml` extension so VMRay analyses it as an email.
 */
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { decodeBase64, effectiveFileCap, looksLikeEml, MAX_BASE64_CHARS, MAX_FILENAME, submitFileBytes } from './file-submit.js';
import { commonOptionShape, passwordShape } from './shared.js';

export const submitEmail = defineTool({
  name: 'submit_email',
  title: 'Submit an email (EML) for analysis',
  description: 'Detonate an email in the VMRay sandbox: its attachments and links become child samples. COSTS QUOTA: about 1 '
    + 'report plus up to max_recursive_samples more (keep it low unless the user needs every attachment/link analysed). The '
    + 'raw message (RFC 5322, headers first) comes as base64 in eml_base64 (hard size cap); this server never downloads it. '
    + 'Looks the sha256 up first (free) and returns the existing sample unless reanalyze: true. Needs confirm: true (ask '
    + 'the user first). Returns sample_id, submission_id, jobs and no_jobs_created: poll get_submission { submission_id }, then get_sample.',
  input: z.strictObject({
    eml_base64: z.string().min(1).max(MAX_BASE64_CHARS).describe('The raw email message (.eml), standard base64.'),
    filename: z.string().min(1).max(MAX_FILENAME).optional().describe('File name for VMRay (no path); ".eml" is appended when missing. Default message.eml.'),
    ...passwordShape,
    ...commonOptionShape,
  }),
  group: 'submit',
  kind: 'submit',
  idempotent: false,
  handler: async (ctx, args) => {
    const bytes = decodeBase64(args.eml_base64, effectiveFileCap(ctx), 'eml_base64');
    if (!looksLikeEml(bytes)) throw new ToolError('invalid_argument', 'eml_base64 does not start with email headers (RFC 5322 "Name: value" lines); use submit_file for other files');
    const name = (args.filename ?? 'message.eml').trim();
    const filename = /\.eml$/i.test(name) ? name : `${name}.eml`;
    return submitFileBytes(ctx, { ...args, filename }, bytes, 'email');
  },
});
