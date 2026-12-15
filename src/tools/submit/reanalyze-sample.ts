/**
 * reanalyze_sample: analyse a URL sample again. COSTS QUOTA. VMRay has no re-analysis endpoint (research §1.8):
 * re-analysis is a new SUBMISSION with `reanalyze=true`. This server holds no sample bytes, so only URL samples
 * can be re-analysed here; a file sample needs submit_file / submit_email with its bytes and reanalyze: true.
 */
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { loadSample } from '../shared/sample-state.js';
import { checkSubmitUrl } from './submit-url.js';
import { commonOptionShape, resolveOptions, runSubmission } from './shared.js';

const { reanalyze: _omit, ...options } = commonOptionShape;

export const reanalyzeSample = defineTool({
  name: 'reanalyze_sample',
  title: 'Re-analyse a URL sample',
  description: 'Analyse an existing URL sample again (a new submission of its URL with reanalyze=true). COSTS QUOTA like '
    + 'submit_url. Only URL samples: VMRay offers no re-analysis endpoint and this server keeps no file bytes, so for a file '
    + 'sample call submit_file / submit_email with the bytes and reanalyze: true. Refused while the sample is still being '
    + 'analysed. VMRay marks reanalyze deprecated: the API key\'s Analysis Caching may still answer from cache (no_jobs_created). '
    + 'Needs confirm: true. Returns the new submission_id: poll get_submission, then get_sample.',
  input: z.strictObject({
    sample_id: z.number().int().positive().describe('The URL sample to analyse again.'),
    ...options,
  }),
  group: 'submit',
  kind: 'submit',
  idempotent: false,
  handler: async (ctx, args) => {
    const opts = { ...resolveOptions(ctx, args), reanalyze: true };
    const loaded = await loadSample(ctx, args.sample_id, { fresh: true });
    const s = loaded.sample;
    if (!s.is_url || !s.url) {
      throw new ToolError('unsupported', `sample ${s.sample_id} is a file sample: VMRay has no re-analysis endpoint; call submit_file (or submit_email) with the file's bytes and reanalyze: true`, false, { sample_id: s.sample_id });
    }
    if (loaded.finished === false) {
      throw new ToolError('invalid_argument', `sample ${s.sample_id} is still being analysed; poll get_submission { submission_id: ${loaded.pending_submission_id ?? '?'} } instead of spending quota again`, false, { sample_id: s.sample_id, pending_submission_id: loaded.pending_submission_id });
    }
    const url = checkSubmitUrl(s.url);
    ctx.cache.invalidateSample(s.sample_id);
    const reply = await runSubmission(ctx, { kind: 'url', url }, opts, { what: 'url', history: { url }, extra: { reanalyzed_sample_id: s.sample_id, url } });
    ctx.cache.invalidateSample(s.sample_id);
    return reply;
  },
});
