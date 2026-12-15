/**
 * get_sample (reference READ tool): one sample by id or by hash.
 * Copy this file's shape for new read tools: zod input with bounds and describe(), resolve → load (cache rule) →
 * normalised reply with `source` / `fetched_at` / `next`, one history row, ToolError for expected failures.
 */
import { z } from 'zod';
import { defineTool } from '../../mcp/registry.js';
import { loadSample, resolveSampleRef } from '../shared/sample-state.js';

export const getSample = defineTool({
  name: 'get_sample',
  title: 'Get sample',
  description: 'One VMRay sample (a file or URL VMRay knows) by sample_id or by hash (md5/sha1/sha256, typed by length): '
    + 'verdict (malicious | suspicious | clean | unknown; unknown is NOT clean), score (0-100 severity shown in the VMRay UI; '
    + 'stays 100 when the verdict came from a child), vti_score (0-100 evidence on this sample itself), type, filename '
    + '(URL samples: use `url`, the filename is literally "sample.url"), threat names, classifications, verdict reason, child '
    + 'sample ids, web_url. `pending: true` = still being analysed (verdict not final): poll get_submission { pending_submission_id }. '
    + 'Unknown hash = error not_found. Args: sample_id or hash, fresh (skip the local cache).',
  input: z.object({
    sample_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('VMRay sample id.'),
    hash: z.string().trim().min(32).max(64).optional().describe('md5 (32 hex), sha1 (40) or sha256 (64) of the file.'),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read VMRay live.'),
  }),
  group: 'samples',
  kind: 'read',
  handler: async (ctx, args) => {
    const ref = await resolveSampleRef(ctx, { sample_id: args.sample_id, hash: args.hash }, args.fresh === true);
    const s = await loadSample(ctx, ref.sampleId, { fresh: args.fresh === true });
    const pending = s.finished === false;
    const source = ref.source === 'live' || s.source === 'live' ? 'live' : 'cache';
    ctx.history.record({
      action: 'fetch', objectType: 'sample', objectId: s.sample.sample_id, sampleId: s.sample.sample_id,
      sha256: s.sample.sha256, url: s.sample.url, verdict: s.sample.verdict, source,
      summary: { pending, score: s.sample.score, vti_score: s.sample.vti_score, type: s.sample.type },
    });
    const followUp: string[] = pending && s.pending_submission_id !== null
      ? [`get_submission { submission_id: ${s.pending_submission_id} } until finished, then get_sample { sample_id: ${s.sample.sample_id}, fresh: true }`]
      : [
        `get_sample_vtis { sample_id: ${s.sample.sample_id} } for the behaviour behind the verdict`,
        `get_sample_iocs { sample_id: ${s.sample.sample_id} }`,
        ...(s.sample.child_sample_ids.length ? [`get_sample_tree { sample_id: ${s.sample.sample_id} } (verdicts often come from children)`] : []),
      ];
    return {
      found: true,
      sample: s.sample,
      verdict_final: s.finished === true,
      pending,
      pending_submission_id: s.pending_submission_id,
      submissions_count: s.submissions_count,
      ...(s.finished === null ? { note: 'whether the analysis is finished could not be determined; treat the verdict as possibly preliminary' } : {}),
      ...(pending ? { note: 'VMRay is still analysing this sample; the verdict and scores are not final' } : {}),
      ...(ref.otherMatches.length ? { other_matches: ref.otherMatches } : {}),
      ...(s.partial.length ? { partial: s.partial } : {}),
      source,
      fetched_at: s.fetched_at,
      follow_up: followUp,
    };
  },
});
