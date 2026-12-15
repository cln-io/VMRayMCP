/**
 * get_sample_by_url: the URL sample VMRay holds for an exact URL (GET /rest/sample?sample_url=), then its record
 * through the shared loader (verdict, finished state, cache rule). Free.
 * Empty list = not_found (never cached: the URL may be submitted a minute later). A 400 in VMRay's envelope =
 * the deployment has no URL lookup (`unsupported`, api/samples.ts). The URL→sample mapping is cached once found.
 */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import type { Source } from '../../mcp/reply.js';
import { VmrayError } from '../../vmray/errors.js';
import { lookupSampleByUrl } from '../../vmray/api/samples.js';
import { int, obj } from '../../vmray/types.js';
import { loadSample } from '../shared/sample-state.js';

export const MAX_LOOKUP_URL_LENGTH = 2048;

function checkLookupUrl(raw: string): string {
  const v = raw.trim();
  if (v.length > MAX_LOOKUP_URL_LENGTH) throw new ToolError('invalid_argument', `url is longer than ${MAX_LOOKUP_URL_LENGTH} characters`);
  let u: URL;
  try { u = new URL(v); } catch { throw new ToolError('invalid_argument', 'url is not an absolute URL (include the scheme, e.g. https://)'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new ToolError('invalid_argument', 'url must be http or https');
  if (!u.hostname) throw new ToolError('invalid_argument', 'url has no host');
  return v;
}

export const getSampleByUrl = defineTool({
  name: 'get_sample_by_url',
  title: 'Get sample by URL',
  description: 'Is this URL known to VMRay? Looks the EXACT URL up (free; no submission) and returns its URL sample: verdict '
    + '(unknown is NOT clean), score, vti_score, child sample ids, web_url, and whether the verdict is final. VMRay matches '
    + 'the URL string exactly: a different scheme, trailing slash or query is a different sample. Unknown URL = error '
    + 'not_found (it was never submitted; submit_url can submit it if that group is enabled). Some deployments do not offer '
    + 'URL lookup: error unsupported. Args: url (http/https, <= 2048 chars), fresh (skip the local cache).',
  input: z.object({
    url: z.string().min(1).max(MAX_LOOKUP_URL_LENGTH).describe('The exact http(s) URL to look up.'),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read VMRay live.'),
  }),
  group: 'samples',
  kind: 'read',
  handler: async (ctx, args) => {
    const url = checkLookupUrl(args.url);
    const fresh = args.fresh === true;
    const key = cacheKey.url(url);
    let ids: number[] | null = null;
    let lookupSource: Source = 'cache';
    if (!fresh) {
      const hit = ctx.cache.get<{ sample_ids: number[] }>(key);
      if (hit && hit.data.sample_ids.length) ids = hit.data.sample_ids;
    }
    if (!ids) {
      let reply;
      try {
        reply = await lookupSampleByUrl(ctx.vmray, url);
      } catch (e) {
        if (e instanceof VmrayError && e.kind === 'not_found') throw new ToolError('not_found', 'VMRay has never seen a sample with this exact URL', false);
        throw e;
      }
      ids = reply.data.map(r => int(obj(r)?.sample_id)).filter((x): x is number => x !== null);
      if (!ids.length) throw new ToolError('not_found', 'VMRay has never seen a sample with this exact URL; check the exact spelling (scheme, trailing slash, query)', false);
      const found = ids;
      ctx.cache.put(key, reply, { kind: 'url_lookup', sampleId: found[0], final: true, project: () => ({ sample_ids: found }) });
      lookupSource = 'live';
    }
    const s = await loadSample(ctx, ids[0], { fresh });
    const pending = s.finished === false;
    const source: Source = lookupSource === 'live' || s.source === 'live' ? 'live' : 'cache';
    ctx.history.record({
      action: 'fetch', objectType: 'sample', objectId: s.sample.sample_id, sampleId: s.sample.sample_id,
      url, verdict: s.sample.verdict, source, summary: { via: 'url', pending, score: s.sample.score },
    });
    const id = s.sample.sample_id;
    return {
      found: true,
      sample: s.sample,
      verdict_final: s.finished === true,
      pending,
      pending_submission_id: s.pending_submission_id,
      submissions_count: s.submissions_count,
      ...(s.finished === null ? { note: 'whether the analysis is finished could not be determined; treat the verdict as possibly preliminary' } : {}),
      ...(pending ? { note: 'VMRay is still analysing this URL; the verdict and scores are not final' } : {}),
      ...(ids.length > 1 ? { other_matches: ids.slice(1, 21) } : {}),
      ...(s.partial.length ? { partial: s.partial } : {}),
      source,
      fetched_at: s.fetched_at,
      follow_up: pending && s.pending_submission_id !== null
        ? [`get_submission { submission_id: ${s.pending_submission_id} } until finished, then get_sample { sample_id: ${id}, fresh: true }`]
        : [
          `get_sample_vtis { sample_id: ${id} }`,
          ...(s.sample.child_sample_ids.length ? [`get_sample_tree { sample_id: ${id} } (pages and files VMRay followed from the URL)`] : []),
        ],
    };
  },
});
