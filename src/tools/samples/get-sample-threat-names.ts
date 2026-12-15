/**
 * get_sample_threat_names: a sample's threat names and classifications, split into the sample's OWN and its
 * CHILDREN's (GET /rest/sample/{id}/threat_names + /classifications, both V confidence, free, read in parallel).
 * Not cached (no cache kind for these small reads): every answer is `source: 'live'`. One part failing is listed
 * in `partial` (never shown as "none"); both failing is an error (not_found when both say the sample is gone).
 */
import { z } from 'zod';
import { fromVmrayError, ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { compact } from '../../mcp/reply.js';
import type { VmrayReply } from '../../vmray/client.js';
import { VmrayError } from '../../vmray/errors.js';
import { getSampleClassifications, getSampleThreatNames as getThreatNamesApi } from '../../vmray/api/sample-lists.js';
import { sampleWebUrl, strList } from '../../vmray/types.js';
import { resolveSampleRef } from '../shared/sample-state.js';

const MAX_NAMES = 50;

/** A list VMRay sends: strings stay strings (≤ 50); any other element shape is passed on bounded, not guessed. */
function names(v: unknown): unknown {
  if (Array.isArray(v) && v.every(x => typeof x === 'string')) {
    const all = [...new Set(strList(v))];
    return all.length > MAX_NAMES ? { items: all.slice(0, MAX_NAMES), total: all.length, truncated: true } : all;
  }
  if (typeof v === 'string' && v) return [v];
  return compact(v, 3, MAX_NAMES, 200) ?? [];
}

export const getSampleThreatNames = defineTool({
  name: 'get_sample_threat_names',
  title: 'Get sample threat names and classifications',
  description: 'Threat names (malware family / detection names, e.g. "Phishing.Generic") and classifications (e.g. '
    + '"Downloader", "Spyware") of a sample, separated into the sample\'s own and those of its child samples. Use it to '
    + 'see whether a verdict comes from a child (own lists empty, children\'s filled). Free. An empty list means VMRay '
    + 'named nothing, which is NOT the same as clean: check get_sample for the verdict. Args: sample_id or hash.',
  input: z.object({
    sample_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('VMRay sample id.'),
    hash: z.string().trim().min(32).max(64).optional().describe('md5 / sha1 / sha256 of the file.'),
  }),
  group: 'samples',
  kind: 'read',
  handler: async (ctx, args) => {
    const ref = await resolveSampleRef(ctx, { sample_id: args.sample_id, hash: args.hash });
    const id = ref.sampleId;
    const [tn, cl] = await Promise.allSettled([getThreatNamesApi(ctx.vmray, id), getSampleClassifications(ctx.vmray, id)]);
    const fatal = (r: PromiseSettledResult<VmrayReply<Record<string, unknown>>>): boolean => r.status === 'rejected' && (!(r.reason instanceof VmrayError) || r.reason.kind === 'auth' || r.reason.kind === 'aborted');
    for (const r of [tn, cl]) if (fatal(r)) throw (r as PromiseRejectedResult).reason;
    if (tn.status === 'rejected' && cl.status === 'rejected') {
      const a = tn.reason as VmrayError;
      const b = cl.reason as VmrayError;
      if (a.kind === 'not_found' && b.kind === 'not_found') {
        throw new ToolError('not_found', `VMRay has no sample ${id} (it never existed or was purged)`, false, { sample_id: id });
      }
      throw fromVmrayError(a, `the threat names of sample ${id}`);
    }
    const partial: Array<{ part: string; error: string }> = [];
    const part = (name: string, r: PromiseSettledResult<VmrayReply<Record<string, unknown>>>): Record<string, unknown> | null => {
      if (r.status === 'fulfilled') return r.value.data;
      partial.push({ part: name, error: fromVmrayError(r.reason as VmrayError).code });
      return null;
    };
    const t = part('threat_names', tn);
    const c = part('classifications', cl);
    const fetchedAt = [tn, cl].filter((r): r is PromiseFulfilledResult<VmrayReply<Record<string, unknown>>> => r.status === 'fulfilled').map(r => r.value.fetchedAt).sort()[0];
    const own = t ? names(t.sample_threat_names) : null;
    const children = t ? names(t.children_threat_names) : null;
    ctx.history.record({ action: 'fetch', objectType: 'sample', objectId: id, sampleId: id, source: 'live', summary: { threat_names: true, partial: partial.length } });
    return {
      sample_id: id,
      threat_names: t ? { sample: own, children } : null,
      classifications: c ? { sample: names(c.sample_classifications), children: names(c.children_classifications) } : null,
      ...(partial.length ? { partial, note: 'one part could not be read: it is null here, which means unknown, not empty' } : {}),
      ...(ref.otherMatches.length ? { other_matches: ref.otherMatches.slice(0, 20) } : {}),
      web_url: sampleWebUrl(ctx.vmray.baseUrl, id),
      source: 'live',
      fetched_at: fetchedAt,
      follow_up: [`get_sample { sample_id: ${id} } for the verdict`, `get_sample_tree { sample_id: ${id} } to see which child carries a name`],
    };
  },
});
