/**
 * Shared seams for tools that read samples (owned by the foundation; groups import, do not edit):
 *
 *   resolveSampleRef(ctx, { sample_id?, hash? })   → sample_id (hash lookup: empty list = not_found)
 *   loadSample(ctx, sampleId, { fresh })           → the normalised sample + whether its verdict is final
 *   sampleFinal(ctx, sampleId)                     → true / false / null (unknown), from the submissions listing
 *   readThrough(ctx, { key, kind, sampleId, fresh, fetch, isFinal })
 *                                                   → { data, source, fetched_at } through the cache rule
 *
 * "Final" (docs/CONTRACT.md §6): at least one submission of the sample is finished. A sample found by hash may
 * still be under analysis from someone else's submission: then it is `pending` and nothing about it is cached.
 */
import { cacheKey, type CacheKind } from '../../cache/index.js';
import { ToolError, fromVmrayError } from '../../mcp/errors.js';
import type { ToolContext } from '../../mcp/registry.js';
import type { Source } from '../../mcp/reply.js';
import type { VmrayReply } from '../../vmray/client.js';
import { VmrayError } from '../../vmray/errors.js';
import { parseHash } from '../../vmray/hashes.js';
import { getSample, lookupSampleByHash } from '../../vmray/api/samples.js';
import { finishState, listSampleSubmissions } from '../../vmray/api/submissions.js';
import { int, normalizeSample, obj, type Sample } from '../../vmray/types.js';

export interface ReadResult<T> {
  data: T;
  source: Source;
  fetched_at: string;
}

/**
 * Cache-or-live read under the cacheability rule. `isFinal(data)` decides whether the LIVE reply may be stored
 * (it may call VMRay itself, e.g. sampleFinal). `fresh: true` skips the cache read (the result is still stored).
 */
export async function readThrough<T>(ctx: ToolContext, o: {
  key: string; kind: CacheKind; sampleId: number | null; fresh?: boolean;
  fetch: () => Promise<VmrayReply<T>>;
  isFinal: (data: T) => boolean | Promise<boolean>;
}): Promise<ReadResult<T>> {
  if (!o.fresh) {
    const hit = ctx.cache.get<T>(o.key);
    if (hit) return { data: hit.data, source: 'cache', fetched_at: hit.fetchedAt };
  }
  const reply = await o.fetch();
  const final = await o.isFinal(reply.data);
  ctx.cache.put(o.key, reply, { kind: o.kind, sampleId: o.sampleId, final });
  return { data: reply.data, source: 'live', fetched_at: reply.fetchedAt };
}

/** One sample id from either a sample_id or a hash (exactly one must be given). */
export async function resolveSampleRef(ctx: ToolContext, ref: { sample_id?: number; hash?: string }, fresh = false): Promise<{ sampleId: number; via: 'id' | 'hash'; otherMatches: number[]; source: Source }> {
  const hasId = ref.sample_id !== undefined;
  const hasHash = ref.hash !== undefined && ref.hash !== '';
  if (hasId === hasHash) throw new ToolError('invalid_argument', 'give exactly one of sample_id or hash');
  if (hasId) return { sampleId: ref.sample_id as number, via: 'id', otherMatches: [], source: 'cache' };
  const parsed = parseHash(ref.hash as string);
  if ('error' in parsed) throw new ToolError('invalid_argument', parsed.error);
  const key = cacheKey.hash(parsed.type, parsed.hash);
  if (!fresh) {
    const hit = ctx.cache.get<{ sample_ids: number[] }>(key);
    if (hit && hit.data.sample_ids.length) return { sampleId: hit.data.sample_ids[0], via: 'hash', otherMatches: hit.data.sample_ids.slice(1), source: 'cache' };
  }
  let reply: VmrayReply<unknown[]>;
  try {
    reply = await lookupSampleByHash(ctx.vmray, parsed);
  } catch (e) {
    if (e instanceof VmrayError && e.kind === 'not_found') throw new ToolError('not_found', `VMRay has never seen a sample with this ${parsed.type}`, false, { hash_type: parsed.type });
    throw e;
  }
  const ids = reply.data.map(r => int(obj(r)?.sample_id)).filter((x): x is number => x !== null);
  if (!ids.length) {
    // 200 with data: [] is VMRay's "unknown hash" (never cached: it may be submitted a minute later)
    throw new ToolError('not_found', `VMRay has never seen a sample with this ${parsed.type}`, false, { hash_type: parsed.type });
  }
  // The hash → sample id mapping does not change: stored as soon as a sample was found
  ctx.cache.put(key, reply, { kind: 'hash_lookup', sampleId: ids[0], final: true, project: () => ({ sample_ids: ids }) });
  return { sampleId: ids[0], via: 'hash', otherMatches: ids.slice(1), source: 'live' };
}

export interface FinalState {
  /** true: some submission finished; false: all unfinished (pending); null: unknown (no listing / unreadable). */
  finished: boolean | null;
  pending_submission_id: number | null;
  submissions_count: number | null;
  /** Sub-reads that failed (the answer is partial, never "none"). */
  partial: string[];
}

/** Whether a sample's verdict is final, from GET /rest/submission/sample/{id}. */
export async function sampleFinal(ctx: ToolContext, sampleId: number): Promise<FinalState> {
  try {
    const reply = await listSampleSubmissions(ctx.vmray, sampleId);
    const st = finishState(reply.data, ctx.vmray.baseUrl);
    return { finished: st.finished, pending_submission_id: st.pending_submission_id, submissions_count: st.submissions.length, partial: [] };
  } catch (e) {
    // An older server without the listing answers 404: unknown (never cached as final)
    if (e instanceof VmrayError && (e.kind === 'not_found' || (e.kind === 'http' && e.status === 404))) {
      return { finished: null, pending_submission_id: null, submissions_count: null, partial: [] };
    }
    if (e instanceof VmrayError && (e.kind === 'aborted' || e.kind === 'auth')) throw e;
    ctx.log.info('submissions listing failed; finish state unknown', { sample_id: sampleId, kind: e instanceof VmrayError ? e.kind : 'unknown' });
    return { finished: null, pending_submission_id: null, submissions_count: null, partial: ['submissions'] };
  }
}

export interface LoadedSample extends FinalState {
  sample: Sample;
  source: Source;
  fetched_at: string;
}

interface CachedSample { record: Record<string, unknown>; submissions_count: number | null }

/** The sample record + its finish state; cached only when final. VMRay-envelope 404 = not_found. */
export async function loadSample(ctx: ToolContext, sampleId: number, opts: { fresh?: boolean } = {}): Promise<LoadedSample> {
  const key = cacheKey.sample(sampleId);
  if (!opts.fresh) {
    const hit = ctx.cache.get<CachedSample>(key);
    const sample = hit ? normalizeSample(hit.data.record, ctx.vmray.baseUrl) : null;
    if (hit && sample) {
      return { sample, finished: true, pending_submission_id: null, submissions_count: hit.data.submissions_count, partial: [], source: 'cache', fetched_at: hit.fetchedAt };
    }
  }
  let reply: VmrayReply<Record<string, unknown>>;
  try {
    reply = await getSample(ctx.vmray, sampleId);
  } catch (e) {
    if (e instanceof VmrayError && e.kind === 'not_found') throw new ToolError('not_found', `VMRay has no sample ${sampleId} (it never existed or was purged)`, false, { sample_id: sampleId });
    if (e instanceof VmrayError) throw fromVmrayError(e, `sample ${sampleId}`);
    throw e;
  }
  const sample = normalizeSample(reply.data, ctx.vmray.baseUrl);
  if (!sample) throw new ToolError('upstream_unavailable', 'VMRay answered with something that is not a sample record', true, { sample_id: sampleId });
  const st = await sampleFinal(ctx, sampleId);
  ctx.cache.put(key, reply, { kind: 'sample', sampleId, final: st.finished === true, project: d => ({ record: d, submissions_count: st.submissions_count }) });
  return { sample, ...st, source: 'live', fetched_at: reply.fetchedAt };
}
