/**
 * get_sample_tree: a sample and the child samples VMRay extracted from it (attachments, embedded URLs, dropped
 * files, ...), breadth first, de-duplicated, bounded by `depth` (≤ 4) and `max_nodes` (≤ 50).
 *
 * Every node is read through the shared loader (GET /rest/sample/{id} + its finish state), so each FINISHED node is
 * cached on its own and a repeat tree costs no VMRay call (`source: 'cache'` when every node came from the cache).
 * The tree as a whole is not stored: the cache only takes verified VMRay replies, and the per-node entries already
 * make it free. Relation types are VMRay's free text, passed through unchanged.
 * Time is split: no new node fetch starts within TIME_RESERVE_MS of the call's deadline; what was not visited is
 * listed (`truncation`), never dropped silently. A node that cannot be read is listed in `failed`.
 */
import { z } from 'zod';
import { isToolError } from '../../mcp/errors.js';
import { defineTool, type ToolContext } from '../../mcp/registry.js';
import { bytesOf, type Source } from '../../mcp/reply.js';
import type { Sample } from '../../vmray/types.js';
import { loadSample, resolveSampleRef, type LoadedSample } from '../shared/sample-state.js';
import { sampleRow, type SampleRow } from '../shared/sample-rows.js';

export const TREE_MAX_DEPTH = 4;
export const TREE_MAX_NODES = 50;
const TIME_RESERVE_MS = 2_000;
const CONCURRENCY = 4;

interface TreeNode extends SampleRow {
  depth: number;
  parent_sample_id: number | null;
  /** VMRay's relation text from the parent (free text, e.g. "Attachment", "Embedded URL"). */
  relation_type: string | null;
  /** Further parents when the same sample appears under several nodes. */
  also_child_of?: Array<{ sample_id: number; relation_type: string | null }>;
  pending?: true;
  classifications?: string[];
}

interface Pending { id: number; parent: number; relation: string | null; depth: number }

function relationOf(parent: Sample, childId: number): string | null {
  return parent.child_relations.find(r => r.child_sample_id === childId)?.relation_type ?? null;
}

async function loadNode(ctx: ToolContext, id: number, fresh: boolean): Promise<{ ok: true; s: LoadedSample } | { ok: false; code: string }> {
  try {
    return { ok: true, s: await loadSample(ctx, id, { fresh }) };
  } catch (e) {
    // The operator's key or the call's own time: the whole tree fails, not one node
    if (ctx.signal.aborted || (isToolError(e) && e.code === 'upstream_auth')) throw e;
    if (isToolError(e)) return { ok: false, code: e.code };
    throw e;
  }
}

export const getSampleTree = defineTool({
  name: 'get_sample_tree',
  title: 'Get child-sample tree',
  description: 'A sample and the child samples VMRay extracted from it (email attachments, embedded/followed URLs, archive '
    + 'members, dropped files), breadth first: per node verdict, score, vti_score, type, name, threat names, relation_type '
    + '(VMRay\'s free text) and parent. Use it when a verdict "was raised based on a child sample": `children_verdicts` and '
    + '`malicious_descendants` show which child. Bounded: depth (1-4, default 2) and max_nodes (1-50, default 25); when cut, '
    + '`truncated: true` and `truncation` lists the unvisited child ids (call get_sample_tree on one of them). Unreadable '
    + 'nodes are listed in `failed`, never hidden. Args: sample_id or hash, depth, max_nodes, fresh.',
  input: z.object({
    sample_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('VMRay sample id of the root.'),
    hash: z.string().trim().min(32).max(64).optional().describe('md5 / sha1 / sha256 of the root file.'),
    depth: z.number().int().min(1).max(TREE_MAX_DEPTH).optional().describe(`Levels of children below the root (1-${TREE_MAX_DEPTH}, default 2).`),
    max_nodes: z.number().int().min(1).max(TREE_MAX_NODES).optional().describe(`Most nodes returned, root included (1-${TREE_MAX_NODES}, default 25).`),
    fresh: z.boolean().optional().describe('true = ignore the local cache and read every node live.'),
  }),
  group: 'samples',
  kind: 'read',
  handler: async (ctx, args) => {
    const depth = args.depth ?? 2;
    const maxNodes = args.max_nodes ?? 25;
    const fresh = args.fresh === true;
    const ref = await resolveSampleRef(ctx, { sample_id: args.sample_id, hash: args.hash }, fresh);
    const root = await loadSample(ctx, ref.sampleId, { fresh });

    const nodes = new Map<number, TreeNode>();
    const loaded = new Map<number, Sample>();
    const failed: Array<{ sample_id: number; parent_sample_id: number; relation_type: string | null; error: string }> = [];
    const reasons = new Set<'depth' | 'max_nodes' | 'time'>();
    const unvisited: number[] = [];
    let anyLive = ref.source === 'live' || root.source === 'live';
    let oldest = root.fetched_at;
    let liveReads = root.source === 'live' ? 1 : 0;

    const addNode = (s: LoadedSample, d: number, parent: number | null, relation: string | null): void => {
      const n: TreeNode = { ...sampleRow(s.sample, { threatNames: 3 }), depth: d, parent_sample_id: parent, relation_type: relation };
      if (s.sample.classifications.length) n.classifications = s.sample.classifications.slice(0, 3);
      if (s.finished === false) n.pending = true;
      nodes.set(s.sample.sample_id, n);
      loaded.set(s.sample.sample_id, s.sample);
      if (s.source === 'live') { anyLive = true; liveReads++; }
      if (s.fetched_at < oldest) oldest = s.fetched_at;
    };
    addNode(root, 0, null, null);

    let level: number[] = [root.sample.sample_id];
    for (let d = 1; level.length; d++) {
      // The children of this level, de-duplicated against everything seen
      const queue: Pending[] = [];
      for (const pid of level) {
        const parent = loaded.get(pid);
        if (!parent) continue;
        for (const cid of parent.child_sample_ids) {
          const seen = nodes.get(cid);
          if (seen) {
            if (cid !== pid && seen.parent_sample_id !== pid) (seen.also_child_of ??= []).push({ sample_id: pid, relation_type: relationOf(parent, cid) });
            continue;
          }
          if (queue.some(q => q.id === cid) || failed.some(f => f.sample_id === cid)) continue;
          queue.push({ id: cid, parent: pid, relation: relationOf(parent, cid), depth: d });
        }
      }
      if (!queue.length) break;
      if (d > depth) { reasons.add('depth'); unvisited.push(...queue.map(q => q.id)); break; }

      const visited: number[] = [];
      let i = 0;
      let inFlight = 0;
      const worker = async (): Promise<void> => {
        while (i < queue.length) {
          const q = queue[i++];
          // A slot is reserved before the read, so parallel reads never overshoot max_nodes (no wasted calls)
          if (nodes.size + inFlight >= maxNodes) { reasons.add('max_nodes'); unvisited.push(q.id); continue; }
          if (Date.now() > ctx.deadline - TIME_RESERVE_MS || ctx.signal.aborted) { reasons.add('time'); unvisited.push(q.id); continue; }
          inFlight++;
          let r: Awaited<ReturnType<typeof loadNode>>;
          try { r = await loadNode(ctx, q.id, fresh); } finally { inFlight--; }
          if (!r.ok) { failed.push({ sample_id: q.id, parent_sample_id: q.parent, relation_type: q.relation, error: r.code }); continue; }
          addNode(r.s, q.depth, q.parent, q.relation);
          visited.push(q.id);
        }
      };
      await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, worker));
      // Keep the breadth-first order stable whatever order the parallel reads finished in
      level = queue.map(q => q.id).filter(id => visited.includes(id));
    }

    const ordered = [...nodes.values()].sort((a, b) => a.depth - b.depth || a.sample_id - b.sample_id);
    const descendants = ordered.filter(n => n.depth > 0);
    const count = (v: string): number => descendants.filter(n => n.verdict === v).length;
    const threatNames = [...new Set(ordered.flatMap(n => loaded.get(n.sample_id)?.threat_names ?? []))].slice(0, 20);
    const classifications = [...new Set(ordered.flatMap(n => loaded.get(n.sample_id)?.classifications ?? []))].slice(0, 20);
    const truncated = reasons.size > 0;
    const source: Source = anyLive ? 'live' : 'cache';
    const rootId = root.sample.sample_id;

    const out: Record<string, unknown> = {
      root_sample_id: rootId,
      root_verdict: root.sample.verdict,
      root_verdict_reason: root.sample.verdict_reason,
      ...(root.sample.parent_sample_ids.length ? { root_parent_sample_ids: root.sample.parent_sample_ids.slice(0, 20) } : {}),
      depth,
      max_nodes: maxNodes,
      node_count: ordered.length,
      children_verdicts: { malicious: count('malicious'), suspicious: count('suspicious'), clean: count('clean'), unknown: count('unknown') },
      malicious_descendants: descendants.filter(n => n.verdict === 'malicious').map(n => n.sample_id).slice(0, 20),
      threat_names: threatNames,
      classifications,
      truncated,
      ...(truncated ? { truncation: { reasons: [...reasons], unvisited_count: unvisited.length, unvisited_sample_ids: unvisited.slice(0, 20) } } : {}),
      ...(failed.length ? { failed: failed.slice(0, 20), failed_count: failed.length } : {}),
      ...(descendants.some(n => n.pending) || root.finished === false ? { note: 'some nodes are still being analysed (pending: true): their verdicts are not final' } : {}),
      source,
      fetched_at: oldest,
      live_reads: liveReads,
      web_url: root.sample.web_url,
      nodes: ordered,
      follow_up: [
        ...(truncated && unvisited.length ? [`get_sample_tree { sample_id: ${unvisited[0]} } for an unvisited branch`] : []),
        ...(reasons.has('depth') && depth < TREE_MAX_DEPTH ? [`get_sample_tree { sample_id: ${rootId}, depth: ${depth + 1} }`] : []),
        ...descendants.filter(n => n.verdict === 'malicious').slice(0, 2).map(n => `get_sample_vtis { sample_id: ${n.sample_id} } (why this child is malicious)`),
      ],
    };
    // Budget: drop per-node detail before the registry has to cut nodes
    if (bytesOf(out) > ctx.budgetBytes - 1024) {
      out.nodes = ordered.map(n => ({ sample_id: n.sample_id, depth: n.depth, parent_sample_id: n.parent_sample_id, relation_type: n.relation_type, verdict: n.verdict, ...(n.score !== undefined ? { score: n.score } : {}), ...(n.type ? { type: n.type } : {}) }));
      out.compact = 'node detail reduced to fit the reply size: get_sample { sample_id } shows one node in full';
    }
    ctx.history.record({
      action: 'fetch', objectType: 'sample', objectId: rootId, sampleId: rootId, sha256: root.sample.sha256, url: root.sample.url,
      verdict: root.sample.verdict, source, summary: { tree: true, nodes: ordered.length, truncated, malicious_descendants: count('malicious') },
    });
    ctx.log.info('sample tree built', { sample_id: rootId, nodes: ordered.length, failed: failed.length, live_reads: liveReads, truncated });
    return out;
  },
});
