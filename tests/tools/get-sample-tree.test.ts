import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { REPLIES, SAMPLE_SHA256, ok, submissionRecord } from '../helpers/fake-vmray.js';
import { installSampleWorld } from '../helpers/fake-vmray-samples.js';

let h: Harness;
let token: string;
type Node = { sample_id: number; depth: number; parent_sample_id: number | null; relation_type: string | null; verdict: string; also_child_of?: unknown[]; pending?: boolean };
const ids = (r: { json: { nodes: Node[] } }): number[] => r.json.nodes.map(n => n.sample_id);
const node = (r: { json: { nodes: Node[] } }, id: number): Node => r.json.nodes.find(n => n.sample_id === id)!;
const sampleReads = (): number => h.fake.count('GET', /^\/rest\/sample\/\d+$/);

beforeAll(async () => { h = await startHarness(); token = await h.token(); installSampleWorld(h.fake); });
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  h.store.db.exec('DELETE FROM cache_objects; DELETE FROM history;');
});

describe('get_sample_tree', () => {
  it('walks children breadth first with relation types, de-duplicates the cycle, then serves every node from the cache', async () => {
    const r = await h.callTool(token, 'get_sample_tree', { sample_id: 1101, depth: 4 });
    expect(r.isError).toBe(false);
    expect(ids(r)).toEqual([1101, 1302, 1305, 1401, 1402]);
    expect(node(r, 1302)).toMatchObject({ depth: 1, parent_sample_id: 1101, relation_type: 'Attachment', verdict: 'malicious' });
    expect(node(r, 1305)).toMatchObject({ relation_type: 'Embedded URL', verdict: 'clean' });
    expect(node(r, 1402)).toMatchObject({ depth: 3, parent_sample_id: 1401, relation_type: 'Dropped file', verdict: 'suspicious' });
    // 1402 → 1302 is a cycle: shown as a second parent, never fetched or listed twice
    expect(node(r, 1302).also_child_of).toEqual([{ sample_id: 1402, relation_type: 'Dropped file' }]);
    expect(r.json).toMatchObject({
      root_sample_id: 1101, node_count: 5, truncated: false, source: 'live',
      children_verdicts: { malicious: 2, suspicious: 1, clean: 1, unknown: 0 }, malicious_descendants: [1302, 1401],
    });
    expect(r.json.threat_names).toEqual(expect.arrayContaining(['Phishing.Generic', 'Trojan.Agent', 'Loader.X']));
    expect(sampleReads()).toBe(5);

    h.fake.requests.length = 0;
    const again = await h.callTool(token, 'get_sample_tree', { sample_id: 1101, depth: 4 });
    expect(again.json.source).toBe('cache');
    expect(again.json.live_reads).toBe(0);
    expect(h.fake.requests.length).toBe(0);
    expect(ids(again)).toEqual(ids(r));

    const fresh = await h.callTool(token, 'get_sample_tree', { sample_id: 1101, depth: 4, fresh: true });
    expect(fresh.json.source).toBe('live');
    expect(sampleReads()).toBe(5);
  });

  it('accepts a hash for the root and shows the root\'s parents when VMRay sends them', async () => {
    const r = await h.callTool(token, 'get_sample_tree', { hash: SAMPLE_SHA256, depth: 1 });
    expect(r.json.root_sample_id).toBe(1101);
    const sub = await h.callTool(token, 'get_sample_tree', { sample_id: 1401, depth: 1 });
    expect(sub.json.root_parent_sample_ids).toEqual([1302]);
  });

  it('stops at depth and at max_nodes, says so, and names the unvisited children and the next call', async () => {
    const shallow = await h.callTool(token, 'get_sample_tree', { sample_id: 1101, depth: 1 });
    expect(ids(shallow)).toEqual([1101, 1302, 1305]);
    expect(shallow.json).toMatchObject({ truncated: true, truncation: { reasons: ['depth'], unvisited_sample_ids: [1401] } });
    expect(shallow.json.follow_up).toEqual(expect.arrayContaining(['get_sample_tree { sample_id: 1101, depth: 2 }']));

    h.fake.requests.length = 0;
    const few = await h.callTool(token, 'get_sample_tree', { sample_id: 1101, max_nodes: 2, fresh: true });
    expect(few.json.node_count).toBe(2);
    expect(few.json.truncation.reasons).toContain('max_nodes');
    expect(few.json.truncation.unvisited_sample_ids).toEqual([1305, 1401]);
    // No read is wasted on a node that could not be shown
    expect(sampleReads()).toBe(2);
  });

  it('answers not_found for an unknown root and upstream_unavailable when the root read is an HTML page', async () => {
    expect((await h.callTool(token, 'get_sample_tree', { sample_id: 999 })).json.error).toBe('not_found');
    h.fake.route('GET', '/rest/sample/:id', () => REPLIES.html200());
    expect((await h.callTool(token, 'get_sample_tree', { sample_id: 1101 })).json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
  });

  it('lists an unreadable child in failed instead of hiding it, and caches nothing of it', async () => {
    h.fake.route('GET', '/rest/sample/1305', () => REPLIES.html200());
    const r = await h.callTool(token, 'get_sample_tree', { sample_id: 1101 });
    expect(r.isError).toBe(false);
    expect(ids(r)).toEqual([1101, 1302, 1401]);
    expect(r.json.failed).toEqual([{ sample_id: 1305, parent_sample_id: 1101, relation_type: 'Embedded URL', error: 'upstream_unavailable' }]);
    expect(h.store.cache.get('sample:1305')).toBeNull();
  });

  it('marks a child still under analysis as pending and never caches it', async () => {
    h.fake.route('GET', '/rest/submission/sample/1305', () => ok([submissionRecord(5305, 1305, false)]));
    const r = await h.callTool(token, 'get_sample_tree', { sample_id: 1101, depth: 1 });
    expect(node(r, 1305).pending).toBe(true);
    expect(r.json.note).toContain('pending');
    h.fake.requests.length = 0;
    const again = await h.callTool(token, 'get_sample_tree', { sample_id: 1101, depth: 1 });
    expect(again.json.source).toBe('live');
    expect(h.fake.count('GET', '/rest/sample/1305')).toBe(1);
    expect(h.fake.count('GET', '/rest/sample/1101')).toBe(0);
  });

  it('refuses bad arguments before any upstream call', async () => {
    for (const args of [{}, { sample_id: 1101, hash: SAMPLE_SHA256 }, { sample_id: 1101, depth: 9 }, { sample_id: 1101, max_nodes: 51 }, { sample_id: 0 }]) {
      expect((await h.callTool(token, 'get_sample_tree', args)).json.error).toBe('invalid_argument');
    }
    expect(h.fake.requests.length).toBe(0);
  });

  it('keeps a 50-node tree of long names inside the reply budget without dropping nodes', async () => {
    installSampleWorld(h.fake, { wideTree: 60 });
    let r;
    try { r = await h.callTool(token, 'get_sample_tree', { sample_id: 2000, depth: 1, max_nodes: 50 }); } finally { installSampleWorld(h.fake); }
    expect(r.isError).toBe(false);
    expect(r.json.node_count).toBe(50);
    expect(r.json.nodes).toHaveLength(50);
    expect(r.json.truncation).toMatchObject({ reasons: ['max_nodes'], unvisited_count: 11 });
    expect(Buffer.byteLength(JSON.stringify(r.json))).toBeLessThanOrEqual(h.config.mcp.replyBudgetBytes);
    expect(r.json.budget).toBeUndefined();
  });
});
