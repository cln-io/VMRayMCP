import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { PENDING_SHA256, REPLIES, SAMPLE_SHA256, UNKNOWN_SHA256 } from '../helpers/fake-vmray.js';
import { allLogText, clearLogs } from '../helpers/logs.js';

let h: Harness;
let token: string;

beforeAll(async () => {
  h = await startHarness();
  token = await h.token();
});
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  h.store.db.exec('DELETE FROM cache_objects; DELETE FROM history;');
  clearLogs();
});

describe('get_sample', () => {
  it('reads a finished sample by id, live first and from the cache on the second call', async () => {
    const first = await h.callTool(token, 'get_sample', { sample_id: 1101 });
    expect(first.isError).toBe(false);
    expect(first.json.sample).toMatchObject({ sample_id: 1101, verdict: 'malicious', score: 100, vti_score: 60, sha256: SAMPLE_SHA256, child_sample_ids: [1302, 1305] });
    expect(first.json.sample.child_relations[0]).toEqual({ child_sample_id: 1302, relation_type: 'Attachment' });
    expect(first.json).toMatchObject({ verdict_final: true, pending: false, source: 'live' });
    expect(h.fake.count('GET', '/rest/sample/1101')).toBe(1);
    expect(h.fake.requests[0].headers.authorization).toMatch(/^api_key /);

    const second = await h.callTool(token, 'get_sample', { sample_id: 1101 });
    expect(second.json.source).toBe('cache');
    expect(second.json.fetched_at).toBe(first.json.fetched_at);
    expect(h.fake.count('GET', '/rest/sample/1101')).toBe(1);

    const fresh = await h.callTool(token, 'get_sample', { sample_id: 1101, fresh: true });
    expect(fresh.json.source).toBe('live');
    expect(h.fake.count('GET', '/rest/sample/1101')).toBe(2);
  });

  it('looks a hash up, then serves the hash mapping from the cache', async () => {
    const r = await h.callTool(token, 'get_sample', { hash: SAMPLE_SHA256.toUpperCase() });
    expect(r.json.sample.sample_id).toBe(1101);
    expect(h.fake.count('GET', `/rest/sample/sha256/${SAMPLE_SHA256}`)).toBe(1);
    const again = await h.callTool(token, 'get_sample', { hash: SAMPLE_SHA256 });
    expect(again.json.source).toBe('cache');
    expect(h.fake.count('GET', `/rest/sample/sha256/${SAMPLE_SHA256}`)).toBe(1);
  });

  it('answers not_found for an unknown hash (200 with data: []) and does not cache the miss', async () => {
    const r = await h.callTool(token, 'get_sample', { hash: UNKNOWN_SHA256 });
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'not_found', retryable: false });
    await h.callTool(token, 'get_sample', { hash: UNKNOWN_SHA256 });
    expect(h.fake.count('GET', `/rest/sample/sha256/${UNKNOWN_SHA256}`)).toBe(2);
    // The hash is an argument: never in a log line
    expect(allLogText()).not.toContain(UNKNOWN_SHA256);
  });

  it('marks a sample whose submissions are all unfinished as pending and never caches it', async () => {
    const r = await h.callTool(token, 'get_sample', { hash: PENDING_SHA256 });
    expect(r.json).toMatchObject({ pending: true, verdict_final: false, pending_submission_id: 5102 });
    expect(r.json.follow_up[0]).toContain('get_submission');
    await h.callTool(token, 'get_sample', { sample_id: 1102 });
    expect(h.fake.count('GET', '/rest/sample/1102')).toBe(2);
  });

  it('says not_found for a VMRay-envelope 404 and upstream_unavailable for a bare 404', async () => {
    const gone = await h.callTool(token, 'get_sample', { sample_id: 999 });
    expect(gone.json.error).toBe('not_found');
    h.fake.route('GET', '/rest/sample/:id', () => REPLIES.notFoundBare());
    const proxy = await h.callTool(token, 'get_sample', { sample_id: 999 });
    expect(proxy.json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
  });

  it('treats an HTML page with 200 as an outage, never as a sample, and caches nothing', async () => {
    h.fake.route('GET', '/rest/sample/:id', () => REPLIES.html200());
    const r = await h.callTool(token, 'get_sample', { sample_id: 1101 });
    expect(r.json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
    h.fake.route('GET', '/rest/sample/:id', () => REPLIES.proxyJson());
    expect((await h.callTool(token, 'get_sample', { sample_id: 1101 })).json.error).toBe('upstream_unavailable');
    expect((h.store.db.prepare('SELECT COUNT(*) AS n FROM cache_objects').get() as { n: number }).n).toBe(0);
  });

  it('refuses bad arguments', async () => {
    expect((await h.callTool(token, 'get_sample', {})).json.error).toBe('invalid_argument');
    expect((await h.callTool(token, 'get_sample', { sample_id: 1, hash: SAMPLE_SHA256 })).json.error).toBe('invalid_argument');
    expect((await h.callTool(token, 'get_sample', { hash: 'z'.repeat(64) })).json.error).toBe('invalid_argument');
    const empty = await h.callTool(token, 'get_sample', { hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' });
    expect(empty.json.error).toBe('invalid_argument');
    expect(h.fake.requests.length).toBe(0);
  });

  it('records one history row per sample returned', async () => {
    await h.callTool(token, 'get_sample', { sample_id: 1101 });
    const { rows } = h.store.history.search({ limit: 10 });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ actor: 'alice', tool: 'get_sample', action: 'fetch', sample_id: 1101, verdict: 'malicious', source: 'live' });
  });
});
