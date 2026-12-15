import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { KNOWN_URL, REPLIES, ok, sampleRecord, vmrayError } from '../helpers/fake-vmray.js';
import { installSampleWorld } from '../helpers/fake-vmray-samples.js';
import { allLogText, clearLogs } from '../helpers/logs.js';

let h: Harness;
let token: string;
const UNKNOWN_URL = 'https://never-seen.example.test/path';
const cacheRows = (): number => (h.store.db.prepare('SELECT COUNT(*) AS n FROM cache_objects').get() as { n: number }).n;

beforeAll(async () => { h = await startHarness(); token = await h.token(); });
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  installSampleWorld(h.fake);
  h.store.db.exec('DELETE FROM cache_objects; DELETE FROM history;');
  clearLogs();
});

describe('get_sample_by_url', () => {
  it('finds a known URL live, then serves mapping and record from the cache; fresh reads live again', async () => {
    const first = await h.callTool(token, 'get_sample_by_url', { url: KNOWN_URL });
    expect(first.isError).toBe(false);
    expect(first.json).toMatchObject({ found: true, verdict_final: true, pending: false, source: 'live' });
    expect(first.json.sample).toMatchObject({ sample_id: 1201, url: KNOWN_URL, is_url: true });
    expect(first.json.sample.web_url).toContain('1201');
    expect(h.fake.requests.find(r => r.path === '/rest/sample')!.query.get('sample_url')).toBe(KNOWN_URL);

    const second = await h.callTool(token, 'get_sample_by_url', { url: KNOWN_URL });
    expect(second.json.source).toBe('cache');
    expect(second.json.fetched_at).toBe(first.json.fetched_at);
    expect(h.fake.count('GET', '/rest/sample')).toBe(1);
    expect(h.fake.count('GET', '/rest/sample/1201')).toBe(1);

    const fresh = await h.callTool(token, 'get_sample_by_url', { url: KNOWN_URL, fresh: true });
    expect(fresh.json.source).toBe('live');
    expect(h.fake.count('GET', '/rest/sample')).toBe(2);
    // The URL is an argument: never in a log line
    expect(allLogText()).not.toContain(KNOWN_URL);
  });

  it('answers not_found for an unknown URL (data: []) and never caches the miss', async () => {
    const r = await h.callTool(token, 'get_sample_by_url', { url: UNKNOWN_URL });
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'not_found', retryable: false });
    await h.callTool(token, 'get_sample_by_url', { url: UNKNOWN_URL });
    expect(h.fake.count('GET', '/rest/sample')).toBe(2);
    expect(cacheRows()).toBe(0);
  });

  it('says not_found when the record behind a found URL answers an enveloped 404', async () => {
    h.fake.route('GET', '/rest/sample/:id', () => vmrayError(404, 'No such element'));
    expect((await h.callTool(token, 'get_sample_by_url', { url: KNOWN_URL })).json.error).toBe('not_found');
  });

  it('maps a 400 in VMRay\'s envelope to unsupported (deployment without URL lookup)', async () => {
    h.fake.route('GET', '/rest/sample', () => vmrayError(400, 'Invalid parameter'));
    const r = await h.callTool(token, 'get_sample_by_url', { url: KNOWN_URL });
    expect(r.json).toMatchObject({ error: 'unsupported', retryable: false });
  });

  it('treats an HTML page with 200 as an outage, never as "not found", and caches nothing', async () => {
    h.fake.route('GET', '/rest/sample', () => REPLIES.html200());
    const r = await h.callTool(token, 'get_sample_by_url', { url: KNOWN_URL });
    expect(r.json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
    expect(cacheRows()).toBe(0);
  });

  it('lists further samples of the same URL as other_matches', async () => {
    h.fake.route('GET', '/rest/sample', () => ok([sampleRecord(1201, { sample_url: KNOWN_URL }), sampleRecord(1101)]));
    const r = await h.callTool(token, 'get_sample_by_url', { url: KNOWN_URL });
    expect(r.json.sample.sample_id).toBe(1201);
    expect(r.json.other_matches).toEqual([1101]);
  });

  it('refuses bad URLs before any upstream call', async () => {
    for (const url of ['not a url', 'ftp://files.example.test/a', `https://x.example.test/${'a'.repeat(2100)}`, 'https://']) {
      expect((await h.callTool(token, 'get_sample_by_url', { url })).json.error).toBe('invalid_argument');
    }
    expect((await h.callTool(token, 'get_sample_by_url', {})).json.error).toBe('invalid_argument');
    expect(h.fake.requests.length).toBe(0);
  });

  it('stays well inside the reply budget and records one history row', async () => {
    const r = await h.callTool(token, 'get_sample_by_url', { url: KNOWN_URL });
    expect(Buffer.byteLength(JSON.stringify(r.json))).toBeLessThan(h.config.mcp.replyBudgetBytes);
    expect(r.json.budget).toBeUndefined();
    const { rows } = h.store.history.search({ limit: 10 });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ tool: 'get_sample_by_url', sample_id: 1201, url: KNOWN_URL });
  });
});
