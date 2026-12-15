import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { REPLIES, SAMPLE_SHA256, ok } from '../helpers/fake-vmray.js';
import { installSampleWorld } from '../helpers/fake-vmray-samples.js';

let h: Harness;
let token: string;

beforeAll(async () => { h = await startHarness(); token = await h.token(); });
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  installSampleWorld(h.fake);
  h.store.db.exec('DELETE FROM cache_objects; DELETE FROM history;');
});

describe('get_sample_threat_names', () => {
  it('splits own and children\'s names and classifications; always live, never cached', async () => {
    const r = await h.callTool(token, 'get_sample_threat_names', { sample_id: 1302 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({
      sample_id: 1302,
      threat_names: { sample: ['Trojan.Agent'], children: ['Trojan.Agent', 'Loader.X'] },
      classifications: { sample: ['Dropper'], children: ['Downloader'] },
      source: 'live',
    });
    expect(r.json.web_url).toContain('1302');
    expect(r.json.partial).toBeUndefined();
    await h.callTool(token, 'get_sample_threat_names', { sample_id: 1302 });
    expect(h.fake.count('GET', '/rest/sample/1302/threat_names')).toBe(2);
    expect((h.store.db.prepare('SELECT COUNT(*) AS n FROM cache_objects').get() as { n: number }).n).toBe(0);
  });

  it('accepts a hash (the hash → id mapping itself comes from the cache the second time)', async () => {
    const r = await h.callTool(token, 'get_sample_threat_names', { hash: SAMPLE_SHA256 });
    expect(r.json).toMatchObject({ sample_id: 1101, threat_names: { sample: ['Phishing.Generic'] } });
    await h.callTool(token, 'get_sample_threat_names', { hash: SAMPLE_SHA256 });
    expect(h.fake.count('GET', `/rest/sample/sha256/${SAMPLE_SHA256}`)).toBe(1);
  });

  it('answers not_found when both reads say the sample is gone (enveloped 404)', async () => {
    const r = await h.callTool(token, 'get_sample_threat_names', { sample_id: 999 });
    expect(r.json).toMatchObject({ error: 'not_found', retryable: false });
  });

  it('marks one failed part as partial (null = unknown), never as an empty list', async () => {
    h.fake.route('GET', '/rest/sample/:id/classifications', () => REPLIES.html200());
    const r = await h.callTool(token, 'get_sample_threat_names', { sample_id: 1302 });
    expect(r.isError).toBe(false);
    expect(r.json.classifications).toBeNull();
    expect(r.json.partial).toEqual([{ part: 'classifications', error: 'upstream_unavailable' }]);
    expect(r.json.threat_names.sample).toEqual(['Trojan.Agent']);
  });

  it('is an outage error when both parts are HTML pages', async () => {
    h.fake.route('GET', '/rest/sample/:id/classifications', () => REPLIES.html200());
    h.fake.route('GET', '/rest/sample/:id/threat_names', () => REPLIES.html200());
    expect((await h.callTool(token, 'get_sample_threat_names', { sample_id: 1302 })).json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
  });

  it('bounds a long name list (truncated + total) and stays inside the reply budget', async () => {
    const many = Array.from({ length: 400 }, (_, i) => `Family.${i}.${'x'.repeat(40)}`);
    h.fake.route('GET', '/rest/sample/:id/threat_names', () => ok({ sample_threat_names: many, children_threat_names: many }));
    const r = await h.callTool(token, 'get_sample_threat_names', { sample_id: 1302 });
    expect(r.json.threat_names.sample).toMatchObject({ total: 400, truncated: true });
    expect(r.json.threat_names.sample.items).toHaveLength(50);
    expect(Buffer.byteLength(JSON.stringify(r.json))).toBeLessThanOrEqual(h.config.mcp.replyBudgetBytes);
    expect(r.json.budget).toBeUndefined();
  });

  it('passes an unexpected element shape on bounded instead of guessing', async () => {
    h.fake.route('GET', '/rest/sample/:id/threat_names', () => ok({ sample_threat_names: 'Single.Name', children_threat_names: [{ sample_id: 1401, threat_names: ['Loader.X'] }] }));
    const r = await h.callTool(token, 'get_sample_threat_names', { sample_id: 1302 });
    expect(r.json.threat_names).toEqual({ sample: ['Single.Name'], children: [{ sample_id: 1401, threat_names: ['Loader.X'] }] });
  });

  it('refuses bad arguments before any upstream call', async () => {
    expect((await h.callTool(token, 'get_sample_threat_names', {})).json.error).toBe('invalid_argument');
    expect((await h.callTool(token, 'get_sample_threat_names', { hash: 'nothex'.repeat(6) })).json.error).toBe('invalid_argument');
    expect(h.fake.requests.length).toBe(0);
  });
});
