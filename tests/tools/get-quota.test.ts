import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { REPLIES, ok, vmrayError } from '../helpers/fake-vmray.js';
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

describe('get_quota', () => {
  it('reads every pool, the server version and the local hold; estimate open', async () => {
    const r = await h.callTool(token, 'get_quota', {});
    expect(r.isError).toBe(false);
    expect(r.json.license).toMatchObject({ status: 'ok', quota: 1000, remaining: 250, used: 750, drained: false, next_reset: '2026-08-01T00:00:00.000Z' });
    expect(r.json.api_key).toMatchObject({ status: 'ok', limit: 100, used: 37, remaining: 63, drained: false });
    expect(r.json.billing).toMatchObject({ status: 'ok', verdicts: { quota: 5000, remaining: 4000 }, reports: { quota: 500, remaining: 120, used: 380 } });
    expect(r.json.server).toMatchObject({ status: 'ok', version: '2026.1.0', version_major: 2026, api_items_per_request: 100 });
    expect(r.json.local_hold).toMatchObject({ held: false });
    expect(r.json.submissions).toEqual({ estimate: 'open' });
    expect(r.json.source).toBe('live');
    for (const p of ['/rest/quota_info', '/rest/api_key/quota', '/rest/billing_info', '/rest/system_info']) expect(h.fake.count('GET', p)).toBe(1);
  });

  it('accepts the api_key pool as a one-element list and as several typed pools; a drained pool blocks', async () => {
    h.fake.route('GET', '/rest/api_key/quota', () => ok([{ quota_limit: 100, used_quota: 10, quota_type: 'report', interval: 'month' }]));
    const one = await h.callTool(token, 'get_quota', {});
    expect(one.json.api_key).toMatchObject({ status: 'ok', limit: 100, used: 10, quota_type: 'report', interval: 'month' });

    h.fake.route('GET', '/rest/api_key/quota', () => ok([{ quota_limit: 100, used_quota: 10, quota_type: 'verdict' }, { quota_limit: 50, used_quota: 50, quota_type: 'report' }]));
    const two = await h.callTool(token, 'get_quota', {});
    expect(two.json.api_key.pools).toHaveLength(2);
    expect(two.json.api_key.drained).toBe(true);
    expect(two.json.submissions).toMatchObject({ estimate: 'blocked', blocked_by: ['api key pool used up'] });
  });

  it('a pool VMRay does not know (enveloped 404) or an unreadable shape is unknown, never headroom', async () => {
    h.fake.route('GET', '/rest/api_key/quota', () => REPLIES.notFoundEnvelope());
    const r = await h.callTool(token, 'get_quota', {});
    expect(r.json.api_key).toEqual({ status: 'unknown', reason: 'this VMRay does not offer this read (404)' });
    expect(r.json.submissions).toMatchObject({ estimate: 'unknown', unknown_pools: ['api_key'] });

    h.fake.route('GET', '/rest/quota_info', () => ok({ something: 'else' }));
    const odd = await h.callTool(token, 'get_quota', {});
    expect(odd.json.license.status).toBe('unknown');
    expect(odd.json.submissions.unknown_pools).toEqual(['license', 'api_key']);
  });

  it('tolerates system_info 403 (key without admin rights) and a missing billing endpoint', async () => {
    h.fake.route('GET', '/rest/system_info', () => vmrayError(403, 'Forbidden'));
    h.fake.route('GET', '/rest/billing_info', () => REPLIES.notFoundBare());
    const r = await h.callTool(token, 'get_quota', {});
    expect(r.isError).toBe(false);
    expect(r.json.server).toMatchObject({ status: 'unknown' });
    expect(r.json.server.reason).toContain('403');
    expect(r.json.billing.status).toBe('unknown');
    expect(r.json.submissions.estimate).toBe('open');
  });

  it('an HTML page on one read makes that pool unknown; HTML on every read is an outage error', async () => {
    h.fake.route('GET', '/rest/quota_info', () => REPLIES.html200());
    const one = await h.callTool(token, 'get_quota', {});
    expect(one.json.license).toEqual({ status: 'unknown', reason: 'unreadable: upstream_unavailable' });
    expect(one.json.submissions.estimate).toBe('unknown');

    for (const p of ['/rest/api_key/quota', '/rest/billing_info', '/rest/system_info']) h.fake.route('GET', p, () => REPLIES.html200());
    expect((await h.callTool(token, 'get_quota', {})).json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
  });

  it('a refused API key is upstream_auth for the whole call', async () => {
    h.fake.route('GET', '/rest/quota_info', () => REPLIES.unauthorized());
    expect((await h.callTool(token, 'get_quota', {})).json.error).toBe('upstream_auth');
  });

  it('shows an active local submission hold as blocked', async () => {
    // Own harness: the hold is process state and must not leak into the other tests
    const own = await startHarness();
    try {
      installSampleWorld(own.fake);
      const a = own.deps.submitHold.admit();
      if (!a.ok) throw new Error('unexpected hold');
      a.settle({ kind: 'quota', pool: 'api_key' });
      const r = await own.callTool(await own.token(), 'get_quota', {});
      expect(r.json.local_hold).toMatchObject({ held: true, reason: 'quota', pool: 'api_key' });
      expect(r.json.submissions.estimate).toBe('blocked');
      expect(r.json.submissions.blocked_by[0]).toContain('local hold');
    } finally { await own.close(); }
  });

  it('is never cached and stays small', async () => {
    await h.callTool(token, 'get_quota', {});
    const r = await h.callTool(token, 'get_quota', {});
    expect(r.json.source).toBe('live');
    expect(h.fake.count('GET', '/rest/quota_info')).toBe(2);
    expect((h.store.db.prepare('SELECT COUNT(*) AS n FROM cache_objects').get() as { n: number }).n).toBe(0);
    expect(Buffer.byteLength(JSON.stringify(r.json))).toBeLessThan(4000);
  });
});
