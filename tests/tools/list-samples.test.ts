import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { REPLIES, vmrayError } from '../helpers/fake-vmray.js';
import { installSampleWorld } from '../helpers/fake-vmray-samples.js';

let h: Harness;
let token: string;
const listRequests = (): Array<{ path: string; query: URLSearchParams }> => h.fake.requests.filter(r => r.path.startsWith('/rest/sample') || r.path.startsWith('/rest/continuation'));

beforeAll(async () => { h = await startHarness(); token = await h.token(); installSampleWorld(h.fake); });
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  h.store.db.exec('DELETE FROM cache_objects; DELETE FROM history;');
});

describe('list_samples', () => {
  it('returns a bounded page, oldest first, always sending _limit/_order, with the exact next call', async () => {
    const r = await h.callTool(token, 'list_samples', { limit: 3 });
    expect(r.isError).toBe(false);
    expect(r.json.items.map((i: { sample_id: number }) => i.sample_id)).toEqual([1101, 1102, 1201]);
    expect(r.json).toMatchObject({ limit: 3, returned: 3, truncated: true, total_is_lower_bound: true, source: 'live' });
    expect(r.json.next).toBe('list_samples { limit: 3, after_id: 1201 }');
    expect(r.json.items[2]).toMatchObject({ verdict: 'malicious', name: 'https://known.example.test/landing', type: 'URL' });
    expect(r.json.items[0].web_url).toContain('1101');
    const q = listRequests()[0].query;
    expect(q.get('_limit')).toBe('3');
    expect(q.get('_order')).toBe('asc');
    expect(q.has('_last_id')).toBe(false);

    const p2 = await h.callTool(token, 'list_samples', { limit: 3, after_id: 1201 });
    expect(p2.json.items.map((i: { sample_id: number }) => i.sample_id)).toEqual([1302, 1305, 1401]);
    expect(listRequests()[1].query.get('_last_id')).toBe('1201');
  });

  it('ends with next: null when VMRay has nothing more, and an empty page is not an error', async () => {
    const all = await h.callTool(token, 'list_samples', { limit: 100 });
    expect(all.json).toMatchObject({ returned: 7, truncated: false, next: null });
    const none = await h.callTool(token, 'list_samples', { after_id: 999999 });
    expect(none.isError).toBe(false);
    expect(none.json).toMatchObject({ returned: 0, total: 0, truncated: false, next: null, items: [] });
  });

  it('follows continuation chains only within the request ceiling, then says truncated with a correct cursor', async () => {
    installSampleWorld(h.fake, { pageSize: 2, extraSamples: 10 });
    try {
      const small = await h.callTool(token, 'list_samples', { limit: 5 });
      expect(small.json.returned).toBe(5);
      expect(h.fake.count('GET', /^\/rest\/continuation\//)).toBe(2);

      h.fake.requests.length = 0;
      const big = await h.callTool(token, 'list_samples', { limit: 9 });
      // 3 requests (2 + 2 + 2 items) and VMRay still has a continuation: stop, say so
      expect(listRequests()).toHaveLength(3);
      expect(big.json).toMatchObject({ returned: 6, truncated: true });
      expect(big.json.next).toBe('list_samples { limit: 9, after_id: 1401 }');
    } finally { installSampleWorld(h.fake); }
  });

  it('filters by type through the path form; a VMRay refusal of the filter is unsupported, never "no samples"', async () => {
    const r = await h.callTool(token, 'list_samples', { type: 'URL' });
    expect(r.json.items.map((i: { sample_id: number }) => i.sample_id)).toEqual([1201, 1305]);
    expect(listRequests()[0].path).toBe('/rest/sample/type/URL');
    expect(r.json.next).toBeNull();

    await h.callTool(token, 'list_samples', { type: 'Email (EML)' });
    expect(listRequests()[1].path).toBe('/rest/sample/type/Email%20(EML)');

    h.fake.route('GET', '/rest/sample/type/:t', () => vmrayError(404, 'No such element'));
    expect((await h.callTool(token, 'list_samples', { type: 'URL' })).json.error).toBe('unsupported');
  });

  it('treats an HTML page with 200 as an outage', async () => {
    h.fake.route('GET', '/rest/sample', () => REPLIES.html200());
    expect((await h.callTool(token, 'list_samples', {})).json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
  });

  it('is always live and never cached', async () => {
    await h.callTool(token, 'list_samples', { limit: 2 });
    const again = await h.callTool(token, 'list_samples', { limit: 2 });
    expect(again.json.source).toBe('live');
    expect(h.fake.count('GET', '/rest/sample')).toBe(2);
    expect((h.store.db.prepare('SELECT COUNT(*) AS n FROM cache_objects').get() as { n: number }).n).toBe(0);
  });

  it('refuses bad arguments before any upstream call, and clamps limit', async () => {
    expect((await h.callTool(token, 'list_samples', { after_id: -1 })).json.error).toBe('invalid_argument');
    expect((await h.callTool(token, 'list_samples', { type: 'a/../../b?x=1' })).json.error).toBe('invalid_argument');
    expect(h.fake.requests.length).toBe(0);
    await h.callTool(token, 'list_samples', { limit: 5000 });
    expect(listRequests()[0].query.get('_limit')).toBe('100');
  });

  it('cuts a page that would exceed the reply budget to a prefix, keeping the cursor exact', async () => {
    installSampleWorld(h.fake, { extraSamples: 120 });
    try {
      const r = await h.callTool(token, 'list_samples', { limit: 100 });
      const bytes = Buffer.byteLength(JSON.stringify(r.json));
      expect(bytes).toBeLessThanOrEqual(h.config.mcp.replyBudgetBytes);
      expect(r.json.budget).toBeUndefined();
      expect(r.json.returned).toBeLessThan(100);
      expect(r.json.truncated).toBe(true);
      const last = r.json.items[r.json.items.length - 1].sample_id;
      expect(r.json.next).toBe(`list_samples { limit: 100, after_id: ${last} }`);
      expect(r.json.note).toContain('fit the reply size');
    } finally { installSampleWorld(h.fake); }
  });
});
