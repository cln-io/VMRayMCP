import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { REPLIES } from '../helpers/fake-vmray.js';

const k = useAnalysesHarness();

describe('get_reputation', () => {
  it('reads the lookups of a submission, without user fields, always live', async () => {
    const r = await k.call('get_reputation', { submission_id: 5101 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ found: true, returned: 1, truncated: false, source: 'live' });
    expect(r.json.items[0]).toMatchObject({ verdict: 'malicious', severity: 'malicious', detail: { source: 'feed-a' } });
    expect(JSON.stringify(r.json)).not.toContain('person@example.test');
    await k.call('get_reputation', { submission_id: 5101 });
    expect(k.h.fake.count('GET', '/rest/reputation_lookup/submission/5101')).toBe(2);
    expect(k.cacheRows()).toBe(0);
  });

  it('"No such element" = no lookup recorded; unknown verdicts are not clean', async () => {
    const none = await k.call('get_reputation', { submission_id: 5999 });
    expect(none.json).toMatchObject({ found: false, returned: 0 });
    k.h.fake.route('GET', '/rest/reputation_lookup/submission/:id', () => ({ body: { result: 'ok', data: { reputation_lookup_verdict: 'n/a' } } }));
    const r = await k.call('get_reputation', { submission_id: 5101 });
    expect(r.json.items[0]).toMatchObject({ verdict: 'unknown' });
    expect(r.json.items[0].verdict_note).toContain('NOT clean');
  });

  it('the sample form answers unsupported on a bare 404', async () => {
    expect((await k.call('get_reputation', { sample_id: 1101 })).json.error).toBe('unsupported');
  });

  it('pages long lists', async () => {
    k.h.fake.route('GET', '/rest/reputation_lookup/submission/:id', () => ({ body: { result: 'ok', data: Array.from({ length: 30 }, (_, i) => ({ reputation_lookup_id: i, reputation_lookup_verdict: 'clean' })) } }));
    const r = await k.call('get_reputation', { submission_id: 5101, limit: 10 });
    expect(r.json).toMatchObject({ total: 30, returned: 10, truncated: true, next: 'get_reputation { submission_id: 5101, limit: 10, offset: 10 }' });
  });

  it('treats an HTML page as an outage', async () => {
    k.h.fake.route('GET', '/rest/reputation_lookup/submission/:id', () => REPLIES.html200());
    expect((await k.call('get_reputation', { submission_id: 5101 })).json.error).toBe('upstream_unavailable');
  });

  it('refuses zero or two ids before any upstream call', async () => {
    expect((await k.call('get_reputation', {})).json.error).toBe('invalid_argument');
    expect((await k.call('get_reputation', { sample_id: 1, submission_id: 2 })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget', async () => {
    k.small.fake.route('GET', '/rest/reputation_lookup/submission/:id', () => ({ body: { result: 'ok', data: Array.from({ length: 50 }, (_, i) => ({ reputation_lookup_id: i, reputation_lookup_verdict: 'clean', reputation_lookup_note: 'n'.repeat(190) })) } }));
    const r = await k.callSmall('get_reputation', { submission_id: 5101, limit: 50 });
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
  });
});
