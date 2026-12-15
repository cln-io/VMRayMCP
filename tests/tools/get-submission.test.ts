import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { REPLIES } from '../helpers/fake-vmray.js';

const k = useAnalysesHarness();

describe('get_submission', () => {
  it('reads a finished submission live, then from the cache; fresh reads live again', async () => {
    const first = await k.call('get_submission', { submission_id: 5101 });
    expect(first.isError).toBe(false);
    expect(first.json).toMatchObject({ found: true, verdict_final: true, pending: false, source: 'live' });
    expect(first.json.submission).toMatchObject({ submission_id: 5101, state: 'finished', verdict: 'malicious', sample_id: 1101, tags: ['triage'] });
    expect(first.json.submission.web_url).toContain('/user/submission/view?id=5101');
    expect(first.json.follow_up[0]).toContain('get_sample');
    const second = await k.call('get_submission', { submission_id: 5101 });
    expect(second.json).toMatchObject({ source: 'cache', fetched_at: first.json.fetched_at });
    expect(k.h.fake.count('GET', '/rest/submission/5101')).toBe(1);
    expect((await k.call('get_submission', { submission_id: 5101, fresh: true })).json.source).toBe('live');
    expect(k.h.fake.count('GET', '/rest/submission/5101')).toBe(2);
  });

  it('marks a running submission as not final and never caches it', async () => {
    const r = await k.call('get_submission', { submission_id: 5102 });
    expect(r.json).toMatchObject({ verdict_final: false, pending: true });
    expect(r.json.note).toContain('not final');
    expect(r.json.follow_up[0]).toContain('get_submission');
    await k.call('get_submission', { submission_id: 5102 });
    expect(k.h.fake.count('GET', '/rest/submission/5102')).toBe(2);
    expect(k.cacheRows()).toBe(0);
  });

  it('says errors while running are not a failure yet', async () => {
    const r = await k.call('get_submission', { submission_id: 5103 });
    expect(r.json.submission.state).toBe('running_with_errors');
    expect(r.json.note).toContain('not a failure yet');
  });

  it('answers not_found for an unknown id and does not cache it', async () => {
    const r = await k.call('get_submission', { submission_id: 5999 });
    expect(r.json).toMatchObject({ error: 'not_found', retryable: false });
    expect(k.cacheRows()).toBe(0);
  });

  it('treats an HTML page with 200 as an outage and caches nothing', async () => {
    k.h.fake.route('GET', '/rest/submission/:id', () => REPLIES.html200());
    const r = await k.call('get_submission', { submission_id: 5101 });
    expect(r.json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
    expect(k.cacheRows()).toBe(0);
  });

  it('refuses a bad id before any upstream call', async () => {
    expect((await k.call('get_submission', { submission_id: 0 })).json.error).toBe('invalid_argument');
    expect((await k.call('get_submission', {})).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget', async () => {
    const r = await k.callSmall('get_submission', { submission_id: 5101 });
    expect(r.isError).toBe(false);
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
  });
});
