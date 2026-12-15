import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { REPLIES } from '../helpers/fake-vmray.js';

const k = useAnalysesHarness();

describe('list_submissions', () => {
  it('pages the account list with _limit / _last_id and says truncated with the literal next call', async () => {
    const r = await k.call('list_submissions', { limit: 10 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ returned: 10, truncated: true, total_is_lower_bound: true, source: 'live' });
    expect(r.json.items[0]).toMatchObject({ submission_id: 6001, state: 'finished', verdict_final: true });
    expect(r.json.next).toBe('list_submissions { limit: 10, after_id: 6010 }');
    const req = k.h.fake.requests.find(q => q.path === '/rest/submission')!;
    expect(req.query.get('_limit')).toBe('10');
    expect(req.query.get('_order')).toBe('asc');
    expect(JSON.stringify(r.json)).not.toContain('person@example.test');
    const page2 = await k.call('list_submissions', { limit: 10, after_id: 6010 });
    expect(page2.json.items[0].submission_id).toBe(6011);
    const last = await k.call('list_submissions', { limit: 100, after_id: 6040 });
    expect(last.json).toMatchObject({ returned: 5, truncated: false, next: null });
  });

  it('marks running rows: not final', async () => {
    const r = await k.call('list_submissions', { limit: 5 });
    const running = r.json.items.find((s: any) => s.submission_id === 6002);
    expect(running).toMatchObject({ state: 'running', verdict_final: false });
    expect(r.json.running_count).toBe(1);
    expect(r.json.note).toContain('not final');
  });

  it('filters by sample and by parent submission', async () => {
    const r = await k.call('list_submissions', { sample_id: 1102 });
    expect(r.json.items).toHaveLength(1);
    expect(r.json.items[0]).toMatchObject({ submission_id: 5102, verdict_final: false });
    expect(k.h.fake.requests.at(-1)!.query.get('submission_sample_id')).toBe('1102');
    await k.call('list_submissions', { parent_submission_id: 5101 });
    expect(k.h.fake.requests.at(-1)!.query.get('submission_parent_submission_id')).toBe('5101');
  });

  it('is never cached: every call reads live', async () => {
    await k.call('list_submissions', { limit: 5 });
    const again = await k.call('list_submissions', { limit: 5 });
    expect(again.json.source).toBe('live');
    expect(k.h.fake.count('GET', '/rest/submission')).toBe(2);
    expect(k.cacheRows()).toBe(0);
  });

  it('answers not_found on a VMRay 404 and outage on an HTML page', async () => {
    k.h.fake.route('GET', '/rest/submission', () => REPLIES.notFoundEnvelope());
    expect((await k.call('list_submissions', { sample_id: 4242 })).json.error).toBe('not_found');
    k.h.fake.route('GET', '/rest/submission', () => REPLIES.html200());
    expect((await k.call('list_submissions', {})).json.error).toBe('upstream_unavailable');
  });

  it('refuses two filters at once before any upstream call', async () => {
    expect((await k.call('list_submissions', { sample_id: 1, parent_submission_id: 2 })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget with the maximum page', async () => {
    const r = await k.callSmall('list_submissions', { limit: 100 });
    expect(r.isError).toBe(false);
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
    expect(r.json.truncated).toBe(true);
  });
});
