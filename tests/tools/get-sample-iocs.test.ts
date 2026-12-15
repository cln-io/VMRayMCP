import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { REPLIES } from '../helpers/fake-vmray.js';
import { BIG_SAMPLE } from '../helpers/fake-vmray-analyses.js';

const k = useAnalysesHarness();

describe('get_sample_iocs', () => {
  it('groups by category, counts by verdict, live then cached', async () => {
    const first = await k.call('get_sample_iocs', { sample_id: 1101 });
    expect(first.isError).toBe(false);
    expect(first.json).toMatchObject({ sample_id: 1101, total: 1, counts_by_verdict: { malicious: 1, suspicious: 0, unknown: 0, clean: 0 }, verdict_final: true, source: 'live' });
    expect(first.json.categories.domains.items[0]).toMatchObject({ value: 'c2.example.test', verdict: 'malicious', category: 'domains' });
    expect((await k.call('get_sample_iocs', { sample_id: 1101 })).json.source).toBe('cache');
    expect(k.h.fake.count('GET', '/rest/sample/1101/iocs')).toBe(1);
  });

  it('filters by verdict (n/a folds to unknown, never clean) while the counts cover everything', async () => {
    const r = await k.call('get_sample_iocs', { sample_id: BIG_SAMPLE, verdicts: ['unknown'] });
    expect(r.json.counts_by_verdict).toEqual({ malicious: 6, suspicious: 5, unknown: 5, clean: 45 });
    expect(r.json.categories.domains.items).toHaveLength(5);
    expect(r.json.categories.domains.items.every((i: any) => i.verdict === 'unknown' && i.verdict_raw === 'n/a')).toBe(true);
    expect(r.json.categories.urls).toBeUndefined();
  });

  it('pages one category with category + offset and puts malicious first', async () => {
    const r = await k.call('get_sample_iocs', { sample_id: BIG_SAMPLE, limit: 10 });
    expect(r.json.categories.domains).toMatchObject({ total: 61 - 1, returned: 10, truncated: true, next_offset: 10 });
    expect(r.json.categories.domains.items[0].verdict).toBe('malicious');
    expect(r.json.truncated).toBe(true);
    expect(r.json.next).toBe(`get_sample_iocs { sample_id: ${BIG_SAMPLE}, category: "domains", limit: 10, offset: 10 }`);
    const p = await k.call('get_sample_iocs', { sample_id: BIG_SAMPLE, category: 'domains', limit: 10, offset: 50 });
    expect(p.json.categories.domains).toMatchObject({ offset: 50, returned: 10, truncated: false });
  });

  it('pending sample: not final, not cached; all_artifacts is read live with the query flag', async () => {
    const r = await k.call('get_sample_iocs', { sample_id: 1102 });
    expect(r.json).toMatchObject({ verdict_final: false, pending: true });
    expect(k.cacheRows()).toBe(0);
    await k.call('get_sample_iocs', { sample_id: 1101, all_artifacts: true });
    await k.call('get_sample_iocs', { sample_id: 1101, all_artifacts: true });
    expect(k.h.fake.requests.filter(q => q.path === '/rest/sample/1101/iocs' && q.query.get('all_artifacts') === 'true')).toHaveLength(2);
  });

  it('answers not_found for an unknown sample, outage for an HTML page; empty is not clean', async () => {
    k.h.fake.route('GET', '/rest/sample/:id/iocs', () => REPLIES.notFoundEnvelope());
    expect((await k.call('get_sample_iocs', { sample_id: 999 })).json.error).toBe('not_found');
    k.h.fake.route('GET', '/rest/sample/:id/iocs', () => REPLIES.html200());
    expect((await k.call('get_sample_iocs', { sample_id: 1101 })).json.error).toBe('upstream_unavailable');
    k.h.fake.route('GET', '/rest/sample/:id/iocs', () => ({ body: { result: 'ok', data: {} } }));
    expect((await k.call('get_sample_iocs', { sample_id: 1101 })).json.empty_note).toContain('not the same as clean');
  });

  it('refuses bad arguments before any upstream call', async () => {
    expect((await k.call('get_sample_iocs', { sample_id: 1, offset: 5 })).json.error).toBe('invalid_argument');
    expect((await k.call('get_sample_iocs', { sample_id: 1, verdicts: ['benign'] })).json.error).toBe('invalid_argument');
    expect((await k.call('get_sample_iocs', { sample_id: 1, category: '../x' })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget', async () => {
    const r = await k.callSmall('get_sample_iocs', { sample_id: BIG_SAMPLE, limit: 100 });
    expect(r.isError).toBe(false);
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
  });
});
