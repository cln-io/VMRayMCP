import { afterEach, describe, expect, it } from '@jest/globals';
import { analysisVtisCapability, resetAnalysisVtisRoute } from '../../src/vmray/api/analysis-reads.js';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { ok, REPLIES } from '../helpers/fake-vmray.js';
import { BIG_SAMPLE } from '../helpers/fake-vmray-analyses.js';

const k = useAnalysesHarness();
afterEach(() => { resetAnalysisVtisRoute(); });

describe('get_sample_vtis', () => {
  it('reads a finished sample\'s VTIs live, then from the cache', async () => {
    const first = await k.call('get_sample_vtis', { sample_id: 1101 });
    expect(first.isError).toBe(false);
    expect(first.json).toMatchObject({ verdict_final: true, pending: false, returned: 1, total: 1, truncated: false, source: 'live' });
    expect(first.json.items[0]).toMatchObject({ category: 'Network Connection', score: 4, classifications: ['Downloader'] });
    const second = await k.call('get_sample_vtis', { sample_id: 1101 });
    expect(second.json).toMatchObject({ source: 'cache', fetched_at: first.json.fetched_at });
    expect(k.h.fake.count('GET', '/rest/sample/1101/vtis')).toBe(1);
    expect((await k.call('get_sample_vtis', { sample_id: 1101, fresh: true })).json.source).toBe('live');
  });

  it('a pending sample is not final and not cached', async () => {
    const r = await k.call('get_sample_vtis', { sample_id: 1102 });
    expect(r.json).toMatchObject({ verdict_final: false, pending: true, pending_submission_id: 5102 });
    await k.call('get_sample_vtis', { sample_id: 1102 });
    expect(k.h.fake.count('GET', '/rest/sample/1102/vtis')).toBe(2);
    expect(k.cacheRows()).toBe(0);
  });

  it('reads one analysis\'s VTIs, strongest first; a running analysis is not cached', async () => {
    const r = await k.call('get_sample_vtis', { analysis_id: 9101 });
    expect(r.json.items.map((v: any) => v.score)).toEqual([5, 3]);
    expect(r.json).toMatchObject({ verdict_final: true, max_score: 5 });
    expect((await k.call('get_sample_vtis', { analysis_id: 9101 })).json.source).toBe('cache');
    const run = await k.call('get_sample_vtis', { analysis_id: 9102 });
    expect(run.json).toMatchObject({ verdict_final: false, pending: true });
    await k.call('get_sample_vtis', { analysis_id: 9102 });
    expect(k.h.fake.count('GET', '/rest/analysis/9102/vtis')).toBe(2);
  });

  it('per analysis: says the per-analysis read served it', async () => {
    const r = await k.call('get_sample_vtis', { analysis_id: 9101 });
    expect(r.json).toMatchObject({ vti_source: 'analysis_vtis', total: 2 });
    expect(analysisVtisCapability()).toBe('present');
    expect((await k.call('get_sample_vtis', { analysis_id: 9101 })).json).toMatchObject({ source: 'cache', vti_source: 'analysis_vtis' });
  });

  it('per analysis without the per-analysis route (2026.4.0): the sample\'s /vtis filtered by analysis_ids, remembered, cached as such', async () => {
    k.h.fake.route('GET', '/rest/analysis/:id/vtis', () => REPLIES.notFoundEnvelope());
    // the row shape 2026.4.0 answered: an object { status, threat_indicators }, rows carrying analysis_ids
    k.h.fake.route('GET', '/rest/sample/:id/vtis', () => ok({ status: 'ok', threat_indicators: [
      { id: 1, category: 'Mine', operation: 'Op a', score: 4, analysis_ids: [9101, 9104] },
      { id: 2, category: 'Other analysis', operation: 'Op b', score: 5, analysis_ids: [9104] },
      { id: 3, category: 'No ids', operation: 'Op c', score: 5 },
      { id: 4, category: 'Mine too', operation: 'Op d', score: 2, analysis_ids: [9101] },
    ] }));
    const r = await k.call('get_sample_vtis', { analysis_id: 9101 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ vti_source: 'sample_vtis_filtered', total: 2, max_score: 4, verdict_final: true, source: 'live' });
    expect(r.json.items.map((v: any) => v.category)).toEqual(['Mine', 'Mine too']);
    expect(analysisVtisCapability()).toBe('absent');
    // remembered: the next analysis goes straight to the sample read
    const other = await k.call('get_sample_vtis', { analysis_id: 9104 });
    expect(other.json).toMatchObject({ vti_source: 'sample_vtis_filtered', total: 2 });
    expect(k.h.fake.count('GET', '/rest/analysis/9104/vtis')).toBe(0);
    // cached as the filtered list, with its source
    const again = await k.call('get_sample_vtis', { analysis_id: 9101 });
    expect(again.json).toMatchObject({ source: 'cache', vti_source: 'sample_vtis_filtered', total: 2 });
  });

  it('a 404 for an analysis that does not exist is not_found and teaches nothing about the route', async () => {
    expect((await k.call('get_sample_vtis', { analysis_id: 9999 })).json.error).toBe('not_found');
    expect(analysisVtisCapability()).toBeNull();
    expect(k.h.fake.count('GET', '/rest/sample/1101/vtis')).toBe(0);
  });

  it('falls back to /threat_indicators on an older server', async () => {
    k.h.fake.route('GET', '/rest/sample/:id/vtis', () => REPLIES.notFoundBare());
    const r = await k.call('get_sample_vtis', { sample_id: 1101 });
    expect(r.json.items[0]).toMatchObject({ category: 'Old Category', score: 2 });
    expect(k.h.fake.count('GET', '/rest/sample/1101/threat_indicators')).toBe(1);
  });

  it('reads /vtis answered as an object holding the list; an object without one is an outage and is not cached', async () => {
    k.h.fake.route('GET', '/rest/sample/:id/vtis', () => ok({ threat_indicators: [{ id: 1, category: 'Network Connection', operation: 'Connects to remote host', score: 4, analysis_ids: [9101] }] }));
    const r = await k.call('get_sample_vtis', { sample_id: 1101, fresh: true });
    expect(r.isError).toBe(false);
    expect(r.json.items[0]).toMatchObject({ category: 'Network Connection', score: 4 });
    k.h.store.db.exec('DELETE FROM cache_objects');
    k.h.fake.route('GET', '/rest/sample/:id/vtis', () => REPLIES.wrongShape());
    expect((await k.call('get_sample_vtis', { sample_id: 1101 })).json.error).toBe('upstream_unavailable');
    expect(k.cacheRows()).toBe(0);
  });

  it('pages, filters by min_score and truncates with a literal next call', async () => {
    const r = await k.call('get_sample_vtis', { sample_id: BIG_SAMPLE, min_score: 4, limit: 10 });
    expect(r.json).toMatchObject({ total: 60, returned: 10, truncated: true, offset: 0 });
    expect(r.json.items.every((v: any) => v.score >= 4)).toBe(true);
    expect(r.json.next).toBe(`get_sample_vtis { sample_id: ${BIG_SAMPLE}, min_score: 4, limit: 10, offset: 10 }`);
    const last = await k.call('get_sample_vtis', { sample_id: BIG_SAMPLE, min_score: 4, limit: 10, offset: 50 });
    expect(last.json).toMatchObject({ returned: 10, truncated: false, next: null });
  });

  it('answers not_found for an unknown analysis and an outage for an HTML page', async () => {
    expect((await k.call('get_sample_vtis', { analysis_id: 9999 })).json.error).toBe('not_found');
    k.h.fake.route('GET', '/rest/sample/:id/vtis', () => REPLIES.html200());
    expect((await k.call('get_sample_vtis', { sample_id: 1101 })).json.error).toBe('upstream_unavailable');
    expect(k.cacheRows()).toBe(0);
  });

  it('refuses zero or two targets before any upstream call', async () => {
    expect((await k.call('get_sample_vtis', {})).json.error).toBe('invalid_argument');
    expect((await k.call('get_sample_vtis', { sample_id: 1, analysis_id: 2 })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget at the maximum page, saying how to get more', async () => {
    const r = await k.callSmall('get_sample_vtis', { sample_id: BIG_SAMPLE, limit: 100 });
    expect(r.isError).toBe(false);
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
    expect(r.json.truncated).toBe(true);
    expect(r.json.budget.howToGetMore.length).toBeGreaterThan(0);
  });
});
