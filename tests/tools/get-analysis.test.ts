import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { REPLIES } from '../helpers/fake-vmray.js';
import { allLogText } from '../helpers/logs.js';

const k = useAnalysesHarness();

describe('get_analysis', () => {
  it('reads a finished analysis live then from the cache, without the submitter address', async () => {
    const first = await k.call('get_analysis', { analysis_id: 9101 });
    expect(first.isError).toBe(false);
    expect(first.json.analysis).toMatchObject({ analysis_id: 9101, sample_id: 1101, submission_id: 5101, analyzer_label: 'Dynamic', verdict: 'malicious', vti_score: 95 });
    expect(first.json).toMatchObject({ verdict_final: true, pending: false, source: 'live' });
    expect(JSON.stringify(first.json)).not.toContain('person@example.test');
    const second = await k.call('get_analysis', { analysis_id: 9101 });
    expect(second.json).toMatchObject({ source: 'cache', fetched_at: first.json.fetched_at });
    expect(k.h.fake.count('GET', '/rest/analysis/9101')).toBe(1);
    expect((await k.call('get_analysis', { analysis_id: 9101, fresh: true })).json.source).toBe('live');
  });

  it('marks a running analysis pending and an unknown status as undetermined; neither is cached', async () => {
    const run = await k.call('get_analysis', { analysis_id: 9102 });
    expect(run.json).toMatchObject({ verdict_final: false, pending: true });
    expect(run.json.note).toContain('still analysing');
    const odd = await k.call('get_analysis', { analysis_id: 9103 });
    expect(odd.json).toMatchObject({ verdict_final: false, pending: false });
    expect(odd.json.note).toContain('could not be determined');
    expect(k.cacheRows()).toBe(0);
  });

  it('answers not_found for an unknown analysis', async () => {
    const r = await k.call('get_analysis', { analysis_id: 9999 });
    expect(r.json).toMatchObject({ error: 'not_found' });
    expect(allLogText()).not.toContain('person@example.test');
  });

  it('treats an HTML page and proxy JSON with 200 as an outage', async () => {
    k.h.fake.route('GET', '/rest/analysis/:id', () => REPLIES.html200());
    expect((await k.call('get_analysis', { analysis_id: 9101 })).json.error).toBe('upstream_unavailable');
    k.h.fake.route('GET', '/rest/analysis/:id', () => REPLIES.proxyJson());
    expect((await k.call('get_analysis', { analysis_id: 9101 })).json.error).toBe('upstream_unavailable');
    expect(k.cacheRows()).toBe(0);
  });

  it('refuses a bad id before any upstream call', async () => {
    expect((await k.call('get_analysis', { analysis_id: -1 })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget and records one history row', async () => {
    const r = await k.callSmall('get_analysis', { analysis_id: 9101 });
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
    await k.call('get_analysis', { analysis_id: 9101 });
    const { rows } = k.h.store.history.search({ limit: 5 });
    expect(rows[0]).toMatchObject({ tool: 'get_analysis', object_type: 'analysis', sample_id: 1101, verdict: 'malicious' });
  });
});
