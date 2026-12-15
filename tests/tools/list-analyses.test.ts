import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { REPLIES } from '../helpers/fake-vmray.js';

const k = useAnalysesHarness();

describe('list_analyses', () => {
  it('lists the analyses of a sample with their own finished state, no submitter address', async () => {
    const r = await k.call('list_analyses', { sample_id: 1101 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ returned: 4, truncated: false, source: 'live' });
    expect(r.json.items[0]).toMatchObject({ analysis_id: 9101, finished: true, analyzer_label: 'Dynamic' });
    expect(r.json.items.find((a: any) => a.analysis_id === 9103).finished).toBeNull();
    expect(r.json.note).toContain('unknown state');
    expect(JSON.stringify(r.json)).not.toContain('person@example.test');
    expect(k.h.fake.requests[0].query.get('_limit')).toBe('20');
  });

  it('marks running analyses as not final', async () => {
    const r = await k.call('list_analyses', { sample_id: 1102 });
    expect(r.json.items[0]).toMatchObject({ analysis_id: 9102, finished: false });
    expect(r.json.running_count).toBe(1);
  });

  it('lists the analyses of a submission and pages with after_id', async () => {
    const r = await k.call('list_analyses', { submission_id: 5101, limit: 1 });
    expect(r.json).toMatchObject({ returned: 1, truncated: true, next: 'list_analyses { submission_id: 5101, limit: 1, after_id: 9101 }' });
    const p2 = await k.call('list_analyses', { submission_id: 5101, limit: 1, after_id: 9101 });
    expect(p2.json.items[0].analysis_id).toBe(9104);
  });

  it('is never cached', async () => {
    await k.call('list_analyses', { sample_id: 1101 });
    expect((await k.call('list_analyses', { sample_id: 1101 })).json.source).toBe('live');
    expect(k.h.fake.count('GET', '/rest/analysis/sample/1101')).toBe(2);
  });

  it('answers not_found for an unknown sample and outage for an HTML page', async () => {
    expect((await k.call('list_analyses', { sample_id: 999 })).json.error).toBe('not_found');
    k.h.fake.route('GET', '/rest/analysis/sample/:id', () => REPLIES.html200());
    expect((await k.call('list_analyses', { sample_id: 1101 })).json.error).toBe('upstream_unavailable');
  });

  it('refuses zero or two targets before any upstream call', async () => {
    expect((await k.call('list_analyses', {})).json.error).toBe('invalid_argument');
    expect((await k.call('list_analyses', { sample_id: 1, submission_id: 2 })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget', async () => {
    k.small.fake.route('GET', '/rest/analysis/sample/:id', () => ({ body: { result: 'ok', data: Array.from({ length: 100 }, (_, i) => ({ analysis_id: 100 + i, analysis_job_status: 'finished', analysis_verdict_reason_description: 'r'.repeat(200) })) } }));
    const r = await k.callSmall('list_analyses', { sample_id: 1101, limit: 100 });
    expect(r.isError).toBe(false);
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
  });
});
