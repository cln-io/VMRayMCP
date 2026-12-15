import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { REPLIES } from '../helpers/fake-vmray.js';

const k = useAnalysesHarness();

describe('get_jobs', () => {
  it('reads one running job, without user fields', async () => {
    const r = await k.call('get_jobs', { job_id: 7001 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ found: true, running: true, source: 'live' });
    expect(r.json.job).toMatchObject({ job_id: 7001, status: 'inwork', finished: false, submission_id: 5102, sample_id: 1102 });
    expect(JSON.stringify(r.json)).not.toContain('person@example.test');
    expect(r.json.follow_up[0]).toContain('get_submission { submission_id: 5102 }');
  });

  it('"No such element" is not an error: finished or unknown', async () => {
    const r = await k.call('get_jobs', { job_id: 7999 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ found: false, running: false });
    expect(r.json.note).toContain('finished');
  });

  it('lists the jobs of a submission or a sample; empty = nothing running', async () => {
    const sub = await k.call('get_jobs', { submission_id: 5102 });
    expect(sub.json).toMatchObject({ running: true, returned: 1 });
    expect(sub.json.items[0].job_id).toBe(7001);
    const done = await k.call('get_jobs', { sample_id: 1101 });
    expect(done.json).toMatchObject({ running: false, returned: 0 });
    expect(done.json.note).toContain('finished');
    k.h.fake.route('GET', '/rest/job/sample/:id', () => REPLIES.notFoundEnvelope());
    expect((await k.call('get_jobs', { sample_id: 1101 })).json).toMatchObject({ running: false, returned: 0 });
  });

  it('pages a long job list with offset', async () => {
    k.h.fake.route('GET', '/rest/job/submission/:id', () => ({ body: { result: 'ok', data: Array.from({ length: 7 }, (_, i) => ({ job_id: 100 + i, job_status: 'queued' })) } }));
    const r = await k.call('get_jobs', { submission_id: 5102, limit: 5 });
    expect(r.json).toMatchObject({ returned: 5, total: 7, truncated: true, next: 'get_jobs { submission_id: 5102, limit: 5, offset: 5 }' });
    const p2 = await k.call('get_jobs', { submission_id: 5102, limit: 5, offset: 5 });
    expect(p2.json).toMatchObject({ returned: 2, truncated: false, next: null });
  });

  it('is never cached', async () => {
    await k.call('get_jobs', { job_id: 7001 });
    await k.call('get_jobs', { job_id: 7001 });
    expect(k.h.fake.count('GET', '/rest/job/7001')).toBe(2);
    expect(k.cacheRows()).toBe(0);
  });

  it('treats an HTML page with 200 as an outage, never as "nothing running"', async () => {
    k.h.fake.route('GET', '/rest/job/submission/:id', () => REPLIES.html200());
    expect((await k.call('get_jobs', { submission_id: 5102 })).json.error).toBe('upstream_unavailable');
    k.h.fake.route('GET', '/rest/job/:id', () => REPLIES.notFoundBare());
    expect((await k.call('get_jobs', { job_id: 7001 })).json.error).toBe('upstream_unavailable');
  });

  it('refuses zero or several ids before any upstream call', async () => {
    expect((await k.call('get_jobs', {})).json.error).toBe('invalid_argument');
    expect((await k.call('get_jobs', { job_id: 1, sample_id: 2 })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget', async () => {
    k.small.fake.route('GET', '/rest/job/sample/:id', () => ({ body: { result: 'ok', data: Array.from({ length: 100 }, (_, i) => ({ job_id: 100 + i, job_status: 'queued', job_vm_name: 'v'.repeat(80) })) } }));
    const r = await k.callSmall('get_jobs', { sample_id: 1102, limit: 100 });
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
  });
});
