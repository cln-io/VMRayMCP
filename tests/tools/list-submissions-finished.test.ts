import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { REPLIES, vmrayError } from '../helpers/fake-vmray.js';
import { vmrayRangeTime } from '../../src/tools/analyses/list-submissions-finished.js';

const k = useAnalysesHarness();

describe('list_submissions_finished', () => {
  it('sends the zone-less UTC range and the verdict filter', async () => {
    const r = await k.call('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02T12:30Z', verdict: 'malicious', limit: 10 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ returned: 5, truncated: false, from: '2026-03-01T00:00:00Z', to: '2026-03-02T12:30:00Z', verdict: 'malicious', source: 'live' });
    const req = k.h.fake.requests[0];
    expect(decodeURIComponent(req.path)).toBe('/rest/submission/finish_time/2026-03-01T00:00:00~2026-03-02T12:30:00');
    expect(req.query.get('submission_verdict')).toBe('malicious');
  });

  it('a date-only `to` means the end of that day', () => {
    expect(vmrayRangeTime('2026-03-02', true)).toBe('2026-03-02T23:59:59');
    expect(vmrayRangeTime('2026-13-02', false)).toBeNull();
    expect(vmrayRangeTime('yesterday', false)).toBeNull();
  });

  it('truncates with a literal next call', async () => {
    const r = await k.call('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02', limit: 2 });
    expect(r.json).toMatchObject({ returned: 2, truncated: true });
    expect(r.json.next).toBe('list_submissions_finished { from: "2026-03-01T00:00:00Z", to: "2026-03-02T23:59:59Z", limit: 2, after_id: 6002 }');
  });

  it('VMRay "No such element" = nothing finished; a bare 404 or a 405 = unsupported', async () => {
    k.h.fake.route('GET', '/rest/submission/finish_time/:range', () => REPLIES.notFoundEnvelope());
    const none = await k.call('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02' });
    expect(none.json).toMatchObject({ returned: 0, truncated: false });
    expect(none.json.note).toContain('No such element');
    k.h.fake.route('GET', '/rest/submission/finish_time/:range', () => REPLIES.notFoundBare());
    expect((await k.call('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02' })).json.error).toBe('unsupported');
    k.h.fake.route('GET', '/rest/submission/finish_time/:range', () => vmrayError(405, 'Method not allowed'));
    expect((await k.call('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02' })).json.error).toBe('unsupported');
  });

  it('treats an HTML page with 200 as an outage', async () => {
    k.h.fake.route('GET', '/rest/submission/finish_time/:range', () => REPLIES.html200());
    expect((await k.call('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02' })).json.error).toBe('upstream_unavailable');
  });

  it('is never cached', async () => {
    await k.call('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02' });
    await k.call('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02' });
    expect(k.h.fake.requests.length).toBe(2);
    expect(k.cacheRows()).toBe(0);
  });

  it('refuses bad ranges before any upstream call', async () => {
    expect((await k.call('list_submissions_finished', { from: '2026-03-05', to: '2026-03-01' })).json.error).toBe('invalid_argument');
    expect((await k.call('list_submissions_finished', { from: '2026-01-01', to: '2026-03-01' })).json.error).toBe('invalid_argument');
    expect((await k.call('list_submissions_finished', { from: '2026-03-01T00:00:00+02:00', to: '2026-03-02' })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget', async () => {
    const r = await k.callSmall('list_submissions_finished', { from: '2026-03-01', to: '2026-03-02', limit: 100 });
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
  });
});
