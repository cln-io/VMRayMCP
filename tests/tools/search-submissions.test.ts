import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { KNOWN_URL, REPLIES } from '../helpers/fake-vmray.js';
import { allLogText } from '../helpers/logs.js';
import { submissionUrlQuery } from '../../src/vmray/api/submission-lists.js';

const k = useAnalysesHarness();

describe('search_submissions', () => {
  it('builds an exact query server-side and returns the matching submissions', async () => {
    const r = await k.call('search_submissions', { url: KNOWN_URL });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ found: true, match: 'exact', returned: 1, truncated: false, source: 'live' });
    expect(r.json.items[0]).toMatchObject({ submission_id: 5101, sample_id: 1201, verdict_final: true });
    expect(k.h.fake.requests[0].query.get('query')).toBe(`url == "${KNOWN_URL}"`);
    expect(allLogText()).not.toContain(KNOWN_URL);
  });

  it('escapes quotes and backslashes; like uses the like operator', async () => {
    expect(submissionUrlQuery('http://x.test/a"b\\c', 'like')).toBe('url like "http://x.test/a\\"b\\\\c"');
    await k.call('search_submissions', { url: 'evil.example.test" or 1==1', match: 'like' });
    expect(k.h.fake.requests[0].query.get('query')).toBe('url like "evil.example.test\\" or 1==1"');
  });

  it('says not found (empty) honestly and is never cached', async () => {
    const r = await k.call('search_submissions', { url: 'https://never.example.test/' });
    expect(r.json).toMatchObject({ found: false, returned: 0, truncated: false, next: null });
    await k.call('search_submissions', { url: 'https://never.example.test/' });
    expect(k.h.fake.count('GET', '/rest/submission/search')).toBe(2);
  });

  it('pages with after_id when VMRay returns a full page', async () => {
    k.h.fake.route('GET', '/rest/submission/search', () => ({ body: { result: 'ok', data: Array.from({ length: 3 }, (_, i) => ({ submission_id: 10 + i, submission_finished: i !== 1 })) } }));
    const r = await k.call('search_submissions', { url: KNOWN_URL, limit: 3 });
    expect(r.json).toMatchObject({ truncated: true, running_count: 1 });
    expect(r.json.next).toContain('after_id: 12');
  });

  it('treats an HTML page as an outage', async () => {
    k.h.fake.route('GET', '/rest/submission/search', () => REPLIES.html200());
    expect((await k.call('search_submissions', { url: KNOWN_URL })).json.error).toBe('upstream_unavailable');
  });

  it('refuses control characters and short input before any upstream call', async () => {
    expect((await k.call('search_submissions', { url: 'http://a.test/\u0007x' })).json.error).toBe('invalid_argument');
    expect((await k.call('search_submissions', { url: 'ab' })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget', async () => {
    k.small.fake.route('GET', '/rest/submission/search', () => ({ body: { result: 'ok', data: Array.from({ length: 100 }, (_, i) => ({ submission_id: 10 + i, submission_finished: true, submission_tags: ['t'.repeat(60)] })) } }));
    const r = await k.callSmall('search_submissions', { url: KNOWN_URL, limit: 100 });
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
  });
});
