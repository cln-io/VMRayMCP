import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { iocsReply, REPLIES, urlIocRow } from '../helpers/fake-vmray.js';
import { BIG_SAMPLE } from '../helpers/fake-vmray-analyses.js';

const k = useAnalysesHarness();

describe('get_sample_iocs', () => {
  it('reads the real nested shape (data.iocs.<category>), groups by category, counts by verdict, live then cached', async () => {
    const first = await k.call('get_sample_iocs', { sample_id: 1101 });
    expect(first.isError).toBe(false);
    expect(first.json).toMatchObject({
      sample_id: 1101, total: 3, reply_shape: 'nested', counts_by_verdict: { malicious: 2, suspicious: 1, unknown: 0, clean: 0 },
      counts_by_category: { domains: 1, emails: 1, urls: 1 }, verdict_final: true, source: 'live',
    });
    expect(first.json.categories.status).toBeUndefined();
    expect(first.json.categories.domains.items[0]).toMatchObject({ value: 'c2.example.test', is_ioc: true, verdict: 'malicious', category: 'domains' });
    expect(first.json.categories.emails.items[0]).toMatchObject({ value: 'sender@example.test', verdict: 'suspicious', category: 'emails' });
    const cached = await k.call('get_sample_iocs', { sample_id: 1101 });
    expect(cached.json).toMatchObject({ source: 'cache', total: 3, reply_shape: 'nested' });
    expect(cached.json.categories.urls.items[0].value).toBe('https://c2.example.test/gate.php');
    expect(k.h.fake.count('GET', '/rest/sample/1101/iocs')).toBe(1);
  });

  it('never takes the boolean `ioc` flag as the value; URL rows carry their request-graph fields', async () => {
    const r = await k.call('get_sample_iocs', { sample_id: 1101, category: 'urls' });
    const u = r.json.categories.urls.items[0];
    expect(u).toMatchObject({
      value: 'https://c2.example.test/gate.php', is_ioc: true, type: 'url_artifact', ioc_type: 'url',
      methods: ['GET'], content_types: ['text/html'], referrers_count: 1, referrers: ['https://ref.example.test/'],
      original_urls_count: 1, original_urls: ['https://c2.example.test/gate.php'], sources: ['Web Engine', 'PCAP'], categories: ['Contacted'],
    });
    expect(JSON.stringify(r.json)).not.toMatch(/"value":(true|false)/);
    // a row whose only candidate is the flag is dropped, never shown as "true"
    k.h.fake.route('GET', '/rest/sample/:id/iocs', () => iocsReply({ urls: [{ id: 1, ioc: true, verdict: 'malicious' }] }));
    const flagOnly = await k.call('get_sample_iocs', { sample_id: 1101, fresh: true });
    expect(flagOnly.json.total).toBe(0);
  });

  it('caps the request-graph lists', async () => {
    const many = Array.from({ length: 40 }, (_, i) => `https://r${i}.example.test/${'p'.repeat(600)}`);
    k.h.fake.route('GET', '/rest/sample/:id/iocs', () => iocsReply({ urls: [urlIocRow('https://x.example.test/', { referrers: many, original_urls: many, methods: Array.from({ length: 30 }, (_, i) => `M${i}`) })] }));
    const u = (await k.call('get_sample_iocs', { sample_id: 1101, fresh: true })).json.categories.urls.items[0];
    expect(u.referrers_count).toBe(40);
    expect(u.referrers).toHaveLength(3);
    expect(u.referrers[0].length).toBeLessThanOrEqual(300);
    expect(u.original_urls_count).toBe(40);
    expect(u.original_urls).toHaveLength(3);
    expect(u.methods).toHaveLength(10);
  });

  it('still reads the legacy flat shape with a string `ioc`', async () => {
    k.h.fake.route('GET', '/rest/sample/:id/iocs', () => iocsReply({
      domains: [{ id: 1, ioc: 'legacy.example.test', verdict: 'malicious', type: 'domain' }],
      files: [{ id: 2, ioc: 'dropper.exe', type: 'file', verdict: 'suspicious', hashes: [{ sha256_hash: 'd'.repeat(64) }] }],
    }, 'flat'));
    const r = await k.call('get_sample_iocs', { sample_id: 1101, fresh: true });
    expect(r.json).toMatchObject({ total: 2, reply_shape: 'flat', counts_by_category: { domains: 1, files: 1 } });
    expect(r.json.categories.domains.items[0]).toMatchObject({ value: 'legacy.example.test', is_ioc: null });
    expect(r.json.categories.files.items[0]).toMatchObject({ value: 'dropper.exe', sha256: 'd'.repeat(64) });
  });

  it('a real file row (boolean ioc, no name field) takes hashes[0].sha256_hash as its value', async () => {
    k.h.fake.route('GET', '/rest/sample/:id/iocs', () => iocsReply({ files: [{ id: 3, ioc: true, type: 'file_artifact', verdict: 'malicious', hashes: [{ sha256_hash: 'e'.repeat(64) }] }] }));
    const r = await k.call('get_sample_iocs', { sample_id: 1101, fresh: true });
    expect(r.json.categories.files.items[0]).toMatchObject({ value: 'e'.repeat(64), sha256: 'e'.repeat(64), is_ioc: true });
  });

  it('all_artifacts goes through the same reader (nested shape, plain artifacts flagged is_ioc: false)', async () => {
    const r = await k.call('get_sample_iocs', { sample_id: 1101, all_artifacts: true, category: 'urls' });
    expect(r.json).toMatchObject({ reply_shape: 'nested', source: 'live', counts_by_category: { domains: 1, emails: 1, urls: 2 } });
    const items = r.json.categories.urls.items;
    expect(items.map((i: any) => i.is_ioc).sort()).toEqual([false, true]);
    expect(items.find((i: any) => i.is_ioc === false)).toMatchObject({ value: 'https://cdn.example.test/lib.js', verdict: 'clean', categories: ['Extracted'], sources: ['Static Engine'] });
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
