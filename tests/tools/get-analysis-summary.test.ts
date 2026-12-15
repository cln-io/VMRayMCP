import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET, SMALL_REPORT_CAP } from '../helpers/analyses-kit.js';
import { REPLIES } from '../helpers/fake-vmray.js';
import { rawJson, summaryV2 } from '../helpers/fake-vmray-analyses.js';
import { allLogText } from '../helpers/logs.js';

const k = useAnalysesHarness();
const V2 = '/rest/analysis/9101/archive/logs/summary_v2.json';

describe('get_analysis_summary', () => {
  it('returns a bounded digest of summary_v2 (references resolved), live then from the cache', async () => {
    const first = await k.call('get_analysis_summary', { analysis_id: 9101 });
    expect(first.isError).toBe(false);
    expect(first.json).toMatchObject({ summary_version: 'v2', verdict_final: true, pending: false, source: 'live' });
    expect(first.json.analysis).toMatchObject({ analysis_id: 9101, sample_id: 1101, analyzer: 'Dynamic' });
    expect(first.json.overview).toMatchObject({ verdict: 'malicious', vti_summary_score: 5 });
    expect(first.json.overview.metadata.user_email).toBeUndefined();
    expect(JSON.stringify(first.json)).not.toContain('person@example.test');
    expect(first.json.files.items[0]).toMatchObject({ filename: 'C:\\Users\\x\\AppData\\drop_0.exe', verdict: 'malicious', archive_path: 'extracted/0', is_ioc: true });
    expect(first.json.mitre.items[0]).toMatchObject({ technique_id: 'T1059', tactics: ['Execution'] });
    expect(first.json.network.items[0]).toMatchObject({ verdict: 'malicious' });
    expect(first.json.network.total).toBe(5);
    expect(first.json.processes.items[0]).toMatchObject({ image: 'invoice.exe', pid: 1234 });
    expect(first.json.remarks.items[0]).toMatchObject({ level: 'warning', text: 'The analysis timed out' });
    expect(k.h.fake.requests.find(r => r.path === V2)!.headers.accept).toBe('application/json');

    const second = await k.call('get_analysis_summary', { analysis_id: 9101 });
    expect(second.json).toMatchObject({ source: 'cache', fetched_at: first.json.fetched_at });
    expect(k.h.fake.count('GET', V2)).toBe(1);
    expect((await k.call('get_analysis_summary', { analysis_id: 9101, fresh: true })).json.source).toBe('live');
    expect(k.h.fake.count('GET', V2)).toBe(2);
  });

  it('selects sections and pages one section with offset; truncation says the next offset', async () => {
    k.h.fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', () => rawJson(summaryV2(25)));
    const r = await k.call('get_analysis_summary', { analysis_id: 9101, sections: ['files'], limit: 10 });
    expect(Object.keys(r.json)).not.toContain('vtis');
    expect(r.json.overview).toBeUndefined();
    expect(r.json.files).toMatchObject({ total: 25, returned: 10, truncated: true, next_offset: 10 });
    const p = await k.call('get_analysis_summary', { analysis_id: 9101, sections: ['files'], limit: 10, offset: 20 });
    expect(p.json.files).toMatchObject({ offset: 20, returned: 5, truncated: false, next_offset: null });
    expect(p.json.source).toBe('cache');
  });

  it('a running analysis: digest marked not final and never cached', async () => {
    const r = await k.call('get_analysis_summary', { analysis_id: 9102 });
    expect(r.json).toMatchObject({ verdict_final: false, pending: true });
    await k.call('get_analysis_summary', { analysis_id: 9102 });
    expect(k.h.fake.count('GET', '/rest/analysis/9102/archive/logs/summary_v2.json')).toBe(2);
    expect(k.cacheRows()).toBe(0);
    const odd = await k.call('get_analysis_summary', { analysis_id: 9103 });
    expect(odd.json.verdict_final).toBe(false);
    expect(odd.json.note).toContain('could not be determined');
  });

  it('falls back to the v1 summary.json', async () => {
    const r = await k.call('get_analysis_summary', { analysis_id: 9104 });
    expect(r.json).toMatchObject({ summary_version: 'v1', overview: { verdict: 'suspicious' } });
    expect(r.json.vtis.items[0]).toMatchObject({ category: 'Anti Analysis', score: 2 });
    expect(r.json.files.items[0]).toMatchObject({ filename: 'a.dll', sha256: 'f'.repeat(64) });
    expect(r.json.mitre.items[0]).toMatchObject({ technique_id: 'T1497', tactics: ['Defense Evasion'] });
  });

  it('not_found: unknown analysis, or an analysis without any summary file', async () => {
    expect((await k.call('get_analysis_summary', { analysis_id: 9999 })).json.error).toBe('not_found');
    const none = await k.call('get_analysis_summary', { analysis_id: 9105 });
    expect(none.json.error).toBe('not_found');
    expect(none.json.message).toContain('no summary file');
  });

  it('an HTML page, a proxy JSON or VMRay\'s error envelope with 200 is an outage, never an empty summary', async () => {
    k.h.fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', () => REPLIES.html200());
    expect((await k.call('get_analysis_summary', { analysis_id: 9101 })).json.error).toBe('upstream_unavailable');
    k.h.fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', () => rawJson({ status: 'ok' }));
    expect((await k.call('get_analysis_summary', { analysis_id: 9101 })).json.error).toBe('upstream_unavailable');
    k.h.fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', () => rawJson({ result: 'error', error_msg: 'x' }));
    expect((await k.call('get_analysis_summary', { analysis_id: 9101 })).json.error).toBe('upstream_unavailable');
    k.h.fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', () => ({ headers: { 'Content-Type': 'application/json' }, body: '{"_type": "summ' }));
    expect((await k.call('get_analysis_summary', { analysis_id: 9101 })).json.error).toBe('upstream_unavailable');
    // only the analysis record may be cached; never a summary
    expect((k.h.store.db.prepare("SELECT COUNT(*) AS n FROM cache_objects WHERE kind = 'analysis_summary'").get() as { n: number }).n).toBe(0);
  });

  it('a summary over the report byte cap is upstream_too_large', async () => {
    k.small.fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', () => rawJson({ _type: 'summary', blob: 'x'.repeat(SMALL_REPORT_CAP + 10) }));
    expect((await k.callSmall('get_analysis_summary', { analysis_id: 9101 })).json.error).toBe('upstream_too_large');
  });

  it('refuses bad arguments before any upstream call', async () => {
    expect((await k.call('get_analysis_summary', { analysis_id: 9101, offset: 5 })).json.error).toBe('invalid_argument');
    expect((await k.call('get_analysis_summary', { analysis_id: 9101, sections: ['files', 'vtis'], offset: 5 })).json.error).toBe('invalid_argument');
    expect((await k.call('get_analysis_summary', { analysis_id: 9101, sections: ['raw'] })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget on a large summary, cutting sections and saying how to get more', async () => {
    k.small.fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', () => rawJson(summaryV2(400)));
    const r = await k.callSmall('get_analysis_summary', { analysis_id: 9101, limit: 50 });
    expect(r.isError).toBe(false);
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
    expect(r.json.budget.reduced).toBe(true);
    expect(r.json.budget.howToGetMore[0]).toContain('get_analysis_summary { analysis_id: 9101, sections: [');
    expect(r.json.files.total).toBe(400);
    expect(r.json.files.truncated).toBe(true);
    expect(r.json.capped_sections.join(' ')).toContain('files: only the first 300 of 400');
    expect(allLogText()).not.toContain('drop_0.exe');
  });
});
