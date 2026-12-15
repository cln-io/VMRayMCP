import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { REPLIES } from '../helpers/fake-vmray.js';
import { ANALYSIS_WITH_SCREENSHOTS as A, installMediaRoutes, PDF, REPORT_SAMPLE, sha256Of, YARA_RESULT } from '../helpers/fake-vmray-media.js';

const cacheRows = (h: Harness): number => (h.store.db.prepare('SELECT COUNT(*) AS n FROM cache_objects').get() as { n: number }).n;

let h: Harness;
let token: string;

beforeAll(async () => {
  h = await startHarness();
  installMediaRoutes(h.fake);
  token = await h.token();
});
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  h.store.db.exec('DELETE FROM cache_objects; DELETE FROM history;');
});

describe('get_analysis_file', () => {
  it('reads a JSON file as top-level keys + overview', async () => {
    const r = await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json' });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ analysis_id: A, path: 'additional/yara_result.json', format: 'json', source: 'live' });
    expect(r.json.sha256).toBe(sha256Of(Buffer.from(JSON.stringify(YARA_RESULT))));
    expect(r.json.top_level).toContainEqual({ key: 'yara', type: 'object', keys: 1 });
    expect(r.json.overview._type).toBe('yara_result');
    expect(h.fake.requests[0].path).toBe(`/rest/analysis/${A}/archive/additional/yara_result.json`);
  });

  it('pages an array section and a top-level array', async () => {
    const yara = await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json', section: 'yara' });
    expect(yara.json).toMatchObject({ section: 'yara', section_type: 'object' });
    expect(yara.json.content.matches).toHaveLength(21); // a nested array is cut at 20 + a "… 10 more" marker
    expect(yara.json.content.matches[20]).toBe('… 10 more');
    const matches = await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json', section: 'yara.matches', offset: 25, limit: 10 });
    expect(matches.json).toMatchObject({ section: 'yara.matches', section_type: 'array', content: { total: 30, returned: 5, offset: 25, next_offset: null } });
    for (const s of ['yara.nope', 'a.b.c.d.e', 'yara..matches']) {
      expect((await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json', section: s })).json.error).toBe('invalid_argument');
    }
    const arr = await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/vti_result.json', limit: 2 });
    expect(arr.json.items).toMatchObject({ total: 3, returned: 2, next_offset: 2 });
    const bad = await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json', section: 'nope' });
    expect(bad.json.error).toBe('invalid_argument');
  });

  it('returns XML in bounded slices with the next offset', async () => {
    const r = await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'logs/stix-report.xml' });
    expect(r.json).toMatchObject({ format: 'xml', total_chars: 30_000, offset: 0, returned_chars: 12_000, truncated: true, next_offset: 12_000 });
    const last = await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'logs/stix-report.xml', offset: 24_000 });
    expect(last.json).toMatchObject({ returned_chars: 6_000, truncated: false, next_offset: null });
    expect(last.json.text.endsWith('</stix:STIX_Package>')).toBe(true);
  });

  it('refuses every path outside the allow list before any upstream call', async () => {
    for (const path of ['files/dropped.exe', '../logs/summary_v2.json', 'logs/summary_v2.json/../../x', 'screenshots/0.png', 'report/report.pdf', 'additional/analysis.pcap',
      'logs/summary_v2.json', 'logs/summary.json']) { // the summaries are get_analysis_summary's
      expect((await h.callTool(token, 'get_analysis_file', { analysis_id: A, path })).json.error).toBe('invalid_argument');
    }
    expect((await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'logs/stix-report.xml', section: 'x' })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });

  it('answers not_found for a file the analysis does not have', async () => {
    const r = await h.callTool(token, 'get_analysis_file', { analysis_id: A + 1, path: 'additional/yara_result.json' });
    expect(r.json).toMatchObject({ error: 'not_found', retryable: false });
    expect(r.json.message).toContain('get_analysis_summary');
  });

  it('treats an HTML page (by type or by content) and broken JSON as an outage', async () => {
    h.fake.route('GET', '/rest/analysis/:id/archive/:dir/:file', () => REPLIES.html200());
    expect((await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json' })).json.error).toBe('upstream_unavailable');
    h.fake.route('GET', '/rest/analysis/:id/archive/:dir/:file', () => ({ headers: { 'Content-Type': 'application/octet-stream' }, body: '<!DOCTYPE html><html>login</html>' }));
    expect((await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'logs/stix-report.xml' })).json.error).toBe('upstream_unavailable');
    h.fake.route('GET', '/rest/analysis/:id/archive/:dir/:file', () => ({ headers: { 'Content-Type': 'application/octet-stream' }, body: '{"half": ' }));
    expect((await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json' })).json.error).toBe('upstream_unavailable');
  });

  it('refuses a file over the report byte cap', async () => {
    h.fake.route('GET', '/rest/analysis/:id/archive/:dir/:file', () => ({ headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ x: 'y'.repeat(h.config.features.maxReportBytes) }) }));
    expect((await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json' })).json.error).toBe('upstream_too_large');
  });

  it('keeps a big section within the reply budget and says how to get the rest', async () => {
    const big = { processes: Array.from({ length: 100 }, (_, i) => ({ pid: i, cmd: 'c'.repeat(450), files: Array.from({ length: 20 }, (_, j) => `file-${j}-${'p'.repeat(400)}`) })) };
    h.fake.route('GET', '/rest/analysis/:id/archive/:dir/:file', () => ({ headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(big) }));
    const r = await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json', section: 'processes', limit: 100 });
    expect(Buffer.byteLength(JSON.stringify(r.json))).toBeLessThanOrEqual(h.config.mcp.replyBudgetBytes);
    expect(r.json.budget).toMatchObject({ reduced: true, cutSections: ['content'] });
    expect(r.json.content.truncated).toBe(true);
    expect(r.json.content.next_offset).toBeGreaterThan(0);
  });

  it('caches nothing', async () => {
    await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json' });
    await h.callTool(token, 'get_analysis_file', { analysis_id: A, path: 'additional/yara_result.json' });
    expect(h.fake.count('GET', `/rest/analysis/${A}/archive/additional/yara_result.json`)).toBe(2);
    expect(cacheRows(h)).toBe(0);
  });
});

describe('get_sample_report', () => {
  it('reports size and sha256 of the PDF and never inlines it', async () => {
    const r = await h.callTool(token, 'get_sample_report', { sample_id: REPORT_SAMPLE });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ sample_id: REPORT_SAMPLE, available: true, mime_type: 'application/pdf', bytes: PDF.length, sha256: sha256Of(PDF), inlined: false, source: 'live' });
    expect(r.json.how_to_get).toHaveLength(2);
    expect(r.content).toHaveLength(1);
    expect(JSON.stringify(r.msg)).not.toContain(PDF.toString('base64').slice(0, 16));
    expect(h.fake.requests[0].headers.accept).toBe('application/pdf');
  });

  it('answers available: false when there is no report', async () => {
    const r = await h.callTool(token, 'get_sample_report', { sample_id: 4242 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ available: false });
  });

  it('treats an HTML page or a non-PDF body as an outage', async () => {
    h.fake.route('GET', '/rest/sample/:id/report', () => REPLIES.html200());
    expect((await h.callTool(token, 'get_sample_report', { sample_id: REPORT_SAMPLE })).json.error).toBe('upstream_unavailable');
    h.fake.route('GET', '/rest/sample/:id/report', () => ({ headers: { 'Content-Type': 'application/octet-stream' }, body: 'not a pdf' }));
    expect((await h.callTool(token, 'get_sample_report', { sample_id: REPORT_SAMPLE })).json.error).toBe('upstream_unavailable');
  });

  it('refuses a report over the byte cap', async () => {
    h.fake.route('GET', '/rest/sample/:id/report', () => ({ headers: { 'Content-Type': 'application/pdf' }, body: Buffer.concat([Buffer.from('%PDF-'), Buffer.alloc(h.config.features.maxReportBytes)]) }));
    expect((await h.callTool(token, 'get_sample_report', { sample_id: REPORT_SAMPLE })).json.error).toBe('upstream_too_large');
  });

  it('caches nothing and refuses bad ids before any call', async () => {
    await h.callTool(token, 'get_sample_report', { sample_id: REPORT_SAMPLE });
    await h.callTool(token, 'get_sample_report', { sample_id: REPORT_SAMPLE });
    expect(h.fake.count('GET', `/rest/sample/${REPORT_SAMPLE}/report`)).toBe(2);
    expect(cacheRows(h)).toBe(0);
    h.fake.reset();
    expect((await h.callTool(token, 'get_sample_report', { sample_id: 0 })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });
});
