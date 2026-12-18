/** npm run live-check (src/live-check.ts) against the fake: read-only, every item reported, no VMRay text. */
import { afterAll, beforeAll, describe, expect, it, jest } from '@jest/globals';
import { logToStderr, readOnlyConfig, runLiveCheck } from '../src/live-check.js';
import { log, setLogSink } from '../src/log.js';
import { TOOL_GROUPS } from '../src/groups.js';
import { startHarness, type Harness } from './helpers/app.js';
import { analysisRecord, installAnalysesRoutes, pagedIds } from './helpers/fake-vmray-analyses.js';
import { ok, REPLIES } from './helpers/fake-vmray.js';
import { buildZip, fakePng, installMediaRoutes, zipReply } from './helpers/fake-vmray-media.js';
import { resetAnalysisVtisRoute } from '../src/vmray/api/analysis-reads.js';
import { installSampleWorld } from './helpers/fake-vmray-samples.js';

let h: Harness;
beforeAll(async () => {
  h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_ENABLE_TAGS: 'true', VMRAY_MCP_ENABLE_DELETE: 'true' });
  installSampleWorld(h.fake); installAnalysesRoutes(h.fake); installMediaRoutes(h.fake);
});
afterAll(async () => { await h.close(); });

describe('live check', () => {
  it('registers only read groups, even when the server has write groups on', () => {
    const cfg = readOnlyConfig(h.config);
    for (const [g, s] of Object.entries(cfg.features.groups)) expect(`${g}:${s.enabled}`).toBe(`${g}:${TOOL_GROUPS[g as keyof typeof TOOL_GROUPS].kind === 'read'}`);
  });

  it('reports every item L1-L16 and sends nothing but GETs', async () => {
    h.fake.requests.length = 0;
    const items = await runLiveCheck({ ...h.deps, config: readOnlyConfig(h.config) });
    expect(items.map(i => i.id).sort((a, b) => Number(a.slice(1)) - Number(b.slice(1)))).toEqual(Array.from({ length: 16 }, (_, i) => `L${i + 1}`));
    expect(h.fake.requests.length).toBeGreaterThan(5);
    expect(h.fake.requests.filter(r => r.method !== 'GET')).toEqual([]);
    for (const i of items) expect(['as_built', 'differs', 'unsupported', 'skipped', 'error']).toContain(i.outcome);
    const text = JSON.stringify(items);
    expect(text).not.toMatch(/https?:\/\//);
    expect(text).not.toContain('test-api-key');
    // the fake world is built from the assumptions: nothing it can test may come back as an error
    expect(items.filter(i => i.outcome === 'error')).toEqual([]);
    // the fake's world carries an unknown job status word on purpose: L8 must say so
    expect(items.find(i => i.id === 'L8')).toMatchObject({ outcome: 'differs', facts: {
      unknown_status_words: ['something_new'], job_status_missing: 0, record_status_keys: { analysis_job_status: 'string' },
      record_final: { finished: true, rule: 'job_status', reason: 'job_status_finished' }, rows_judged: { final_by_job_status: 3, unproven: 1 },
    } });
    // L8 names every key of the record, never a value
    const l8 = items.find(i => i.id === 'L8')!;
    expect(l8.facts.record_keys).toEqual(expect.arrayContaining(['analysis_id', 'analysis_submission_id', 'analysis_user_email']));
    expect(JSON.stringify(l8.facts)).not.toContain('person@example.test');
    expect(items.find(i => i.id === 'L11')?.facts.picked_by).toBe('job_status');
    // L16: the finished analysis read twice, live then from the cache
    expect(items.find(i => i.id === 'L16')).toMatchObject({ outcome: 'as_built', facts: { first_source: 'live', second_source: 'cache', verdict_final: true } });
    expect(typeof items.find(i => i.id === 'L16')?.facts.first_ms).toBe('number');
    // L3 says which cursor spelling worked; L14 carries the raw shape of /vtis and /mitre_attack (names, no values)
    expect(items.find(i => i.id === 'L3')?.facts.cursor_form).toBe('last_id');
    expect(items.find(i => i.id === 'L14')?.facts.raw_vtis).toMatchObject({ status: 200, shape: 'array' });
    // L14 /iocs: names and counts of the nested reply, with and without all_artifacts; never a value
    const l14 = items.find(i => i.id === 'L14')!;
    expect(l14.facts).toMatchObject({
      iocs: 3, iocs_reply_shape: 'nested',
      raw_iocs: { status: 200, shape: 'object', keys: ['iocs', 'status'], reader_shape: 'nested', iocs_keys: ['domains', 'urls', 'emails'], counts: { domains: 1, emails: 1, urls: 1 }, first_url_ioc_flag: 'boolean' },
      raw_iocs_all_artifacts: { reader_shape: 'nested', counts: { domains: 1, emails: 1, urls: 2 } },
    });
    expect((l14.facts.raw_iocs as { first_url_row_keys: string[] }).first_url_row_keys).toEqual(expect.arrayContaining(['methods', 'content_types', 'referrers', 'original_urls', 'sources', 'categories', 'type', 'url', 'ioc']));
    expect(JSON.stringify(l14.facts)).not.toMatch(/example\.test|Web Engine|text\/html/);
    // L15: the fake honours _last_id but not _min_id or _order=desc, and the probe tells them apart
    const l15 = items.find(i => i.id === 'L15')!;
    expect(l15.outcome).toBe('as_built');
    expect(l15.facts.sample).toMatchObject({ last_id: { accepted: true, honoured: true }, min_id: { accepted: true, honoured: false }, order_desc: { accepted: true, honoured: false } });
  });

  it('on a VMRay without analysis_job_status (2026.4.0) judges by the parent submission and runs L11-L13 and L16', async () => {
    // Records the way 2026.4.0 sends them: no status word, the three state keys it does carry, the parent submission
    const rec = (id: number): Record<string, unknown> => {
      const r: Record<string, unknown> = { ...analysisRecord(id, 1101, 'finished'), analysis_ioc_aggregation_state: 'done', analysis_lock_status: 'unlocked', analysis_mitre_attack_aggregation_state: 'done' };
      delete r.analysis_job_status;
      return r;
    };
    h.fake.route('GET', '/rest/analysis/:id', req => ok(rec(Number(req.path.split('/').pop()))));
    h.fake.route('GET', '/rest/analysis/sample/:id', req => pagedIds(req, [9101], rec));
    try {
      const items = await runLiveCheck({ ...h.deps, config: readOnlyConfig(h.config) });
      const l8 = items.find(i => i.id === 'L8')!;
      expect(l8).toMatchObject({ outcome: 'as_built', facts: {
        job_status_missing: 1, record_job_status: null, record_submission_id_present: true, parent_submission_finished: true,
        record_final: { finished: true, rule: 'submission_finished', reason: 'submission_finished_with_result' },
        record_state_words: { analysis_ioc_aggregation_state: 'done', analysis_lock_status: 'unlocked', analysis_mitre_attack_aggregation_state: 'done' },
        rows_judged: { final_by_submission_finished: 1 },
      } });
      expect(l8.facts.record_keys).not.toContain('analysis_job_status');
      for (const id of ['L11', 'L12', 'L13']) expect(items.find(i => i.id === id)?.outcome).not.toBe('skipped');
      expect(items.find(i => i.id === 'L11')?.facts.picked_by).toBe('submission_finished');
      expect(items.find(i => i.id === 'L16')).toMatchObject({ outcome: 'as_built', facts: { finished_by: 'submission_finished', first_source: 'live', second_source: 'cache' } });
    } finally {
      h.fake.reset();
    }
  });

  /** The third production run's world (2026.4.0): web analyses only, no job status, no /rest/analysis/{id}/vtis, no
   * additional/vti_result.json, /rest/sample/{id}/vtis an object; the screenshot archive as `archive`. */
  const webWorld = (archive: Buffer): void => {
    const rec = (id: number): Record<string, unknown> => {
      const r: Record<string, unknown> = { ...analysisRecord(id, 1101, 'finished', { analysis_analyzer_name: 'vmray_web' }), analysis_ioc_aggregation_state: 'done' };
      delete r.analysis_job_status;
      return r;
    };
    h.fake.route('GET', '/rest/analysis/:id', req => ok(rec(Number(req.path.split('/').pop()))));
    h.fake.route('GET', '/rest/analysis/sample/:id', req => pagedIds(req, [9101], rec));
    h.fake.route('GET', '/rest/analysis/:id/vtis', () => REPLIES.notFoundEnvelope());
    h.fake.route('GET', '/rest/sample/:id/vtis', () => ok({ status: 'ok', threat_indicators: [{ id: 1, category: 'Phishing', operation: 'Shows a login form', score: 3, analysis_ids: [9101] }, { id: 2, category: 'Other', operation: 'x', score: 5, analysis_ids: [9999] }] }));
    h.fake.route('GET', '/rest/analysis/:id/archive/:dir/:file', () => REPLIES.notFoundEnvelope());
    h.fake.route('GET', '/rest/analysis/:id/archive', () => zipReply(archive));
  };

  it('2026.4.0 web analysis: L12 reads the analysis\'s VTIs from the sample\'s /vtis, L13 reads frames named screen_<n>.png', async () => {
    webWorld(buildZip([
      { name: 'screenshots/index.log', data: Buffer.from('2026-01-01T10:00:01|10|md5=x,sha1=y,sha256=z|screen_1.png\n') },
      { name: 'screenshots/screen_1.png', data: fakePng(1) }, { name: 'screenshots/screen_2.png', data: fakePng(2) },
      { name: 'screenshots/page_7f3a9c21d4e5.html', data: Buffer.from('<html>never read</html>') },
    ]));
    try {
      const items = await runLiveCheck({ ...h.deps, config: readOnlyConfig(h.config) });
      expect(items.find(i => i.id === 'L12')).toMatchObject({ outcome: 'as_built', facts: {
        picked_by: 'submission_finished', analyzer: 'vmray_web', vti_source: 'sample_vtis_filtered', vtis: 1,
        analysis_vtis_route: { error_kind: 'not_found', status: 404 }, analysis_vtis_capability: 'absent', vti_result_file: 'not_found',
      } });
      const l13 = items.find(i => i.id === 'L13')!;
      expect(l13).toMatchObject({ outcome: 'as_built', facts: { dynamic: 'none listed', web: { available: true, total: 2, readable: 2, ignored_entries: 1, ignored_shapes: [{ shape: 'screenshots/page_<hex>.html', count: 1 }] } } });
      expect(String(l13.facts.note)).toContain('no finished dynamic (vmray) analysis listed (finished analyzers: vmray_web)');
      expect(JSON.stringify(items)).not.toContain('7f3a9c21d4e5');
    } finally {
      h.fake.reset(); resetAnalysisVtisRoute();
    }
  });

  it('a web archive without a frame the reader knows is differs, with the name shapes of what it ignored (never names or content)', async () => {
    webWorld(buildZip([
      ...Array.from({ length: 9 }, (_, i) => ({ name: `screenshots/capture/${1000 + i}.webp`, data: Buffer.from('RIFF....WEBP') })),
      { name: 'screenshots/index.txt', data: Buffer.from('secret-ish content') },
      { name: 'screenshots/Invoice Q4 (final).pdf', data: Buffer.from('%PDF') },
    ]));
    try {
      const items = await runLiveCheck({ ...h.deps, config: readOnlyConfig(h.config) });
      const l13 = items.find(i => i.id === 'L13')!;
      expect(l13).toMatchObject({ outcome: 'differs', facts: { web: { available: true, total: 0, ignored_entries: 11, ignored_shapes: [
        { shape: 'screenshots/capture/<n>.webp', count: 9 }, { shape: 'screenshots/<name>.pdf', count: 1 }, { shape: 'screenshots/index.txt', count: 1 },
      ] } } });
      const text = JSON.stringify(l13);
      expect(text).not.toContain('Invoice');
      expect(text).not.toContain('secret-ish');
    } finally {
      h.fake.reset(); resetAnalysisVtisRoute();
    }
  });

  it('writes its log lines to stderr, so stdout is the report alone', () => {
    const out = jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
    const err = jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const prev = logToStderr();
    let calls: { out: number; err: string[] };
    try {
      log.audit.info('tool call', { tool: 'get_quota' });
      log.app.warn('a warning');
      calls = { out: out.mock.calls.length, err: err.mock.calls.map(c => String(c[0])) };
    } finally {
      setLogSink(prev);
      out.mockRestore();
      err.mockRestore();
    }
    expect(calls.out).toBe(0);
    expect(calls.err).toHaveLength(2);
    expect(JSON.parse(calls.err[0])).toMatchObject({ ch: 'audit', msg: 'tool call' });
  });
});
