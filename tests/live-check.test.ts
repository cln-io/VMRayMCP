/** npm run live-check (src/live-check.ts) against the fake: read-only, every item reported, no VMRay text. */
import { afterAll, beforeAll, describe, expect, it, jest } from '@jest/globals';
import { logToStderr, readOnlyConfig, runLiveCheck } from '../src/live-check.js';
import { log, setLogSink } from '../src/log.js';
import { TOOL_GROUPS } from '../src/groups.js';
import { startHarness, type Harness } from './helpers/app.js';
import { analysisRecord, installAnalysesRoutes, pagedIds } from './helpers/fake-vmray-analyses.js';
import { ok } from './helpers/fake-vmray.js';
import { installMediaRoutes } from './helpers/fake-vmray-media.js';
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
