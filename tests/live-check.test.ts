/** npm run live-check (src/live-check.ts) against the fake: read-only, every item reported, no VMRay text. */
import { afterAll, beforeAll, describe, expect, it, jest } from '@jest/globals';
import { logToStderr, readOnlyConfig, runLiveCheck } from '../src/live-check.js';
import { log, setLogSink } from '../src/log.js';
import { TOOL_GROUPS } from '../src/groups.js';
import { startHarness, type Harness } from './helpers/app.js';
import { installAnalysesRoutes } from './helpers/fake-vmray-analyses.js';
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

  it('reports every item L1-L15 and sends nothing but GETs', async () => {
    h.fake.requests.length = 0;
    const items = await runLiveCheck({ ...h.deps, config: readOnlyConfig(h.config) });
    expect(items.map(i => i.id).sort((a, b) => Number(a.slice(1)) - Number(b.slice(1)))).toEqual(Array.from({ length: 15 }, (_, i) => `L${i + 1}`));
    expect(h.fake.requests.length).toBeGreaterThan(5);
    expect(h.fake.requests.filter(r => r.method !== 'GET')).toEqual([]);
    for (const i of items) expect(['as_built', 'differs', 'unsupported', 'skipped', 'error']).toContain(i.outcome);
    const text = JSON.stringify(items);
    expect(text).not.toMatch(/https?:\/\//);
    expect(text).not.toContain('test-api-key');
    // the fake world is built from the assumptions: nothing it can test may come back as an error
    expect(items.filter(i => i.outcome === 'error')).toEqual([]);
    // the fake's world carries an unknown job status word on purpose: L8 must say so
    expect(items.find(i => i.id === 'L8')).toMatchObject({ outcome: 'differs', facts: { unknown_status_words: ['something_new'], job_status_missing: 0, record_status_keys: { analysis_job_status: 'string' } } });
    // L3 says which cursor spelling worked; L14 carries the raw shape of /vtis and /mitre_attack (names, no values)
    expect(items.find(i => i.id === 'L3')?.facts.cursor_form).toBe('last_id');
    expect(items.find(i => i.id === 'L14')?.facts.raw_vtis).toMatchObject({ status: 200, shape: 'array' });
    // L15: the fake honours _last_id but not _min_id or _order=desc, and the probe tells them apart
    const l15 = items.find(i => i.id === 'L15')!;
    expect(l15.outcome).toBe('as_built');
    expect(l15.facts.sample).toMatchObject({ last_id: { accepted: true, honoured: true }, min_id: { accepted: true, honoured: false }, order_desc: { accepted: true, honoured: false } });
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
