/** npm run live-check (src/live-check.ts) against the fake: read-only, every item reported, no VMRay text. */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { readOnlyConfig, runLiveCheck } from '../src/live-check.js';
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

  it('reports every item L1-L14 and sends nothing but GETs', async () => {
    h.fake.requests.length = 0;
    const items = await runLiveCheck({ ...h.deps, config: readOnlyConfig(h.config) });
    expect(items.map(i => i.id).sort((a, b) => Number(a.slice(1)) - Number(b.slice(1)))).toEqual(Array.from({ length: 14 }, (_, i) => `L${i + 1}`));
    expect(h.fake.requests.length).toBeGreaterThan(5);
    expect(h.fake.requests.filter(r => r.method !== 'GET')).toEqual([]);
    for (const i of items) expect(['as_built', 'differs', 'unsupported', 'skipped', 'error']).toContain(i.outcome);
    const text = JSON.stringify(items);
    expect(text).not.toMatch(/https?:\/\//);
    expect(text).not.toContain('test-api-key');
    // the fake world is built from the assumptions: nothing it can test may come back as an error
    expect(items.filter(i => i.outcome === 'error')).toEqual([]);
    // the fake's world carries an unknown job status word on purpose: L8 must say so
    expect(items.find(i => i.id === 'L8')).toMatchObject({ outcome: 'differs', facts: { unknown_status_words: ['something_new'] } });
  });
});
