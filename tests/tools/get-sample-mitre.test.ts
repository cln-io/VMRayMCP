import { describe, expect, it } from '@jest/globals';
import { useAnalysesHarness, replyBytes, SMALL_BUDGET } from '../helpers/analyses-kit.js';
import { ok, REPLIES } from '../helpers/fake-vmray.js';
import { BIG_SAMPLE } from '../helpers/fake-vmray-analyses.js';

const k = useAnalysesHarness();

describe('get_sample_mitre', () => {
  it('reads techniques live then from the cache', async () => {
    const first = await k.call('get_sample_mitre', { sample_id: 1101 });
    expect(first.isError).toBe(false);
    expect(first.json.items[0]).toMatchObject({ technique_id: 'T1566.001', tactic_name: 'Initial Access' });
    expect(first.json).toMatchObject({ tactics: { 'Initial Access': 1 }, verdict_final: true, source: 'live' });
    expect((await k.call('get_sample_mitre', { sample_id: 1101 })).json.source).toBe('cache');
    expect(k.h.fake.count('GET', '/rest/sample/1101/mitre_attack')).toBe(1);
  });

  it('pending sample: not final, never cached', async () => {
    expect((await k.call('get_sample_mitre', { sample_id: 1102 })).json).toMatchObject({ verdict_final: false, pending: true });
    await k.call('get_sample_mitre', { sample_id: 1102 });
    expect(k.h.fake.count('GET', '/rest/sample/1102/mitre_attack')).toBe(2);
  });

  it('truncates with a literal next call', async () => {
    const r = await k.call('get_sample_mitre', { sample_id: BIG_SAMPLE, limit: 30 });
    expect(r.json).toMatchObject({ total: 70, returned: 30, truncated: true, next: `get_sample_mitre { sample_id: ${BIG_SAMPLE}, limit: 30, offset: 30 }` });
    expect(r.json.tactics).toEqual({ Execution: 24, Persistence: 23, Discovery: 23 });
  });

  it('reads a list VMRay wraps in an object (2026.4.0 refused the array-only read; key names unverified)', async () => {
    k.h.fake.route('GET', '/rest/sample/:id/mitre_attack', () => ok({ mitre_attack_techniques: [{ technique_id: 'T1566.001', technique_name: 'Spearphishing Attachment', tactic_id: 'TA0001', tactic_name: 'Initial Access' }] }));
    const r = await k.call('get_sample_mitre', { sample_id: 1101, fresh: true });
    expect(r.isError).toBe(false);
    expect(r.json.items[0]).toMatchObject({ technique_id: 'T1566.001', tactic_name: 'Initial Access' });
    k.h.fake.route('GET', '/rest/sample/:id/mitre_attack', () => ok({ techniques: [{ id: 'T1497', technique: 'Virtualization/Sandbox Evasion', tactics: ['Defense Evasion'] }] }));
    const alt = await k.call('get_sample_mitre', { sample_id: 1101, fresh: true });
    expect(alt.json.items[0]).toMatchObject({ technique_id: 'T1497', technique_name: 'Virtualization/Sandbox Evasion', tactic_name: 'Defense Evasion' });
  });

  it('not_found and outage', async () => {
    k.h.fake.route('GET', '/rest/sample/:id/mitre_attack', () => REPLIES.notFoundEnvelope());
    expect((await k.call('get_sample_mitre', { sample_id: 999 })).json.error).toBe('not_found');
    k.h.fake.route('GET', '/rest/sample/:id/mitre_attack', () => REPLIES.html200());
    expect((await k.call('get_sample_mitre', { sample_id: 1101 })).json.error).toBe('upstream_unavailable');
    k.h.fake.route('GET', '/rest/sample/:id/mitre_attack', () => REPLIES.wrongShape());
    expect((await k.call('get_sample_mitre', { sample_id: 1101 })).json.error).toBe('upstream_unavailable');
    expect(k.cacheRows()).toBe(0);
  });

  it('refuses a bad id before any upstream call', async () => {
    expect((await k.call('get_sample_mitre', { sample_id: 'x' })).json.error).toBe('invalid_argument');
    expect(k.h.fake.requests.length).toBe(0);
  });

  it('fits the smallest byte budget', async () => {
    const r = await k.callSmall('get_sample_mitre', { sample_id: BIG_SAMPLE, limit: 100 });
    expect(r.isError).toBe(false);
    expect(replyBytes(r)).toBeLessThanOrEqual(SMALL_BUDGET);
  });
});
