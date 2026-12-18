/**
 * The fake VMRay itself: the most specific route wins whatever the registration order (the defaults for
 * /rest/sample/{id}/iocs|vtis|mitre_attack were once shadowed by /rest/sample/:type/:hash), /iocs answers in the real
 * nested shape (`data.iocs.<category>`), and a plug survives
 * reset() while test overrides do not.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { API_KEY, FakeVmray, ok } from './fake-vmray.js';

const fake = new FakeVmray();
const get = async (path: string): Promise<unknown> => {
  const r = await fetch(`${fake.url}${path}`, { headers: { Authorization: `api_key ${API_KEY}` } });
  return r.json();
};

beforeAll(async () => { await fake.start(); });
afterAll(async () => { await fake.stop(); });
beforeEach(() => { fake.unplug('t'); fake.reset(); });

describe('FakeVmray routing', () => {
  it('reaches the default sample sub-resources although /rest/sample/:type/:hash also matches them', async () => {
    const iocs = await get('/rest/sample/1101/iocs') as { data: { iocs: Record<string, unknown[]>; status: string } };
    expect(Object.keys(iocs.data).sort()).toEqual(['iocs', 'status']);
    expect(Object.keys(iocs.data.iocs).sort()).toEqual(['domains', 'emails', 'urls']);
    expect(JSON.stringify(iocs)).toContain('c2.example.test');
    expect(JSON.stringify(await get('/rest/sample/1101/vtis'))).toContain('Network Connection');
    expect(JSON.stringify(await get('/rest/sample/1101/mitre_attack'))).toContain('T1566.001');
  });

  it('ranks by specificity before layer and recency', async () => {
    fake.route('GET', '/rest/sample/:type/:hash', () => ok('generic override'));
    expect(await get('/rest/sample/1101/iocs')).not.toEqual({ result: 'ok', data: 'generic override' });
    expect(await get('/rest/sample/sha256/x')).toEqual({ result: 'ok', data: 'generic override' });
  });

  it('a plug survives reset(), an override does not; an override beats a plug of the same path; re-plugging replaces', async () => {
    fake.plug('t', r => r.route('GET', '/rest/thing/:id', () => ok('plug 1')));
    fake.route('GET', '/rest/thing/:id', () => ok('override'));
    expect(await get('/rest/thing/1')).toEqual({ result: 'ok', data: 'override' });
    fake.reset();
    expect(await get('/rest/thing/1')).toEqual({ result: 'ok', data: 'plug 1' });
    fake.plug('t', r => r.route('GET', '/rest/thing/:id', () => ok('plug 2')));
    expect(await get('/rest/thing/1')).toEqual({ result: 'ok', data: 'plug 2' });
    fake.unplug('t');
    const r = await fetch(`${fake.url}/rest/thing/1`, { headers: { Authorization: `api_key ${API_KEY}` } });
    expect(r.status).toBe(404);
  });
});
