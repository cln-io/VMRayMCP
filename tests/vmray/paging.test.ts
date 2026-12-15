/**
 * The cursor and order seam of every VMRay list (src/vmray/api/paging.ts), as production showed it on VMRay 2026.4.0:
 * GET /rest/sample?_last_id=N → 400 "Unknown parameter '_last_id'". The fallback to `_min_id = N + 1`, its memory per
 * endpoint, "no cursor at all", page boundaries (no row skipped or repeated) and newest first behind a run-time check.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { listCapabilities, resetListCapabilities } from '../../src/vmray/api/paging.js';
import { startHarness, type Harness } from '../helpers/app.js';
import { ok, sampleRecord, submissionRecord, vmrayError, type FakeReply, type FakeRequest } from '../helpers/fake-vmray.js';

type Cursor = 'last_id' | 'min_id' | 'none' | 'last_id_ignored';
type Desc = 'honoured' | 'refused' | 'ignored';

/** A VMRay list over `ids` that understands only the cursor / order forms it is told to. */
function listHandler(ids: number[], rowOf: (id: number) => Record<string, unknown>, o: { cursor: Cursor; desc: Desc }) {
  return (req: FakeRequest): FakeReply => {
    const q = req.query;
    if (q.has('_last_id') && (o.cursor === 'min_id' || o.cursor === 'none')) return vmrayError(400, "Unknown parameter '_last_id'");
    if (q.has('_min_id') && o.cursor === 'none') return vmrayError(400, "Unknown parameter '_min_id'");
    const order = q.get('_order') ?? 'asc';
    if (order === 'desc' && o.desc === 'refused') return vmrayError(400, "Invalid value 'desc' for parameter '_order'");
    let rows = [...ids].sort((a, b) => a - b);
    if (q.has('_last_id') && o.cursor === 'last_id') rows = rows.filter(id => id > Number(q.get('_last_id')));
    if (q.has('_min_id')) rows = rows.filter(id => id >= Number(q.get('_min_id')));
    if (order === 'desc' && o.desc === 'honoured') rows.reverse();
    return ok(rows.slice(0, Number(q.get('_limit') ?? 1000)).map(rowOf));
  };
}

const SAMPLE_IDS = [11, 12, 15, 16, 20, 21, 22, 30];
const SUB_IDS = [501, 502, 503, 504, 505];

let h: Harness;
let token: string;
const reqs = (path: string): FakeRequest[] => h.fake.requests.filter(r => r.path === path);
const ids = (json: { items: Array<{ sample_id?: number; submission_id?: number }> }): number[] => json.items.map(i => (i.submission_id ?? i.sample_id) as number);
const world = (sample: { cursor: Cursor; desc: Desc }, sub: { cursor: Cursor; desc: Desc } = { cursor: 'last_id', desc: 'honoured' }): void => {
  h.fake.route('GET', '/rest/sample', listHandler(SAMPLE_IDS, id => sampleRecord(id), sample));
  h.fake.route('GET', '/rest/submission', listHandler(SUB_IDS, id => submissionRecord(id, 11, true), sub));
};

beforeAll(async () => { h = await startHarness(); token = await h.token(); });
afterAll(async () => { await h.close(); });
beforeEach(() => { h.fake.reset(); resetListCapabilities(); });

describe('list cursor: _last_id, else _min_id, remembered per endpoint', () => {
  it('2026.4.0: _last_id refused → the same request once with _min_id = last id + 1; the form is remembered', async () => {
    world({ cursor: 'min_id', desc: 'honoured' });
    const p1 = await h.callTool(token, 'list_samples', { limit: 3 });
    expect(ids(p1.json)).toEqual([11, 12, 15]);
    expect(p1.json.next).toBe('list_samples { limit: 3, after_id: 15 }');

    const p2 = await h.callTool(token, 'list_samples', { limit: 3, after_id: 15 });
    expect(p2.isError).toBe(false);
    expect(ids(p2.json)).toEqual([16, 20, 21]);
    const tried = reqs('/rest/sample').slice(1);
    expect(tried.map(r => [r.query.get('_last_id'), r.query.get('_min_id')])).toEqual([['15', null], [null, '16']]);
    expect(listCapabilities().cursor['GET sample']).toBe('min_id');

    // Later calls go straight to _min_id: one request, no _last_id
    h.fake.requests.length = 0;
    const p3 = await h.callTool(token, 'list_samples', { limit: 3, after_id: 21 });
    expect(ids(p3.json)).toEqual([22, 30]);
    expect(p3.json.next).toBeNull();
    expect(reqs('/rest/sample')).toHaveLength(1);
    expect(reqs('/rest/sample')[0].query.has('_last_id')).toBe(false);
    expect(reqs('/rest/sample')[0].query.get('_min_id')).toBe('22');
  });

  it('walking every page by `next` returns each id exactly once, whichever cursor form works', async () => {
    for (const cursor of ['last_id', 'min_id', 'last_id_ignored'] as const) {
      h.fake.reset(); resetListCapabilities();
      world({ cursor, desc: 'honoured' });
      const seen: number[] = [];
      let args: Record<string, unknown> | null = { limit: 3 };
      for (let i = 0; args && i < 10; i++) {
        const r = await h.callTool(token, 'list_samples', args);
        expect(r.isError).toBe(false);
        seen.push(...ids(r.json));
        const m = /after_id: (\d+)/.exec(r.json.next ?? '');
        args = m ? { limit: 3, after_id: Number(m[1]) } : null;
      }
      expect(`${cursor}: ${seen.join(',')}`).toBe(`${cursor}: ${SAMPLE_IDS.join(',')}`);
    }
  });

  it('a cursor VMRay accepts but ignores (rows at or below it) is never served: _min_id is tried instead', async () => {
    world({ cursor: 'last_id_ignored', desc: 'honoured' });
    const r = await h.callTool(token, 'list_samples', { limit: 2, after_id: 12 });
    expect(ids(r.json)).toEqual([15, 16]);
    expect(listCapabilities().cursor['GET sample']).toBe('min_id');
  });

  it('where _last_id works, nothing changes: one request, never _min_id', async () => {
    world({ cursor: 'last_id', desc: 'honoured' });
    const r = await h.callTool(token, 'list_samples', { limit: 3, after_id: 15 });
    expect(ids(r.json)).toEqual([16, 20, 21]);
    expect(reqs('/rest/sample')).toHaveLength(1);
    expect(reqs('/rest/sample')[0].query.has('_min_id')).toBe(false);
    expect(listCapabilities().cursor['GET sample']).toBe('last_id');
  });

  it('both refused: `unsupported` saying this VMRay offers no cursor for the list; remembered (no request next time)', async () => {
    world({ cursor: 'none', desc: 'honoured' });
    const r = await h.callTool(token, 'list_samples', { limit: 3, after_id: 15 });
    expect(r.json.error).toBe('unsupported');
    expect(r.json.message).toMatch(/_last_id.*_min_id/);
    expect(r.json.message).toContain('first page');
    expect(reqs('/rest/sample')).toHaveLength(2);
    expect(JSON.stringify(r.json)).not.toContain('Unknown parameter');

    h.fake.requests.length = 0;
    expect((await h.callTool(token, 'list_samples', { limit: 3, after_id: 15 })).json.error).toBe('unsupported');
    expect(reqs('/rest/sample')).toHaveLength(0);
    // The first page needs no cursor and still works
    expect(ids((await h.callTool(token, 'list_samples', { limit: 2 })).json)).toEqual([11, 12]);
  });

  it('the memory is per endpoint: /rest/submission still starts with _last_id', async () => {
    world({ cursor: 'min_id', desc: 'honoured' }, { cursor: 'last_id', desc: 'honoured' });
    await h.callTool(token, 'list_samples', { limit: 2, after_id: 11 });
    const s = await h.callTool(token, 'list_submissions', { limit: 2, after_id: 501 });
    expect(ids(s.json)).toEqual([502, 503]);
    expect(reqs('/rest/submission')).toHaveLength(1);
    expect(reqs('/rest/submission')[0].query.get('_last_id')).toBe('501');
    expect(listCapabilities().cursor).toEqual({ 'GET sample': 'min_id', 'GET submission': 'last_id' });
  });

  it('a 400 that does not name the cursor is not swallowed and teaches nothing', async () => {
    h.fake.route('GET', '/rest/sample', () => vmrayError(400, 'Something else is wrong'));
    const r = await h.callTool(token, 'list_samples', { limit: 2, after_id: 11 });
    expect(r.json.error).toBe('upstream_rejected');
    expect(reqs('/rest/sample')).toHaveLength(1);
    expect(listCapabilities().cursor).toEqual({});
  });
});

describe('newest first: order "newest" behind a run-time check of _order=desc', () => {
  it('honoured: one call gives the most recent N, descending; asks for 2 while unverified, then exactly N', async () => {
    world({ cursor: 'min_id', desc: 'honoured' });
    const r = await h.callTool(token, 'list_samples', { limit: 1, order: 'newest' });
    expect(r.isError).toBe(false);
    expect(ids(r.json)).toEqual([30]);
    expect(r.json).toMatchObject({ truncated: true, next: null });
    expect(r.json.order).toContain('newest first');
    expect(reqs('/rest/sample')[0].query.get('_order')).toBe('desc');
    expect(reqs('/rest/sample')[0].query.get('_limit')).toBe('2');
    expect(listCapabilities().order_desc['GET sample']).toBe(true);

    const three = await h.callTool(token, 'list_samples', { limit: 3, order: 'newest' });
    expect(ids(three.json)).toEqual([30, 22, 21]);
    expect(reqs('/rest/sample')[1].query.get('_limit')).toBe('3');
  });

  it('list_submissions: "the 3 most recent submissions" is one call', async () => {
    world({ cursor: 'last_id', desc: 'honoured' });
    const r = await h.callTool(token, 'list_submissions', { limit: 3, order: 'newest' });
    expect(ids(r.json)).toEqual([505, 504, 503]);
    expect(r.json).toMatchObject({ truncated: true, next: null });
    expect(r.json.newest_first_note).toContain('one page');
    expect(reqs('/rest/submission')).toHaveLength(1);
  });

  it('refused (400 naming _order): unsupported, remembered; the default order still works', async () => {
    world({ cursor: 'min_id', desc: 'refused' });
    const r = await h.callTool(token, 'list_samples', { limit: 3, order: 'newest' });
    expect(r.json.error).toBe('unsupported');
    expect(r.json.message).toContain('newest-first');
    h.fake.requests.length = 0;
    expect((await h.callTool(token, 'list_submissions', { limit: 3, order: 'newest' })).isError).toBe(false);
    expect((await h.callTool(token, 'list_samples', { limit: 3, order: 'newest' })).json.error).toBe('unsupported');
    expect(reqs('/rest/sample')).toHaveLength(0);
    expect(ids((await h.callTool(token, 'list_samples', { limit: 2 })).json)).toEqual([11, 12]);
  });

  it('ignored (VMRay answers oldest first anyway): unsupported, never the oldest rows presented as the newest', async () => {
    world({ cursor: 'min_id', desc: 'ignored' });
    const r = await h.callTool(token, 'list_samples', { limit: 1, order: 'newest' });
    expect(r.json.error).toBe('unsupported');
    expect(JSON.stringify(r.json)).not.toContain('"sample_id":11');
    expect(listCapabilities().order_desc['GET sample']).toBe(false);
  });

  it('newest first takes no after_id (no verified cursor walks back in time)', async () => {
    world({ cursor: 'last_id', desc: 'honoured' });
    expect((await h.callTool(token, 'list_samples', { order: 'newest', after_id: 20 })).json.error).toBe('invalid_argument');
    expect((await h.callTool(token, 'list_submissions', { order: 'newest', after_id: 502 })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });
});
