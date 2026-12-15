import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { REPLIES } from '../helpers/fake-vmray.js';
import {
  ANALYSIS_WITH_SCREENSHOTS as A, ANALYSIS_WITHOUT_SCREENSHOTS as NONE, buildZip, fakePng, FRAMES, installMediaRoutes,
  randomPng, sha256Of, zipReply,
} from '../helpers/fake-vmray-media.js';
import { allLogText, clearLogs } from '../helpers/logs.js';
import { nameShape } from '../../src/tools/shared/screenshots.js';

const ARCHIVE = `/rest/analysis/${A}/archive`;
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
  clearLogs();
});

describe('list_analysis_screenshots', () => {
  it('reads frames under any image basename below screenshots/ (screen_<n>.png, a subfolder), in frame-number order; reports ignored name shapes', async () => {
    h.fake.route('GET', '/rest/analysis/:id/archive', () => zipReply(buildZip([
      { name: 'screenshots/index.log', data: Buffer.from('2026-01-01T10:00:09|9|md5=x,sha1=y,sha256=z|screen_10.png\n') },
      { name: 'screenshots/screen_10.png', data: fakePng(5) }, { name: 'screenshots/screen_2.png', data: fakePng(6) },
      { name: 'screenshots/web/frame_1.jpg', data: FRAMES[3] },
      { name: 'screenshots/notes.txt', data: Buffer.from('never read') }, { name: 'logs/run_123.log', data: Buffer.from('never read') },
      { name: 'screenshots/evil.png.exe', data: Buffer.from('MZ') },
    ])));
    const r = await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A });
    expect(r.json.frames.items.map((f: { name: string }) => f.name)).toEqual(['screenshots/web/frame_1.jpg', 'screenshots/screen_2.png', 'screenshots/screen_10.png']);
    expect(r.json.frames.items[2].taken_at).toBe('2026-01-01T10:00:09.000Z');
    expect(r.json).toMatchObject({ total: 3, readable: 3, ignored_entries: 3 });
    expect(r.json.ignored_shapes).toEqual([{ shape: 'logs/run_<n>.log', count: 1 }, { shape: 'screenshots/<name>.exe', count: 1 }, { shape: 'screenshots/<name>.txt', count: 1 }]);
    const shot = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, indexes: [0] });
    expect(shot.isError).toBe(false);
  });

  it('name shapes replace ids and mask anything that is not a plain word', () => {
    expect(nameShape('screenshots/12.png')).toBe('screenshots/<n>.png');
    expect(nameShape('screenshots/deadbeefcafe0123/shot_3.jpeg')).toBe('screenshots/<hex>/shot_<n>.jpeg');
    expect(nameShape('screenshots/Invoice Q4 (final).pdf')).toBe('screenshots/<name>.pdf');
    expect(nameShape('files/dropped.exe')).toBe('files/<name>.exe');
    expect(nameShape('screenshots/index.log')).toBe('screenshots/index.log');
    expect(nameShape('screenshots/averyveryverylongfoldername_xyz/1.png')).toBe('screenshots/<name>/<n>.png');
    expect(nameShape('a/b/c/d/e/f/g.txt')).toBe('a/b/c/d/e/…');
  });

  it('lists frames from the allow-list only, with duplicates, timestamps and no image bytes', async () => {
    const r = await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A });
    expect(r.isError).toBe(false);
    expect(r.content).toHaveLength(1);
    expect(r.json).toMatchObject({ analysis_id: A, available: true, total: 4, distinct: 3, readable: 4, ignored_entries: 1, source: 'live' });
    expect(r.json.frames.items.map((f: { name: string }) => f.name)).toEqual(['screenshots/0.png', 'screenshots/1.png', 'screenshots/2.png', 'screenshots/3.jpg']);
    expect(r.json.frames.items[1]).toMatchObject({ index: 1, duplicate_of: 0, taken_at: '2026-01-01T10:00:02.000Z' });
    expect(r.json.frames.items[2].taken_at).toBe('2026-01-01T10:00:03.000Z');
    expect(r.json.frames.items[3].taken_at).toBeNull();
    expect(r.json.web_url).toContain(`/user/analysis/view?id=${A}`);
    expect(r.json.next).toBeNull();
    expect(r.json.follow_up.join(' ')).toContain('indexes: [0, 2, 3]');
    expect(JSON.stringify(r.json)).not.toContain('dropped');
    const q = h.fake.requests.find(x => x.path === ARCHIVE)!;
    expect(q.query.get('filenames')).toBe('screenshots/*');
    expect(q.headers.accept).toBe('application/zip');
  });

  it('pages the frame list', async () => {
    const r = await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A, offset: 1, limit: 2 });
    expect(r.json.frames).toMatchObject({ offset: 1, returned: 2, total: 4, truncated: true, next_offset: 3 });
    expect(r.json.next).toBe(`list_analysis_screenshots { analysis_id: ${A}, offset: 3, limit: 2 }`);
  });

  it('answers available: false when VMRay has no screenshots (404 envelope)', async () => {
    const r = await h.callTool(token, 'list_analysis_screenshots', { analysis_id: NONE });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ available: false, total: 0 });
  });

  it('treats an HTML page, a non-ZIP body and a bare 404 as an outage', async () => {
    h.fake.route('GET', '/rest/analysis/:id/archive', () => REPLIES.html200());
    expect((await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A })).json).toMatchObject({ error: 'upstream_unavailable', retryable: true });
    h.fake.route('GET', '/rest/analysis/:id/archive', () => ({ headers: { 'Content-Type': 'application/octet-stream' }, body: 'maintenance' }));
    expect((await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A })).json.error).toBe('upstream_unavailable');
    h.fake.route('GET', '/rest/analysis/:id/archive', () => REPLIES.notFoundBare());
    expect((await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A })).json.error).toBe('upstream_unavailable');
  });

  it('refuses an archive that declares too many entries before parsing it', async () => {
    h.fake.route('GET', '/rest/analysis/:id/archive', () => zipReply(buildZip([{ name: 'screenshots/0.png', data: fakePng(1) }], { declaredCount: 60_000 })));
    const r = await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A });
    expect(r.json).toMatchObject({ error: 'upstream_too_large', detail: { reason: 'too_many_entries' } });
  });

  it('refuses a ZIP64 / corrupt archive as unreadable, and an archive over the download cap as too large', async () => {
    h.fake.route('GET', '/rest/analysis/:id/archive', () => zipReply(buildZip([{ name: 'a', data: Buffer.from('x') }], { zip64Locator: true })));
    expect((await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A })).json).toMatchObject({ error: 'upstream_unavailable', detail: { reason: 'zip64' } });
    const small = await startHarness({ VMRAY_MCP_MAX_ARCHIVE_BYTES: String(1024 * 1024) });
    try {
      installMediaRoutes(small.fake);
      small.fake.route('GET', '/rest/analysis/:id/archive', () => zipReply(buildZip([{ name: 'screenshots/0.png', data: randomPng(1024 * 1024 + 10) }])));
      const r = await small.callTool(await small.token(), 'list_analysis_screenshots', { analysis_id: A });
      expect(r.json.error).toBe('upstream_too_large');
    } finally { await small.close(); }
  });

  it('caches nothing: every call reads VMRay', async () => {
    await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A });
    await h.callTool(token, 'list_analysis_screenshots', { analysis_id: A });
    expect(h.fake.count('GET', ARCHIVE)).toBe(2);
    expect(cacheRows(h)).toBe(0);
  });

  it('refuses bad arguments before any upstream call', async () => {
    expect((await h.callTool(token, 'list_analysis_screenshots', {})).json.error).toBe('invalid_argument');
    expect((await h.callTool(token, 'list_analysis_screenshots', { analysis_id: -1 })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });
});

describe('get_analysis_screenshots', () => {
  it('returns distinct frames as image content, typed by their magic bytes', async () => {
    const r = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, limit: 5 });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ available: true, total_frames: 4, returned: 3, truncated: false, next_offset: null });
    expect(r.json.images.map((i: { index: number }) => i.index)).toEqual([0, 2, 3]);
    expect(r.content.slice(1).map((c: { type: string; mimeType: string }) => [c.type, c.mimeType])).toEqual([['image', 'image/png'], ['image', 'image/png'], ['image', 'image/jpeg']]);
    expect(Buffer.from(r.content[1].data, 'base64').equals(FRAMES[0])).toBe(true);
    expect(r.json.images[0]).toMatchObject({ sha256: sha256Of(FRAMES[0]), bytes: FRAMES[0].length, content_position: 1, taken_at: '2026-01-01T10:00:01.000Z' });
    expect(r.json.images[2]).toMatchObject({ mime_type: 'image/jpeg', content_position: 3 });
    const rows = h.store.history.search({ limit: 5 }).rows;
    expect(rows[0]).toMatchObject({ tool: 'get_analysis_screenshots', object_type: 'analysis', object_id: String(A) });
  });

  it('returns duplicates with distinct: false, and frames by index', async () => {
    const all = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, limit: 5, distinct: false });
    expect(all.json.images.map((i: { index: number }) => i.index)).toEqual([0, 1, 2, 3]);
    const picked = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, indexes: [3, 1, 99] });
    expect(picked.json.images.map((i: { index: number }) => i.index)).toEqual([3, 1]);
    expect(picked.json.skipped).toEqual([{ index: 99, reason: 'no_such_index' }]);
    expect(picked.content).toHaveLength(3);
  });

  it('truncates at limit and names the next call', async () => {
    const r = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, limit: 1 });
    expect(r.json).toMatchObject({ returned: 1, truncated: true, next_offset: 1 });
    expect(r.json.next).toBe(`get_analysis_screenshots { analysis_id: ${A}, offset: 1, limit: 1 }`);
    const second = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, offset: 1, limit: 1 });
    expect(second.json.images[0].index).toBe(2); // frame 1 repeats frame 0
  });

  it('never exceeds the server image cap', async () => {
    const r = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, limit: 20, distinct: false });
    expect(r.json.returned).toBeLessThanOrEqual(h.config.features.maxImagesPerReply);
    const tooMany = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, indexes: [0, 1, 2, 3, 4, 5] });
    expect(tooMany.json.error).toBe('invalid_argument');
  });

  it('skips non-image, oversized, encrypted and zip-bomb frames instead of returning them', async () => {
    const big = h.config.features.maxImageBytes + 1;
    h.fake.route('GET', '/rest/analysis/:id/archive', () => zipReply(buildZip([
      { name: 'screenshots/0.png', data: Buffer.from('MZ this is an executable, not a picture') },
      { name: 'screenshots/1.png', data: Buffer.alloc(big) },
      { name: 'screenshots/2.png', data: fakePng(7), encrypted: true },
      { name: 'screenshots/3.png', data: Buffer.alloc(32 * 1024 * 1024), declaredSize: 1000 },
      { name: 'screenshots/4.png', data: fakePng(9) },
    ])));
    const r = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A, limit: 5 });
    expect(r.isError).toBe(false);
    expect(r.json.images.map((i: { index: number }) => i.index)).toEqual([4]);
    expect(r.json.skipped).toEqual([
      { index: 0, reason: 'not_an_image' },
      { index: 1, reason: 'over_image_byte_cap' },
      { index: 2, reason: 'encrypted' },
      { index: 3, reason: 'over_image_byte_cap' },
    ]);
    expect(r.content).toHaveLength(2);
  });

  it('keeps all images of one reply within the image byte budget and continues on the next call', async () => {
    const mib = 1024 * 1024;
    const b = await startHarness({ VMRAY_MCP_MAX_IMAGES: '3', VMRAY_MCP_MAX_IMAGE_BYTES: String(4 * mib) });
    try {
      installMediaRoutes(b.fake);
      const frames = [randomPng(3.5 * mib), randomPng(3.5 * mib), randomPng(1000)];
      b.fake.route('GET', '/rest/analysis/:id/archive', () => zipReply(buildZip(frames.map((data, i) => ({ name: `screenshots/${i}.png`, data, method: 0 })))));
      const t = await b.token();
      const r = await b.callTool(t, 'get_analysis_screenshots', { analysis_id: A, limit: 3 });
      expect(r.json.returned).toBe(1);
      expect(r.json).toMatchObject({ truncated: true, next_offset: 1, budget: { image_bytes_limit: 6 * mib } });
      expect(r.json.budget.image_bytes).toBeLessThanOrEqual(6 * mib);
      const r2 = await b.callTool(t, 'get_analysis_screenshots', { analysis_id: A, offset: 1, limit: 3 });
      expect(r2.json.images.map((i: { index: number }) => i.index)).toEqual([1, 2]);
      const byIndex = await b.callTool(t, 'get_analysis_screenshots', { analysis_id: A, indexes: [0, 1, 2] });
      expect(byIndex.json.images.map((i: { index: number }) => i.index)).toEqual([0, 2]);
      expect(byIndex.json.not_returned).toEqual([1]);
      expect(byIndex.json.next).toBe(`get_analysis_screenshots { analysis_id: ${A}, indexes: [1] }`);
      // The JSON part stays inside the reply budget
      expect(Buffer.byteLength(JSON.stringify(r.json))).toBeLessThan(b.config.mcp.replyBudgetBytes);
    } finally { await b.close(); }
  });

  it('takes the image reply ceiling from VMRAY_MCP_MAX_IMAGE_REPLY_BYTES', async () => {
    const mib = 1024 * 1024;
    const b = await startHarness({ VMRAY_MCP_MAX_IMAGES: '3', VMRAY_MCP_MAX_IMAGE_BYTES: String(4 * mib), VMRAY_MCP_MAX_IMAGE_REPLY_BYTES: String(2 * mib) });
    try {
      installMediaRoutes(b.fake);
      const frames = [randomPng(1.5 * mib), randomPng(1.5 * mib)];
      b.fake.route('GET', '/rest/analysis/:id/archive', () => zipReply(buildZip(frames.map((data, i) => ({ name: `screenshots/${i}.png`, data, method: 0 })))));
      const r = await b.callTool(await b.token(), 'get_analysis_screenshots', { analysis_id: A, limit: 3 });
      expect(r.json.returned).toBe(1);
      expect(r.json).toMatchObject({ truncated: true, budget: { image_bytes_limit: 2 * mib } });
    } finally { await b.close(); }
  });

  it('answers unsupported when the server is configured for no images', async () => {
    const z = await startHarness({ VMRAY_MCP_MAX_IMAGES: '0' });
    try {
      const r = await z.callTool(await z.token(), 'get_analysis_screenshots', { analysis_id: A });
      expect(r.json.error).toBe('unsupported');
      expect(z.fake.requests).toHaveLength(0);
    } finally { await z.close(); }
  });

  it('answers available: false without screenshots and an outage for an HTML page', async () => {
    expect((await h.callTool(token, 'get_analysis_screenshots', { analysis_id: NONE })).json).toMatchObject({ available: false, returned: 0 });
    h.fake.route('GET', '/rest/analysis/:id/archive', () => REPLIES.html200());
    const r = await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A });
    expect(r.json.error).toBe('upstream_unavailable');
    expect(r.content).toHaveLength(1);
  });

  it('caches nothing and logs no image data', async () => {
    await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A });
    await h.callTool(token, 'get_analysis_screenshots', { analysis_id: A });
    expect(h.fake.count('GET', ARCHIVE)).toBe(2);
    expect(cacheRows(h)).toBe(0);
    expect(allLogText()).not.toContain(FRAMES[0].toString('base64').slice(0, 20));
  });
});
