/** add_tag, remove_tag, delete_submission, reanalyze_sample, submit_url options: behaviour beyond the safety matrix. */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { KNOWN_URL, ok, REPLIES, SAMPLE_SHA256, submissionRecord, vmrayError } from '../helpers/fake-vmray.js';
import { installMutateRoutes, MARKER_TAG } from '../helpers/fake-vmray-mutate.js';
import { allLogText, clearLogs } from '../helpers/logs.js';

let h: Harness;
let token: string;
beforeAll(async () => {
  h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_ENABLE_TAGS: 'true', VMRAY_MCP_ENABLE_DELETE: 'true', VMRAY_MCP_DEFAULT_TAGS: MARKER_TAG });
  token = await h.token();
});
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  installMutateRoutes(h.fake);
  h.store.db.exec('DELETE FROM audit; DELETE FROM history; DELETE FROM cache_objects;');
  h.deps.submitHold = new (h.deps.submitHold.constructor as any)({ baseMs: 900_000, maxMs: 21_600_000, rateLimitMs: 60_000 });
  clearLogs();
});
const call = (name: string, args: Record<string, unknown>) => h.callTool(token, name, { ...args, confirm: true });
const writes = () => h.fake.requests.filter(r => r.method !== 'GET');

describe('add_tag / remove_tag', () => {
  it('adds a tag to a submission: read first, one POST (tag URL-encoded), ids returned, sample cache invalidated', async () => {
    h.store.db.exec(`INSERT INTO cache_objects (key, kind, sample_id, data, bytes, fetched_at, hits) VALUES ('sample:1101', 'sample', 1101, '{}', 2, '${new Date().toISOString()}', 0)`);
    const r = await call('add_tag', { target: 'submission', id: 5203, tag: 'case:42' });
    expect(r.json).toMatchObject({ submission_id: 5203, sample_id: 1101, changed: true, previously_present: false });
    expect(h.fake.count('GET', '/rest/submission/5203')).toBe(1);
    expect(h.fake.count('POST', '/rest/submission/5203/tag/case%3A42')).toBe(1);
    expect(h.store.cache.get('sample:1101')).toBeNull();
    expect(h.store.audit.list({ limit: 1 }).rows[0].detail).toMatchObject({ submission_id: 5203, sample_id: 1101 });
    expect(allLogText()).not.toContain('case:42');
  });

  it('tags an analysis', async () => {
    const r = await call('add_tag', { target: 'analysis', id: 9101, tag: 'triaged' });
    expect(r.json).toMatchObject({ analysis_id: 9101, sample_id: 1101, changed: true });
    expect(h.fake.count('POST', '/rest/analysis/9101/tag/triaged')).toBe(1);
  });

  it('sends nothing when the record already shows the wanted state', async () => {
    expect((await call('add_tag', { target: 'analysis', id: 9101, tag: 'existing' })).json).toMatchObject({ changed: false });
    expect((await call('remove_tag', { target: 'submission', id: 5203, tag: 'absent' })).json).toMatchObject({ changed: false });
    expect(writes()).toHaveLength(0);
  });

  it('removes a tag once when the record does not list tags (unknown state)', async () => {
    const r = await call('remove_tag', { target: 'submission', id: 5204, tag: 'x' });
    expect(r.json).toMatchObject({ changed: true, previously_present: null });
    expect(h.fake.count('DELETE', '/rest/submission/5204/tag/x')).toBe(1);
  });

  it('refuses the server marker tag on add (it would make a foreign submission deletable), allows it on remove', async () => {
    expect((await call('add_tag', { target: 'submission', id: 5203, tag: MARKER_TAG.toUpperCase() })).json.error).toBe('invalid_argument');
    expect(writes()).toHaveLength(0);
    expect((await call('remove_tag', { target: 'submission', id: 5201, tag: MARKER_TAG })).json.changed).toBe(true);
  });

  it.each(['bad tag', 'a/b', '../x', 'x'.repeat(65), 'ü'])('refuses the tag %j before any call', async tag => {
    expect((await call('add_tag', { target: 'submission', id: 5203, tag })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });

  it('not_found for an unknown target, with no write', async () => {
    expect((await call('add_tag', { target: 'analysis', id: 1, tag: 't' })).json.error).toBe('not_found');
    expect(writes()).toHaveLength(0);
  });

  it('a 403 from VMRay keeps the ids in the audit row', async () => {
    h.fake.route('POST', '/rest/submission/:id/tag/:tag', () => vmrayError(403, 'not allowed'));
    expect((await call('add_tag', { target: 'submission', id: 5203, tag: 't' })).json.error).toBe('upstream_forbidden');
    expect(h.store.audit.list({ limit: 1 }).rows[0]).toMatchObject({ outcome: 'error', detail: { submission_id: 5203, sample_id: 1101 } });
  });

  it('a tag echoing quota wording in an error is not a quota refusal', async () => {
    h.fake.route('POST', '/rest/submission/:id/tag/:tag', () => vmrayError(400, 'Invalid tag quota_limit_reached'));
    expect((await call('add_tag', { target: 'submission', id: 5203, tag: 'quota_limit_reached' })).json.error).toBe('upstream_rejected');
  });
});

describe('delete_submission', () => {
  it('reads, checks the marker, deletes once, records the identity (no filename) and invalidates the cache', async () => {
    const r = await call('delete_submission', { submission_id: 5201 });
    expect(r.json).toMatchObject({ deleted: true, submission_id: 5201, sample_id: 1101, sample_sha256: SAMPLE_SHA256, submission_created: '2026-01-01T00:00:00.000Z' });
    expect(r.json.caveat).toMatch(/not verified/);
    expect(h.fake.count('DELETE', '/rest/submission/5201')).toBe(1);
    const row = h.store.audit.list({ limit: 1 }).rows[0];
    expect(row).toMatchObject({ tool: 'delete_submission', kind: 'manage', outcome: 'ok' });
    expect(row.detail).toEqual({ submission_id: 5201, sample_id: 1101, sample_sha256: SAMPLE_SHA256, submission_created: '2026-01-01T00:00:00.000Z' });
    expect(JSON.stringify(row) + allLogText()).not.toContain('.eml');
  });

  it.each([
    ['a submission without the marker tag', 5203, 'invalid_argument'],
    ['a submission whose reply lists no tags', 5204, 'invalid_argument'],
    ['an unfinished submission', 5202, 'invalid_argument'],
    ['an unknown submission', 9999, 'not_found'],
  ])('refuses %s without a DELETE', async (_n, id, code) => {
    const r = await call('delete_submission', { submission_id: id });
    expect(r.json.error).toBe(code);
    expect(writes()).toHaveLength(0);
    if (code !== 'not_found') expect(h.store.audit.list({ limit: 1 }).rows[0].detail).toMatchObject({ submission_id: id });
  });

  it('refuses everything when no marker tag is configured', async () => {
    const h2 = await startHarness({ VMRAY_MCP_ENABLE_DELETE: 'true' });
    try {
      installMutateRoutes(h2.fake);
      const r = await h2.callTool(await h2.token(), 'delete_submission', { submission_id: 5201, confirm: true });
      expect(r.json.error).toBe('unsupported');
      expect(h2.fake.requests).toHaveLength(0);
    } finally { await h2.close(); }
  });

  it.each([
    ['405', () => ({ status: 405, body: { result: 'error', error_msg: 'Method not allowed' } })],
    ['an envelope-less 404', () => REPLIES.notFoundBare()],
  ])('reports unsupported on %s', async (_n, reply) => {
    h.fake.route('DELETE', '/rest/submission/:id', reply);
    expect((await call('delete_submission', { submission_id: 5201 })).json.error).toBe('unsupported');
    expect(h.fake.count('DELETE', '/rest/submission/5201')).toBe(1);
  });

  it('a lost reply (503) says the delete may have happened, keeps the identity in the audit row, and is not retried', async () => {
    h.fake.route('DELETE', '/rest/submission/:id', () => REPLIES.serverError(503));
    const r = await call('delete_submission', { submission_id: 5201 });
    expect(r.json).toMatchObject({ error: 'upstream_unavailable', detail: { outcome_unknown: true, submission_id: 5201 } });
    expect(r.json.message).toMatch(/MAY have happened/);
    expect(h.fake.count('DELETE', '/rest/submission/5201')).toBe(1);
    expect(h.store.audit.list({ limit: 1 }).rows[0].detail).toMatchObject({ submission_id: 5201, sample_sha256: SAMPLE_SHA256 });
  });

  it('a 403 (key without delete rights) is upstream_forbidden', async () => {
    h.fake.route('DELETE', '/rest/submission/:id', () => vmrayError(403, 'Ensure the API key has delete permissions'));
    expect((await call('delete_submission', { submission_id: 5201 })).json.error).toBe('upstream_forbidden');
  });

  it('still deletes when the sample hash cannot be read (identity without the hash)', async () => {
    h.fake.route('GET', '/rest/sample/:id', () => REPLIES.serverError(500));
    const r = await call('delete_submission', { submission_id: 5201 });
    expect(r.json.deleted).toBe(true);
    expect(r.json).not.toHaveProperty('sample_sha256');
  });
});

describe('reanalyze_sample', () => {
  it('resubmits a URL sample with reanalyze=true and invalidates its cache', async () => {
    const r = await call('reanalyze_sample', { sample_id: 1201 });
    expect(r.json).toMatchObject({ submitted: true, reanalyzed_sample_id: 1201, reanalyze: true, url: KNOWN_URL });
    const p = h.fake.requests.find(q => q.method === 'POST')!;
    expect(p.form).toMatchObject({ sample_url: KNOWN_URL, reanalyze: 'true', max_recursive_samples: '1' });
    expect(h.fake.count('POST', '/rest/sample/submit')).toBe(1);
  });

  it('refuses a file sample (no re-analysis endpoint, no bytes here)', async () => {
    const r = await call('reanalyze_sample', { sample_id: 1101 });
    expect(r.json.error).toBe('unsupported');
    expect(r.json.message).toMatch(/submit_file/);
    expect(writes()).toHaveLength(0);
  });

  it('refuses a URL sample still being analysed', async () => {
    h.fake.route('GET', '/rest/submission/sample/:id', () => ok([submissionRecord(5999, 1201, false)]));
    const r = await call('reanalyze_sample', { sample_id: 1201 });
    expect(r.json.error).toBe('invalid_argument');
    expect(r.json.message).toMatch(/5999/);
    expect(writes()).toHaveLength(0);
  });

  it('not_found for an unknown sample', async () => {
    expect((await call('reanalyze_sample', { sample_id: 424242 })).json.error).toBe('not_found');
  });
});

describe('submit_url options', () => {
  it('reanalyze: true skips the lookup and sends the field; max_jobs is sent', async () => {
    const r = await call('submit_url', { url: KNOWN_URL, reanalyze: true, max_jobs: 2 });
    expect(r.json).toMatchObject({ submitted: true, lookup: 'skipped', max_jobs: 2, jobs_created: 1 });
    expect(h.fake.count('GET', '/rest/sample')).toBe(0);
    expect(h.fake.requests.find(q => q.method === 'POST')!.form).toMatchObject({ reanalyze: 'true', max_jobs: '2', tags: MARKER_TAG });
  });

  it.each([['402', () => REPLIES.quota402()], ['in-body quota', () => REPLIES.inBodyQuota()]])('quota refusal %s arms the hold', async (_n, reply) => {
    h.fake.route('POST', '/rest/sample/submit', reply);
    expect((await call('submit_url', { url: 'https://n.example.test/' })).json.error).toBe('quota_exceeded');
    expect((await call('submit_url', { url: 'https://m.example.test/' })).json.detail).toMatchObject({ hold: 'quota' });
    expect(h.fake.count('POST', '/rest/sample/submit')).toBe(1);
  });

  it('refuses passwords (URL submits take none)', async () => {
    expect((await call('submit_url', { url: 'https://n.example.test/', archive_password: 'x' })).json.error).toBe('invalid_argument');
  });
});
