import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { ok, REPLIES, sampleRecord, vmrayError, PENDING_SHA256 } from '../helpers/fake-vmray.js';
import { EML, installMutateRoutes, KNOWN_FILE, KNOWN_FILE_SHA256, MARKER_TAG, NEW_FILE } from '../helpers/fake-vmray-mutate.js';
import { allLogText, clearLogs } from '../helpers/logs.js';
import { createHash } from 'node:crypto';

const b64 = (b: Buffer): string => b.toString('base64');
const SUBMIT = '/rest/sample/submit';

let h: Harness;
let token: string;
beforeAll(async () => {
  h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_DEFAULT_TAGS: MARKER_TAG, VMRAY_MCP_MAX_SUBMIT_FILE_BYTES: '1000' });
  token = await h.token();
});
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  installMutateRoutes(h.fake);
  h.store.db.exec('DELETE FROM audit; DELETE FROM history;');
  h.deps.submitHold = new (h.deps.submitHold.constructor as any)({ baseMs: 900_000, maxMs: 21_600_000, rateLimitMs: 60_000 });
  clearLogs();
});
const post = () => h.fake.requests.find(q => q.method === 'POST')!;
const file = (over: Record<string, unknown> = {}) => h.callTool(token, 'submit_file', { content_base64: b64(NEW_FILE), filename: 'Rechnung-ä.exe', confirm: true, ...over });

describe('submit_file', () => {
  it('looks the sha256 up, then submits once: b64 file name, defaults, jobs in the reply; no name in logs/history/audit', async () => {
    const r = await file({ comment: 'from ticket' });
    expect(r.isError).toBe(false);
    const sha = createHash('sha256').update(NEW_FILE).digest('hex');
    expect(r.json).toMatchObject({ submitted: true, sample_id: 1301, submission_id: 5301, sha256: sha, size_bytes: NEW_FILE.length, lookup: 'not_found', jobs_created: 1, no_jobs_created: false, max_recursive_samples: 1, reanalyze: false, tags: [MARKER_TAG] });
    expect(r.json.jobs[0]).toMatchObject({ job_id: 7001, vm_name: 'win10_64' });
    expect(r.json.next[0]).toContain('get_submission { submission_id: 5301 }');
    expect(h.fake.count('GET', `/rest/sample/sha256/${sha}`)).toBe(1);
    expect(h.fake.count('POST', SUBMIT)).toBe(1);
    const p = post();
    expect(p.form).toMatchObject({ sample_filename_b64enc: Buffer.from('Rechnung-ä.exe').toString('base64'), max_recursive_samples: '1', tags: MARKER_TAG, comment: 'submitted via vmray-mcp by alice: from ticket' });
    expect(p.form).not.toHaveProperty('reanalyze');
    expect(p.form).not.toHaveProperty('max_jobs');
    expect(p.files.sample_file).toEqual({ name: '@param=sample_filename_b64enc', size: NEW_FILE.length });
    for (const k of ['webhook_notification', 'shareable', 'known_malicious', 'known_benign', 'user_config', 'jobrule_entries', 'prescript_file']) expect(p.form).not.toHaveProperty(k);
    const hist = h.store.history.search({ limit: 5 }).rows[0];
    expect(hist).toMatchObject({ action: 'submit', sample_id: 1301 });
    const everything = allLogText() + JSON.stringify(hist) + JSON.stringify(h.store.audit.list({ limit: 5 }).rows);
    expect(everything).not.toContain('Rechnung');
    expect(everything).not.toContain('from ticket');
  });

  it('returns the existing finished sample and spends nothing when VMRay knows the sha256', async () => {
    const r = await file({ content_base64: b64(KNOWN_FILE) });
    expect(r.json).toMatchObject({ submitted: false, existing_sample_id: 1401, sha256: KNOWN_FILE_SHA256, analysis_state: 'finished' });
    expect(h.fake.count('POST', SUBMIT)).toBe(0);
    expect(h.store.audit.list({ limit: 5 }).rows[0].detail).toMatchObject({ submitted: false, existing_sample_id: 1401 });
  });

  it('returns a sample under analysis with its pending submission instead of submitting twice', async () => {
    h.fake.route('GET', '/rest/sample/sha256/:hash', () => ok([sampleRecord(1102, { sample_sha256hash: PENDING_SHA256 })]));
    const r = await file();
    expect(r.json).toMatchObject({ submitted: false, existing_sample_id: 1102, analysis_state: 'in_progress', pending_submission_id: 5102 });
    expect(h.fake.count('POST', SUBMIT)).toBe(0);
  });

  it('reanalyze: true skips the reuse, sends reanalyze=true and spends quota', async () => {
    const r = await file({ content_base64: b64(KNOWN_FILE), reanalyze: true });
    expect(r.json).toMatchObject({ submitted: true, lookup: 'skipped', reanalyze: true });
    expect(h.fake.count('GET', /\/rest\/sample\/sha256\//)).toBe(0);
    expect(post().form!.reanalyze).toBe('true');
  });

  it('sends the bounded options: max_jobs, analyzer_mode, passwords (never logged or stored)', async () => {
    const r = await file({ max_jobs: 3, analyzer_mode: 'static', archive_password: 'infected-pw', document_password: 'doc-pw-1', max_recursive_samples: 0 });
    expect(r.json).toMatchObject({ max_jobs: 3, analyzer_mode: 'static', max_recursive_samples: 0 });
    expect(post().form).toMatchObject({ max_jobs: '3', analyzer_mode: 'static', archive_password: 'infected-pw', document_password: 'doc-pw-1', max_recursive_samples: '0' });
    const stored = allLogText() + JSON.stringify(h.store.history.search({ limit: 5 }).rows) + JSON.stringify(h.store.audit.list({ limit: 5 }).rows) + JSON.stringify(r.json);
    expect(stored).not.toContain('infected-pw');
    expect(stored).not.toContain('doc-pw-1');
  });

  it.each([
    ['max_jobs over the ceiling', { max_jobs: 11 }],
    ['max_recursive_samples over the server cap', { max_recursive_samples: 6 }],
    ['an unknown analyzer_mode', { analyzer_mode: 'full' }],
    ['a bad tag', { tags: ['bad tag'] }],
    ['too many tags', { tags: Array.from({ length: 11 }, (_, i) => `t${i}`) }],
    ['a comment with a line break', { comment: 'a\nb' }],
    ['a long comment', { comment: 'x'.repeat(201) }],
    ['a password with a control character', { archive_password: 'a\u0000b' }],
    ['a path in the file name', { filename: '../etc/passwd' }],
    ['a backslash path', { filename: 'C:\\x\\y.exe' }],
    ['a long file name', { filename: `${'n'.repeat(256)}` }],
    ['a field the server never exposes', { webhook_notification: '{"url":"http://x.example.test"}' }],
    ['shareable', { shareable: true }],
  ])('refuses %s before any VMRay call', async (_n, over) => {
    const r = await file(over);
    expect(r.json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });

  it.each([
    ['not base64', 'abc$def!'],
    ['a wrong length', 'abcde'],
    ['base64url', 'ab-_cd__'],
    ['too much padding', 'ab======'],
  ])('refuses %s as invalid base64', async (_n, content) => {
    const r = await file({ content_base64: content });
    expect(r.json).toMatchObject({ error: 'invalid_argument' });
    expect(r.json.message).toMatch(/base64/);
    expect(h.fake.requests).toHaveLength(0);
  });

  it('accepts base64 with line breaks', async () => {
    const wrapped = b64(NEW_FILE).replace(/(.{8})/g, '$1\n');
    expect((await file({ content_base64: wrapped })).json.submitted).toBe(true);
  });

  it('refuses a file over the decoded-size cap before decoding or calling VMRay', async () => {
    const r = await file({ content_base64: b64(Buffer.alloc(1001, 7)) });
    expect(r.json.error).toBe('invalid_argument');
    expect(r.json.message).toMatch(/1000 byte limit/);
    const huge = await file({ content_base64: 'A'.repeat(50_000) });
    expect(huge.json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });

  it.each([
    ['402', () => REPLIES.quota402()],
    ['a quota-worded 429', () => REPLIES.quota429()],
    ['a quota-worded 400', () => REPLIES.quota400()],
    ['a quota error inside a 200', () => REPLIES.inBodyQuota()],
  ])('maps a quota refusal (%s): quota_exceeded, one POST, the next submission held locally', async (_n, reply) => {
    h.fake.route('POST', SUBMIT, reply);
    const r = await file();
    expect(r.json).toMatchObject({ error: 'quota_exceeded', retryable: true });
    expect(r.json.retry_after_sec).toBeGreaterThan(0);
    expect(h.fake.count('POST', SUBMIT)).toBe(1);
    const held = await h.callTool(token, 'submit_email', { eml_base64: b64(EML), confirm: true });
    expect(held.json).toMatchObject({ error: 'quota_exceeded', detail: { hold: 'quota' } });
    expect(h.fake.count('POST', SUBMIT)).toBe(1);
  });

  it('a hostile file name echoing "quota limit reached" is a rejection, not a quota refusal', async () => {
    const filename = 'quota limit reached.exe';
    h.fake.route('POST', SUBMIT, () => vmrayError(400, `Invalid file name ${filename}`));
    expect((await file({ filename })).json.error).toBe('upstream_rejected');
    h.fake.route('POST', SUBMIT, () => ok({ samples: [], submissions: [], errors: [{ error_msg: `Cannot store ${filename}` }] }));
    expect((await file({ filename })).json.error).toBe('upstream_rejected');
    installMutateRoutes(h.fake);
    expect((await file()).json.submitted).toBe(true);
  });

  it('a hostile password echoing quota wording is not a quota refusal, and is cut from the shown message', async () => {
    const pw = 'APIKey quota limit reached';
    h.fake.route('POST', SUBMIT, () => vmrayError(400, `Wrong archive password ${pw}`));
    const r = await file({ archive_password: pw });
    expect(r.json.error).toBe('upstream_rejected');
    h.fake.route('POST', SUBMIT, () => ok({ samples: [], submissions: [], errors: [{ error_msg: `Wrong archive password ${pw}` }] }));
    const r2 = await file({ archive_password: pw });
    expect(r2.json.error).toBe('upstream_rejected');
    expect(JSON.stringify(r2.json)).not.toContain(pw);
  });

  it('an in-body rejection without quota wording is upstream_rejected and arms no hold', async () => {
    h.fake.route('POST', SUBMIT, () => REPLIES.inBodyRejected());
    expect((await file()).json.error).toBe('upstream_rejected');
    installMutateRoutes(h.fake);
    expect((await file()).json.submitted).toBe(true);
  });

  it('says so when VMRay created no jobs (its cache answered)', async () => {
    h.fake.route('POST', SUBMIT, () => ok({
      samples: [{ sample_id: 1301, sample_sha256hash: 'f'.repeat(64) }], submissions: [{ submission_id: 5301 }], jobs: [],
      errors: [{ error_msg: 'Submission 5301: no jobs were created' }],
    }));
    const r = await file();
    expect(r.json).toMatchObject({ submitted: true, jobs_created: 0, no_jobs_created: true });
    expect(r.json.cached_note).toMatch(/no jobs/);
    expect(r.json.vmray_notes[0]).toMatch(/no jobs were created/);
  });

  it('jobs unknown when VMRay sends no jobs list', async () => {
    h.fake.route('POST', SUBMIT, () => ok({ samples: [{ sample_id: 1301 }], submissions: [{ submission_id: 5301 }] }));
    expect((await file()).json).toMatchObject({ jobs_created: null, jobs: null, no_jobs_created: false });
  });

  it('a lookup outage stops before the submission (no blind spend)', async () => {
    h.fake.route('GET', '/rest/sample/sha256/:hash', () => REPLIES.html200());
    expect((await file()).json.error).toBe('upstream_unavailable');
    expect(h.fake.count('POST', SUBMIT)).toBe(0);
  });
});

describe('submit_email', () => {
  it('submits an EML as message.eml by default', async () => {
    const r = await h.callTool(token, 'submit_email', { eml_base64: b64(EML), confirm: true });
    expect(r.json).toMatchObject({ submitted: true, sample_id: 1301 });
    expect(post().form!.sample_filename_b64enc).toBe(Buffer.from('message.eml').toString('base64'));
  });

  it('appends .eml to a name without it', async () => {
    await h.callTool(token, 'submit_email', { eml_base64: b64(EML), filename: 'phish', confirm: true });
    expect(post().form!.sample_filename_b64enc).toBe(Buffer.from('phish.eml').toString('base64'));
  });

  it.each([
    ['a binary file', Buffer.from('MZ\u0090\u0000\u0003binary', 'latin1')],
    ['plain text', Buffer.from('hello there\nthis is not mail\n')],
    ['one header only', Buffer.from('X-Foo: bar\r\n\r\nbody')],
  ])('refuses %s (not RFC 5322 headers) before any VMRay call', async (_n, bytes) => {
    const r = await h.callTool(token, 'submit_email', { eml_base64: b64(bytes), confirm: true });
    expect(r.json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });

  it('accepts an mbox "From " first line', async () => {
    const mbox = Buffer.concat([Buffer.from('From sender@example.test Mon Dec  1 10:00:00 2026\n'), EML]);
    expect((await h.callTool(token, 'submit_email', { eml_base64: b64(mbox), confirm: true })).json.submitted).toBe(true);
  });

  it('refuses an oversize email', async () => {
    const big = Buffer.concat([EML, Buffer.alloc(1000, 65)]);
    expect((await h.callTool(token, 'submit_email', { eml_base64: b64(big), confirm: true })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });
});
