import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { KNOWN_URL, REPLIES, vmrayError } from '../helpers/fake-vmray.js';
import { allLogText, clearLogs } from '../helpers/logs.js';

const NEW_URL = 'https://new.example.test/page?x=1';

describe('submit_url gating', () => {
  it('is absent from tools/list unless VMRAY_MCP_ENABLE_SUBMIT is on', async () => {
    const h = await startHarness();
    try {
      const names = (await h.listTools(await h.token())).map(t => t.name);
      expect(names).toContain('get_sample');
      expect(names).not.toContain('submit_url');
      const r = await h.callTool(await h.token(), 'submit_url', { url: NEW_URL, confirm: true });
      expect(r.msg.error.message).toMatch(/not found/); // an unregistered tool: a protocol error, not a tool reply
      expect(h.fake.count('POST', '/rest/sample/submit')).toBe(0);
    } finally { await h.close(); }
  });

  it('needs the submit scope and group when they are configured', async () => {
    const h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_SCOPE_SUBMIT: "vmray-submit", VMRAY_MCP_USER_GROUP_SUBMIT: "vmray-submitters" });
    try {
      const plain = await h.token();
      expect((await h.listTools(plain)).map(t => t.name)).not.toContain('submit_url');
      const scopeOnly = await h.token({ scope: 'vmray-mcp vmray-submit' });
      expect((await h.listTools(scopeOnly)).map(t => t.name)).not.toContain('submit_url');
      const both = await h.token({ scope: 'vmray-mcp vmray-submit', groups: ['analysts', 'vmray-submitters'] });
      const tool = (await h.listTools(both)).find(t => t.name === 'submit_url');
      expect(tool?.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: false, openWorldHint: true });
      expect(Object.keys(tool?.inputSchema?.properties ?? {})).toContain('confirm');
    } finally { await h.close(); }
  });
});

describe('submit_url', () => {
  let h: Harness;
  let token: string;
  beforeAll(async () => {
    h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true' });
    token = await h.token();
  });
  afterAll(async () => { await h.close(); });
  beforeEach(() => {
    h.fake.reset();
    h.store.db.exec('DELETE FROM audit; DELETE FROM history;');
    h.deps.submitHold = new (h.deps.submitHold.constructor as any)({ baseMs: 900_000, maxMs: 21_600_000, rateLimitMs: 60_000 });
    clearLogs();
  });

  it('refuses without confirm: true, sends nothing, and audits the refusal', async () => {
    const r = await h.callTool(token, 'submit_url', { url: NEW_URL });
    expect(r.json).toMatchObject({ error: 'confirmation_required', retryable: false });
    expect(h.fake.requests).toHaveLength(0);
    const { rows } = h.store.audit.list({ limit: 10 });
    expect(rows[0]).toMatchObject({ tool: 'submit_url', outcome: 'refused', code: 'confirmation_required', actor: 'alice' });
  });

  it('submits a new URL: pre-lookup, one POST, default max_recursive_samples, audit + history rows', async () => {
    const r = await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ submitted: true, sample_id: 1301, submission_id: 5301, lookup: 'not_found', max_recursive_samples: 1 });
    expect(r.json.cost_estimate.reports_max).toBe(2);
    expect(h.fake.count('GET', '/rest/sample')).toBe(1);
    expect(h.fake.count('POST', '/rest/sample/submit')).toBe(1);
    const form = h.fake.requests.find(q => q.method === 'POST')!.form!;
    expect(form).toMatchObject({ sample_url: NEW_URL, max_recursive_samples: '1' });
    expect(form.comment).toBe('submitted via vmray-mcp by alice');
    const audit = h.store.audit.list({ limit: 10 }).rows;
    expect(audit[0]).toMatchObject({ tool: 'submit_url', outcome: 'ok', kind: 'submit' });
    expect(audit[0].args_digest).toMatch(/^[0-9a-f]{16}$/);
    expect(h.store.history.search({ limit: 10 }).rows[0]).toMatchObject({ action: 'submit', sample_id: 1301 });
    // The URL is an argument: never in a log line, never in the audit row
    expect(allLogText()).not.toContain('new.example.test');
    expect(JSON.stringify(audit)).not.toContain('new.example.test');
  });

  it('returns the existing sample for a known URL and spends no quota', async () => {
    const r = await h.callTool(token, 'submit_url', { url: KNOWN_URL, confirm: true });
    expect(r.json).toMatchObject({ submitted: false, existing_sample_id: 1201 });
    expect(r.json.sample.url).toBe(KNOWN_URL);
    expect(h.fake.count('POST', '/rest/sample/submit')).toBe(0);
  });

  it('force: true skips the pre-lookup', async () => {
    const r = await h.callTool(token, 'submit_url', { url: KNOWN_URL, confirm: true, force: true });
    expect(r.json).toMatchObject({ submitted: true, lookup: 'skipped' });
    expect(h.fake.count('GET', '/rest/sample')).toBe(0);
  });

  it('proceeds when URL lookup is not supported (400)', async () => {
    h.fake.route('GET', '/rest/sample', () => vmrayError(400, 'Invalid parameter'));
    const r = await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true });
    expect(r.json).toMatchObject({ submitted: true, lookup: 'unsupported' });
  });

  it('bounds max_recursive_samples by the server cap and sends 0 when asked', async () => {
    expect((await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true, max_recursive_samples: 6 })).json.error).toBe('invalid_argument');
    const r = await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true, max_recursive_samples: 0 });
    expect(r.json.max_recursive_samples).toBe(0);
    expect(h.fake.requests.find(q => q.method === 'POST')!.form!.max_recursive_samples).toBe('0');
  });

  it('validates url and tags before any VMRay call', async () => {
    for (const url of ['ftp://x.example.test/', 'not a url', `https://x.example.test/${'a'.repeat(2100)}`]) {
      expect((await h.callTool(token, 'submit_url', { url, confirm: true })).json.error).toBe('invalid_argument');
    }
    expect((await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true, tags: ['bad tag'] })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });

  it('maps a quota refusal, never retries, and holds the next submission without calling VMRay', async () => {
    h.fake.route('POST', '/rest/sample/submit', () => REPLIES.quota400());
    const r = await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true });
    expect(r.json).toMatchObject({ error: 'quota_exceeded', retryable: true });
    expect(r.json.retry_after_sec).toBeGreaterThan(0);
    expect(h.fake.count('POST', '/rest/sample/submit')).toBe(1);
    const held = await h.callTool(token, 'submit_url', { url: 'https://other.example.test/', confirm: true });
    expect(held.json).toMatchObject({ error: 'quota_exceeded', detail: { hold: 'quota' } });
    expect(h.fake.count('POST', '/rest/sample/submit')).toBe(1);
    expect(h.store.audit.list({ limit: 10 }).rows.map(a => a.outcome)).toEqual(['error', 'error']);
  });

  it('a hostile URL containing a quota phrase does not arm the hold', async () => {
    const url = `https://evil.example.test/${'a'.repeat(1100)}/quota limit reached`;
    h.fake.route('POST', '/rest/sample/submit', () => vmrayError(400, `Could not fetch ${url}`));
    const r = await h.callTool(token, 'submit_url', { url: url.slice(0, 2000), confirm: true });
    expect(r.json.error).toBe('upstream_rejected');
    h.fake.reset();
    expect((await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true })).json.submitted).toBe(true);
  });

  it('maps 429 to rate_limited with retry_after and never retries', async () => {
    h.fake.route('POST', '/rest/sample/submit', () => REPLIES.rateLimit429());
    const r = await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true });
    expect(r.json).toMatchObject({ error: 'rate_limited', retry_after_sec: 30 });
    expect(h.fake.count('POST', '/rest/sample/submit')).toBe(1);
  });

  it('does not retry a submit on 503', async () => {
    h.fake.route('POST', '/rest/sample/submit', () => REPLIES.serverError(503));
    const r = await h.callTool(token, 'submit_url', { url: NEW_URL, confirm: true });
    expect(r.json.error).toBe('upstream_unavailable');
    expect(h.fake.count('POST', '/rest/sample/submit')).toBe(1);
  });
});
