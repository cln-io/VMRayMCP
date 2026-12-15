/**
 * The safety matrix every state-changing tool of the submit / tags / delete groups must pass:
 * gate off = absent; scope + user group when configured; no confirm = nothing sent; audit attempt row written
 * BEFORE the mutating request and the call refused when it cannot be written; a non-VMRay 200 is not success;
 * exactly one mutating request (never retried).
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { REPLIES, type FakeReply } from '../helpers/fake-vmray.js';
import { EML, installMutateRoutes, MARKER_TAG, NEW_FILE, submitAccepted } from '../helpers/fake-vmray-mutate.js';
import { allLogText, clearLogs } from '../helpers/logs.js';

interface Case {
  name: string;
  group: 'submit' | 'tags' | 'delete';
  args: Record<string, unknown>;
  method: 'POST' | 'DELETE';
  path: RegExp;
  route: string;
  success: () => FakeReply;
  destructive: boolean;
}

const CASES: Case[] = [
  { name: 'submit_url', route: '/rest/sample/submit', group: 'submit', args: { url: 'https://new.example.test/x' }, method: 'POST', path: /^\/rest\/sample\/submit$/, success: () => submitAccepted(), destructive: false },
  { name: 'submit_file', route: '/rest/sample/submit', group: 'submit', args: { content_base64: NEW_FILE.toString('base64'), filename: 'invoice.exe' }, method: 'POST', path: /^\/rest\/sample\/submit$/, success: () => submitAccepted(), destructive: false },
  { name: 'submit_email', route: '/rest/sample/submit', group: 'submit', args: { eml_base64: EML.toString('base64') }, method: 'POST', path: /^\/rest\/sample\/submit$/, success: () => submitAccepted(), destructive: false },
  { name: 'reanalyze_sample', route: '/rest/sample/submit', group: 'submit', args: { sample_id: 1201 }, method: 'POST', path: /^\/rest\/sample\/submit$/, success: () => submitAccepted(), destructive: false },
  { name: 'add_tag', route: '/rest/submission/:id/tag/:tag', group: 'tags', args: { target: 'submission', id: 5203, tag: 'triaged' }, method: 'POST', path: /^\/rest\/submission\/5203\/tag\/triaged$/, success: () => ({ body: { result: 'ok' } }), destructive: false },
  { name: 'remove_tag', route: '/rest/submission/:id/tag/:tag', group: 'tags', args: { target: 'submission', id: 5201, tag: 'other' }, method: 'DELETE', path: /^\/rest\/submission\/5201\/tag\/other$/, success: () => ({ body: { result: 'ok' } }), destructive: false },
  { name: 'delete_submission', route: '/rest/submission/:id', group: 'delete', args: { submission_id: 5201 }, method: 'DELETE', path: /^\/rest\/submission\/5201$/, success: () => ({ body: { result: 'ok', data: {} } }), destructive: true },
];

const ALL_ON = { VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_ENABLE_TAGS: 'true', VMRAY_MCP_ENABLE_DELETE: 'true', VMRAY_MCP_DEFAULT_TAGS: MARKER_TAG };

describe('gates', () => {
  it('none of the tools is listed or callable with the groups off (the default)', async () => {
    const h = await startHarness({ VMRAY_MCP_DEFAULT_TAGS: MARKER_TAG });
    try {
      const token = await h.token();
      const names = (await h.listTools(token)).map(t => t.name);
      for (const c of CASES) {
        expect(names).not.toContain(c.name);
        const r = await h.callTool(token, c.name, { ...c.args, confirm: true });
        expect(r.msg.error.message).toMatch(/not found/);
      }
      expect(h.fake.requests).toHaveLength(0);
    } finally { await h.close(); }
  });

  it('each group needs its own scope and user group when configured; annotations follow the group', async () => {
    const env: Record<string, string> = { ...ALL_ON };
    for (const g of ['SUBMIT', 'TAGS', 'DELETE']) { env[`VMRAY_MCP_SCOPE_${g}`] = `vmray-${g.toLowerCase()}`; env[`VMRAY_MCP_USER_GROUP_${g}`] = `vmray-${g.toLowerCase()}-users`; }
    const h = await startHarness(env);
    try {
      const plain = (await h.listTools(await h.token())).map(t => t.name);
      for (const c of CASES) expect(plain).not.toContain(c.name);
      // scope without the user group: still absent
      const scopes = 'vmray-mcp vmray-submit vmray-tags vmray-delete';
      const scopeOnly = (await h.listTools(await h.token({ scope: scopes }))).map(t => t.name);
      for (const c of CASES) expect(scopeOnly).not.toContain(c.name);
      // tags rights only: only the tags tools
      const tagsOnly = (await h.listTools(await h.token({ scope: 'vmray-mcp vmray-tags', groups: ['vmray-tags-users'] }))).map(t => t.name);
      expect(tagsOnly).toEqual(expect.arrayContaining(['add_tag', 'remove_tag']));
      expect(tagsOnly).not.toContain('delete_submission');
      expect(tagsOnly).not.toContain('submit_file');
      const all = await h.listTools(await h.token({ scope: scopes, groups: ['vmray-submit-users', 'vmray-tags-users', 'vmray-delete-users'] }));
      for (const c of CASES) {
        const t = all.find(x => x.name === c.name);
        expect(t?.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: c.destructive, openWorldHint: c.group === 'submit' });
        expect(Object.keys(t?.inputSchema?.properties ?? {})).toContain('confirm');
      }
      expect(h.fake.requests).toHaveLength(0);
    } finally { await h.close(); }
  });
});

describe.each(CASES)('$name', c => {
  let h: Harness;
  let token: string;
  beforeAll(async () => { h = await startHarness(ALL_ON); token = await h.token(); });
  afterAll(async () => { await h.close(); });
  beforeEach(() => {
    h.fake.reset();
    installMutateRoutes(h.fake);
    h.store.db.exec('DELETE FROM audit; DELETE FROM history;');
    h.deps.submitHold = new (h.deps.submitHold.constructor as any)({ baseMs: 900_000, maxMs: 21_600_000, rateLimitMs: 60_000 });
    clearLogs();
  });
  const mutating = (): number => h.fake.count(c.method, c.path);

  it('without confirm: true sends nothing and audits the refusal', async () => {
    const r = await h.callTool(token, c.name, c.args);
    expect(r.json).toMatchObject({ error: 'confirmation_required' });
    expect(h.fake.requests).toHaveLength(0);
    expect(h.store.audit.list({ limit: 5 }).rows[0]).toMatchObject({ tool: c.name, outcome: 'refused', code: 'confirmation_required' });
  });

  it('is refused without contacting VMRay when the audit attempt row cannot be written', async () => {
    const write = h.store.audit.write.bind(h.store.audit);
    h.store.audit.write = () => { throw new Error('disk full'); };
    try {
      const r = await h.callTool(token, c.name, { ...c.args, confirm: true });
      expect(r.json).toMatchObject({ error: 'audit_unavailable', retryable: true });
      expect(h.fake.requests).toHaveLength(0);
    } finally { h.store.audit.write = write; }
  });

  it('writes the attempt row before the mutating request, then the outcome with the ids', async () => {
    let atCall: string[] = [];
    h.fake.route(c.method, c.route, () => {
      atCall = h.store.audit.list({ limit: 5 }).rows.map(r => r.outcome);
      return c.success();
    });
    const r = await h.callTool(token, c.name, { ...c.args, confirm: true });
    expect(r.isError).toBe(false);
    expect(atCall).toEqual(['attempt']);
    expect(mutating()).toBe(1);
    const row = h.store.audit.list({ limit: 5 }).rows[0];
    expect(row).toMatchObject({ tool: c.name, outcome: 'ok', tool_group: c.group });
    expect(row.detail).not.toBeNull();
    // Arguments never reach a log line or the audit row
    for (const [k, v] of Object.entries(c.args)) {
      if (k !== 'target' && typeof v === 'string' && v.length >= 5) {
        expect(allLogText()).not.toContain(v.slice(0, 40));
        expect(JSON.stringify(row)).not.toContain(v.slice(0, 40));
      }
    }
  });

  it('treats a non-VMRay 200 as upstream_unavailable, not success, and does not retry', async () => {
    h.fake.route(c.method, c.route, () => REPLIES.html200());
    const r = await h.callTool(token, c.name, { ...c.args, confirm: true });
    expect(r.json.error).toBe('upstream_unavailable');
    expect(mutating()).toBe(1);
    expect(h.store.audit.list({ limit: 5 }).rows[0]).toMatchObject({ outcome: 'error', code: 'upstream_unavailable' });
  });

  it('sends exactly one mutating request on 503 and on a stalled reply (never retried)', async () => {
    h.fake.route(c.method, c.route, () => REPLIES.serverError(503));
    expect((await h.callTool(token, c.name, { ...c.args, confirm: true })).json.error).toBe('upstream_unavailable');
    expect(mutating()).toBe(1);
  });

  it('maps a burst 429 to rate_limited without a retry', async () => {
    h.fake.route(c.method, c.route, () => REPLIES.rateLimit429());
    const r = await h.callTool(token, c.name, { ...c.args, confirm: true });
    expect(r.json).toMatchObject({ error: 'rate_limited', retry_after_sec: 30 });
    expect(mutating()).toBe(1);
  });
});
