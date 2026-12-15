import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { z } from 'zod';
import { readConfig } from '../../src/config.js';
import { GROUP_NAMES, TOOL_GROUPS } from '../../src/groups.js';
import { ToolError } from '../../src/mcp/errors.js';
import { defineTool, validateTools, type AnyTool } from '../../src/mcp/registry.js';
import { withContent } from '../../src/mcp/reply.js';
import { ALL_TOOLS } from '../../src/tools/index.js';
import { post, legacyInit, startHarness, testEnv, type Harness } from '../helpers/app.js';
import { allLogText, clearLogs } from '../helpers/logs.js';

/** One synthetic tool per group, plus behaviour probes in `samples`. */
const probe = (group: (typeof GROUP_NAMES)[number]): AnyTool => defineTool({
  name: `get_probe_${group}`.replace('get_probe_delete', 'delete_probe').replace('get_probe_tags', 'add_probe_tag').replace('get_probe_submit', 'submit_probe'),
  title: `probe ${group}`, description: 'test probe', group, kind: TOOL_GROUPS[group].kind,
  ...(TOOL_GROUPS[group].destructive ? { destructive: true } : {}),
  input: z.object({ sample_id: z.number().int().positive().optional() }),
  handler: async (_ctx, args) => ({ ok: true, sample_id: args.sample_id ?? 1 }),
});
const GROUP_PROBES = GROUP_NAMES.map(probe);

const BEHAVIOUR: AnyTool[] = [
  defineTool({ name: 'list_things', title: 't', description: 'd', group: 'samples', kind: 'read', limit: { min: 1, max: 10, default: 3 },
    input: z.object({ limit: z.number().int().optional(), word: z.string().max(5).optional() }),
    handler: async (_ctx, args) => ({ limit: args.limit, items: Array.from({ length: 200 }, (_, i) => ({ i, pad: 'x'.repeat(200) })) }) }),
  defineTool({ name: 'get_slow', title: 't', description: 'd', group: 'samples', kind: 'read', timeoutMs: 100,
    input: z.object({}),
    handler: async ctx => { await new Promise((r, j) => { const t = setTimeout(r, 2000); ctx.signal.addEventListener('abort', () => { clearTimeout(t); j(new Error('aborted')); }); }); return {}; } }),
  defineTool({ name: 'get_boom', title: 't', description: 'd', group: 'samples', kind: 'read',
    input: z.object({ secret_arg: z.string().optional() }),
    handler: async () => { throw new Error('kaboom with private detail'); } }),
  defineTool({ name: 'get_refusal', title: 't', description: 'd', group: 'samples', kind: 'read',
    input: z.object({}),
    handler: async () => { throw new ToolError('not_found', 'nothing here'); } }),
  defineTool({ name: 'get_picture', title: 't', description: 'd', group: 'media', kind: 'read',
    input: z.object({}),
    handler: async () => withContent({ count: 1 }, [{ type: 'image', data: Buffer.from('png').toString('base64'), mimeType: 'image/png' }]) }),
];

describe('tool groups', () => {
  it('default: only the read groups that default on are registered', async () => {
    const h = await startHarness({}, { tools: GROUP_PROBES });
    try {
      const names = (await h.listTools(await h.token())).map(t => t.name).sort();
      const expected = GROUP_PROBES.filter(t => TOOL_GROUPS[t.group as keyof typeof TOOL_GROUPS].default).map(t => t.name).sort();
      expect(names).toEqual(expected);
      for (const t of GROUP_PROBES) expect(TOOL_GROUPS[t.group as keyof typeof TOOL_GROUPS].default).toBe(TOOL_GROUPS[t.group as keyof typeof TOOL_GROUPS].kind === 'read' && t.group !== 'downloads');
    } finally { await h.close(); }
  });

  it('enabling delete alone adds only the delete tools, destructive and with confirm', async () => {
    const h = await startHarness({ VMRAY_MCP_ENABLE_DELETE: 'TRUE' }, { tools: GROUP_PROBES });
    try {
      const tools = await h.listTools(await h.token());
      const extra = tools.filter(t => !TOOL_GROUPS[GROUP_PROBES.find(p => p.name === t.name)!.group as keyof typeof TOOL_GROUPS].default);
      expect(extra.map(t => t.name)).toEqual(['delete_probe']);
      expect(extra[0].annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true });
      expect(Object.keys(extra[0].inputSchema.properties)).toContain('confirm');
    } finally { await h.close(); }
  });

  it('a group can be switched off, and can require its own scope', async () => {
    const h = await startHarness({ VMRAY_MCP_ENABLE_SAMPLES: 'off', VMRAY_MCP_SCOPE_MEDIA: 'vmray-media' }, { tools: GROUP_PROBES });
    try {
      const names = (await h.listTools(await h.token())).map(t => t.name);
      expect(names).not.toContain('get_probe_samples');
      expect(names).not.toContain('get_probe_media');
      expect((await h.listTools(await h.token({ scope: 'vmray-mcp vmray-media' }))).map(t => t.name)).toContain('get_probe_media');
    } finally { await h.close(); }
  });

  it('an unknown group fails closed: validateTools throws, the endpoint refuses to start', async () => {
    const bad = { ...probe('samples'), name: 'get_bad', group: 'everything' } as unknown as AnyTool;
    expect(() => validateTools([bad])).toThrow(/not in TOOL_GROUPS/);
    await expect(startHarness({}, { tools: [bad] })).rejects.toThrow(/not in TOOL_GROUPS/);
    expect(() => validateTools([{ ...probe('delete'), destructive: false }])).toThrow(/destructive/);
    expect(() => validateTools([{ ...probe('tags'), kind: 'read' }])).toThrow(/kind/);
  });

  it('any unknown VMRAY_MCP_ variable (retired gate name, typo) is a configuration error naming it, not its value', () => {
    const env = testEnv({ jwksUrl: 'http://127.0.0.1:1/jwks' } as never, 'http://127.0.0.1:2');
    expect(readConfig(env).errors).toEqual([]);
    for (const name of ['VMRAY_MCP_ENABLE_MANAGE', 'VMRAY_MCP_SUBMIT_SCOPE', 'VMRAY_MCP_SUBMIT_GROUP', 'VMRAY_MCP_MANAGE_SCOPE', 'VMRAY_MCP_ENABEL_DELETE']) {
      const cfg = readConfig({ ...env, [name]: 'value-xyz' });
      expect(cfg.errors.join(' ')).toContain(name);
      expect(cfg.errors.join(' ')).not.toContain('value-xyz');
    }
    const typo = readConfig({ ...testEnv({ jwksUrl: 'http://127.0.0.1:1/jwks' } as never, 'http://127.0.0.1:2'), VMRAY_MCP_ENABLE_SUBMIT: 'maybe' });
    expect(typo.errors.join(' ')).toMatch(/not a boolean/);
  });

  it('every shipped tool validates', () => {
    expect(() => validateTools(ALL_TOOLS)).not.toThrow();
  });
});

describe('registry behaviour', () => {
  let h: Harness;
  let token: string;
  beforeAll(async () => {
    const deleteUpstream = defineTool({ name: 'delete_upstream', title: 't', description: 'd', group: 'delete', kind: 'manage', destructive: true,
      input: z.object({ sample_id: z.number().int() }),
      handler: async (ctx, args) => { await ctx.vmray.getJson('/rest/system_info', 'object'); return { sample_id: args.sample_id }; } });
    h = await startHarness({ MCP_REPLY_BUDGET_BYTES: '4096', VMRAY_MCP_ENABLE_DELETE: 'true' }, { tools: [...BEHAVIOUR, probe('delete'), deleteUpstream] });
    token = await h.token();
  });
  afterAll(async () => { await h.close(); });
  beforeEach(() => clearLogs());

  it('annotations follow kind', async () => {
    const tools = await h.listTools(token);
    expect(tools.find(t => t.name === 'list_things')!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
    expect(Object.keys(tools.find(t => t.name === 'list_things')!.inputSchema.properties)).not.toContain('confirm');
  });

  it('clamps limit and keeps the reply within the byte budget, saying how to get more', async () => {
    const r = await h.callTool(token, 'list_things', { limit: 500 });
    expect(r.json.limit).toBe(10);
    expect(Buffer.byteLength(r.content[0].text)).toBeLessThanOrEqual(4096 + 512);
    expect(r.json.budget.howToGetMore).toBeDefined();
  });

  it('answers a schema violation as invalid_argument in the contract shape', async () => {
    const r = await h.callTool(token, 'list_things', { word: 'far too long' });
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'invalid_argument', retryable: false });
    expect(r.json.message).toContain('word');
    expect(r.json.message).not.toContain('far too long');
  });

  it('times out with the timeout code and aborts the handler', async () => {
    const r = await h.callTool(token, 'get_slow', {});
    expect(r.json).toMatchObject({ error: 'timeout', retryable: true });
  });

  it('an unexpected throw is internal_error without the message, logged without the arguments', async () => {
    const r = await h.callTool(token, 'get_boom', { secret_arg: 'hunter2-private' });
    expect(r.json.error).toBe('internal_error');
    expect(JSON.stringify(r.json)).not.toContain('kaboom');
    expect(allLogText()).not.toContain('hunter2-private');
  });

  it('a ToolError passes through; read calls get an audit LOG line but no audit row', async () => {
    h.store.db.exec('DELETE FROM audit');
    expect((await h.callTool(token, 'get_refusal', {})).json.error).toBe('not_found');
    expect(allLogText()).toContain('"args_digest"');
    expect(h.store.audit.list({ limit: 5 }).rows).toHaveLength(0);
  });

  it('a delete call needs confirm and writes an audit row with group and kind', async () => {
    h.store.db.exec('DELETE FROM audit');
    expect((await h.callTool(token, 'delete_probe', { sample_id: 4 })).json.error).toBe('confirmation_required');
    const ok = await h.callTool(token, 'delete_probe', { sample_id: 4, confirm: true });
    expect(ok.json).toMatchObject({ ok: true, sample_id: 4 });
    const rows = h.store.audit.list({ limit: 5 }).rows;
    expect(rows.map(r => r.outcome)).toEqual(['ok', 'refused']);
    expect(rows[0]).toMatchObject({ tool: 'delete_probe', kind: 'manage', tool_group: 'delete', detail: { sample_id: 4 } });
  });

  it('fails closed when the audit attempt row cannot be written: refused, VMRay not contacted', async () => {
    const write = h.store.audit.write.bind(h.store.audit);
    h.store.audit.write = () => { throw new Error('disk full'); };
    h.fake.reset();
    try {
      const r = await h.callTool(token, 'delete_upstream', { sample_id: 4, confirm: true });
      expect(r.json).toMatchObject({ error: 'audit_unavailable', retryable: true });
      expect(h.fake.requests).toHaveLength(0);
    } finally { h.store.audit.write = write; }
  });

  it('writes the attempt before the upstream call, and logs loudly when the outcome cannot be recorded', async () => {
    h.store.db.exec('DELETE FROM audit');
    let seenAtCall: string[] = [];
    h.fake.route('GET', '/rest/system_info', () => {
      seenAtCall = h.store.audit.list({ limit: 5 }).rows.map(r => r.outcome);
      return { body: { result: 'ok', data: { version: '1' } } };
    });
    const finish = h.store.audit.finish.bind(h.store.audit);
    h.store.audit.finish = () => { throw new Error('disk full'); };
    try {
      const r = await h.callTool(token, 'delete_upstream', { sample_id: 4, confirm: true });
      expect(r.isError).toBe(false);
      expect(seenAtCall).toEqual(['attempt']);
      expect(h.store.audit.list({ limit: 5 }).rows[0].outcome).toBe('attempt');
      expect(allLogText()).toContain('AUDIT OUTCOME NOT RECORDED');
    } finally { h.store.audit.finish = finish; h.fake.reset(); }
  });

  it('returns image content blocks beside the JSON', async () => {
    const r = await h.callTool(token, 'get_picture', {});
    expect(r.content[1]).toMatchObject({ type: 'image', mimeType: 'image/png' });
  });

  it('the legacy initialize still works', async () => {
    expect((await post(h.url, legacyInit(), token)).status).toBe(200);
  });
});
