/**
 * The briefing as an Agent Skill over MCP (MCP Skills extension, SEP-2640; src/tools/briefing/skills-mcp.ts):
 * the capability is declared (both protocol eras), skills/list and skills/get carry an entry whose digests and
 * sizes match the bytes resources/read serves, the frontmatter name equals the URI segment, the content is the
 * skill-zip's SKILL.md / REFERENCE.md, the bytes are the same on every (stateless) request, the instructions point
 * at the skill, and nobody who may not read the briefing gets any of it.
 */
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { parse as parseYaml } from 'yaml';
import { SKILLS_EXTENSION_ID } from '@modelcontextprotocol/server/ext/skills';
import { SKILL_MCP_REFERENCE_URI, SKILL_MCP_URI, SKILL_NAME } from '../../src/tools/briefing/skill-uris.js';
import { buildMcpSkill } from '../../src/tools/briefing/skills-mcp.js';
import { SKILL_POINTER } from '../../src/mcp/server.js';
import { legacyInit, LEGACY_VERSION, modern, post, rpcBody, startHarness, type Harness } from '../helpers/app.js';
import { capturedLogs, clearLogs } from '../helpers/logs.js';

const sha256 = (text: string): string => `sha256:${crypto.createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex')}`;

async function rpc(h: Harness, token: string, method: string, params: Record<string, unknown> = {}): Promise<any> {
  const m = modern(method, params);
  return rpcBody(await post(h.url, m.body, token, m.headers));
}

describe('the skill over MCP', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true' }); });
  afterAll(async () => { await h.close(); });

  it('declares the extension and points at the skill in the instructions (2026-07-28 and 2025-11-25)', async () => {
    const t = await h.token();
    const discover = await rpc(h, t, 'server/discover');
    expect(discover.result.capabilities.extensions?.[SKILLS_EXTENSION_ID]).toEqual({});
    expect(discover.result.capabilities.resources).toBeDefined();
    expect(discover.result.instructions).toContain(SKILL_MCP_URI);
    expect(discover.result.instructions.endsWith(SKILL_POINTER)).toBe(true);
    const init = rpcBody(await post(h.url, legacyInit(), t, { 'MCP-Protocol-Version': LEGACY_VERSION }));
    expect(init.result.capabilities.extensions?.[SKILLS_EXTENSION_ID]).toEqual({});
    expect(init.result.instructions).toContain(SKILL_MCP_URI);
  });

  it('skills/list publishes one skill whose digests and sizes match what resources/read serves', async () => {
    const t = await h.token();
    const list = await rpc(h, t, 'skills/list');
    expect(list.error).toBeUndefined();
    expect(list.result.skills).toHaveLength(1);
    const skill = list.result.skills[0];
    expect(skill.uri).toBe(SKILL_MCP_URI);
    // The segment before SKILL.md equals the frontmatter name
    expect(new URL(skill.uri).host).toBe(skill.frontmatter.name);
    expect(skill.frontmatter.name).toBe(SKILL_NAME);
    expect(skill.frontmatter.description).toContain(h.config.mcp.resourceUrl);
    expect(skill.resources.map((r: { uri: string }) => r.uri).sort()).toEqual([SKILL_MCP_REFERENCE_URI, SKILL_MCP_URI].sort());

    // Each read is its own HTTP request = its own server: the bytes must still match the listing
    for (const r of skill.resources as Array<{ uri: string; digest: string; size: number }>) {
      const read = await rpc(h, t, 'resources/read', { uri: r.uri });
      const c = read.result.contents[0];
      expect(c.uri).toBe(r.uri);
      expect(c.mimeType).toBe('text/markdown');
      expect(sha256(c.text)).toBe(r.digest);
      expect(Buffer.byteLength(c.text, 'utf8')).toBe(r.size);
    }

    // The frontmatter of the served SKILL.md is the entry's frontmatter, verbatim
    const md = (await rpc(h, t, 'resources/read', { uri: SKILL_MCP_URI })).result.contents[0].text as string;
    const fm = /^---\n([\s\S]*?)\n---\n/.exec(md);
    expect(parseYaml(fm![1])).toEqual(skill.frontmatter);
    expect(md).toContain('## 5. Tools by task');
    expect(md).toContain('Served over MCP for the signed-in user');
    expect(md).not.toMatch(/Generated \d{4}-/);
    const ref = (await rpc(h, t, 'resources/read', { uri: SKILL_MCP_REFERENCE_URI })).result.contents[0].text as string;
    expect(ref).toContain('### get_sample');
    expect(h.fake.requests).toHaveLength(0);
  });

  it('skills/get returns the same entry; unknown skill URIs are refused', async () => {
    const t = await h.token();
    const listed = (await rpc(h, t, 'skills/list')).result.skills[0];
    const got = await rpc(h, t, 'skills/get', { uri: SKILL_MCP_URI });
    expect(got.result.skill).toEqual(listed);
    expect((await rpc(h, t, 'skills/get', { uri: 'skill://other/SKILL.md' })).error).toBeDefined();
    expect((await rpc(h, t, 'resources/read', { uri: `skill://${SKILL_NAME}/README.md` })).error).toBeDefined();
  });

  it('is the skill-zip content of the same generator for that caller', async () => {
    const built = await buildMcpSkill((await import('../../src/selftest.js')).fullCaller(h.deps), h.deps);
    expect(built.files['SKILL.md'].startsWith('---\nname: vmray-mcp\n')).toBe(true);
    expect(built.entry.uri).toBe(SKILL_MCP_URI);
    // Same caller, same bytes: a client's approval stays valid until the content really changes
    const again = await buildMcpSkill((await import('../../src/selftest.js')).fullCaller(h.deps), h.deps);
    expect(again.entry).toEqual(built.entry);
  });

  it('lists SKILL.md in resources/list and logs each served file without its text', async () => {
    const t = await h.token();
    const res = (await rpc(h, t, 'resources/list')).result.resources.map((r: { uri: string }) => r.uri);
    expect(res).toContain(SKILL_MCP_URI);
    expect(res).toContain('vmray://briefing/skills.md');
    clearLogs();
    await rpc(h, t, 'resources/read', { uri: SKILL_MCP_URI });
    const served = capturedLogs().filter(l => l.msg === 'skills served');
    expect(served).toHaveLength(1);
    expect(served[0]).toMatchObject({ what: 'mcp:SKILL.md', user: 'alice' });
    const access = capturedLogs().filter(l => l.msg === 'request' && l.rpc === 'resources/read');
    expect(access).toHaveLength(1);
  });

  it('a caller who may not use the endpoint or the briefing gets none of it', async () => {
    const g = await startHarness({ MCP_USER_GROUP: 'vmray-users' });
    try {
      const m = modern('skills/list');
      expect((await post(g.url, m.body, await g.token(), m.headers)).status).toBe(403);
      expect((await post(g.url, m.body, null, m.headers)).status).toBe(401);
      const r = modern('resources/read', { uri: SKILL_MCP_URI });
      expect((await post(g.url, r.body, await g.token(), r.headers)).status).toBe(403);
    } finally { await g.close(); }
    const restricted = await startHarness({ VMRAY_MCP_USER_GROUP_BRIEFING: 'vmray-briefing' });
    try {
      const t = await restricted.token();
      const discover = await rpc(restricted, t, 'server/discover');
      expect(discover.result.capabilities.extensions?.[SKILLS_EXTENSION_ID]).toBeUndefined();
      expect(discover.result.instructions).not.toContain('skill://');
      expect((await rpc(restricted, t, 'skills/list')).error).toBeDefined();
      expect((await rpc(restricted, t, 'resources/read', { uri: SKILL_MCP_URI })).error).toBeDefined();
      // In the group: served
      const ok = await restricted.token({ groups: ['vmray-briefing'] });
      expect((await rpc(restricted, ok, 'skills/list')).result.skills).toHaveLength(1);
    } finally { await restricted.close(); }
    const off = await startHarness({ VMRAY_MCP_ENABLE_BRIEFING: 'false' });
    try {
      expect((await rpc(off, await off.token(), 'skills/list')).error).toBeDefined();
    } finally { await off.close(); }
  });
});
