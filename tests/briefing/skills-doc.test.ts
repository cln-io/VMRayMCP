/**
 * The SKILLS.md generator: plan + live-registry coverage of the narrative, per-caller filtering (a disabled group's
 * tools are absent), no secret or setting value in any output, the reference-unavailable path, and the prompts /
 * resource / get_skills tool that carry it.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { z } from 'zod';
import { GROUP_NAMES, isToolGroup } from '../../src/groups.js';
import { defineTool, type AnyTool } from '../../src/mcp/registry.js';
import { ALL_TOOLS } from '../../src/tools/index.js';
import { buildSkillsDoc, REFERENCE_HEADING, splitSkillsMarkdown } from '../../src/tools/briefing/skills-doc.js';
import { PROMPT_GUIDE, TOOL_GUIDE } from '../../src/tools/briefing/skills-guide.js';
import { fullCaller } from '../../src/selftest.js';
import { modern, post, rpcBody, startHarness, type Harness } from '../helpers/app.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const ALL_ON = Object.fromEntries(GROUP_NAMES.map(g => [`VMRAY_MCP_ENABLE_${g.toUpperCase()}`, 'true']));
const TOOL_RE = /^(get|list|search|submit|reanalyze|delete|add|remove|set|cancel|download)_[a-z0-9_]+$/;

/** Every tool of docs/TOOLS-PLAN.md by planned name and group ("do not build" rows and prompt rows excluded). */
function plannedTools(): Array<{ name: string; group: string }> {
  const text = fs.readFileSync(path.join(ROOT, 'docs/TOOLS-PLAN.md'), 'utf8');
  const out: Array<{ name: string; group: string }> = [];
  let group = '';
  for (const line of text.split('\n')) {
    const h = /^## (\w+)/.exec(line);
    if (h) { group = h[1]; continue; }
    if (!line.startsWith('|') || !isToolGroup(group)) continue;
    const cells = line.split('|').map(c => c.trim());
    if (/do not build/i.test(line) || /^prompts?\b/i.test(cells[2] ?? '') || /^prompts?\b/i.test(cells[1] ?? '')) continue;
    for (const m of (cells[1] ?? '').matchAll(/`([a-z_0-9]+)`/g)) if (TOOL_RE.test(m[1])) out.push({ name: m[1], group });
  }
  return out;
}

function plannedPrompts(): string[] {
  const text = fs.readFileSync(path.join(ROOT, 'docs/TOOLS-PLAN.md'), 'utf8');
  const row = text.split('\n').find(l => /^\|\s*prompts\b/.test(l)) ?? '';
  return [...row.split('|')[1].matchAll(/`([a-z_0-9]+)`/g)].map(m => m[1]);
}

describe('narrative coverage', () => {
  it('every tool of TOOLS-PLAN has guidance by its planned name and group, and no guidance is stale', () => {
    const planned = plannedTools();
    expect(planned.length).toBeGreaterThan(30);
    for (const p of planned) expect(TOOL_GUIDE[p.name] ? `${p.name}:${TOOL_GUIDE[p.name].group}` : `no guidance: ${p.name}`).toBe(`${p.name}:${p.group}`);
    const names = new Set(planned.map(p => p.name));
    for (const n of Object.keys(TOOL_GUIDE)) expect(names.has(n) ? n : `guidance for an unplanned tool: ${n}`).toBe(n);
    for (const p of plannedPrompts()) expect(PROMPT_GUIDE[p] ? p : `no guidance for prompt ${p}`).toBe(p);
  });

  it('every tool in the LIVE registry has guidance in its own group', () => {
    for (const t of ALL_TOOLS) expect(TOOL_GUIDE[t.name]?.group ?? `no narrative guidance: ${t.name}`).toBe(t.group);
  });
});

describe('the document for a caller with every group on', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness({ ...ALL_ON, VMRAY_MCP_SELFTEST_TOKEN: 'selftest-secret-token-0123456789' }); });
  afterAll(async () => { await h.close(); });

  it('names every registered tool in the narrative and in the reference', async () => {
    const doc = await buildSkillsDoc(fullCaller(h.deps), h.deps, { mcpUrl: h.config.mcp.resourceUrl });
    expect(doc.referenceAvailable).toBe(true);
    expect(doc.missingGuidance).toEqual([]);
    expect(doc.tools.sort()).toEqual(ALL_TOOLS.map(t => t.name).sort());
    const { narrative, reference } = splitSkillsMarkdown(doc.markdown);
    expect(reference).toContain(REFERENCE_HEADING);
    for (const t of ALL_TOOLS) {
      expect(narrative.includes(`\`${t.name}\``) ? t.name : `not in narrative: ${t.name}`).toBe(t.name);
      expect(reference!.includes(`### ${t.name}\n`) ? t.name : `not in reference: ${t.name}`).toBe(t.name);
    }
    expect(doc.markdown).toContain('Nothing: every tool group is available to you.');
    expect(doc.prompts).toEqual(expect.arrayContaining(['triage_hash', 'explain_verdict', 'hunt_iocs', 'submit_and_follow']));
    expect(doc.markdown).toContain('max_recursive_samples');
    expect(doc.markdown).toContain('sample_vti_score');
    expect(h.fake.requests).toHaveLength(0);
  });

  it('carries no secret and no setting value other than the MCP URL', async () => {
    const doc = await buildSkillsDoc(fullCaller(h.deps), h.deps, { mcpUrl: h.config.mcp.resourceUrl });
    for (const v of [h.config.vmray.apiKey, h.config.selftestToken, h.config.vmray.baseUrl, h.config.mcp.jwksUrl, h.config.mcp.issuer, '127.0.0.1']) {
      expect(doc.markdown.includes(v) ? `leaked: ${v}` : 'clean').toBe('clean');
    }
  });
});

describe('a disabled or forbidden group', () => {
  it('default deployment: submit/tags/delete/downloads tools absent, switched off said plainly', async () => {
    const h = await startHarness();
    try {
      const caller = { username: 'alice', sub: 'u-123', groups: [], scopes: ['vmray-mcp'], clientId: 'c' };
      const doc = await buildSkillsDoc(caller, h.deps, { mcpUrl: h.config.mcp.resourceUrl });
      // The narrative never names them; the reference has no section for them (another tool's description may
      // still mention one in passing, which is that tool's text, not a listing)
      const { narrative, reference } = splitSkillsMarkdown(doc.markdown);
      for (const t of ALL_TOOLS.filter(x => ['submit', 'tags', 'delete', 'downloads'].includes(x.group))) {
        expect(doc.tools).not.toContain(t.name);
        expect(narrative.includes(t.name) ? `in narrative: ${t.name}` : 'absent').toBe('absent');
        expect(reference!.includes(`### ${t.name}\n`) ? `in reference: ${t.name}` : 'absent').toBe('absent');
      }
      expect(doc.markdown).toContain('**Submitting is switched off for you.**');
      expect(doc.markdown).toContain('switched off in this deployment');
      expect(doc.prompts).not.toContain('submit_and_follow');
      expect(doc.groupsUnavailable.map(g => g.group)).toEqual(expect.arrayContaining(['submit', 'tags', 'delete', 'downloads']));
    } finally { await h.close(); }
  });

  it('enabled but not permitted: absent, and the reason is the permission', async () => {
    const h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_USER_GROUP_SUBMIT: 'vmray-submitters' });
    try {
      const caller = { username: 'alice', sub: 'u-123', groups: ['analysts'], scopes: ['vmray-mcp'], clientId: 'c' };
      const doc = await buildSkillsDoc(caller, h.deps, { mcpUrl: h.config.mcp.resourceUrl });
      expect(doc.tools).not.toContain('submit_url');
      expect(doc.groupsUnavailable).toContainEqual({ group: 'submit', reason: 'not_permitted' });
      expect(doc.markdown).toContain('your account lacks the permission');
      const allowed = await buildSkillsDoc({ ...caller, groups: ['vmray-submitters'] }, h.deps, { mcpUrl: h.config.mcp.resourceUrl });
      expect(allowed.tools).toContain('submit_url');
      expect(allowed.markdown).toContain('## 8. The cost of submitting');
    } finally { await h.close(); }
  });
});

describe('reference unavailable', () => {
  it('renders a marked section instead of throwing, the narrative still from the registry', async () => {
    const h = await startHarness();
    try {
      const broken = defineTool({ name: 'get_broken', title: 'x', description: 'x', input: undefined as unknown as z.ZodObject, group: 'samples', kind: 'read', handler: async () => ({}) });
      const tools: AnyTool[] = [...ALL_TOOLS.filter(t => t.group === 'samples'), broken];
      const doc = await buildSkillsDoc(fullCaller(h.deps), h.deps, { mcpUrl: h.config.mcp.resourceUrl, tools });
      expect(doc.referenceAvailable).toBe(false);
      expect(doc.markdown).toContain('REFERENCE UNAVAILABLE');
      expect(doc.missingGuidance).toEqual(['get_broken']);
      expect(doc.markdown).toContain('Tools without narrative guidance yet');
    } finally { await h.close(); }
  });
});

describe('carried by MCP: get_skills, the resource, the prompts', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true' }); });
  afterAll(async () => { await h.close(); });

  it('get_skills pages through the narrative and the reference', async () => {
    const t = await h.token();
    const first = await h.callTool(t, 'get_skills', { max_chars: 1000 });
    expect(first.isError).toBe(false);
    expect(first.json.markdown).toContain('# VMRay MCP server: briefing');
    expect(first.json.next_offset).toBe(1000);
    const rest = await h.callTool(t, 'get_skills', { offset: first.json.next_offset, max_chars: 20000 });
    expect(rest.json.offset).toBe(1000);
    const ref = await h.callTool(t, 'get_skills', { part: 'reference', max_chars: 20000 });
    expect(ref.json.markdown.startsWith(REFERENCE_HEADING)).toBe(true);
    expect(h.fake.requests).toHaveLength(0);
  });

  it('serves vmray://briefing/skills.md and the prompts', async () => {
    const t = await h.token();
    const read = modern('resources/read', { uri: 'vmray://briefing/skills.md' });
    expect(rpcBody(await post(h.url, read.body, t, read.headers)).result.contents[0].text).toContain('## 5. Tools by task');
    const list = modern('prompts/list');
    const names = rpcBody(await post(h.url, list.body, t, list.headers)).result.prompts.map((p: { name: string }) => p.name);
    expect(names.sort()).toEqual(['explain_verdict', 'hunt_iocs', 'submit_and_follow', 'triage_hash']);
    const get = modern('prompts/get', { name: 'triage_hash', arguments: { hash: 'a'.repeat(64) } });
    const msg = rpcBody(await post(h.url, get.body, t, get.headers)).result.messages[0].content.text;
    expect(msg).toContain('get_sample { hash }');
    expect(msg).toContain('NOT clean');
  });

  it('a caller without submit gets no submit_and_follow prompt', async () => {
    const off = await startHarness();
    try {
      const list = modern('prompts/list');
      const names = rpcBody(await post(off.url, list.body, await off.token(), list.headers)).result.prompts.map((p: { name: string }) => p.name);
      expect(names).not.toContain('submit_and_follow');
    } finally { await off.close(); }
  });
});
