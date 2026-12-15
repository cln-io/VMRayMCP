/**
 * Every group switched on at once: the full tool list, and for every tool that is not a read (derived from the
 * registry, not a hand list) the contract a client relies on: a `confirm` argument, the hints of its group, and an
 * audit row for a refused call. The per-tool safety matrix with VMRay replies is tests/tools/mutate-safety.test.ts;
 * this file proves that matrix leaves no non-read tool out.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { GROUP_NAMES, TOOL_GROUPS } from '../../src/groups.js';
import { ALL_TOOLS } from '../../src/tools/index.js';
import { startHarness, type Harness } from '../helpers/app.js';

const ALL_ON = Object.fromEntries(GROUP_NAMES.map(g => [`VMRAY_MCP_ENABLE_${g.toUpperCase()}`, 'true']));
const NON_READ = ALL_TOOLS.filter(t => t.kind !== 'read');

let h: Harness;
let token: string;
beforeAll(async () => { h = await startHarness(ALL_ON); token = await h.token(); });
afterAll(async () => { await h.close(); });

describe('all groups on', () => {
  it('lists every shipped tool exactly once (34)', async () => {
    const listed = await h.listTools(token);
    expect(listed.length).toBe(34);
    expect(listed.map(t => t.name).sort()).toEqual(ALL_TOOLS.map(t => t.name).sort());
  });

  it('every non-read tool takes confirm and carries the hints of its group; every read tool is read-only', async () => {
    const listed = new Map((await h.listTools(token)).map(t => [t.name, t]));
    expect(NON_READ.length).toBeGreaterThanOrEqual(7);
    for (const t of ALL_TOOLS) {
      const l = listed.get(t.name)!;
      const a = l.annotations as Record<string, boolean>;
      const g = TOOL_GROUPS[t.group];
      expect(`${t.name} kind=${t.kind}`).toBe(`${t.name} kind=${g.kind}`);
      expect(`${t.name} readOnly=${a.readOnlyHint}`).toBe(`${t.name} readOnly=${t.kind === 'read'}`);
      expect(`${t.name} destructive=${a.destructiveHint}`).toBe(`${t.name} destructive=${g.destructive}`);
      expect(`${t.name} openWorld=${a.openWorldHint}`).toBe(`${t.name} openWorld=${t.kind === 'submit'}`);
      const props = Object.keys(l.inputSchema?.properties ?? {});
      if (t.kind === 'read') expect(`${t.name}: ${props.includes('confirm')}`).toBe(`${t.name}: false`);
      else {
        expect(`${t.name}: ${props.includes('confirm')}`).toBe(`${t.name}: true`);
        // optional in the schema on purpose: a missing confirm answers confirmation_required (what to ask the user), not a schema error
        expect(`${t.name}: ${l.inputSchema.properties.confirm.type}`).toBe(`${t.name}: boolean`);
      }
    }
  });

  it.each(NON_READ.map(t => [t.name]))('%s without confirm sends nothing to VMRay and writes an audit row', async name => {
    h.fake.requests.length = 0;
    const r = await h.callTool(token, name, {});
    expect(r.json?.error).toMatch(/^(confirmation_required|invalid_argument)$/);
    expect(h.fake.requests).toHaveLength(0);
    expect(h.store.audit.list({ limit: 1 }).rows[0]).toMatchObject({ tool: name, outcome: 'refused' });
  });

  it('the mutate safety matrix covers every non-read tool', () => {
    const matrix = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '../tools/mutate-safety.test.ts'), 'utf8');
    for (const t of NON_READ) expect(matrix.includes(`name: '${t.name}'`) ? t.name : `${t.name} missing from mutate-safety CASES`).toBe(t.name);
  });
});
