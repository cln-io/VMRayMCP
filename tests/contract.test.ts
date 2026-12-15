/** Holds the docs equal to the code: generated blocks, the error table, the env table, the tool list. */
import { describe, expect, it } from '@jest/globals';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BLOCKS, extractBlock } from '../scripts/gen-groups.js';
import { ENV_VARS, knownEnvNames } from '../src/env-vars.js';
import { GROUP_NAMES } from '../src/groups.js';
import { ERROR_CODES } from '../src/mcp/errors.js';
import { validateTools } from '../src/mcp/registry.js';
import { ALL_TOOLS, TOOL_FOLDERS } from '../src/tools/index.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f: string): string => fs.readFileSync(path.join(root, f), 'utf8');

describe('generated blocks', () => {
  it.each(BLOCKS.map(b => [b[0], b[1], b] as const))('%s %s is up to date (npm run gen:groups)', (_f, _b, [file, begin, end, body]) => {
    expect(extractBlock(read(file), begin, end)).toBe(body());
  });
});

describe('error vocabulary', () => {
  it('docs/CONTRACT.md §5.2 lists exactly ERROR_CODES', () => {
    const doc = read('docs/CONTRACT.md');
    const section = doc.slice(doc.indexOf('### 5.2 Errors'), doc.indexOf('## 6.'));
    const codes = [...section.matchAll(/^\| `([a-z_]+)` \|/gm)].map(m => m[1]);
    expect(codes.sort()).toEqual(Object.keys(ERROR_CODES).sort());
  });
  it('docs/topics/errors.md names every code', () => {
    const t = read('docs/topics/errors.md');
    for (const c of Object.keys(ERROR_CODES)) expect(t).toContain(`\`${c}\``);
  });
});

describe('environment', () => {
  it('every variable the source reads is in ENV_VARS (or a derived group variable), and every listed one is read', () => {
    const files: string[] = [];
    const walk = (d: string): void => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith('.ts')) files.push(p); } };
    walk(path.join(root, 'src'));
    const src = files.filter(f => !f.endsWith('env-vars.ts')).map(f => fs.readFileSync(f, 'utf8')).join('\n');
    const read = new Set([...src.matchAll(/env(?:\.|\[')([A-Z][A-Z0-9_]+)|'((?:MCP|VMRAY|PORT)[A-Z0-9_]*)'/g)].map(m => m[1] ?? m[2]));
    const known = knownEnvNames();
    for (const name of read) expect(known.has(name) ? name : `unlisted: ${name}`).toBe(name);
    const proxy = new Set(['HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY']); // read by undici's EnvHttpProxyAgent
    for (const v of ENV_VARS) if (!proxy.has(v.name)) expect(read.has(v.name) ? v.name : `listed but never read: ${v.name}`).toBe(v.name);
  });
});

describe('tools', () => {
  it('every shipped tool validates and sits in the folder of its group', () => {
    validateTools(ALL_TOOLS);
    for (const [folder, tools] of Object.entries(TOOL_FOLDERS)) {
      for (const t of tools) expect(`${t.name}:${t.group}`).toBe(`${t.name}:${folder}`);
    }
  });
  it('every group has a folder index and TOOLS-PLAN names every group', () => {
    const plan = read('docs/TOOLS-PLAN.md');
    for (const g of GROUP_NAMES) {
      expect(fs.existsSync(path.join(root, 'src/tools', g, 'index.ts')) ? g : `missing src/tools/${g}/index.ts`).toBe(g);
      expect(plan).toContain(`## ${g} (`);
    }
  });
  it('docs/TOOLS-PLAN.md (as built) lists exactly the registry: every tool once, under its group, with its kind', () => {
    const rows: string[] = [];
    let group: string | null = null;
    for (const line of read('docs/TOOLS-PLAN.md').split('\n')) {
      const h = /^## (\w+) \(/.exec(line);
      if (h) { group = h[1]; continue; }
      if (/^## /.test(line)) { group = null; continue; }
      const r = /^\| `([a-z_0-9]+)` \| (\w+) \|/.exec(line);
      if (group && r) rows.push(`${r[1]}:${group}:${r[2]}`);
    }
    expect(rows.sort()).toEqual(ALL_TOOLS.map(t => `${t.name}:${t.group}:${t.kind}`).sort());
  });
  it('`next` is never a list of suggestions (CONTRACT §5.1: next = the next-page call or null, follow_up = other calls)', () => {
    const files: string[] = [];
    const walk = (d: string): void => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith('.ts')) files.push(p); } };
    walk(path.join(root, 'src/tools'));
    const bad = /\bnext:\s*\[|\bnext\.push\(|\bnext:\s*string\[\]|\.next\s*=\s*\[|\bnext\s*:\s*(?:followUp|suggest)/;
    for (const f of files) {
      const hit = fs.readFileSync(f, 'utf8').split('\n').findIndex(l => bad.test(l));
      expect(hit === -1 ? path.relative(root, f) : `${path.relative(root, f)}:${hit + 1}`).toBe(path.relative(root, f));
    }
  });
});
