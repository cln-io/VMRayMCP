/**
 * npm run gen:groups — rewrites the generated blocks of docs/CONTRACT.md, README.md and .env.example from
 * src/groups.ts, src/env-vars.ts and the tool registry (tests/contract.test.ts fails while they differ).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ENV_GEN_BEGIN, ENV_GEN_END, GEN_BEGIN, GEN_END, groupsEnvExample, groupsMarkdown } from '../src/groups.js';
import { ENV_FILE_BEGIN, ENV_FILE_END, ENV_TABLE_BEGIN, ENV_TABLE_END, envFile, envMarkdown } from '../src/env-vars.js';
import { TOOLS_GEN_BEGIN, TOOLS_GEN_END, toolsMarkdown } from '../src/tools/catalog-markdown.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Every generated block: [file, begin marker, end marker, body]. tests/contract.test.ts checks the same list. */
export const BLOCKS: ReadonlyArray<readonly [string, string, string, () => string]> = [
  ['docs/CONTRACT.md', GEN_BEGIN, GEN_END, groupsMarkdown],
  ['docs/CONTRACT.md', ENV_TABLE_BEGIN, ENV_TABLE_END, envMarkdown],
  ['README.md', GEN_BEGIN, GEN_END, groupsMarkdown],
  ['README.md', TOOLS_GEN_BEGIN, TOOLS_GEN_END, toolsMarkdown],
  ['.env.example', ENV_FILE_BEGIN, ENV_FILE_END, envFile],
  ['.env.example', ENV_GEN_BEGIN, ENV_GEN_END, groupsEnvExample],
];

export function extractBlock(text: string, begin: string, end: string): string | null {
  const a = text.indexOf(begin);
  const b = text.indexOf(end);
  return a < 0 || b < a ? null : text.slice(a + begin.length + 1, b - 1);
}

export function replaceBlock(text: string, begin: string, end: string, body: string, file: string): string {
  const a = text.indexOf(begin);
  const b = text.indexOf(end);
  if (a < 0 || b < a) throw new Error(`${file}: generated block markers missing`);
  return `${text.slice(0, a + begin.length)}\n${body}\n${text.slice(b)}`;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  for (const [file, begin, end, body] of BLOCKS) {
    const p = path.join(root, file);
    fs.writeFileSync(p, replaceBlock(fs.readFileSync(p, 'utf8'), begin, end, body(), file));
    process.stdout.write(`updated ${file}\n`);
  }
}
