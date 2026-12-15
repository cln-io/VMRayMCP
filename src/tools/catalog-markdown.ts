/**
 * The README's tool list, generated from the registry (npm run gen:groups; tests/contract.test.ts holds the README
 * equal). One table per group in GROUP_NAMES order: tool, kind, hints a client sees, title.
 */
import { GROUP_NAMES, TOOL_GROUPS } from '../groups.js';
import { ALL_TOOLS } from './index.js';

export const TOOLS_GEN_BEGIN = '<!-- BEGIN GENERATED: tool list (npm run gen:groups) -->';
export const TOOLS_GEN_END = '<!-- END GENERATED: tool list -->';

export function toolsMarkdown(): string {
  const out: string[] = [`${ALL_TOOLS.length} tools. Endpoints and how sure each one is: docs/TOOLS-PLAN.md.`];
  for (const g of GROUP_NAMES) {
    const tools = ALL_TOOLS.filter(t => t.group === g).sort((a, b) => a.name.localeCompare(b.name));
    const spec = TOOL_GROUPS[g];
    out.push('', `**${g}** (${spec.default ? 'on' : 'off'} by default; ${spec.kind}${spec.destructive ? ', destructive' : ''}): ${tools.length} tool${tools.length === 1 ? '' : 's'}`);
    if (tools.length === 0) { out.push('', '_No tools: the group exists so that such a tool would be off by default and audited._'); continue; }
    out.push('', '| Tool | Kind | Notes | What it does |', '|---|---|---|---|');
    for (const t of tools) {
      const notes = t.kind === 'read' ? '' : ['`confirm: true`', t.destructive ? 'destructive' : '', t.idempotent ? 'idempotent' : ''].filter(Boolean).join(', ');
      out.push(`| \`${t.name}\` | ${t.kind} | ${notes} | ${t.title} |`);
    }
  }
  return out.join('\n');
}
