/**
 * Tool GROUPS: THE table of every group, its default and its kind. Each tool declares `group`; whether it is
 * registered is decided by its group's switch, never by a hand-kept tool list.
 *
 *   VMRAY_MCP_ENABLE_<GROUP>      true/false (true/1/yes/on, any case); default from this table
 *   VMRAY_MCP_SCOPE_<GROUP>       optional: OAuth scope the caller's token must also carry for this group
 *   VMRAY_MCP_USER_GROUP_<GROUP>  optional: identity-provider group the caller must also be in
 *
 * A tool of a disabled group is not registered (absent from tools/list). A tool naming a group that is not in this
 * table fails validateTools() (startup, and the contract test). An env switch naming an unknown group is a
 * configuration error (fail closed: /mcp answers 503). The env tables in docs/CONTRACT.md, .env.example and
 * README.md are generated from this table (`npm run gen:groups`) and held equal by tests/contract.test.ts.
 */
export type ToolKind = 'read' | 'submit' | 'manage';

export interface GroupSpec {
  default: boolean;
  /** Every tool of the group has this kind (read = no VMRay state change; submit spends quota; manage changes state). */
  kind: ToolKind;
  /** Tools of the group are destructive (destructiveHint: true; must be declared on each tool). */
  destructive: boolean;
  /** Write an audit row for every call even though the kind is read (egress of sensitive bytes). */
  audit: boolean;
  description: string;
}

export const TOOL_GROUPS = {
  samples: { default: true, kind: 'read', destructive: false, audit: false, description: 'sample lookups (hash, id, URL), search, child-sample tree' },
  analyses: { default: true, kind: 'read', destructive: false, audit: false, description: 'submissions, analyses, jobs, VTIs, IOCs, MITRE, summaries' },
  media: { default: true, kind: 'read', destructive: false, audit: false, description: 'screenshots (image content) and bounded report/archive access' },
  quota: { default: true, kind: 'read', destructive: false, audit: false, description: 'quota and billing reads (free)' },
  local: { default: true, kind: 'read', destructive: false, audit: false, description: 'local history, cache statistics, audit-trail reads' },
  briefing: { default: true, kind: 'read', destructive: false, audit: false, description: 'documentation topics and briefing resources' },
  submit: { default: false, kind: 'submit', destructive: false, audit: true, description: 'submit URLs, files and emails (spends quota; includes re-analysis)' },
  tags: { default: false, kind: 'manage', destructive: false, audit: true, description: 'add and remove tags on analyses and submissions' },
  delete: { default: false, kind: 'manage', destructive: true, audit: true, description: 'delete submissions (irreversible)' },
  downloads: { default: false, kind: 'read', destructive: false, audit: true, description: 'anything that returns sample or dropped-file bytes (live malware)' },
} as const satisfies Record<string, GroupSpec>;

export type ToolGroup = keyof typeof TOOL_GROUPS;
export const GROUP_NAMES = Object.keys(TOOL_GROUPS) as ToolGroup[];

export function isToolGroup(name: string): name is ToolGroup {
  return Object.hasOwn(TOOL_GROUPS, name);
}

export const enableVar = (g: string): string => `VMRAY_MCP_ENABLE_${g.toUpperCase()}`;
export const scopeVar = (g: string): string => `VMRAY_MCP_SCOPE_${g.toUpperCase()}`;
export const userGroupVar = (g: string): string => `VMRAY_MCP_USER_GROUP_${g.toUpperCase()}`;

/** Every generated block lives between these markers in the docs that carry it. */
export const GEN_BEGIN = '<!-- BEGIN GENERATED: tool groups (npm run gen:groups) -->';
export const GEN_END = '<!-- END GENERATED: tool groups -->';
export const ENV_GEN_BEGIN = '# BEGIN GENERATED: tool groups (npm run gen:groups)';
export const ENV_GEN_END = '# END GENERATED: tool groups';

/** The markdown table of docs/CONTRACT.md and README.md. */
export function groupsMarkdown(): string {
  const rows = GROUP_NAMES.map(g => {
    const s: GroupSpec = TOOL_GROUPS[g];
    return `| \`${g}\` | \`${enableVar(g)}\` | ${s.default ? 'on' : 'off'} | ${s.kind}${s.destructive ? ', destructive' : ''}${s.kind !== 'read' || s.audit ? ', audited' : ''} | ${s.description} |`;
  });
  return [
    '| Group | Switch | Default | Kind | Tools |',
    '|---|---|---|---|---|',
    ...rows,
    '',
    `Each group also takes \`VMRAY_MCP_SCOPE_<GROUP>\` (an OAuth scope the token must carry) and \`VMRAY_MCP_USER_GROUP_<GROUP>\` (an identity-provider group the caller must be in), both optional. Non-read groups always need \`confirm: true\` per call.`,
  ].join('\n');
}

/** The block of .env.example. */
export function groupsEnvExample(): string {
  return GROUP_NAMES.map(g => {
    const s: GroupSpec = TOOL_GROUPS[g];
    return [`# ${g}: ${s.description} (${s.kind}${s.destructive ? ', destructive' : ''}; default ${s.default ? 'on' : 'off'})`,
      `#${enableVar(g)}=${s.default}`, `#${scopeVar(g)}=`, `#${userGroupVar(g)}=`].join('\n');
  }).join('\n');
}
