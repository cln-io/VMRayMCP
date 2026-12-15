/**
 * The briefing as an Agent Skill over MCP: the MCP Skills extension (SEP-2640, extension id
 * `io.modelcontextprotocol/skills`) through the SDK's own `@modelcontextprotocol/server/ext/skills`.
 *
 *   skill://vmray-mcp/SKILL.md       frontmatter (name, description) + the narrative   (= vmray-mcp/SKILL.md of the zip)
 *   skill://vmray-mcp/REFERENCE.md   the generated reference                           (= vmray-mcp/REFERENCE.md of the zip)
 *
 * The files come from the SAME generator and the same split as the skill-zip download (skills-doc.ts +
 * buildSkillFiles in skills-formats.ts), generated FOR THIS CALLER (only their tools), with delivery 'mcp': no time
 * stamp, so a caller gets the same bytes on every request. That matters because /mcp is stateless (one server per
 * HTTP request): skills/list and the later resources/read are separate requests, and the host verifies the read
 * against the digest the listing published. Digests and sizes are computed by the SDK's `skillEntry` from exactly
 * the strings `read` returns. The zip's README.md (install notes for the archive) is not part of the MCP skill.
 *
 * Access: the extension is attached by registerBriefing, i.e. only for a caller who passed /mcp's gates (bearer
 * token, MCP_USER_GROUP, rate limit) AND the `briefing` group's gate (switch, scope, user group). Anyone else gets
 * no capability, no skills/* methods and no skill:// resources. Logging: the access line of /mcp names the RPC
 * method; every file read adds one `skills served` line (what, user, bytes), as the HTTP routes do.
 */
import type { McpServer } from '@modelcontextprotocol/server';
import { skillEntry, SkillsExtension, type Skill, type SkillReadResult, type SkillSource } from '@modelcontextprotocol/server/ext/skills';
import { log, safe } from '../../log.js';
import type { Caller } from '../../mcp/auth.js';
import type { ServerDeps } from '../../mcp/registry.js';
import { SKILL_MCP_BASE, SKILL_MCP_REFERENCE_URI, SKILL_MCP_URI, SKILL_NAME, SKILL_REFERENCE_FILE } from './skill-uris.js';
import { buildSkillsDoc } from './skills-doc.js';
import { buildSkillFiles } from './skills-formats.js';
import { chooseMcpUrl } from './skills-url.js';

export interface McpSkillFiles {
  /** Paths under the skill folder → content (text). */
  files: Record<string, string>;
  entry: Skill;
}

/** The skill files for this caller, and their entry (frontmatter verbatim, digests, sizes). */
export async function buildMcpSkill(caller: Caller, deps: ServerDeps): Promise<McpSkillFiles> {
  // One URL source (skills-url.ts): MCP_RESOURCE_URL, which is always set when /mcp serves; no request headers here
  const { mcpUrl } = chooseMcpUrl(deps.config.mcp.resourceUrl, {}, undefined, deps.config.port);
  const doc = await buildSkillsDoc(caller, deps, { mcpUrl, delivery: 'mcp' });
  const built = buildSkillFiles(doc);
  const files: Record<string, string> = { 'SKILL.md': built.skillMd };
  if (built.reference !== null) files[SKILL_REFERENCE_FILE] = built.reference;
  const entry = await skillEntry(SKILL_NAME, files, { baseUri: SKILL_MCP_BASE });
  return { files, entry };
}

const sameUri = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

/** Serves this caller's skill on `server` (capability, skills/list, skills/get, skill:// resources). */
export function attachSkills(server: McpServer, caller: Caller, deps: ServerDeps): void {
  // One server = one HTTP request: build at most once per request, and only when a skills method or read asks
  let pending: Promise<McpSkillFiles> | null = null;
  const skill = (): Promise<McpSkillFiles> => (pending ??= buildMcpSkill(caller, deps));

  const source: SkillSource = {
    list: async () => ({ skills: [(await skill()).entry] }),
    get: async uri => (sameUri(uri, SKILL_MCP_URI) ? (await skill()).entry : undefined),
    read: async (uri): Promise<SkillReadResult | undefined> => {
      const path = sameUri(uri, SKILL_MCP_URI) ? 'SKILL.md' : sameUri(uri, SKILL_MCP_REFERENCE_URI) ? SKILL_REFERENCE_FILE : null;
      if (!path) return undefined;
      const text = (await skill()).files[path];
      if (text === undefined) return undefined; // REFERENCE.md is absent when the reference could not be built
      log.mcp.info('skills served', { what: `mcp:${path}`, audience: 'caller', user: safe(caller.username, 100), bytes: Buffer.byteLength(text, 'utf8') });
      return { text, mimeType: 'text/markdown' };
    },
    // resources/list shows the entry point only (static: listing never builds the document)
    listResources: async () => [{
      uri: SKILL_MCP_URI, name: `${SKILL_NAME}-skill`, title: 'Skill: VMRay MCP briefing (SKILL.md)',
      description: 'This server\'s briefing as an Agent Skill (MCP Skills extension); generated for you.', mimeType: 'text/markdown',
    }],
  };
  new SkillsExtension({
    source,
    // The SDK's warning is about our own entry (a skill:// URI and a rule), never caller input
    onWarning: w => log.mcp.warn('skills extension warning', { path: safe(w.path, 200), message: safe(w.message, 300) }),
  }).attach(server);
}
