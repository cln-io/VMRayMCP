/**
 * SKILLS.md download formats (GET /skills/download?format=<key>). SKILLS_FORMATS is the ONLY list: GET /skills
 * serves it as `formats[]`. Every builder is pure over the already generated document, so a download is exactly
 * the text GET /skills.md shows.
 *
 *  - md / txt: the document as is (project knowledge / a system-prompt field that takes plain text).
 *  - skill-zip / skill: an Agent Skill archive (claude.ai Skills, Claude Code `.claude/skills/<name>/`, LibreChat
 *    Skills): `<name>/SKILL.md` with YAML frontmatter `name` + a third-person `description`, the generated
 *    reference split into `REFERENCE.md`, and an install `README.md`. Written by a tiny STORED (uncompressed) zip
 *    writer with node:zlib's crc32: no archive dependency, nothing native.
 *  - librechat-yaml: a librechat.yaml `mcpServers` block (Streamable HTTP, OAuth) with the document as
 *    `serverInstructions`, built with the pure-JS `yaml` package.
 *
 * What goes into a download besides the document: the MCP URL, and for the LibreChat block only what the public
 * protected-resource metadata already publishes (the issuer, the scopes). Never a secret, the VMRay base URL or
 * the JWKS URL.
 */
import zlib from 'node:zlib';
import { Document, isMap, isScalar, Scalar, stringify as stringifyYaml } from 'yaml';
import { splitSkillsMarkdown, type SkillsDoc } from './skills-doc.js';
import { SKILL_NAME, SKILL_REFERENCE_FILE } from './skill-uris.js';

export type SkillsFormatKey = 'md' | 'txt' | 'skill-zip' | 'skill' | 'librechat-yaml';

export interface SkillsFormat {
  key: SkillsFormatKey;
  label: string;
  filename: string;
  contentType: string;
  description: string;
}

export const SKILLS_FORMATS: readonly SkillsFormat[] = Object.freeze([
  { key: 'md', label: 'Markdown (SKILLS.md)', filename: 'VMRAY-MCP-SKILLS.md', contentType: 'text/markdown; charset=utf-8', description: 'The document as is: paste it into project knowledge or a system prompt.' },
  { key: 'txt', label: 'System prompt (.txt)', filename: 'vmray-mcp-system-prompt.txt', contentType: 'text/plain; charset=utf-8', description: 'The same text as .txt, for fields and uploads that only take plain text.' },
  { key: 'skill-zip', label: 'Agent Skill (.zip)', filename: 'vmray-mcp-skill.zip', contentType: 'application/zip', description: 'vmray-mcp/SKILL.md (guidance), REFERENCE.md (generated tool reference), README.md (install notes).' },
  { key: 'skill', label: 'Agent Skill (.skill)', filename: 'vmray-mcp.skill', contentType: 'application/zip', description: 'The same archive with the .skill extension, for uploaders that ask for it.' },
  { key: 'librechat-yaml', label: 'LibreChat MCP server (.yaml)', filename: 'librechat-vmray-mcp.yaml', contentType: 'application/yaml; charset=utf-8', description: 'A librechat.yaml mcpServers block (Streamable HTTP, OAuth) with this document as serverInstructions.' },
]);

export function isSkillsFormatKey(v: unknown): v is SkillsFormatKey {
  return typeof v === 'string' && SKILLS_FORMATS.some(f => f.key === v);
}

export function getSkillsFormat(key: SkillsFormatKey): SkillsFormat {
  const f = SKILLS_FORMATS.find(x => x.key === key);
  if (!f) throw new Error(`unknown skills format: ${key}`);
  return f;
}

// ---------------------------------------------------------------------------- Agent Skill

export { SKILL_NAME, SKILL_REFERENCE_FILE };
const SKILL_DESCRIPTION_MAX = 1024;

export function skillDescription(mcpUrl: string): string {
  const d = `Looks up, explains and (when enabled) submits files and URLs in a VMRay malware sandbox through the MCP server at ${mcpUrl}. `
    + 'Use when the user asks about a hash, a sample, a suspicious URL or email, a sandbox verdict, screenshots or VMRay quota.';
  return d.length <= SKILL_DESCRIPTION_MAX ? d : d.slice(0, SKILL_DESCRIPTION_MAX);
}

export function buildSkillFrontmatter(mcpUrl: string): string {
  return `---\n${stringifyYaml({ name: SKILL_NAME, description: skillDescription(mcpUrl) }, { lineWidth: 0 })}---\n`;
}

const withNewline = (t: string): string => (t.endsWith('\n') ? t : `${t}\n`);

export function buildSkillFiles(doc: SkillsDoc): { skillMd: string; reference: string | null } {
  const front = buildSkillFrontmatter(doc.mcpUrl);
  const { narrative, reference } = splitSkillsMarkdown(doc.markdown);
  if (reference === null) return { skillMd: `${front}\n${withNewline(doc.markdown)}`, reference: null };
  const pointer = '## 13. Reference\n\n'
    + `The per-tool parameter tables, resources and prompts are in \`${SKILL_REFERENCE_FILE}\` next to this file. `
    + 'Read it when a call\'s parameters, defaults or allowed values are unclear.\n';
  return {
    skillMd: `${front}\n${withNewline(narrative.trimEnd())}\n${pointer}`,
    // Over MCP (delivery 'mcp') no time stamp: the bytes must be the same on every request (skills-mcp.ts)
    reference: `# VMRay MCP server: tool reference\n\n> ${doc.delivery === 'mcp' ? 'Served over MCP' : `Generated ${doc.generatedAt}`}. MCP endpoint: \`${doc.mcpUrl}\`.\n\n${withNewline(reference)}`,
  };
}

function buildSkillReadme(doc: SkillsDoc): string {
  return `# ${SKILL_NAME}: Agent Skill for the VMRay MCP server

Generated ${doc.generatedAt} for the MCP server at ${doc.mcpUrl}.

\`SKILL.md\` teaches the assistant how to use the VMRay tools; \`${SKILL_REFERENCE_FILE}\` holds the generated
parameter tables it reads on demand. The skill carries instructions only: the MCP server itself must also be
connected in the same client (each user signs in with OAuth).

## Install

- **LibreChat**: Skills > Upload a skill, with this zip or the \`.skill\` download. The MCP server itself is
  configured with the \`librechat-vmray-mcp.yaml\` download.
- **claude.ai**: Customize > Skills > Upload skill, with this zip.
- **Claude Code**: nothing to install when it supports skills from MCP servers: it loads this skill from the
  server itself (\`${SKILL_NAME}\` under \`/skills\`). Otherwise unzip so the folder lands at
  \`.claude/skills/${SKILL_NAME}/SKILL.md\` (project) or \`~/.claude/skills/${SKILL_NAME}/SKILL.md\` (personal).

The skill lists only the tools that were available when it was generated: download it again after an upgrade or
a permission change.
`;
}

function dosDateTime(d: Date): { time: number; date: number } {
  const y = Math.max(1980, d.getUTCFullYear());
  return {
    time: (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | Math.floor(d.getUTCSeconds() / 2),
    date: ((y - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate(),
  };
}

/** A plain STORED zip (no compression, UTF-8 names, no zip64: the files are a few tens of KB). */
export function buildZipArchive(files: Array<{ name: string; content: string | Buffer }>, at: Date): Buffer {
  const { time, date } = dosDateTime(at);
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8');
    const data = typeof f.content === 'string' ? Buffer.from(f.content, 'utf8') : f.content;
    const crc = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(10, 4); // version needed: 1.0 (stored)
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(0, 8); // method: stored
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(date, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, data);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0);
    c.writeUInt16LE(0x0314, 4); // made by: Unix, 2.0
    c.writeUInt16LE(10, 6);
    c.writeUInt16LE(0x0800, 8);
    c.writeUInt16LE(0, 10);
    c.writeUInt16LE(time, 12);
    c.writeUInt16LE(date, 14);
    c.writeUInt32LE(crc, 16);
    c.writeUInt32LE(data.length, 20);
    c.writeUInt32LE(data.length, 24);
    c.writeUInt16LE(name.length, 28);
    c.writeUInt32LE(((0o100644) << 16) >>> 0, 38); // -rw-r--r--
    c.writeUInt32LE(offset, 42);
    central.push(c, name);
    offset += local.length + name.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

export function buildSkillZip(doc: SkillsDoc): Buffer {
  const files = buildSkillFiles(doc);
  const parsed = new Date(doc.generatedAt);
  return buildZipArchive([
    { name: `${SKILL_NAME}/SKILL.md`, content: files.skillMd },
    ...(files.reference !== null ? [{ name: `${SKILL_NAME}/${SKILL_REFERENCE_FILE}`, content: files.reference }] : []),
    { name: `${SKILL_NAME}/README.md`, content: buildSkillReadme(doc) },
  ], Number.isNaN(parsed.getTime()) ? new Date() : parsed);
}

// ---------------------------------------------------------------------------- LibreChat

/** What the LibreChat block needs besides the document: only values the public resource metadata publishes. */
export interface SkillsClientConfig {
  /** The OAuth client id: the token audience when it is the MCP URL itself, else a placeholder. */
  clientId: string;
  authorizationUrl: string;
  tokenUrl: string;
  scope: string;
}

export const LIBRECHAT_SERVER_NAME = 'vmray';
export const LIBRECHAT_SECRET_ENV = 'LIBRECHAT_VMRAY_CLIENT_SECRET';
const envRef = (name: string): string => '$' + `{${name}}`;

/** Authentik-style global endpoints from a per-application issuer (…/application/o/<slug>/), else placeholders. */
export function oauthEndpoints(issuer: string): { authorizationUrl: string; tokenUrl: string } {
  try {
    const u = new URL(issuer);
    if ((u.protocol === 'https:' || u.protocol === 'http:') && /^\/application\/o\/[^/]+\/?$/.test(u.pathname)) {
      return { authorizationUrl: `${u.origin}/application/o/authorize/`, tokenUrl: `${u.origin}/application/o/token/` };
    }
  } catch { /* not a URL: placeholders */ }
  return { authorizationUrl: '<authorization_endpoint from the issuer\'s /.well-known/openid-configuration>', tokenUrl: '<token_endpoint from the issuer\'s /.well-known/openid-configuration>' };
}

export function buildLibreChatObject(doc: SkillsDoc, client: SkillsClientConfig): { mcpServers: Record<string, Record<string, unknown>> } {
  return {
    mcpServers: {
      [LIBRECHAT_SERVER_NAME]: {
        type: 'streamable-http',
        url: doc.mcpUrl,
        title: 'VMRay sandbox',
        description: 'VMRay malware sandbox: look up and explain samples, URLs and verdicts (as the signed-in user).',
        startup: false,
        requiresOAuth: true,
        oauth: {
          authorization_url: client.authorizationUrl,
          token_url: client.tokenUrl,
          client_id: client.clientId,
          client_secret: envRef(LIBRECHAT_SECRET_ENV),
          scope: client.scope,
          redirect_uri: `https://<librechat-host>/api/mcp/${LIBRECHAT_SERVER_NAME}/oauth/callback`,
          token_exchange_method: 'default_post',
        },
        timeout: 60000,
        initTimeout: 30000,
        serverInstructions: doc.markdown,
      },
    },
  };
}

const LIBRECHAT_KEY_COMMENTS: Record<string, string> = {
  startup: ' false: no connection before the user has signed in.',
  requiresOAuth: ' Each user signs in once; LibreChat keeps and refreshes their tokens.',
  oauth: ' The OAuth application of this MCP server at your identity provider. client_secret comes from LibreChat\'s\n'
    + ` environment (${LIBRECHAT_SECRET_ENV}); redirect_uri must equal the application's registered redirect URI.`,
  timeout: ' ms; above the server\'s tool time limit (45 s by default).',
  serverInstructions: ' The SKILLS.md briefing (replaces the server\'s own short instructions).',
};

export function buildLibreChatYaml(doc: SkillsDoc, client: SkillsClientConfig): string {
  const ydoc = new Document(buildLibreChatObject(doc, client));
  ydoc.commentBefore = ` VMRay MCP server for LibreChat: merge "mcpServers.${LIBRECHAT_SERVER_NAME}" into librechat.yaml.\n`
    + ` Generated ${doc.generatedAt}. Replace every <...> placeholder; set ${LIBRECHAT_SECRET_ENV} in LibreChat's environment.`;
  const servers = ydoc.get('mcpServers', true);
  const entry = isMap(servers) ? servers.get(LIBRECHAT_SERVER_NAME, true) : null;
  if (!isMap(entry)) throw new Error(`librechat yaml: mcpServers.${LIBRECHAT_SERVER_NAME} node missing`);
  for (const pair of entry.items) {
    if (!isScalar(pair.key)) continue;
    const k = String(pair.key.value);
    const c = LIBRECHAT_KEY_COMMENTS[k];
    if (c) pair.key.commentBefore = c;
    if (k === 'serverInstructions' && isScalar(pair.value)) pair.value.type = Scalar.BLOCK_LITERAL;
  }
  return ydoc.toString({ lineWidth: 0 });
}

// ---------------------------------------------------------------------------- one download

export interface SkillsDownload { filename: string; contentType: string; body: Buffer }

export function buildSkillsDownload(key: SkillsFormatKey, doc: SkillsDoc, client: SkillsClientConfig): SkillsDownload {
  const fmt = getSkillsFormat(key);
  const out = (body: Buffer | string): SkillsDownload => ({ filename: fmt.filename, contentType: fmt.contentType, body: typeof body === 'string' ? Buffer.from(body, 'utf8') : body });
  switch (key) {
    case 'md':
    case 'txt':
      return out(doc.markdown);
    case 'skill-zip':
    case 'skill':
      return out(buildSkillZip(doc));
    case 'librechat-yaml':
      return out(buildLibreChatYaml(doc, client));
  }
}
