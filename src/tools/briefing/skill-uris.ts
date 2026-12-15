/**
 * Names of the Agent Skill (one source for the zip download, skills-formats.ts, and the MCP Skills extension,
 * skills-mcp.ts). Over MCP every file of the skill is a resource under skill://<SKILL_NAME>/; the segment before
 * SKILL.md equals the frontmatter `name` (SEP-2640).
 */
export const SKILL_NAME = 'vmray-mcp';
export const SKILL_REFERENCE_FILE = 'REFERENCE.md';
export const SKILL_MCP_BASE = 'skill://';
export const SKILL_MCP_URI = `${SKILL_MCP_BASE}${SKILL_NAME}/SKILL.md`;
export const SKILL_MCP_REFERENCE_URI = `${SKILL_MCP_BASE}${SKILL_NAME}/${SKILL_REFERENCE_FILE}`;
