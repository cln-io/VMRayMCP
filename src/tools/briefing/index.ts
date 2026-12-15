/**
 * Tools of the `briefing` group (docs/TOOLS-PLAN.md). One line per tool, alphabetical by tool name.
 * Owned by the agent building this group; nobody else edits this file.
 */
import type { AnyTool } from '../../mcp/registry.js';
import { getDocumentation } from './get-documentation.js';
import { getSkills } from './get-skills.js';

export const TOOLS: readonly AnyTool[] = [
  getDocumentation,
  getSkills,
];
