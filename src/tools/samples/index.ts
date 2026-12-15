/**
 * Tools of the `samples` group (docs/TOOLS-PLAN.md). One line per tool, alphabetical by tool name.
 * Owned by the agent building this group; nobody else edits this file.
 */
import type { AnyTool } from '../../mcp/registry.js';
import { getSample } from './get-sample.js';

export const TOOLS: readonly AnyTool[] = [
  getSample,
];
