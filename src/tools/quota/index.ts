/** Tools of the `quota` group (src/groups.ts): one line per tool, alphabetical by export name. */
import type { AnyTool } from '../../mcp/registry.js';
import { getQuota } from './get-quota.js';

export const TOOLS: readonly AnyTool[] = [
  getQuota,
];
