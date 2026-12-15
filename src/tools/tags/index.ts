/** Tools of the `tags` group (src/groups.ts): one line per tool, alphabetical by export name. */
import type { AnyTool } from '../../mcp/registry.js';
import { addTag } from './add-tag.js';
import { removeTag } from './remove-tag.js';

export const TOOLS: readonly AnyTool[] = [
  addTag,
  removeTag,
];
