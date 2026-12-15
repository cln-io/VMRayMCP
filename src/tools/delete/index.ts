/** Tools of the `delete` group (src/groups.ts): one line per tool, alphabetical by export name. */
import type { AnyTool } from '../../mcp/registry.js';
import { deleteSubmission } from './delete-submission.js';

export const TOOLS: readonly AnyTool[] = [
  deleteSubmission,
];
