/**
 * Tools of the `submit` group (docs/TOOLS-PLAN.md). One line per tool, alphabetical by tool name.
 * Owned by the agent building this group; nobody else edits this file.
 */
import type { AnyTool } from '../../mcp/registry.js';
import { reanalyzeSample } from './reanalyze-sample.js';
import { submitEmail } from './submit-email.js';
import { submitFile } from './submit-file.js';
import { submitUrl } from './submit-url.js';

export const TOOLS: readonly AnyTool[] = [
  reanalyzeSample,
  submitEmail,
  submitFile,
  submitUrl,
];
