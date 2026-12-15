/**
 * Tools of the `samples` group (docs/TOOLS-PLAN.md). One line per tool, alphabetical by tool name.
 * Owned by the agent building this group; nobody else edits this file.
 */
import type { AnyTool } from '../../mcp/registry.js';
import { getSample } from './get-sample.js';
import { getSampleByUrl } from './get-sample-by-url.js';
import { getSampleThreatNames } from './get-sample-threat-names.js';
import { getSampleTree } from './get-sample-tree.js';
import { listSamples } from './list-samples.js';

export const TOOLS: readonly AnyTool[] = [
  getSample,
  getSampleByUrl,
  getSampleThreatNames,
  getSampleTree,
  listSamples,
];
