/**
 * Tools of the `media` group (docs/TOOLS-PLAN.md). One line per tool, alphabetical by tool name.
 * Owned by the agent building this group; nobody else edits this file.
 */
import type { AnyTool } from '../../mcp/registry.js';
import { getAnalysisFile } from './get-analysis-file.js';
import { getAnalysisScreenshots } from './get-analysis-screenshots.js';
import { getSampleReport } from './get-sample-report.js';
import { listAnalysisScreenshots } from './list-analysis-screenshots.js';

export const TOOLS: readonly AnyTool[] = [
  getAnalysisFile,
  getAnalysisScreenshots,
  getSampleReport,
  listAnalysisScreenshots,
];
