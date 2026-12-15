/**
 * Tools of the `analyses` group (docs/TOOLS-PLAN.md). One line per tool, alphabetical by tool name.
 * Owned by the agent building this group; nobody else edits this file.
 */
import type { AnyTool } from '../../mcp/registry.js';
import { getAnalysis } from './get-analysis.js';
import { getAnalysisSummary } from './get-analysis-summary.js';
import { getJobs } from './get-jobs.js';
import { getReputation } from './get-reputation.js';
import { getSampleIocs } from './get-sample-iocs.js';
import { getSampleMitre } from './get-sample-mitre.js';
import { getSampleVtis } from './get-sample-vtis.js';
import { getSubmission } from './get-submission.js';
import { listAnalyses } from './list-analyses.js';
import { listSubmissions } from './list-submissions.js';
import { listSubmissionsFinished } from './list-submissions-finished.js';
import { searchSubmissions } from './search-submissions.js';

export const TOOLS: readonly AnyTool[] = [
  getAnalysis,
  getAnalysisSummary,
  getJobs,
  getReputation,
  getSampleIocs,
  getSampleMitre,
  getSampleVtis,
  getSubmission,
  listAnalyses,
  listSubmissions,
  listSubmissionsFinished,
  searchSubmissions,
];
