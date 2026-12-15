/**
 * Tools of the `local` group (docs/TOOLS-PLAN.md). One line per tool, alphabetical by tool name.
 * Owned by the agent building this group; nobody else edits this file.
 */
import type { AnyTool } from '../../mcp/registry.js';
import { getCacheStats } from './get-cache-stats.js';
import { listAuditLog } from './list-audit-log.js';
import { searchLocalHistory } from './search-local-history.js';

export const TOOLS: readonly AnyTool[] = [
  getCacheStats,
  listAuditLog,
  searchLocalHistory,
];
