/**
 * Every tool of the server, in the order tools/list shows them: one import per GROUP folder (src/tools/<group>/,
 * one folder per entry of src/groups.ts; a test holds the two equal). No agent edits this file: a group adds a
 * tool in its own `src/tools/<group>/index.ts`.
 */
import type { AnyTool } from '../mcp/registry.js';
import type { ToolGroup } from '../groups.js';
import { TOOLS as analyses } from './analyses/index.js';
import { TOOLS as briefing } from './briefing/index.js';
import { TOOLS as del } from './delete/index.js';
import { TOOLS as downloads } from './downloads/index.js';
import { TOOLS as local } from './local/index.js';
import { TOOLS as media } from './media/index.js';
import { TOOLS as quota } from './quota/index.js';
import { TOOLS as samples } from './samples/index.js';
import { TOOLS as submit } from './submit/index.js';
import { TOOLS as tags } from './tags/index.js';

export const TOOL_FOLDERS: Record<ToolGroup, readonly AnyTool[]> = { samples, analyses, media, quota, local, briefing, submit, tags, delete: del, downloads };

export const ALL_TOOLS: readonly AnyTool[] = Object.values(TOOL_FOLDERS).flat();
