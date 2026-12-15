/**
 * Every tool of the server, in the order tools/list shows them: one import per GROUP (fixed; no agent edits this
 * file). A group adds a tool in its own `src/tools/<group>/index.ts`.
 */
import type { AnyTool } from '../mcp/registry.js';
import { TOOLS as analyses } from './analyses/index.js';
import { TOOLS as briefing } from './briefing/index.js';
import { TOOLS as local } from './local/index.js';
import { TOOLS as manage } from './manage/index.js';
import { TOOLS as media } from './media/index.js';
import { TOOLS as samples } from './samples/index.js';
import { TOOLS as submit } from './submit/index.js';

export const TOOL_GROUPS = { samples, analyses, media, submit, manage, local, briefing } as const;
export type ToolGroup = keyof typeof TOOL_GROUPS;

export const ALL_TOOLS: readonly AnyTool[] = [...samples, ...analyses, ...media, ...submit, ...manage, ...local, ...briefing];
