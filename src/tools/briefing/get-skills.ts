/**
 * get_skills: the SKILLS.md briefing generated for THIS caller (skills-doc.ts): only the tools they have, what is
 * switched off, workflows, pitfalls, and the generated reference. Large, so it is served in parts and pages of
 * characters (`part`, `offset`, `max_chars`); `next_offset` continues.
 */
import { z } from 'zod';
import { storeOf } from '../../cache/index.js';
import { defineTool, type ServerDeps } from '../../mcp/registry.js';
import type { VmrayClient } from '../../vmray/client.js';
import { buildSkillsDoc, splitSkillsMarkdown } from './skills-doc.js';

export const getSkills = defineTool({
  name: 'get_skills',
  title: 'Briefing (SKILLS.md)',
  description: 'The briefing for this server, generated for you: ground rules, which tools you have (and which are switched '
    + 'off), workflows (is this hash known, is it finished, what did it do, screenshots, submit and poll), the cost of '
    + 'submitting, pitfalls, answer style, and a generated parameter reference. Args: part (narrative | reference | all, '
    + 'default narrative), offset / max_chars to page through it (next_offset continues).',
  input: z.object({
    part: z.enum(['narrative', 'reference', 'all']).optional().describe('narrative (default): the guidance; reference: parameter tables; all: both.'),
    offset: z.number().int().min(0).max(10_000_000).optional().describe('Character offset to start at (from next_offset).'),
    max_chars: z.number().int().min(1_000).max(20_000).optional().describe('Characters per page, 1000-20000 (default 18000).'),
  }),
  group: 'briefing',
  kind: 'read',
  handler: async (ctx, args) => {
    // The reference only LISTS (tools/list etc. on an in-process server): no tool runs, so the VMRay client is never used
    const deps: ServerDeps = { config: ctx.config, store: storeOf(ctx.cache), client: null as unknown as VmrayClient, submitHold: ctx.submitHold };
    const doc = await buildSkillsDoc(ctx.caller, deps, { mcpUrl: ctx.config.mcp.resourceUrl });
    const part = args.part ?? 'narrative';
    const { narrative, reference } = splitSkillsMarkdown(doc.markdown);
    const text = part === 'all' ? doc.markdown : part === 'reference' ? reference ?? '' : narrative;
    const offset = Math.min(args.offset ?? 0, text.length);
    const max = args.max_chars ?? 18_000;
    const slice = text.slice(offset, offset + max);
    const end = offset + slice.length;
    return {
      part, offset, returned_chars: slice.length, total_chars: text.length, next_offset: end < text.length ? end : null,
      truncated: end < text.length, generated_at: doc.generatedAt, tools_listed: doc.tools.length,
      reference_available: doc.referenceAvailable,
      markdown: slice,
      next: end < text.length ? [`get_skills { part: "${part}", offset: ${end} }`] : [],
    };
  },
});
