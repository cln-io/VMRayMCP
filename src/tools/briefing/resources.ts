/**
 * Resources and prompts of the server (the `briefing` group owns this file); all follow the `briefing` group's gate.
 *
 * Resources: vmray://docs/<topic> (same text as get_documentation), vmray://briefing/skills.md (the SKILLS.md
 * briefing generated for this caller, skills-doc.ts), and the same briefing as an Agent Skill under
 * skill://vmray-mcp/ through the MCP Skills extension (skills-mcp.ts: capability, skills/list, skills/get).
 * Prompts: triage_hash, explain_verdict, hunt_iocs, and submit_and_follow (only when the caller may submit). Each
 * prompt's text names only the tools this caller has, so it never sends the model to a missing tool.
 */
import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { callerMay, type Caller } from '../../mcp/auth.js';
import { toolsFor, type ServerDeps } from '../../mcp/registry.js';
import { DOC_TOPICS, topicSummary, topicText, topicTitle } from '../../topics.js';
import { ALL_TOOLS } from '../index.js';
import { buildSkillsDoc } from './skills-doc.js';
import { PROMPT_GUIDE } from './skills-guide.js';
import { attachSkills } from './skills-mcp.js';

export interface BriefingContext {
  caller: Caller;
  deps: ServerDeps;
}

export const SKILLS_RESOURCE_URI = 'vmray://briefing/skills.md';

const HASH = z.string().trim().regex(/^[0-9A-Fa-f]{32}$|^[0-9A-Fa-f]{40}$|^[0-9A-Fa-f]{64}$/, 'md5, sha1 or sha256 (hex)');
const SAMPLE_ID = z.string().trim().regex(/^[1-9]\d{0,15}$/, 'a positive integer');
const URL_ARG = z.string().trim().min(4).max(2048);

type Has = (tool: string) => boolean;
type PromptReply = { messages: Array<{ role: 'user'; content: { type: 'text'; text: string } }> };
const user = (text: string): PromptReply => ({ messages: [{ role: 'user' as const, content: { type: 'text' as const, text } }] });
const steps = (lines: Array<string | false>): string => lines.filter((l): l is string => !!l).map((l, i) => `${i + 1}. ${l}`).join('\n');

export function triageHashText(hash: string, has: Has): string {
  return `Triage this file hash with the VMRay tools: ${hash}\n\n${steps([
    'get_sample { hash }. If it answers not_found, say VMRay has never seen it (that is NOT clean) and stop.',
    'If pending is true, say the analysis is still running' + (has('get_submission') ? ' and check get_submission { submission_id: <pending_submission_id> }.' : '.'),
    has('get_sample_vtis') && 'get_sample_vtis { sample_id } for the findings behind the verdict.',
    has('get_sample_tree') && 'If verdict_reason says the verdict came from a child, get_sample_tree { sample_id }.',
    has('search_local_history') && 'search_local_history { sha256 } (when it is a sha256) to see whether a colleague already looked at it here.',
    'Answer: verdict and score (severity) first, then the top findings and the child that carried the verdict, threat names, web_url. Say what you could not see.',
  ])}`;
}

export function explainVerdictText(sampleId: string, has: Has): string {
  return `Explain why VMRay sample ${sampleId} got its verdict.\n\n${steps([
    'get_sample { sample_id } for verdict, score, vti_score, verdict_reason.',
    has('get_sample_vtis') && 'get_sample_vtis { sample_id }: the behaviour findings, by severity.',
    has('get_sample_tree') && 'get_sample_tree { sample_id }: which child carried the verdict.',
    has('get_sample_mitre') && 'get_sample_mitre { sample_id } for the techniques.',
    'Explain score (severity shown in VMRay; a parent shows 100 when a child is malicious) versus vti_score (evidence on this sample itself); never treat unknown as clean. Cite web_url.',
  ])}`;
}

export function huntIocsText(sampleId: string, has: Has): string {
  return `Collect the indicators of VMRay sample ${sampleId} for blocking and hunting.\n\n${steps([
    has('get_sample_iocs') ? 'get_sample_iocs { sample_id } (verdict malicious first, then suspicious); follow next for more pages.' : 'The indicator tool is not available to you: say so and use get_sample for what it shows.',
    has('get_sample_tree') && 'get_sample_tree { sample_id }: indicators of malicious children matter too.',
    'Group by type (URL, domain, IP, file hash, other), defang URLs and domains (hxxp, example[.]test), mark which are malicious vs suspicious, say whether a list was truncated.',
  ])}`;
}

export function submitAndFollowText(url: string, has: Has): string {
  return `Get a VMRay verdict for this URL, submitting it only if needed: ${url}\n\n${steps([
    has('get_sample_by_url') ? 'get_sample_by_url { url } (free). If found, report it and stop unless the user wants a fresh analysis.' : 'Look it up first with the free tools you have.',
    'Tell the user what will be submitted and the cost (at most 1 + max_recursive_samples reports; keep the default unless they need children analysed). Wait for a yes.',
    'submit_url { url, confirm: true } (it also looks up first). Keep submission_id.',
    has('get_submission') ? 'get_submission { submission_id } until finished, at a sensible pace, then get_sample { sample_id, fresh: true }.' : 'get_sample { sample_id, fresh: true } later until pending is false.',
    'On quota_exceeded or rate_limited: stop and tell the user retry_after_sec. Never resubmit in a loop.',
  ])}`;
}

export function registerBriefing(server: McpServer, ctx: BriefingContext): void {
  if (!callerMay('briefing', ctx.caller, ctx.deps.config.features)) return;
  for (const topic of DOC_TOPICS) {
    server.registerResource(`docs-${topic}`, `vmray://docs/${topic}`, {
      title: `Documentation: ${topicTitle(topic)}`,
      description: topicSummary(topic),
      mimeType: 'text/markdown',
    }, async uri => ({ contents: [{ uri: uri.href, mimeType: 'text/markdown', text: topicText(topic) }] }));
  }
  server.registerResource('briefing-skills', SKILLS_RESOURCE_URI, {
    title: 'Briefing (SKILLS.md)',
    description: 'How to use this server, generated for you: only your tools, workflows, pitfalls, reference.',
    mimeType: 'text/markdown',
  }, async uri => {
    const doc = await buildSkillsDoc(ctx.caller, ctx.deps, { mcpUrl: ctx.deps.config.mcp.resourceUrl });
    return { contents: [{ uri: uri.href, mimeType: 'text/markdown', text: doc.markdown }] };
  });
  attachSkills(server, ctx.caller, ctx.deps);

  const names = new Set(toolsFor(ctx.caller, ALL_TOOLS, ctx.deps).map(t => t.name));
  const has: Has = n => names.has(n);
  if (!has('get_sample')) return;
  server.registerPrompt('triage_hash', { title: 'Triage a hash', description: PROMPT_GUIDE.triage_hash, argsSchema: z.object({ hash: HASH.describe('md5, sha1 or sha256 of the file') }) },
    ({ hash }) => user(triageHashText(hash, has)));
  server.registerPrompt('explain_verdict', { title: 'Explain a verdict', description: PROMPT_GUIDE.explain_verdict, argsSchema: z.object({ sample_id: SAMPLE_ID.describe('VMRay sample id') }) },
    ({ sample_id }) => user(explainVerdictText(sample_id, has)));
  server.registerPrompt('hunt_iocs', { title: 'Hunt indicators', description: PROMPT_GUIDE.hunt_iocs, argsSchema: z.object({ sample_id: SAMPLE_ID.describe('VMRay sample id') }) },
    ({ sample_id }) => user(huntIocsText(sample_id, has)));
  if (has('submit_url')) {
    server.registerPrompt('submit_and_follow', { title: 'Submit a URL and follow it', description: PROMPT_GUIDE.submit_and_follow, argsSchema: z.object({ url: URL_ARG.describe('The URL to analyse') }) },
      ({ url }) => user(submitAndFollowText(url, has)));
  }
}
