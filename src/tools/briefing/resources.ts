/**
 * Resources and prompts of the server (the `briefing` group owns this file).
 * Today: one resource per documentation topic, vmray://docs/<topic> (same text as get_documentation).
 * Planned (docs/TOOLS-PLAN.md, briefing): prompts triage_hash / explain_verdict / hunt_iocs, SKILLS.md.
 */
import type { McpServer } from '@modelcontextprotocol/server';
import { callerMay, type Caller } from '../../mcp/auth.js';
import type { ServerDeps } from '../../mcp/registry.js';
import { DOC_TOPICS, topicSummary, topicText, topicTitle } from '../../topics.js';

export interface BriefingContext {
  caller: Caller;
  deps: ServerDeps;
}

export function registerBriefing(server: McpServer, ctx: BriefingContext): void {
  // Resources follow the `briefing` group's gate like its tools do
  if (!callerMay('briefing', ctx.caller, ctx.deps.config.features)) return;
  for (const topic of DOC_TOPICS) {
    server.registerResource(`docs-${topic}`, `vmray://docs/${topic}`, {
      title: `Documentation: ${topicTitle(topic)}`,
      description: topicSummary(topic),
      mimeType: 'text/markdown',
    }, async uri => ({ contents: [{ uri: uri.href, mimeType: 'text/markdown', text: topicText(topic) }] }));
  }
}
