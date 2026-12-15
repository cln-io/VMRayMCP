/**
 * The per-request MCP server: createMcpServer({ caller, deps, trace }) builds a fresh McpServer with the tools
 * this caller may use (src/mcp/registry.ts), plus the resources, prompts and the MCP Skills extension of the
 * briefing group (src/tools/briefing/resources.ts, skills-mcp.ts).
 * Stateless: one instance per HTTP request, for both protocol eras.
 */
import { McpServer } from '@modelcontextprotocol/server';
import { buildInfo } from '../build-info.js';
import { ALL_TOOLS } from '../tools/index.js';
import { registerBriefing } from '../tools/briefing/resources.js';
import { SKILL_MCP_URI } from '../tools/briefing/skill-uris.js';
import { callerMay, type Caller, type McpTrace } from './auth.js';
import { registerTools, type AnyTool, type ServerDeps } from './registry.js';

export const SERVER_NAME = 'vmray-mcp';
export const SERVER_TITLE = 'VMRay sandbox';

export const INSTRUCTIONS = 'VMRay sandbox (malware analysis) through this server, as the signed-in user; every call is audited. '
  + 'Look samples up with get_sample { hash | sample_id }: verdict unknown is NOT clean; score = severity shown in VMRay, '
  + 'vti_score = evidence on that sample itself; URL samples carry the URL in `url`. pending: true = analysis still running. '
  + 'Submitting spends VMRay quota and needs confirm: true after asking the user. Errors carry `error`, `retryable` and '
  + '`retry_after_sec`. Field meanings, quota, errors: get_documentation.';

/** Added when the caller has the briefing group: the fallback for clients without the MCP Skills extension. */
export const SKILL_POINTER = ` How to use these tools well: read the skill ${SKILL_MCP_URI} (resources/read) before the first call; `
  + 'clients with the MCP Skills extension load it by themselves.';

export function instructionsFor(caller: Caller, deps: ServerDeps): string {
  return callerMay('briefing', caller, deps.config.features) ? INSTRUCTIONS + SKILL_POINTER : INSTRUCTIONS;
}

export interface CreateMcpServerOptions {
  caller: Caller;
  deps: ServerDeps;
  trace?: McpTrace;
  /** Tool set override (tests); default ALL_TOOLS. */
  tools?: readonly AnyTool[];
}

export function createMcpServer(opts: CreateMcpServerOptions): McpServer {
  const server = new McpServer({ name: SERVER_NAME, title: SERVER_TITLE, version: buildInfo().version }, { instructions: instructionsFor(opts.caller, opts.deps) });
  registerTools(server, opts.tools ?? ALL_TOOLS, { caller: opts.caller, deps: opts.deps, trace: opts.trace ?? {} });
  registerBriefing(server, { caller: opts.caller, deps: opts.deps });
  return server;
}
