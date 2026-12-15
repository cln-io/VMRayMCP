/**
 * The HTTP app: GET /healthz (process only, never an upstream call), the MCP endpoint with its metadata
 * documents (src/mcp/endpoint.ts), GET /selftest (src/selftest.ts), the SKILLS.md briefing
 * (src/tools/briefing/skills-routes.ts), and a JSON 404 for everything else.
 */
import express from 'express';
import { buildInfo } from './build-info.js';
import { registerMcp, stripIdentityHeaders, type McpHandle, type McpOptions } from './mcp/endpoint.js';
import type { ServerDeps } from './mcp/registry.js';
import { groupReport, selftestHandler } from './selftest.js';
import { registerSkillsRoutes } from './tools/briefing/skills-routes.js';

export interface App {
  app: express.Application;
  mcp: McpHandle;
}

export function createApp(deps: ServerDeps, opts: McpOptions = {}): App {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', false);
  app.use(stripIdentityHeaders);

  app.get('/healthz', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ status: 'ok', ...buildInfo(), mcp_configured: deps.config.errors.length === 0, ...groupReport(deps.config.features) });
  });
  app.get('/selftest', selftestHandler(deps));

  const mcp = registerMcp(app, deps, opts);
  // GET /skills.md, /skills, /skills/download: the SKILLS.md briefing, same bearer token as /mcp (briefing group)
  registerSkillsRoutes(app, deps, opts);

  app.use((_req, res) => {
    res.status(404).json({ error: 'not_found' });
  });
  return { app, mcp };
}
