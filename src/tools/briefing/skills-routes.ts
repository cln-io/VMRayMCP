/**
 * HTTP endpoints of the SKILLS.md briefing (skills-doc.ts):
 *
 *   GET /skills.md                       the document (text/markdown, inline)
 *   GET /skills                          JSON: the document + counts + the download formats
 *   GET /skills/download?format=<key>    one of SKILLS_FORMATS as an attachment
 *
 * Access (chosen to match the foundation): the same bearer access token as POST /mcp, checked by the same verifier
 * (src/mcp/auth.ts: issuer, signature, audience, expiry, access-token shape, MCP_REQUIRED_SCOPE), then
 * MCP_USER_GROUP, then the `briefing` group gate (callerMay). The document is generated FOR THAT CALLER: it lists
 * only the tools they get. Alternatively the operator's VMRAY_MCP_SELFTEST_TOKEN (when set) returns the
 * DEPLOYMENT view (every enabled group), so an operator can fetch it with curl without an OAuth client. Host
 * allow-list as /mcp (DNS-rebinding defence); per-caller rate limit (MCP_RATE_LIMIT_PER_MIN, its own window).
 * Anything else: 401 / 403 / 404 / 429; a misconfigured server answers 503 like /mcp.
 *
 * Read-only: nothing is stored, VMRay is never contacted, no tool runs. The token is never logged.
 */
import crypto from 'node:crypto';
import type express from 'express';
import type { Request, Response } from 'express';
import type { JWTVerifyGetKey } from 'jose';
import { STANDARD_SCOPES } from '../../config.js';
import { log, safe } from '../../log.js';
import { callerMay, createTokenVerifier, groupRefusal, McpAuthError, type Caller, type McpAuthExtra } from '../../mcp/auth.js';
import { hostnameOf } from '../../mcp/endpoint.js';
import { RateLimiter } from '../../mcp/rate-limit.js';
import type { AnyTool, ServerDeps } from '../../mcp/registry.js';
import { fullCaller } from '../../selftest.js';
import { buildSkillsDoc, type SkillsDoc } from './skills-doc.js';
import { buildSkillsDownload, isSkillsFormatKey, oauthEndpoints, SKILLS_FORMATS, type SkillsClientConfig } from './skills-formats.js';
import { chooseMcpUrl } from './skills-url.js';

export const SKILLS_PATHS = { md: '/skills.md', json: '/skills', download: '/skills/download' } as const;

export interface SkillsRouteOptions {
  keys?: JWTVerifyGetKey;
  tools?: readonly AnyTool[];
  now?: () => number;
}

interface Who { caller: Caller; audience: 'caller' | 'deployment' }

function bearer(req: Request): string | null {
  const h = req.headers.authorization;
  const m = typeof h === 'string' ? /^Bearer[ ]+(\S+)\s*$/i.exec(h) : null;
  return m ? m[1] : null;
}

function sameSecret(a: string, b: string): boolean {
  return crypto.timingSafeEqual(crypto.createHash('sha256').update(a).digest(), crypto.createHash('sha256').update(b).digest());
}

function refuse(res: Response, status: number, error: string, description: string, reason: string, who: string | null = null): void {
  const fields: Record<string, unknown> = { status, reason: safe(reason, 300) };
  if (who) fields.user = safe(who, 100);
  if (status >= 500) log.mcp.error('skills request refused', fields); else log.mcp.warn('skills request refused', fields);
  res.status(status).json({ error, error_description: description });
}

export function registerSkillsRoutes(app: express.Application, deps: ServerDeps, opts: SkillsRouteOptions = {}): void {
  const config = deps.config;
  const paths = [SKILLS_PATHS.md, SKILLS_PATHS.json, SKILLS_PATHS.download];
  const noStore: express.RequestHandler = (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  };
  if (config.errors.length) {
    app.get(paths, noStore, (_req, res) => refuse(res, 503, 'temporarily_unavailable', 'The server is not configured correctly; see the service log.', 'configuration incomplete'));
    return;
  }
  const cfg = config.mcp;
  const verifier = createTokenVerifier(cfg, { keys: opts.keys, now: opts.now });
  const limiter = new RateLimiter(cfg.rateLimitPerMin, opts.now);
  const allowedHosts = [new URL(cfg.resourceUrl).hostname.toLowerCase(), ...cfg.allowedHosts.map(hostnameOf)];

  const authenticate = async (req: Request, res: Response): Promise<Who | null> => {
    const host = hostnameOf(String(req.headers.host ?? ''));
    if (!host || !allowedHosts.includes(host)) {
      refuse(res, 403, 'forbidden', 'Host not allowed', 'host not allowed');
      return null;
    }
    const token = bearer(req);
    if (!token) {
      res.setHeader('WWW-Authenticate', `Bearer resource_metadata="${cfg.resourceMetadataUrl}"`);
      refuse(res, 401, 'unauthorized', 'A bearer access token (the same as for /mcp) is required.', 'no bearer token');
      return null;
    }
    if (config.selftestToken && sameSecret(token, config.selftestToken)) {
      return { caller: fullCaller(deps, 'skills-operator'), audience: 'deployment' };
    }
    let caller: Caller;
    try {
      caller = ((await verifier.verifyAccessToken(token)).extra as McpAuthExtra).caller;
    } catch (e) {
      const err = e instanceof McpAuthError ? e : new McpAuthError(401, 'invalid_token', 'token check failed');
      if (err.status === 503) refuse(res, 503, 'temporarily_unavailable', 'The token keys cannot be read right now; try again shortly.', err.reason);
      else refuse(res, err.status, err.oauthError === 'insufficient_scope' ? 'insufficient_scope' : 'invalid_token', 'The access token is not valid for this resource.', err.reason, err.whoVerified ? err.who : null);
      return null;
    }
    const groupRefused = groupRefusal(caller, cfg.userGroup);
    if (groupRefused || !callerMay('briefing', caller, config.features)) {
      refuse(res, 403, 'forbidden', 'Your account may not read the briefing.', groupRefused ?? 'briefing group not available to this caller', caller.username);
      return null;
    }
    const wait = limiter.hit(caller.sub);
    if (wait) {
      res.setHeader('Retry-After', String(wait));
      refuse(res, 429, 'rate_limited', `Rate limit exceeded; retry in ${wait} s.`, 'rate limit', caller.username);
      return null;
    }
    return { caller, audience: 'caller' };
  };

  const client = (mcpUrl: string): SkillsClientConfig => ({
    clientId: cfg.audience === cfg.resourceUrl ? mcpUrl : '<client id of the OAuth application (its tokens carry this server\'s audience)>',
    ...oauthEndpoints(cfg.issuer),
    scope: [...STANDARD_SCOPES, ...(cfg.requiredScope ? [cfg.requiredScope] : [])].join(' '),
  });

  const build = async (req: Request, who: Who): Promise<{ doc: SkillsDoc; source: 'config' | 'request' }> => {
    const { mcpUrl, source } = chooseMcpUrl(cfg.resourceUrl, req.headers, req.protocol, config.port);
    const doc = await buildSkillsDoc(who.caller, deps, { mcpUrl, audience: who.audience, tools: opts.tools, ...(opts.now ? { generatedAt: new Date(opts.now()) } : {}) });
    return { doc, source };
  };

  const served = (who: Who, what: string, bytes: number): void => {
    log.mcp.info('skills served', { what, audience: who.audience, user: safe(who.caller.username, 100), bytes });
  };

  app.get(SKILLS_PATHS.md, noStore, async (req, res) => {
    const who = await authenticate(req, res);
    if (!who) return;
    const { doc } = await build(req, who);
    served(who, 'md', doc.bytes);
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', 'inline; filename="SKILLS.md"');
    res.send(doc.markdown);
  });

  app.get(SKILLS_PATHS.json, noStore, async (req, res) => {
    const who = await authenticate(req, res);
    if (!who) return;
    const { doc, source } = await build(req, who);
    served(who, 'json', doc.bytes);
    res.json({
      markdown: doc.markdown, bytes: doc.bytes, lines: doc.lines, generated_at: doc.generatedAt, audience: doc.audience,
      mcp_url: doc.mcpUrl, mcp_url_source: source, tools: doc.tools, prompts: doc.prompts, resources: doc.resources,
      reference_available: doc.referenceAvailable, missing_guidance: doc.missingGuidance,
      groups_available: doc.groupsAvailable, groups_unavailable: doc.groupsUnavailable,
      formats: SKILLS_FORMATS.map(f => ({ ...f, url: `${SKILLS_PATHS.download}?format=${f.key}` })),
    });
  });

  app.get(SKILLS_PATHS.download, noStore, async (req, res) => {
    const who = await authenticate(req, res);
    if (!who) return;
    const format = typeof req.query.format === 'string' ? req.query.format : 'md';
    if (!isSkillsFormatKey(format)) {
      res.status(400).json({ error: 'invalid_argument', error_description: `format must be one of ${SKILLS_FORMATS.map(f => f.key).join(', ')}` });
      return;
    }
    const { doc } = await build(req, who);
    const d = buildSkillsDownload(format, doc, client(doc.mcpUrl));
    served(who, format, d.body.length);
    res.setHeader('Content-Type', d.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${d.filename}"`);
    res.send(d.body);
  });
}
