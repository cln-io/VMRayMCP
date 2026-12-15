/**
 * The MCP endpoint (POST /mcp) and its OAuth protected-resource metadata (RFC 9728).
 *
 * POST /mcp, in this order: method (POST only, else 405) · Host (host of MCP_RESOURCE_URL or MCP_ALLOWED_HOSTS,
 * else 403: DNS-rebinding defence) · Origin (absent = server-to-server, fine; present and not in
 * MCP_ALLOWED_ORIGINS = 403) · bearer token (auth.ts: 401 / 403 insufficient_scope / 503 JWKS unreachable) ·
 * group gate (MCP_USER_GROUP, 403) · per-caller rate limit (429) · JSON body (MCP_BODY_LIMIT, parsed only AFTER
 * auth) · the SDK's createMcpHandler (2026-07-28 per-request envelope, and the 2025 `initialize` handshake served
 * statelessly by its legacy fallback). Every refusal: one `mcp` log line with the reason; every call that gets
 * through: one access line (method, tool, status, outcome, ms, user).
 *
 * Identity headers a gateway might add (X-Authentik-*, x-litellm-api-key) are stripped on these paths before
 * anything reads them: the bearer token is the only identity.
 *
 * The metadata document and the WWW-Authenticate URL are built from MCP_RESOURCE_URL only, never from the Host.
 */
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { createMcpHandler, type AuthInfo } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import type { JWTVerifyGetKey } from 'jose';
import { STANDARD_SCOPES, type Config, type McpConfig } from '../config.js';
import { log, safe } from '../log.js';
import { createTokenVerifier, groupRefusal, McpAuthError, wwwAuthenticate, type McpAuthExtra } from './auth.js';
import { RateLimiter } from './rate-limit.js';
import type { AnyTool, ServerDeps } from './registry.js';
import { createMcpServer, SERVER_TITLE } from './server.js';
import { validateTools } from './registry.js';
import { ALL_TOOLS } from '../tools/index.js';

export const MCP_PATH = '/mcp';
export const METADATA_PATH = '/.well-known/oauth-protected-resource';

function normPath(path: string): string {
  return path.toLowerCase().replace(/\/+$/, '');
}

export function isMcpPath(path: string): boolean {
  const p = normPath(path);
  return p === MCP_PATH || p === METADATA_PATH || p.startsWith(`${METADATA_PATH}/`);
}

/** Mounted first: identity headers of a gateway never reach anything on the MCP paths. */
export const stripIdentityHeaders: RequestHandler = (req, _res, next) => {
  if (isMcpPath(req.path)) {
    for (const name of Object.keys(req.headers)) {
      if (name.startsWith('x-authentik-') || name === 'x-litellm-api-key') delete req.headers[name];
    }
    const raw = req.rawHeaders;
    for (let i = raw.length - 2; i >= 0; i -= 2) {
      const n = raw[i].toLowerCase();
      if (n.startsWith('x-authentik-') || n === 'x-litellm-api-key') raw.splice(i, 2);
    }
  }
  next();
};

export function protectedResourceMetadata(cfg: McpConfig): Record<string, unknown> {
  const scopes = [...new Set([...STANDARD_SCOPES, ...(cfg.requiredScope ? [cfg.requiredScope] : [])])];
  return {
    resource: cfg.resourceUrl,
    authorization_servers: [cfg.issuer],
    scopes_supported: scopes,
    bearer_methods_supported: ['header'],
    resource_name: SERVER_TITLE,
  };
}

export function hostnameOf(hostHeader: string): string {
  const h = hostHeader.trim().toLowerCase();
  if (h.startsWith('[')) return h.slice(0, h.indexOf(']') + 1);
  const i = h.lastIndexOf(':');
  return i >= 0 && h.indexOf(':') === i ? h.slice(0, i) : h;
}

function originAllowed(origin: string, allowed: string[]): boolean {
  let o: URL;
  try { o = new URL(origin); } catch { return false; }
  return allowed.some(a => {
    if (a.includes('://')) {
      try { return new URL(a).origin === o.origin; } catch { return false; }
    }
    return a.toLowerCase() === o.hostname.toLowerCase();
  });
}

export function jsonError(res: Response, status: number, body: Record<string, unknown>, headers: Record<string, string> = {}): void {
  res.status(status);
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.setHeader('Cache-Control', 'no-store');
  res.json(body);
}

/** One refusal line: status + reason (+ user when verified; a claim from an unverified token is marked as such). */
export function noteRefusal(status: number, rawReason: string, who: string | null, whoVerified = true): void {
  const reason = safe(rawReason, 400);
  const fields: Record<string, unknown> = { status, reason };
  if (who) fields[whoVerified ? 'user' : 'claimed_user_unverified'] = safe(who, 100);
  if (status >= 500) log.mcp.error('request refused', fields); else log.mcp.warn('request refused', fields);
}

export interface McpOptions {
  /** JWKS key source override (tests). */
  keys?: JWTVerifyGetKey;
  /** Tool set override (tests). */
  tools?: readonly AnyTool[];
  now?: () => number;
}

export interface McpHandle {
  /** false: the configuration has errors and the MCP paths answer 503. */
  active: boolean;
  close: () => Promise<void>;
}

/** Registers the endpoint, or a 503 answer on its paths when the configuration has errors. */
export function registerMcp(app: express.Application, deps: ServerDeps, opts: McpOptions = {}): McpHandle {
  const config: Config = deps.config;
  const cfg = config.mcp;
  // Fail closed at startup: a tool naming an unknown group (or a wrong kind) never serves
  validateTools(opts.tools ?? ALL_TOOLS);
  if (config.errors.length) {
    log.app.error('MCP endpoint NOT available, /mcp answers 503', { problems: config.errors });
    const unavailable = (_req: Request, res: Response): void => {
      noteRefusal(503, 'configuration incomplete (see the startup line)', null);
      jsonError(res, 503, { error: 'temporarily_unavailable', error_description: 'The MCP endpoint is not configured correctly; see the service log.' });
    };
    app.all([MCP_PATH, METADATA_PATH, `${METADATA_PATH}/{*rest}`], unavailable);
    return { active: false, close: async () => undefined };
  }

  const verifier = createTokenVerifier(cfg, { keys: opts.keys, now: opts.now });
  const limiter = new RateLimiter(cfg.rateLimitPerMin, opts.now);
  const allowedHosts = [new URL(cfg.resourceUrl).hostname.toLowerCase(), ...cfg.allowedHosts.map(hostnameOf)];

  // ---- metadata (public, GET / HEAD)
  const metadataPaths = [...new Set([METADATA_PATH, `${METADATA_PATH}${cfg.resourcePath}`, `${METADATA_PATH}${MCP_PATH}`])];
  const metadata = protectedResourceMetadata(cfg);
  app.options(metadataPaths, (_req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    res.status(204).end();
  });
  app.get(metadataPaths, (_req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.json(metadata);
  });
  app.all(metadataPaths, (req, res) => {
    noteRefusal(405, `method ${safe(req.method, 10)} not allowed on the metadata document`, null);
    jsonError(res, 405, { error: 'method_not_allowed' }, { Allow: 'GET, HEAD, OPTIONS' });
  });

  // ---- the MCP handler (one fresh server per request; legacy 2025 traffic served statelessly)
  const handler = createMcpHandler(ctx => {
    const extra = ctx.authInfo?.extra as McpAuthExtra | undefined;
    if (!extra?.caller) throw new Error('MCP request without a verified caller');
    return createMcpServer({ caller: extra.caller, deps, trace: extra.trace, tools: opts.tools });
  }, {
    legacy: 'stateless',
    onerror: e => log.mcp.warn('request rejected by the MCP layer', { error: e.name }),
  });
  const node = toNodeHandler(handler, { maxRequestBodySize: cfg.bodyLimitBytes, onerror: e => log.mcp.error('MCP handler failed', { error: e.name }) });

  const methodGate: RequestHandler = (req, res, next) => {
    if (req.method === 'POST') return next();
    noteRefusal(405, `method ${safe(req.method, 10)} not allowed (POST only; this endpoint is stateless)`, null);
    jsonError(res, 405, { jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed.' }, id: null }, { Allow: 'POST' });
  };

  const hostGate: RequestHandler = (req, res, next) => {
    const host = hostnameOf(String(req.headers.host ?? ''));
    if (host && allowedHosts.includes(host)) return next();
    noteRefusal(403, `host "${safe(req.headers.host ?? '', 100)}" not allowed (allowed: ${allowedHosts.join(', ')}; an internal service name goes in MCP_ALLOWED_HOSTS)`, null);
    jsonError(res, 403, { error: 'forbidden', error_description: 'Host not allowed' });
  };

  const originGate: RequestHandler = (req, res, next) => {
    const origin = req.headers.origin;
    if (origin === undefined || originAllowed(String(origin), cfg.allowedOrigins)) return next();
    noteRefusal(403, `origin "${safe(origin, 100)}" not allowed (MCP_ALLOWED_ORIGINS)`, null);
    jsonError(res, 403, { error: 'forbidden', error_description: 'Origin not allowed' });
  };

  const authGate: RequestHandler = async (req, res, next) => {
    const header = req.headers.authorization;
    const m = typeof header === 'string' ? /^Bearer[ ]+([^\s]+)\s*$/i.exec(header) : null;
    if (!m) {
      noteRefusal(401, header ? 'Authorization header is not a Bearer token' : 'no bearer token', null);
      jsonError(res, 401, { error: 'unauthorized', error_description: 'A bearer access token is required.' }, { 'WWW-Authenticate': wwwAuthenticate(cfg, null) });
      return;
    }
    let auth: AuthInfo;
    try {
      auth = await verifier.verifyAccessToken(m[1]);
    } catch (e) {
      const err = e instanceof McpAuthError ? e : new McpAuthError(401, 'invalid_token', 'token check failed');
      noteRefusal(err.status, err.reason, err.who, err.whoVerified);
      if (err.status === 503) {
        jsonError(res, 503, { error: 'temporarily_unavailable', error_description: 'The token keys cannot be read right now; try again shortly.' }, { 'Retry-After': '30' });
      } else {
        const code = err.oauthError === 'insufficient_scope' ? 'insufficient_scope' : 'invalid_token';
        jsonError(res, err.status, {
          error: code,
          error_description: code === 'insufficient_scope' ? `The token lacks the scope ${cfg.requiredScope}.` : 'The access token is not valid for this resource.',
        }, { 'WWW-Authenticate': wwwAuthenticate(cfg, code) });
      }
      return;
    }
    const extra = auth.extra as McpAuthExtra;
    const refusal = groupRefusal(extra.caller, cfg.userGroup);
    if (refusal) {
      noteRefusal(403, refusal, extra.caller.username);
      jsonError(res, 403, { error: 'forbidden', error_description: 'Your account is not allowed to use this endpoint.' });
      return;
    }
    (req as Request & { auth?: AuthInfo }).auth = auth;
    res.locals.mcpUser = extra.caller.username;
    next();
  };

  const rateGate: RequestHandler = (req, res, next) => {
    const extra = (req as Request & { auth?: AuthInfo }).auth?.extra as McpAuthExtra;
    const wait = limiter.hit(extra.caller.sub);
    if (!wait) return next();
    noteRefusal(429, `rate limit ${cfg.rateLimitPerMin}/min exceeded`, extra.caller.username);
    jsonError(res, 429, { jsonrpc: '2.0', error: { code: -32000, message: `Rate limit exceeded; retry in ${wait} s.` }, id: null }, { 'Retry-After': String(wait) });
  };

  const jsonParser = express.json({ limit: cfg.bodyLimitBytes });
  const bodyGate: RequestHandler = (req, res, next) => {
    jsonParser(req, res, err => {
      const user = (res.locals.mcpUser as string | undefined) ?? null;
      if (!err) {
        if (req.body !== undefined) return next();
        const json = req.is('application/json');
        noteRefusal(json ? 400 : 415, json ? 'empty body' : `Content-Type "${safe(req.headers['content-type'] ?? '(none)', 80)}" is not application/json`, user);
        jsonError(res, json ? 400 : 415, { jsonrpc: '2.0', error: { code: json ? -32700 : -32600, message: json ? 'Parse error.' : 'Content-Type must be application/json.' }, id: null });
        return;
      }
      const e = err as { status?: number; type?: string };
      const status = e.status === 413 ? 413 : e.status === 415 ? 415 : 400;
      // The parser's message can quote the body: the log gets its type only
      const reason = status === 413 ? `body over MCP_BODY_LIMIT (${cfg.bodyLimit})` : status === 415 ? `unsupported body encoding or charset (${safe(e.type ?? 'unknown', 40)})` : `invalid JSON body (${safe(e.type ?? 'parse error', 40)})`;
      noteRefusal(status, reason, user);
      jsonError(res, status, { jsonrpc: '2.0', error: { code: status === 400 ? -32700 : -32600, message: status === 413 ? 'Request body too large.' : status === 415 ? 'Unsupported body encoding or charset.' : 'Parse error.' }, id: null });
    });
  };

  const serve = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const started = Date.now();
    const extra = (req as Request & { auth?: AuthInfo }).auth?.extra as McpAuthExtra;
    const body = req.body as { method?: unknown; params?: { name?: unknown } } | unknown[] | undefined;
    const rpc = Array.isArray(body) ? 'batch' : typeof body?.method === 'string' ? safe(body.method, 60) : '?';
    const askedTool = !Array.isArray(body) && rpc === 'tools/call' && typeof body?.params?.name === 'string' ? safe(body.params.name, 60) : null;
    res.setHeader('X-Accel-Buffering', 'no');
    res.setHeader('Cache-Control', 'no-store');
    let logged = false;
    const access = (): void => {
      if (logged) return;
      logged = true;
      const t = extra.trace;
      const tool = t.tool ?? askedTool;
      log.mcp.info('request', {
        rpc, ...(tool ? { tool } : {}), status: res.statusCode,
        outcome: t.outcome ?? (askedTool ? 'not run (unknown tool or invalid arguments)' : null),
        ...(t.code ? { code: t.code } : {}), ms: Date.now() - started, user: safe(extra.caller.username, 100),
      });
    };
    res.on('finish', access);
    res.on('close', access);
    try {
      await node(req as never, res as never, body);
    } catch (e) {
      next(e);
    }
  };

  app.all(MCP_PATH, methodGate, hostGate, originGate, authGate, rateGate, bodyGate, serve);
  log.app.info('MCP endpoint on POST /mcp', {
    resource: cfg.resourceUrl, issuer: cfg.issuer, audience: cfg.audience, scope: cfg.requiredScope || null, algs: cfg.allowedAlgs,
    hosts: allowedHosts, group: cfg.userGroup || null, rate_per_min: cfg.rateLimitPerMin,
  });
  return { active: true, close: () => handler.close() };
}
