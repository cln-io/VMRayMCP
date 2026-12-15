/**
 * The /diagnose page and its JSON API (docs/DIAGNOSE.md). Every path answers 404 while VMRAY_MCP_DIAGNOSE_ENABLED is
 * off (the app's JSON 404); log capture (ring buffer, events) runs either way, for the CLI and /selftest.
 *
 *   GET  /diagnose                      the page (or the login form)
 *   GET  /diagnose/assets/<file>        diagnose.css, diagnose.js (no secrets; served without a session)
 *   POST /diagnose/login | /logout      the token form → session cookie (same-origin, rate-limited)
 *   GET  /diagnose/api/summary          every area's findings (?network=0 skips VMRay / provider calls)
 *   GET  /diagnose/api/env              the environment table (names and states)
 *   GET  /diagnose/api/logs             ring buffer (level, component, tool, caller, outcome, request, since, until, q, after, limit)
 *   GET  /diagnose/api/events           events table (type, level, tool, caller, outcome, code, request, since, until, q, after, limit)
 *   GET  /diagnose/api/activity         per-tool / per-endpoint statistics, slowest calls, recent audit rows
 *   GET  /diagnose/api/refusals         refusals by code + the newest refusal events
 *   GET  /diagnose/api/report           the paste-safe text report
 *   POST /diagnose/api/token/explain    { token, verify? } → the explanation (body never logged or stored)
 *
 * Headers on every /diagnose response: a strict CSP (no inline script or style, frame-ancestors 'none'),
 * nosniff, same-origin referrer, no-store, DENY framing, same-origin opener / resource policy. JSON replies are scrubbed of
 * the configured secrets, bearer values and JWTs as a last line of defence.
 */
import fs from 'node:fs';
import express from 'express';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { JWTVerifyGetKey } from 'jose';
import { log } from '../../log.js';
import type { ServerDeps } from '../../mcp/registry.js';
import { activityData, recentAudit } from '../activity.js';
import { Diagnostics } from '../capture.js';
import { envTable } from '../config-check.js';
import { EVENT_TYPES, type EventQuery, type EventType } from '../events.js';
import { refusalCounts, REFUSAL_WINDOW_HOURS } from '../oauth-check.js';
import { scrubDeep } from '../redact.js';
import { buildReport, reportSecrets } from '../report.js';
import { isLevel, type LogFilter } from '../ring.js';
import { runDiagnosis, type DiagnoseSources } from '../run.js';
import { explainToken } from '../token-explain.js';
import { DiagnoseAccess, LOGIN_PER_CLIENT_PER_MIN } from './access.js';
import { loginPage } from './login-page.js';

export const DIAGNOSE_PATH = '/diagnose';

export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  // same-origin, not no-referrer: under no-referrer a browser sends `Origin: null` on the sign-in form's POST, and
  // the same-origin rule (access.ts) refuses it. Cross-site requests still get no Referer.
  'Referrer-Policy': 'same-origin',
  'Cache-Control': 'no-store',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

const ASSETS: Record<string, string> = { 'diagnose.css': 'text/css; charset=utf-8', 'diagnose.js': 'text/javascript; charset=utf-8' };

function loadAssets(): Map<string, Buffer> {
  const dir = new URL('../public/', import.meta.url);
  const out = new Map<string, Buffer>();
  for (const f of [...Object.keys(ASSETS), 'diagnose.html']) {
    try { out.set(f, fs.readFileSync(new URL(f, dir))); } catch { log.diagnose.error('diagnose page asset missing (build did not copy src/diagnose/public)', { file: f }); }
  }
  return out;
}

const str = (v: unknown, max = 200): string | undefined => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : undefined);
const int = (v: unknown): number | undefined => { const n = Number(v); return typeof v === 'string' && v !== '' && Number.isInteger(n) && n >= 0 ? n : undefined; };

/** `since` as an ISO time, or a relative `15m` / `2h` / `3d`. */
export function sinceParam(v: unknown, now: number): string | undefined {
  const s = str(v, 40);
  if (!s) return undefined;
  const m = /^(\d{1,5})([smhd])$/.exec(s);
  if (m) return new Date(now - Number(m[1]) * { s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2] as 's' | 'm' | 'h' | 'd']).toISOString();
  return Number.isFinite(Date.parse(s)) ? new Date(Date.parse(s)).toISOString() : undefined;
}

export function logFilterFrom(q: Record<string, unknown>, now: number): LogFilter {
  return {
    ...(isLevel(q.level) ? { level: q.level } : {}),
    ...(str(q.component, 20) ? { component: str(q.component, 20) } : {}),
    ...(str(q.tool, 80) ? { tool: str(q.tool, 80) } : {}),
    ...(str(q.caller, 120) ? { caller: str(q.caller, 120) } : {}),
    ...(str(q.outcome, 20) ? { outcome: str(q.outcome, 20) } : {}),
    ...(str(q.request, 40) ? { request: str(q.request, 40) } : {}),
    ...(sinceParam(q.since, now) ? { since: sinceParam(q.since, now) } : {}),
    ...(sinceParam(q.until, now) ? { until: sinceParam(q.until, now) } : {}),
    ...(str(q.q, 200) ? { q: str(q.q, 200) } : {}),
    ...(int(q.after) !== undefined ? { after: int(q.after) } : {}),
    ...(int(q.limit) !== undefined ? { limit: int(q.limit) } : {}),
  };
}

export function eventQueryFrom(q: Record<string, unknown>, now: number): EventQuery {
  const f = logFilterFrom(q, now);
  const type = str(q.type, 20);
  return {
    ...(type && (EVENT_TYPES as readonly string[]).includes(type) ? { type: type as EventType } : {}),
    ...(f.level ? { level: f.level } : {}), ...(f.tool ? { tool: f.tool } : {}), ...(f.caller ? { caller: f.caller } : {}),
    ...(f.outcome ? { outcome: f.outcome } : {}), ...(str(q.code, 40) ? { code: str(q.code, 40) } : {}), ...(f.request ? { request: f.request } : {}),
    ...(f.component ? { component: f.component } : {}), ...(f.since ? { since: f.since } : {}), ...(f.until ? { until: f.until } : {}), ...(f.q ? { q: f.q } : {}),
    ...(f.after !== undefined ? { afterId: f.after } : {}), ...(f.limit !== undefined ? { limit: f.limit } : {}),
  };
}

export interface DiagnoseOptions { keys?: JWTVerifyGetKey; now?: () => number }

/** Starts log capture and, when enabled, mounts the page and API. Returns the capture (dispose on shutdown). */
export function registerDiagnose(app: express.Application, deps: ServerDeps, opts: DiagnoseOptions = {}): Diagnostics {
  const diag = new Diagnostics(deps.config, deps.store, { ...(opts.now ? { now: opts.now } : {}) }).start();
  const cfg = deps.config.diagnose;
  if (!cfg.enabled) return diag;
  // Enabled without any credential is a configuration error (settings.ts): nothing is mounted, so it stays 404
  if (!cfg.token && !cfg.userGroup) return diag;

  const now = opts.now ?? Date.now;
  const access = new DiagnoseAccess(deps.config, { ...(opts.keys ? { keys: opts.keys } : {}), ...(opts.now ? { now: opts.now } : {}) });
  const assets = loadAssets();
  const secrets = reportSecrets(deps.config);
  const json = (res: Response, body: unknown, status = 200): void => {
    res.status(status).type('application/json; charset=utf-8').send(JSON.stringify(scrubDeep(body, { secrets })));
  };
  const sources = (): DiagnoseSources => ({ config: deps.config, env: process.env, db: deps.store.db, events: diag.events, client: deps.client, submitHold: deps.submitHold, diag, now });

  const router = express.Router({ caseSensitive: true, strict: false });
  router.use((req, res, next) => {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    if (!access.hostAllowed(req)) {
      log.diagnose.warn('diagnose refused: host not allowed', { status: 403 });
      json(res, { error: 'forbidden', message: 'Host not allowed' }, 403);
      return;
    }
    next();
  });

  router.get('/assets/:file', (req, res) => {
    const f = String(req.params.file);
    const body = Object.hasOwn(ASSETS, f) ? assets.get(f) : undefined;
    if (!body) { json(res, { error: 'not_found' }, 404); return; }
    res.type(ASSETS[f]).send(body);
  });

  const gate: RequestHandler = (req, res, next) => {
    access.authenticate(req).then(who => {
      if (!who) {
        if (req.method === 'GET' && (req.path === '/' || req.path === '')) {
          res.status(200).type('text/html; charset=utf-8').send(loginPage({ tokenLogin: !!cfg.token }));
          return;
        }
        log.diagnose.warn('diagnose refused: not signed in', { status: 401, path: safePath(req) });
        res.setHeader('WWW-Authenticate', 'Bearer realm="diagnose"');
        json(res, { error: 'unauthorized', message: 'Sign in at /diagnose, or send Authorization: Bearer <diagnose token>.' }, 401);
        return;
      }
      res.locals.diagWho = who;
      next();
    }, (e: unknown) => next(e));
  };

  const sameOrigin: RequestHandler = (req, res, next) => {
    if (access.sameOrigin(req)) return next();
    log.diagnose.warn('diagnose refused: cross-site request', { status: 403, path: safePath(req) });
    json(res, { error: 'forbidden', message: 'Cross-site request refused.' }, 403);
  };

  router.post('/login', sameOrigin, express.urlencoded({ extended: false, limit: '4kb', parameterLimit: 5 }), (req, res) => {
    const wait = access.loginLimited(req);
    if (wait) {
      log.diagnose.warn('diagnose login rate-limited', { status: 429, retry_after: wait });
      res.status(429).setHeader('Retry-After', String(wait));
      res.type('text/html; charset=utf-8').send(loginPage({ tokenLogin: !!cfg.token, message: `Too many attempts (max ${LOGIN_PER_CLIENT_PER_MIN} a minute). Wait ${wait} s.` }));
      return;
    }
    const given = typeof (req.body as { token?: unknown } | undefined)?.token === 'string' ? (req.body as { token: string }).token.trim() : '';
    if (!given || !access.login(res, given)) {
      log.diagnose.warn('diagnose login failed', { status: 401 });
      res.status(401).type('text/html; charset=utf-8').send(loginPage({ tokenLogin: !!cfg.token, message: 'That token is not accepted.' }));
      return;
    }
    log.diagnose.info('diagnose login', { sessions: access.sessionCount() });
    res.redirect(303, DIAGNOSE_PATH);
  });

  router.post('/logout', sameOrigin, (req, res) => {
    access.logout(req, res);
    res.redirect(303, DIAGNOSE_PATH);
  });

  router.get('/', gate, (_req, res) => {
    const page = assets.get('diagnose.html');
    if (!page) { json(res, { error: 'internal_error', message: 'page asset missing' }, 500); return; }
    res.type('text/html; charset=utf-8').send(page);
  });

  router.get('/api/summary', gate, (req, res, next) => {
    runDiagnosis(sources(), { network: req.query.network !== '0' }).then(r => {
      log.diagnose.info('diagnosis run', { verdict: r.verdict, errors: r.counts.error, warnings: r.counts.warn, network: req.query.network !== '0' });
      json(res, { ...r, sessions: access.sessionCount(), ring: diag.ring.stats(), events: diag.events.stats() });
    }, next);
  });
  router.get('/api/env', gate, (_req, res) => json(res, { rows: envTable(process.env) }));
  router.get('/api/logs', gate, (req, res) => json(res, diag.ring.query(logFilterFrom(req.query as Record<string, unknown>, now()))));
  router.get('/api/events', gate, (req, res) => json(res, { events: diag.events.query(eventQueryFrom(req.query as Record<string, unknown>, now())) }));
  router.get('/api/activity', gate, (_req, res) => json(res, { ...activityData(diag.events, now()), audit: recentAudit(deps.store.db, 50) }));
  router.get('/api/refusals', gate, (_req, res) => json(res, {
    window_hours: REFUSAL_WINDOW_HOURS,
    by_code: refusalCounts(diag.events, new Date(now() - REFUSAL_WINDOW_HOURS * 3_600_000).toISOString()),
    recent: diag.events.query({ type: 'auth_refusal', limit: 50 }),
  }));
  router.get('/api/report', gate, (req, res, next) => {
    runDiagnosis(sources(), { network: req.query.network !== '0' }).then(r => {
      res.type('text/plain; charset=utf-8');
      if (req.query.download === '1') res.setHeader('Content-Disposition', 'attachment; filename="vmray-mcp-report.txt"');
      res.send(buildReport(r, deps.config, process.env, diag.events, now()));
    }, next);
  });
  // The token explainer: the body is parsed here only (never by a logging middleware) and never logged or stored
  router.post('/api/token/explain', gate, sameOrigin, express.json({ limit: '32kb' }), (req, res, next) => {
    const body = req.body as { token?: unknown; verify?: unknown } | undefined;
    if (typeof body?.token !== 'string') { json(res, { error: 'invalid_argument', message: 'Send { "token": "<access token>" }.' }, 400); return; }
    explainToken(body.token, deps.config, { verify: body.verify === true, ...(opts.keys ? { keys: opts.keys } : {}), now: now() }).then(r => {
      log.diagnose.info('token explained', { verdict: r.verdict, verified: body.verify === true });
      res.status(200).type('application/json; charset=utf-8').send(JSON.stringify(r));
    }, next);
  });
  router.all('/{*rest}', (_req, res) => json(res, { error: 'not_found' }, 404));
  // Errors (a JSON body that does not parse, a failing check): a fixed answer, never the error text
  router.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const status = (err as { status?: number })?.status;
    if (status === 400 || status === 413 || status === 415) { json(res, { error: 'invalid_argument', message: 'Unreadable request body.' }, status); return; }
    log.diagnose.error('diagnose request failed', { error: err instanceof Error ? err.name : 'unknown' });
    json(res, { error: 'internal_error', message: 'Diagnosis failed (see the log).' }, 500);
  });

  app.use(DIAGNOSE_PATH, router);
  log.app.info('diagnose page on /diagnose', { token: !!cfg.token, user_group: !!cfg.userGroup, secure_cookie: access.secureCookie });
  return diag;
}

function safePath(req: Request): string {
  return req.path.replace(/[^A-Za-z0-9/_.-]/g, '').slice(0, 60);
}
