/**
 * Access to /diagnose (page and JSON API). Off by default; when on, one of:
 *   - `Authorization: Bearer <VMRAY_MCP_DIAGNOSE_TOKEN>` (constant-time compare; the CLI and curl), or
 *   - a session cookie from the page's login form, which takes the same token: HttpOnly, SameSite=Strict, Secure and
 *     `__Host-` prefixed when the public origin (MCP_RESOURCE_URL) is https; 8 h absolute, 60 min idle; in memory
 *     (a restart signs everybody out), or
 *   - `Authorization: Bearer <MCP access token>` of a caller in VMRAY_MCP_DIAGNOSE_USER_GROUP, verified by the same
 *     check chain as /mcp (issuer, audience, signature, scope, expiry).
 * The login is rate-limited (per client address and globally: behind a proxy every client has the proxy's address).
 * State-changing requests (login, logout, the token explainer) must be same-origin: an Origin / Sec-Fetch-Site
 * from another site is refused, and a cookie-authenticated POST without an Origin is refused too.
 */
import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import type { JWTVerifyGetKey } from 'jose';
import type { Config } from '../../config.js';
import { log } from '../../log.js';
import { createTokenVerifier, McpAuthError, type TokenVerifier } from '../../mcp/auth.js';
import { hostnameOf } from '../../mcp/endpoint.js';

export const SESSION_ABSOLUTE_MS = 8 * 3_600_000;
export const SESSION_IDLE_MS = 60 * 60_000;
const MAX_SESSIONS = 200;
export const LOGIN_PER_CLIENT_PER_MIN = 5;
export const LOGIN_GLOBAL_PER_MIN = 30;

export type Who = { via: 'token' | 'session'; user: null } | { via: 'group'; user: string };

function sha(s: string): Buffer {
  return crypto.createHash('sha256').update(s).digest();
}

export function tokenEquals(given: string, expected: string): boolean {
  if (!expected) return false;
  return crypto.timingSafeEqual(sha(given), sha(expected));
}

class Window {
  private hits = new Map<string, { start: number; n: number }>();
  constructor(private readonly perMin: number, private readonly now: () => number) {}
  /** Seconds to wait when over the limit, else 0 (counts the attempt). */
  hit(key: string): number {
    const t = this.now();
    let w = this.hits.get(key);
    if (!w || t - w.start >= 60_000) {
      if (this.hits.size > 10_000) this.hits.clear();
      w = { start: t, n: 0 };
      this.hits.set(key, w);
    }
    w.n++;
    return w.n > this.perMin ? Math.max(1, Math.ceil((w.start + 60_000 - t) / 1000)) : 0;
  }
}

export class DiagnoseAccess {
  private readonly sessions = new Map<string, { created: number; seen: number }>();
  private readonly perClient: Window;
  private readonly global: Window;
  private verifier: TokenVerifier | null = null;
  readonly secureCookie: boolean;
  readonly cookieName: string;
  private readonly allowedHosts: Set<string>;
  private readonly publicOrigin: string;

  constructor(private readonly config: Config, private readonly opts: { keys?: JWTVerifyGetKey; now?: () => number } = {}) {
    const now = opts.now ?? Date.now;
    this.perClient = new Window(LOGIN_PER_CLIENT_PER_MIN, now);
    this.global = new Window(LOGIN_GLOBAL_PER_MIN, now);
    this.publicOrigin = config.mcp.publicOrigin;
    this.secureCookie = this.publicOrigin.startsWith('https:');
    this.cookieName = this.secureCookie ? '__Host-vmray_diag' : 'vmray_diag';
    const hosts = ['127.0.0.1', 'localhost', '[::1]', ...config.mcp.allowedHosts.map(hostnameOf)];
    if (config.mcp.resourceUrl) hosts.push(new URL(config.mcp.resourceUrl).hostname.toLowerCase());
    this.allowedHosts = new Set(hosts);
  }

  private now(): number { return (this.opts.now ?? Date.now)(); }

  /** DNS-rebinding defence, as on /mcp: the resource host, MCP_ALLOWED_HOSTS, or loopback (the CLI in the container). */
  hostAllowed(req: Request): boolean {
    return this.allowedHosts.has(hostnameOf(String(req.headers.host ?? '')));
  }

  private cookieValue(req: Request): string | null {
    const raw = String(req.headers.cookie ?? '');
    for (const part of raw.split(';')) {
      const i = part.indexOf('=');
      if (i > 0 && part.slice(0, i).trim() === this.cookieName) return part.slice(i + 1).trim();
    }
    return null;
  }

  private sessionValid(id: string | null): boolean {
    if (!id || !/^[A-Za-z0-9_-]{43}$/.test(id)) return false;
    const key = sha(id).toString('hex');
    const s = this.sessions.get(key);
    const t = this.now();
    if (!s) return false;
    if (t - s.created > SESSION_ABSOLUTE_MS || t - s.seen > SESSION_IDLE_MS) { this.sessions.delete(key); return false; }
    s.seen = t;
    return true;
  }

  usesCookie(req: Request): boolean {
    return !req.headers.authorization && this.cookieValue(req) !== null;
  }

  async authenticate(req: Request): Promise<Who | null> {
    const d = this.config.diagnose;
    const header = req.headers.authorization;
    const m = typeof header === 'string' ? /^Bearer[ ]+(\S+)\s*$/i.exec(header) : null;
    if (m) {
      if (d.token && tokenEquals(m[1], d.token)) return { via: 'token', user: null };
      if (d.userGroup && m[1].split('.').length === 3) {
        this.verifier ??= createTokenVerifier(this.config.mcp, { ...(this.opts.keys ? { keys: this.opts.keys } : {}), ...(this.opts.now ? { now: this.opts.now } : {}) });
        try {
          const info = await this.verifier.verifyAccessToken(m[1]);
          const caller = (info.extra as { caller: { username: string; groups: string[] } }).caller;
          if (caller.groups.includes(d.userGroup)) return { via: 'group', user: caller.username };
          log.diagnose.warn('diagnose refused: caller not in the diagnose user group', { user: caller.username });
        } catch (e) {
          log.diagnose.warn('diagnose refused: MCP token not accepted', { status: e instanceof McpAuthError ? e.status : 401 });
        }
      }
      return null;
    }
    return d.token && this.sessionValid(this.cookieValue(req)) ? { via: 'session', user: null } : null;
  }

  /** Same-origin rule of the state-changing requests. */
  sameOrigin(req: Request): boolean {
    const site = req.headers['sec-fetch-site'];
    if (typeof site === 'string' && site !== 'same-origin' && site !== 'none') return false;
    const origin = req.headers.origin;
    if (typeof origin !== 'string') return !this.usesCookie(req);
    let o: URL;
    try { o = new URL(origin); } catch { return false; }
    if (this.publicOrigin && o.origin === this.publicOrigin) return true;
    return o.host.toLowerCase() === String(req.headers.host ?? '').toLowerCase() && this.allowedHosts.has(o.hostname.toLowerCase());
  }

  /** Counts a login attempt; seconds to wait when limited, else 0. */
  loginLimited(req: Request): number {
    const g = this.global.hit('all');
    const c = this.perClient.hit(req.socket.remoteAddress ?? '?');
    return Math.max(g, c);
  }

  /** Checks the submitted token; on success sets the session cookie. */
  login(res: Response, given: string): boolean {
    if (!this.config.diagnose.token || !tokenEquals(given, this.config.diagnose.token)) return false;
    if (this.sessions.size >= MAX_SESSIONS) {
      const oldest = [...this.sessions.entries()].sort((a, b) => a[1].seen - b[1].seen)[0];
      if (oldest) this.sessions.delete(oldest[0]);
    }
    const id = crypto.randomBytes(32).toString('base64url');
    const t = this.now();
    this.sessions.set(sha(id).toString('hex'), { created: t, seen: t });
    res.setHeader('Set-Cookie', this.cookie(id, Math.floor(SESSION_ABSOLUTE_MS / 1000)));
    return true;
  }

  logout(req: Request, res: Response): void {
    const id = this.cookieValue(req);
    if (id) this.sessions.delete(sha(id).toString('hex'));
    res.setHeader('Set-Cookie', this.cookie('', 0));
  }

  cookie(value: string, maxAgeSec: number): string {
    return `${this.cookieName}=${value}; Path=${this.secureCookie ? '/' : '/diagnose'}; Max-Age=${maxAgeSec}; HttpOnly; SameSite=Strict${this.secureCookie ? '; Secure' : ''}`;
  }

  sessionCount(): number {
    return this.sessions.size;
  }
}
