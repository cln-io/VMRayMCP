/**
 * Bearer-token check of the MCP endpoint (OAuth 2.1 resource server; Authentik or any OIDC provider issues the
 * tokens). The token is validated LOCALLY (JWKS), never forwarded anywhere: VMRay is called with this server's own
 * API key, and the caller's identity is used only for gating and audit.
 *
 * Checks, in this order, each refusal with its own reason (logged by the caller, never the token):
 *   compact JWS (3 parts) · alg in MCP_ALLOWED_ALGS (never HS* / none) · exact `iss` (before the signature, so a
 *   token of another provider says "issuer mismatch") · signature with the key of `kid` from MCP_JWKS_URL (cached;
 *   unreachable = 503) · `aud` contains MCP_AUDIENCE · `exp` / `nbf` with MCP_CLOCK_SKEW_SEC · non-empty `sub` ·
 *   access-token shape (`scope` and `azp` present: an ID token has neither) · MCP_REQUIRED_SCOPE in `scope` (403).
 * The group gate (MCP_USER_GROUP) runs after this in the endpoint.
 */
import { createRemoteJWKSet, decodeJwt, decodeProtectedHeader, errors as joseErrors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose';
import type { AuthInfo } from '@modelcontextprotocol/server';
import type { FeatureConfig, McpConfig } from '../config.js';

/** Who is calling: from the verified token only. */
export interface Caller {
  username: string;
  sub: string;
  groups: string[];
  scopes: string[];
  clientId: string;
}

/** Per-request facts the tool registry fills in for the access line. */
export interface McpTrace {
  tool?: string;
  outcome?: 'ok' | 'error' | 'refused';
  code?: string;
}

export interface McpAuthExtra {
  caller: Caller;
  trace: McpTrace;
  [key: string]: unknown;
}

export class McpAuthError extends Error {
  constructor(
    readonly status: 401 | 403 | 503,
    readonly oauthError: 'invalid_token' | 'insufficient_scope' | 'temporarily_unavailable' | null,
    readonly reason: string,
    readonly who: string | null = null,
    /** false: `who` comes from a token whose signature was not verified: a claim, not an identity. */
    readonly whoVerified = true,
  ) {
    super(reason);
    this.name = 'McpAuthError';
  }
}

const str = (v: unknown): string => (typeof v === 'string' ? v : '');

export function claimsToCaller(p: JWTPayload): Caller {
  const sub = str(p.sub);
  const groups = Array.isArray(p.groups) ? (p.groups as unknown[]).filter((g): g is string => typeof g === 'string' && g.length > 0) : [];
  return {
    username: str(p.preferred_username) || sub,
    sub,
    groups,
    scopes: typeof p.scope === 'string' ? p.scope.split(' ').filter(Boolean) : [],
    clientId: str(p.azp),
  };
}

/** MCP_USER_GROUP gate: the refusal reason, or null. */
export function groupRefusal(caller: Caller, group: string): string | null {
  if (group && !caller.groups.includes(group)) return `user not in group ${group} (MCP_USER_GROUP)`;
  return null;
}

/**
 * May this caller use tools of this kind? `read` always; `submit` / `manage` only when enabled AND (when
 * configured) the caller's token carries the kind's scope and the caller is in the kind's group.
 */
export function callerMay(kind: 'read' | 'submit' | 'manage', caller: Caller, f: FeatureConfig): boolean {
  if (kind === 'read') return true;
  const enabled = kind === 'submit' ? f.enableSubmit : f.enableManage;
  const scope = kind === 'submit' ? f.submitScope : f.manageScope;
  const group = kind === 'submit' ? f.submitGroup : f.manageGroup;
  if (!enabled) return false;
  if (scope && !caller.scopes.includes(scope)) return false;
  if (group && !caller.groups.includes(group)) return false;
  return true;
}

function audList(aud: unknown): string[] {
  if (typeof aud === 'string') return [aud];
  return Array.isArray(aud) ? aud.filter((a): a is string => typeof a === 'string') : [];
}

// eslint-disable-next-line no-control-regex
const short = (raw: string, n = 120): string => { const v = raw.replace(/[\u0000-\u001f\u007f]+/g, ' '); return v.length > n ? `${v.slice(0, n - 1)}…` : v; };

export interface TokenVerifierOptions {
  /** Key source override (tests); default jose's remote JWKS of cfg.jwksUrl. */
  keys?: JWTVerifyGetKey;
  now?: () => number;
}

export interface TokenVerifier {
  verifyAccessToken(token: string): Promise<AuthInfo>;
}

export function createTokenVerifier(cfg: McpConfig, opts: TokenVerifierOptions = {}): TokenVerifier {
  const now = opts.now ?? Date.now;
  const remote = opts.keys ?? createRemoteJWKSet(new URL(cfg.jwksUrl), { timeoutDuration: 5_000, cooldownDuration: 30_000, cacheMaxAge: 10 * 60_000 });
  const keys: JWTVerifyGetKey = async (header, input) => {
    try {
      return await remote(header, input);
    } catch (e) {
      const code = (e as { code?: unknown })?.code;
      if (code === 'ERR_JWKS_NO_MATCHING_KEY') throw new McpAuthError(401, 'invalid_token', `kid ${header.kid ? `"${short(String(header.kid), 80)}"` : '(none)'} not in JWKS (${header.alg})`);
      if (code === 'ERR_JWKS_MULTIPLE_MATCHING_KEYS') throw new McpAuthError(401, 'invalid_token', 'token has no kid and several JWKS keys match');
      throw new McpAuthError(503, 'temporarily_unavailable', `JWKS unreachable: ${short(e instanceof Error ? e.message : String(e), 200)}`);
    }
  };
  const algs = new Set(cfg.allowedAlgs);
  const resource = cfg.resourceUrl ? new URL(cfg.resourceUrl) : undefined;

  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      const parts = token.split('.');
      if (parts.length === 5) throw new McpAuthError(401, 'invalid_token', 'encrypted token (JWE) not supported');
      if (parts.length !== 3 || parts.some(p => !/^[A-Za-z0-9_-]*$/.test(p))) throw new McpAuthError(401, 'invalid_token', `not a compact JWS (${parts.length} part${parts.length === 1 ? '' : 's'}; an opaque token? the provider must issue JWT access tokens)`);
      let alg: string;
      let unverified: JWTPayload;
      try {
        alg = str(decodeProtectedHeader(token).alg);
        unverified = decodeJwt(token);
      } catch {
        throw new McpAuthError(401, 'invalid_token', 'malformed JWT header or payload');
      }
      const who = str(unverified.preferred_username) || str(unverified.sub) || null;
      if (!algs.has(alg)) {
        const hint = /^HS/.test(alg) ? ': select a signing key in the provider (HS256 = signed with the client secret)' : '';
        throw new McpAuthError(401, 'invalid_token', `alg ${short(alg, 20) || '(none)'} not allowed (allowed: ${[...algs].join(', ')})${hint}`, who, false);
      }
      const iss = str(unverified.iss);
      if (iss !== cfg.issuer) {
        throw new McpAuthError(401, 'invalid_token', `issuer mismatch: got "${short(iss)}" expected "${short(cfg.issuer)}"${iss.replace(/\/$/, '') === cfg.issuer.replace(/\/$/, '') ? ' (trailing slash differs)' : ''}`, who, false);
      }
      let payload: JWTPayload;
      try {
        ({ payload } = await jwtVerify(token, keys, {
          algorithms: [...algs],
          issuer: cfg.issuer,
          audience: cfg.audience,
          clockTolerance: cfg.clockSkewSec,
          requiredClaims: ['exp', 'sub'],
          currentDate: new Date(now()),
        }));
      } catch (e) {
        if (e instanceof McpAuthError) throw new McpAuthError(e.status, e.oauthError, e.reason, who, false);
        const signed = e instanceof joseErrors.JWTExpired || e instanceof joseErrors.JWTClaimValidationFailed;
        throw new McpAuthError(401, 'invalid_token', joseReason(e, unverified, cfg, now()), who, signed);
      }
      const sub = str(payload.sub);
      if (!sub) throw new McpAuthError(401, 'invalid_token', 'empty sub', who);
      if (typeof payload.scope !== 'string' || !str(payload.azp)) {
        throw new McpAuthError(401, 'invalid_token', 'not an access token (no scope / azp claim): an ID token was sent?', who);
      }
      const caller = claimsToCaller(payload);
      if (cfg.requiredScope && !caller.scopes.includes(cfg.requiredScope)) {
        throw new McpAuthError(403, 'insufficient_scope', `missing scope ${cfg.requiredScope} (token has: ${short(caller.scopes.join(' ') || 'none', 200)})`, who);
      }
      const extra: McpAuthExtra = { caller, trace: {} };
      return {
        token,
        clientId: caller.clientId,
        scopes: caller.scopes,
        expiresAt: Number(payload.exp),
        ...(resource ? { resource } : {}),
        resourceMetadataUrl: cfg.resourceMetadataUrl,
        extra,
      } as AuthInfo;
    },
  };
}

function joseReason(e: unknown, p: JWTPayload, cfg: McpConfig, nowMs: number): string {
  const nowSec = Math.floor(nowMs / 1000);
  if (e instanceof joseErrors.JWTExpired) {
    const exp = Number(p.exp);
    return Number.isFinite(exp) ? `expired ${nowSec - exp}s ago (clock skew allowed ${cfg.clockSkewSec}s)` : 'expired';
  }
  if (e instanceof joseErrors.JWTClaimValidationFailed) {
    if (e.claim === 'aud') return `aud mismatch: got ${short(JSON.stringify(audList(p.aud)), 200)} expected "${short(cfg.audience)}" (the client id must equal MCP_AUDIENCE / MCP_RESOURCE_URL)`;
    if (e.claim === 'nbf') return `not yet valid: nbf is ${Number(p.nbf) - nowSec}s in the future`;
    if (e.claim === 'iss') return `issuer mismatch: got "${short(str(p.iss))}" expected "${short(cfg.issuer)}"`;
    return `claim ${e.claim} invalid: ${e.reason}`;
  }
  if (e instanceof joseErrors.JWSSignatureVerificationFailed) return 'signature verification failed';
  if (e instanceof joseErrors.JOSEAlgNotAllowed) return 'alg not allowed';
  if (e instanceof joseErrors.JWTInvalid || e instanceof joseErrors.JWSInvalid) return 'malformed token';
  return 'token rejected';
}

/** `WWW-Authenticate` of a 401 / 403 (resource_metadata always from MCP_RESOURCE_URL). */
export function wwwAuthenticate(cfg: McpConfig, error: 'invalid_token' | 'insufficient_scope' | null): string {
  let v = `Bearer resource_metadata="${cfg.resourceMetadataUrl}"`;
  if (cfg.requiredScope) v += `, scope="${cfg.requiredScope}"`;
  if (error) v += `, error="${error}"`;
  return v;
}
