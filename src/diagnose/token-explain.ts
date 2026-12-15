/**
 * "Why is this token refused?": explains a pasted access token against THIS server's expectations (alg, iss, aud,
 * exp / nbf, sub, access-token shape, required scope, MCP_USER_GROUP, per-group gates), every check at once rather
 * than the first refusal, and optionally runs the real check chain (signature against the JWKS) on it.
 *
 * The token is never stored, logged or echoed: only its decoded header and claims come back (they are the caller's
 * own token's contents), plus the comparison results. Expected values from the configuration are NOT shown, only
 * whether they match (and a hint such as "trailing slash differs").
 */
import { decodeJwt, decodeProtectedHeader, type JWTPayload, type JWTVerifyGetKey } from 'jose';
import type { Config } from '../config.js';
import { GROUP_NAMES, TOOL_GROUPS, type GroupSpec } from '../groups.js';
import { callerMay, claimsToCaller, createTokenVerifier, groupRefusal, McpAuthError } from '../mcp/auth.js';
import { classifyRefusal } from './refusal-codes.js';
import { finding, worst, type Finding, type Severity } from './types.js';

export interface TokenClaimsView {
  iss: string | null;
  aud: string[];
  sub: string | null;
  preferred_username: string | null;
  azp: string | null;
  scope: string[] | null;
  groups: string[] | null;
  iat: string | null;
  exp: string | null;
  nbf: string | null;
  expires_in_sec: number | null;
  lifetime_sec: number | null;
}

export interface TokenExplanation {
  shape: 'jws' | 'jwe' | 'opaque' | 'malformed';
  header: { alg: string | null; kid: string | null; typ: string | null } | null;
  claims: TokenClaimsView | null;
  checks: Finding[];
  verdict: Severity;
  /** The real check chain's answer (only with verify). */
  server_check: { accepted: boolean; status?: number; code?: string; reason?: string } | null;
  tool_groups: Array<{ group: string; available: boolean; why: string }>;
}

const MAX_TOKEN_CHARS = 16_384;

const s = (v: unknown): string | null => (typeof v === 'string' && v ? v.slice(0, 500) : null);
const iso = (sec: unknown): string | null => (typeof sec === 'number' && Number.isFinite(sec) ? new Date(sec * 1000).toISOString() : null);

function urlDiff(got: string, want: string): string {
  if (got.replace(/\/$/, '') === want.replace(/\/$/, '')) return ' (only the trailing slash differs)';
  try {
    const a = new URL(got); const b = new URL(want);
    if (a.host !== b.host) return ' (another host)';
    if (a.pathname !== b.pathname) return ' (same host, another path: another application / provider slug?)';
    if (a.protocol !== b.protocol) return ' (http vs https)';
  } catch { /* not URLs */ }
  return '';
}

export async function explainToken(rawToken: string, config: Config, opts: { verify?: boolean; keys?: JWTVerifyGetKey; now?: number } = {}): Promise<TokenExplanation> {
  const token = rawToken.trim().replace(/^Bearer\s+/i, '');
  const nowMs = opts.now ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const cfg = config.mcp;
  const checks: Finding[] = [];
  const base: TokenExplanation = { shape: 'malformed', header: null, claims: null, checks, verdict: 'error', server_check: null, tool_groups: [] };
  if (!token || token.length > MAX_TOKEN_CHARS) {
    checks.push(finding('token.shape', 'error', token ? 'Token is too long' : 'No token given', token ? `Over ${MAX_TOKEN_CHARS} characters.` : '', 'Paste the access token (the part after "Bearer ").'));
    return base;
  }
  const parts = token.split('.');
  if (parts.length === 5) {
    checks.push(finding('token.shape', 'error', 'Encrypted token (JWE)', 'This server needs signed (JWS) access tokens.', 'Turn off access-token encryption in the provider.'));
    return { ...base, shape: 'jwe' };
  }
  if (parts.length !== 3 || parts.some(p => !/^[A-Za-z0-9_-]*$/.test(p))) {
    checks.push(finding('token.shape', 'error', 'Not a JWT (an opaque token?)', `${parts.length} dot-separated part(s).`, 'The provider must issue JWT access tokens for this client; or this is not an access token.'));
    return { ...base, shape: 'opaque' };
  }
  let header: Record<string, unknown>;
  let p: JWTPayload;
  try {
    header = decodeProtectedHeader(token) as Record<string, unknown>;
    p = decodeJwt(token);
  } catch {
    checks.push(finding('token.shape', 'error', 'JWT header or payload cannot be decoded', '', 'The token was altered or cut while copying.'));
    return base;
  }
  const aud = typeof p.aud === 'string' ? [p.aud] : Array.isArray(p.aud) ? p.aud.filter((a): a is string => typeof a === 'string') : [];
  const exp = typeof p.exp === 'number' ? p.exp : null;
  const iat = typeof p.iat === 'number' ? p.iat : null;
  const claims: TokenClaimsView = {
    iss: s(p.iss), aud, sub: s(p.sub), preferred_username: s(p.preferred_username), azp: s(p.azp),
    scope: typeof p.scope === 'string' ? p.scope.split(' ').filter(Boolean) : null,
    groups: Array.isArray(p.groups) ? (p.groups as unknown[]).filter((g): g is string => typeof g === 'string').slice(0, 100) : null,
    iat: iso(p.iat), exp: iso(p.exp), nbf: iso(p.nbf),
    expires_in_sec: exp !== null ? exp - nowSec : null,
    lifetime_sec: exp !== null && iat !== null ? exp - iat : null,
  };
  const alg = s(header.alg);
  const out: TokenExplanation = { ...base, shape: 'jws', header: { alg, kid: s(header.kid), typ: s(header.typ) }, claims };

  // alg
  if (!alg || !cfg.allowedAlgs.includes(alg)) {
    checks.push(finding('token.alg', 'error', `Algorithm ${alg ?? '(none)'} is not accepted`, `Accepted: ${cfg.allowedAlgs.join(', ')}.`, alg && /^HS/.test(alg) ? 'HS* = signed with the client secret: select an RSA or EC signing key in the provider.' : 'Configure the provider to sign with an accepted algorithm, or add it to MCP_ALLOWED_ALGS.'));
  } else checks.push(finding('token.alg', 'ok', `Algorithm ${alg} is accepted`));
  if (!header.kid) checks.push(finding('token.kid', 'warn', 'No kid in the header', 'The key is found only if the JWKS has exactly one key.', ''));

  // iss
  if (!claims.iss) checks.push(finding('token.iss', 'error', 'No issuer (iss)', '', ''));
  else if (claims.iss !== cfg.issuer) checks.push(finding('token.iss', 'error', 'Issuer does not match MCP_ISSUER', `The token's iss differs from the configured issuer${urlDiff(claims.iss, cfg.issuer)}.`, 'Set MCP_ISSUER to exactly the iss of the provider\'s tokens (trailing slash included), or the client signs in at another application.'));
  else checks.push(finding('token.iss', 'ok', 'Issuer matches MCP_ISSUER'));

  // aud
  if (!aud.includes(cfg.audience)) checks.push(finding('token.aud', 'error', 'Audience does not contain MCP_AUDIENCE', `${aud.length} audience value(s), none equal to the expected one${aud[0] ? urlDiff(aud[0], cfg.audience) : ''}.`, 'The provider puts the client id into aud: the client id must equal MCP_AUDIENCE (default MCP_RESOURCE_URL).'));
  else checks.push(finding('token.aud', 'ok', 'Audience matches'));

  // exp / nbf
  if (exp === null) checks.push(finding('token.exp', 'error', 'No exp claim', '', ''));
  else if (exp + cfg.clockSkewSec < nowSec) checks.push(finding('token.exp', 'error', `Expired ${nowSec - exp} s ago`, `Clock skew allowed: ${cfg.clockSkewSec} s.`, 'The client must refresh the token. If it does not after a 401, a gateway between it and this server probably turns the 401 into a 200 tool error (see docs/DIAGNOSE.md).'));
  else checks.push(finding('token.exp', 'ok', `Valid for ${exp - nowSec} more s`, claims.lifetime_sec !== null ? `Lifetime ${claims.lifetime_sec} s.` : ''));
  if (claims.lifetime_sec !== null && claims.lifetime_sec <= 900) {
    checks.push(finding('token.lifetime', 'info', `Short token lifetime (${Math.round(claims.lifetime_sec / 60)} min)`, 'Tool calls fail this long after connecting when the client cannot refresh (the gateway case).', 'Fix the refresh path; raising the provider\'s access-token validity is a workaround with a revocation trade-off.'));
  }
  if (typeof p.nbf === 'number' && p.nbf - cfg.clockSkewSec > nowSec) checks.push(finding('token.nbf', 'error', `Not valid for another ${p.nbf - nowSec} s (nbf)`, '', 'Clock drift: sync time (NTP) on the provider and this host, or raise MCP_CLOCK_SKEW_SEC.'));

  // sub, shape, scope
  if (!claims.sub) checks.push(finding('token.sub', 'error', 'No subject (sub)', '', 'Check the provider\'s claim mappings.'));
  if (claims.scope === null || !claims.azp) checks.push(finding('token.access_shape', 'error', 'Not an access token (no scope / azp)', 'An ID token was pasted or sent.', 'The client must send the ACCESS token.'));
  if (cfg.requiredScope) {
    if (!(claims.scope ?? []).includes(cfg.requiredScope)) checks.push(finding('token.scope', 'error', `Missing the required scope ${cfg.requiredScope}`, `Scopes: ${(claims.scope ?? []).join(' ') || 'none'}.`, 'Request the scope in the client and allow it in the provider (scope mapping); then reconnect.'));
    else checks.push(finding('token.scope', 'ok', `Carries the required scope ${cfg.requiredScope}`));
  }
  const caller = claimsToCaller(p);
  if (claims.groups === null) checks.push(finding('token.groups', cfg.userGroup ? 'error' : 'info', 'No groups claim', 'Group gates (MCP_USER_GROUP, VMRAY_MCP_USER_GROUP_<GROUP>) can never match.', 'Add a groups claim mapping in the provider.'));
  if (cfg.userGroup) {
    if (!caller.groups.includes(cfg.userGroup)) checks.push(finding('token.user_group', 'error', 'Not in MCP_USER_GROUP', `${caller.groups.length} group(s) in the token, none is the required one.`, 'Add the user to the group in the identity provider.'));
    else checks.push(finding('token.user_group', 'ok', 'In MCP_USER_GROUP'));
  }

  // /mcp refuses a caller outside MCP_USER_GROUP before any tool (src/mcp/endpoint.ts): no group is available then
  const doorRefusal = groupRefusal(caller, cfg.userGroup);
  out.tool_groups = GROUP_NAMES.map(g => {
    const gate = config.features.groups[g];
    const spec: GroupSpec = TOOL_GROUPS[g];
    if (doorRefusal) return { group: g, available: false, why: 'refused at the door (MCP_USER_GROUP)' };
    const why = !gate.enabled ? 'group is off' : gate.scope && !caller.scopes.includes(gate.scope) ? `needs scope ${gate.scope}` : gate.userGroup && !caller.groups.includes(gate.userGroup) ? 'needs the group\'s user group' : spec.kind === 'read' ? 'available' : 'available (confirm: true per call)';
    return { group: g, available: callerMay(g, caller, config.features), why };
  });

  if (opts.verify) {
    try {
      const v = createTokenVerifier(cfg, { ...(opts.keys ? { keys: opts.keys } : {}), now: () => nowMs });
      await v.verifyAccessToken(token);
      if (doorRefusal) {
        // The verifier passed, but /mcp also applies MCP_USER_GROUP: the client would get this 403
        const code = classifyRefusal(doorRefusal);
        out.server_check = { accepted: false, status: 403, code: code.code, reason: doorRefusal };
        checks.push(finding('token.server_check', 'error', `The real check chain refuses it: ${code.code}`, `HTTP 403: ${doorRefusal} (signature, issuer, audience and expiry pass)`, code.fix));
      } else {
        out.server_check = { accepted: true };
        checks.push(finding('token.server_check', 'ok', 'The real check chain accepts this token (signature verified against the JWKS)'));
      }
    } catch (e) {
      const err = e instanceof McpAuthError ? e : null;
      const reason = err ? err.reason : 'token check failed';
      const code = classifyRefusal(reason);
      out.server_check = { accepted: false, status: err?.status ?? 401, code: code.code, reason: reason.slice(0, 300) };
      checks.push(finding('token.server_check', 'error', `The real check chain refuses it: ${code.code}`, `HTTP ${err?.status ?? 401}: ${reason.slice(0, 300)}`, code.fix));
    }
  }
  out.verdict = worst(checks);
  return out;
}
