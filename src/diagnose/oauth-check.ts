/**
 * Diagnosis area `oauth`: will a client's token be accepted? The protected-resource metadata as served, resource /
 * audience / issuer consistency, the provider's discovery document and JWKS (reachable, keys usable with
 * MCP_ALLOWED_ALGS), when the running verifier last loaded the keys, and the recent refusals by reason CODE with
 * counts: the place to answer "why does my client get 401" and "why do tool calls fail after a few minutes".
 */
import type { Config } from '../config.js';
import { protectedResourceMetadata } from '../mcp/endpoint.js';
import type { JwksObservation } from './capture.js';
import type { EventStore } from './events.js';
import { describeUrl } from './redact.js';
import { refusalCode } from './refusal-codes.js';
import { finding, type Finding, type Severity } from './types.js';

const FETCH_TIMEOUT_MS = 5_000;
const MAX_DOC_BYTES = 256 * 1024;
export const REFUSAL_WINDOW_HOURS = 24;

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

async function fetchJson(url: string): Promise<{ status: number; json: unknown; contentType: string; ms: number }> {
  const t0 = performance.now();
  const res = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS), headers: { Accept: 'application/json' }, redirect: 'manual' });
  const reader = res.body?.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (reader) {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_DOC_BYTES) { await reader.cancel(); throw Object.assign(new Error('document too large'), { code: 'TOO_LARGE' }); }
      chunks.push(value);
    }
  }
  let json: unknown;
  try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { json = undefined; }
  return { status: res.status, json, contentType: res.headers.get('content-type') ?? '', ms: Math.round(performance.now() - t0) };
}

function errCode(e: unknown): string {
  const c = (e as { cause?: { code?: string }; code?: string; name?: string });
  return c?.cause?.code ?? c?.code ?? (c?.name === 'TimeoutError' ? 'TIMEOUT' : c?.name ?? 'error');
}

const KTY_ALGS: Record<string, RegExp> = { RSA: /^(RS|PS)/, EC: /^ES/, OKP: /^EdDSA$/ };

export interface RefusalCount { code: string; count: number; last_at: string; statuses: number[]; meaning: string; fix: string; users: number }

/** Refusals of the window by code (newest first within a code). */
export function refusalCounts(events: EventStore, sinceIso: string): RefusalCount[] {
  const rows = events.query({ type: 'auth_refusal', since: sinceIso, limit: 5_000 });
  const by = new Map<string, { count: number; last_at: string; statuses: Set<number>; users: Set<string> }>();
  for (const r of rows) {
    const k = r.code ?? 'other';
    const b = by.get(k) ?? { count: 0, last_at: r.at, statuses: new Set<number>(), users: new Set<string>() };
    b.count++;
    if (r.at > b.last_at) b.last_at = r.at;
    if (r.status !== null) b.statuses.add(r.status);
    if (r.actor) b.users.add(r.actor);
    by.set(k, b);
  }
  return [...by.entries()].map(([code, b]) => {
    const c = refusalCode(code);
    return { code, count: b.count, last_at: b.last_at, statuses: [...b.statuses].sort(), users: b.users.size, meaning: c?.meaning ?? '', fix: c?.fix ?? '' };
  }).sort((a, b) => b.count - a.count);
}

/**
 * Refusals are evidence about CALLERS, so they are warnings at most (one stray client must not fail `doctor`); only
 * the two that mean this server itself cannot accept anybody are errors.
 */
const CODE_SEVERITY: Record<string, Severity> = {
  config_incomplete: 'error', jwks_unreachable: 'error', issuer: 'warn', audience: 'warn', alg: 'warn', kid: 'warn', not_jwt: 'warn', jwe: 'warn',
  signature: 'warn', id_token: 'warn', expired: 'warn', scope: 'warn', user_group: 'warn', not_bearer: 'warn', host: 'warn', origin: 'warn',
  rate_limit: 'warn', body_too_large: 'warn', not_yet_valid: 'warn', no_token: 'info', method: 'info', bad_body: 'info', malformed: 'warn', invalid_token: 'warn', no_sub: 'warn', other: 'info',
};

export interface OAuthCheckDeps {
  config: Config;
  events: EventStore;
  jwks?: JwksObservation | null;
  network?: boolean;
  now?: () => number;
}

export async function checkOAuth(deps: OAuthCheckDeps): Promise<Finding[]> {
  const { config } = deps;
  const cfg = config.mcp;
  const now = deps.now ? deps.now() : Date.now();
  const out: Finding[] = [];
  if (!cfg.resourceUrl || !cfg.issuer || !cfg.jwksUrl) {
    out.push(finding('oauth.not_configured', 'error', 'OAuth is not fully configured', 'MCP_RESOURCE_URL, MCP_ISSUER and MCP_JWKS_URL are required.', 'Set them; /mcp answers 503 until then.'));
    return out;
  }

  // ---- metadata as served + consistency
  const md = protectedResourceMetadata(cfg);
  const scopes = md.scopes_supported as string[];
  out.push(finding('oauth.metadata', 'ok', 'Protected-resource metadata is served', `At ${describeUrl(cfg.resourceMetadataUrl)?.text ?? '?'}: resource = MCP_RESOURCE_URL, authorization server = MCP_ISSUER, scopes ${scopes.join(' ')}.`,
    'A client discovers the provider from this document after its first 401 (WWW-Authenticate resource_metadata=...).', { scopes_supported: scopes, bearer_methods_supported: md.bearer_methods_supported, resource: describeUrl(cfg.resourceUrl), authorization_server: describeUrl(cfg.issuer) }));
  const res = new URL(cfg.resourceUrl);
  if (res.protocol === 'http:' && !LOOPBACK.has(res.hostname)) out.push(finding('oauth.resource_http', 'warn', 'MCP_RESOURCE_URL is plain http', 'OAuth clients expect an https resource; tokens travel unencrypted.', 'Serve the endpoint over https (a TLS-terminating proxy) and set the https URL.'));
  if (cfg.audience !== cfg.resourceUrl) out.push(finding('oauth.audience', 'info', 'MCP_AUDIENCE differs from MCP_RESOURCE_URL', 'Tokens must carry the audience, not the resource URL.', 'Normal when the provider\'s client id is not the resource URL; make sure the client id equals MCP_AUDIENCE.'));
  else out.push(finding('oauth.audience', 'ok', 'Audience = MCP_RESOURCE_URL', 'The provider\'s client id must equal MCP_RESOURCE_URL exactly.'));
  const jwksView = describeUrl(cfg.jwksUrl);
  const issView = describeUrl(cfg.issuer);
  if (jwksView && issView && jwksView.host_tag !== issView.host_tag) out.push(finding('oauth.jwks_host', 'info', 'JWKS and issuer are on different hosts', `Issuer ${issView.text}, JWKS ${jwksView.text}.`, 'Fine when intended (an internal name for the JWKS); a mistake otherwise.'));

  // ---- discovery + JWKS
  if (deps.network !== false) {
    const discovery = `${cfg.issuer.replace(/\/?$/, '/')}.well-known/openid-configuration`;
    try {
      const r = await fetchJson(discovery);
      const doc = r.json as { issuer?: unknown; jwks_uri?: unknown } | undefined;
      if (r.status !== 200 || !doc || typeof doc !== 'object') {
        out.push(finding('oauth.discovery', 'info', `Provider discovery document not readable (HTTP ${r.status})`, 'Optional for this server (it needs only the JWKS), but clients use it to find the authorize / token endpoints.', 'Check MCP_ISSUER: is it the provider\'s issuer URL?', { status: r.status }));
      } else {
        const issOk = doc.issuer === cfg.issuer;
        const jwksOk = doc.jwks_uri === cfg.jwksUrl;
        out.push(finding('oauth.discovery', issOk ? (jwksOk ? 'ok' : 'warn') : 'error',
          issOk ? (jwksOk ? 'Provider discovery agrees with the configuration' : 'Discovery names another JWKS URL') : 'Discovery names another issuer than MCP_ISSUER',
          `${r.ms} ms; issuer ${issOk ? 'equal' : `differs${typeof doc.issuer === 'string' && doc.issuer.replace(/\/$/, '') === cfg.issuer.replace(/\/$/, '') ? ' (trailing slash)' : ''}`}; jwks_uri ${jwksOk ? 'equal' : 'differs'}.`,
          issOk ? (jwksOk ? '' : 'Set MCP_JWKS_URL to the jwks_uri of the discovery document (unless an internal URL of the same keys is used on purpose).') : 'Set MCP_ISSUER to exactly the provider\'s issuer: tokens carry it in iss.',
          { ms: r.ms, issuer_equal: issOk, jwks_uri_equal: jwksOk }));
      }
    } catch (e) {
      out.push(finding('oauth.discovery', 'info', 'Provider discovery document unreachable', `Error ${errCode(e)}.`, 'Optional for this server; the JWKS check below decides.', { error: errCode(e) }));
    }
    try {
      const r = await fetchJson(cfg.jwksUrl);
      const keys = (r.json as { keys?: unknown } | undefined)?.keys;
      if (r.status !== 200 || !Array.isArray(keys)) {
        out.push(finding('oauth.jwks', 'error', `JWKS is not a key set (HTTP ${r.status})`, `${r.contentType.includes('html') ? 'An HTML page answered (SSO / proxy?). ' : ''}Every token is refused (kid not in JWKS / JWKS unreachable).`, 'Point MCP_JWKS_URL at the provider\'s jwks_uri for this application.', { status: r.status }));
      } else {
        const list = keys.filter((k): k is Record<string, unknown> => !!k && typeof k === 'object');
        const usable = list.filter(k => (typeof k.use !== 'string' || k.use === 'sig') && (typeof k.alg === 'string' ? cfg.allowedAlgs.includes(k.alg) : cfg.allowedAlgs.some(a => KTY_ALGS[String(k.kty)]?.test(a))));
        const view = list.map(k => ({ kid: typeof k.kid === 'string' ? k.kid.slice(0, 80) : null, kty: typeof k.kty === 'string' ? k.kty : null, alg: typeof k.alg === 'string' ? k.alg : null, use: typeof k.use === 'string' ? k.use : null }));
        out.push(finding('oauth.jwks', usable.length ? 'ok' : 'error', usable.length ? `JWKS reachable: ${usable.length} usable signing key(s)` : 'JWKS has no key usable with MCP_ALLOWED_ALGS',
          `${list.length} key(s) in ${r.ms} ms; accepted algorithms ${cfg.allowedAlgs.join(', ')}.`, usable.length ? '' : 'Select an RSA/EC signing key in the provider, or adjust MCP_ALLOWED_ALGS.', { ms: r.ms, keys: view }));
      }
    } catch (e) {
      out.push(finding('oauth.jwks', 'error', 'JWKS unreachable from this server', `Error ${errCode(e)}: every token check answers 503 (jwks_unreachable) until the keys are cached.`, 'Check DNS / firewall / TLS from the container to MCP_JWKS_URL (the token check does not use HTTPS_PROXY).', { error: errCode(e) }));
    }
  }
  if (deps.jwks) {
    const j = deps.jwks;
    const age = j.last_ok_at ? Math.round((now - Date.parse(j.last_ok_at)) / 1000) : null;
    out.push(finding('oauth.keys_loaded', j.last_status !== null && j.last_status !== 200 ? 'warn' : 'info',
      j.last_ok_at ? `Token check last loaded the keys ${age} s ago` : 'Token check has not loaded the keys yet',
      `${j.fetches} JWKS fetch(es) since start${j.last_status !== null ? `, last HTTP ${j.last_status}` : ''}. Keys are cached up to 10 min and re-read on an unknown kid (30 s cooldown).`, '', { ...j, age_sec: age }));
  }

  // ---- refusals by code
  const since = new Date(now - REFUSAL_WINDOW_HOURS * 3_600_000).toISOString();
  const counts = refusalCounts(deps.events, since);
  if (!counts.length) out.push(finding('oauth.refusals', 'ok', `No refused MCP requests in the last ${REFUSAL_WINDOW_HOURS} h`));
  for (const c of counts) {
    const sev = CODE_SEVERITY[c.code] ?? 'info';
    const extra = c.code === 'expired'
      ? ' If these come from a client that stays connected, it does not refresh after the 401: typical behind an LLM gateway that turns the 401 into a 200 tool error. Tool calls then fail one token lifetime after connecting.'
      : '';
    out.push(finding(`oauth.refusal.${c.code}`, sev, `${c.count} refusal(s): ${c.code}`, `${c.meaning}; last ${c.last_at}; HTTP ${c.statuses.join('/')}; ${c.users} distinct user(s).${extra}`, c.fix, { ...c }));
  }
  return out;
}
