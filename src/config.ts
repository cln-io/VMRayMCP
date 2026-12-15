/**
 * Every setting of the server, read ONCE from the environment by readConfig(env).
 *
 * Problems are collected in `errors`, never thrown: the process still starts, `/healthz` answers, and `/mcp`
 * (with the metadata documents and `/selftest`) answers 503 with one startup line naming every problem.
 * `warnings` are printed at startup but do not disable anything (e.g. VMRAY_TLS_INSECURE=true).
 *
 * The env var table lives in docs/CONTRACT.md §9 and .env.example; keep the three in step.
 */
import { enableVar, GROUP_NAMES, scopeVar, TOOL_GROUPS, userGroupVar, type ToolGroup } from './groups.js';
import { unknownServerVars } from './env-vars.js';
import { getOAuthProtectedResourceMetadataUrl } from '@modelcontextprotocol/server';
import { readSecret } from './secrets.js';
import { readDiagnoseConfig, type DiagnoseConfig } from './diagnose/settings.js';

/** Asymmetric JWS algorithms only: HS* (signed with a shared secret) and `none` are never accepted. */
export const ASYMMETRIC_ALGS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'] as const;
export const DEFAULT_ALGS = ['RS256', 'ES256'];
export const DEFAULT_REQUIRED_SCOPE = 'vmray-mcp';
/** The scopes the provider is set up with, advertised in the protected-resource metadata. */
export const STANDARD_SCOPES = ['openid', 'email', 'profile', 'offline_access'];
export const ANALYZER_MODES = ['reputation', 'reputation_static', 'reputation_static_dynamic', 'static_dynamic', 'static'] as const;
export type AnalyzerMode = typeof ANALYZER_MODES[number];

export interface McpConfig {
  /** Public URL of the endpoint (the token audience by default), e.g. https://vmray-mcp.example.test/mcp */
  resourceUrl: string;
  /** Exact `iss` the tokens must carry (trailing slash included). */
  issuer: string;
  jwksUrl: string;
  audience: string;
  /** Empty = no scope required. */
  requiredScope: string;
  allowedAlgs: string[];
  clockSkewSec: number;
  /** Group every caller must be in (empty = any authenticated caller). */
  userGroup: string;
  /** Full origins or bare host names; an absent Origin always passes. */
  allowedOrigins: string[];
  /** Host names accepted besides the host of MCP_RESOURCE_URL (an internal service name a gateway calls). */
  allowedHosts: string[];
  /** Requests per caller (token `sub`) per minute; 0 = off. */
  rateLimitPerMin: number;
  bodyLimit: string;
  bodyLimitBytes: number;
  /** Wall-clock limit of one tool call. */
  toolTimeoutMs: number;
  /** Size budget of one tool reply (JSON bytes of the text content). */
  replyBudgetBytes: number;
  resourceMetadataUrl: string;
  resourcePath: string;
  publicOrigin: string;
}

export interface VmrayConfig {
  /** Base URL without trailing slash; the client appends /rest/... */
  baseUrl: string;
  apiKey: string;
  apiKeySource: string;
  /** Request budget (headers AND body) of one upstream call. */
  timeoutMs: number;
  /** Byte cap of one JSON reply. */
  maxResponseBytes: number;
  tlsInsecure: boolean;
  /** Extra CA bundle (PEM) trusted for VMRay, added to the system roots. */
  caFile: string;
  userAgent: string;
}

export interface GroupGate {
  enabled: boolean;
  scope: string;
  userGroup: string;
}

export interface FeatureConfig {
  /** Per tool group (src/groups.ts): switch, extra OAuth scope, extra identity-provider group ('' = none). */
  groups: Record<ToolGroup, GroupGate>;
  /** max_recursive_samples sent when the caller gives none: THE quota lever (each child ≈ one report). */
  defaultMaxRecursiveSamples: number;
  /** Upper bound a caller may ask for. */
  maxRecursiveSamplesCap: number;
  /** analyzer_mode sent when the caller gives none (empty = VMRay account default). */
  analyzerMode: AnalyzerMode | '';
  /** Tags added to every submission. */
  defaultTags: string[];
  quotaHoldBaseMs: number;
  quotaMaxHoldMs: number;
  rateLimitHoldMs: number;
  /** Largest file a submit tool accepts (decoded bytes). */
  maxSubmitFileBytes: number;
  /** Media tools: images per reply, bytes per image, archive download cap, PDF report cap. */
  maxImagesPerReply: number;
  maxImageBytes: number;
  /** Ceiling of all image bytes (before base64) in one reply, whatever images × bytes-per-image multiply to. */
  maxImageReplyBytes: number;
  maxArchiveBytes: number;
  maxArchiveEntries: number;
  maxReportBytes: number;
  /** Identity-provider group whose members read every caller's audit rows (list_audit_log); '' = own rows only. */
  auditAdminGroup: string;
}

export interface CacheConfig {
  /** SQLite file (`:memory:` in tests). */
  dbPath: string;
  /** How long a finished object is served from the cache before a live re-read. */
  ttlSec: number;
  /** History and audit rows older than this are pruned at startup (0 = keep forever). */
  retentionDays: number;
}

export interface Config {
  errors: string[];
  warnings: string[];
  port: number;
  mcp: McpConfig;
  vmray: VmrayConfig;
  features: FeatureConfig;
  cache: CacheConfig;
  /** Bearer token for GET /selftest; empty = the endpoint answers 404. */
  selftestToken: string;
  /** The /diagnose page, API and events table (src/diagnose/settings.ts). */
  diagnose: DiagnoseConfig;
}

const list = (v: string | undefined): string[] => (v ?? '').split(',').map(s => s.trim()).filter(Boolean);

export function parseBool(raw: string | undefined): boolean | null {
  const v = (raw ?? '').trim().toLowerCase();
  if (!v) return null;
  if (['true', '1', 'yes', 'on'].includes(v)) return true;
  if (['false', '0', 'no', 'off'].includes(v)) return false;
  return null;
}

function boolSetting(env: NodeJS.ProcessEnv, name: string, def: boolean, errors: string[]): boolean {
  const raw = env[name];
  const b = parseBool(raw);
  if (b === null && (raw ?? '').trim()) {
    errors.push(`${name}="${(raw ?? '').trim()}" is not a boolean (true/false)`);
    return def;
  }
  return b ?? def;
}

function intSetting(env: NodeJS.ProcessEnv, name: string, def: number, min: number, max: number, errors: string[]): number {
  const raw = (env[name] ?? '').trim();
  if (!raw) return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    errors.push(`${name}="${raw}" is not an integer between ${min} and ${max}`);
    return def;
  }
  return n;
}

function absoluteUrl(env: NodeJS.ProcessEnv, name: string, errors: string[], required: boolean): URL | null {
  const raw = (env[name] ?? '').trim();
  if (!raw) {
    if (required) errors.push(`${name} is not set`);
    return null;
  }
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('not http(s)');
    if (u.hash || u.search) throw new Error('no query or fragment allowed');
    if (u.username || u.password) throw new Error('no credentials in the URL');
    return u;
  } catch (e) {
    errors.push(`${name} is not an absolute http(s) URL (${e instanceof Error ? e.message : String(e)})`);
    return null;
  }
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

/** "512kb" / "1mb" / "2048" (bytes) → bytes, else null. */
export function parseByteSize(v: string): number | null {
  const m = /^(\d+)\s*(b|kb|mb)?$/.exec(v.trim().toLowerCase());
  if (!m) return null;
  const n = Number(m[1]);
  return m[2] === 'mb' ? n * 1024 * 1024 : m[2] === 'kb' ? n * 1024 : n;
}

const MiB = 1024 * 1024;

/** Room in a request body for everything around a submitted file's base64 (JSON-RPC envelope, file name, options). */
export const BODY_OVERHEAD_BYTES = 64 * 1024;
/** Default MCP_BODY_LIMIT when the submit group is off. */
export const SMALL_BODY_LIMIT_BYTES = 512 * 1024;
const MAX_BODY_LIMIT_BYTES = 16 * MiB;

/** The body size that carries a file of `fileBytes` as base64 plus the overhead. */
export function bodyBytesFor(fileBytes: number): number {
  return 4 * Math.ceil(fileBytes / 3) + BODY_OVERHEAD_BYTES;
}

/** The largest file whose base64 (plus the overhead) fits a body of `bodyBytes`. */
export function fileBytesFor(bodyBytes: number): number {
  return Math.max(0, Math.floor((bodyBytes - BODY_OVERHEAD_BYTES) / 4) * 3);
}

export function readConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const errors: string[] = [];
  const warnings: string[] = [];

  // ---- MCP endpoint / OAuth resource server
  const resource = absoluteUrl(env, 'MCP_RESOURCE_URL', errors, true);
  const jwks = absoluteUrl(env, 'MCP_JWKS_URL', errors, true);
  const issuer = (env.MCP_ISSUER ?? '').trim();
  if (!issuer) errors.push('MCP_ISSUER is not set (the exact `iss` of the provider\'s tokens, e.g. https://auth.example.test/application/o/vmray-mcp/)');
  const resourceUrl = resource ? resource.href.replace(/\/$/, resource.pathname === '/' ? '/' : '') : '';
  const audience = (env.MCP_AUDIENCE ?? '').trim() || resourceUrl;
  const requiredScope = env.MCP_REQUIRED_SCOPE === undefined ? DEFAULT_REQUIRED_SCOPE : env.MCP_REQUIRED_SCOPE.trim();
  if (/\s/.test(requiredScope)) errors.push('MCP_REQUIRED_SCOPE must be one scope name');
  const algs = list(env.MCP_ALLOWED_ALGS);
  const allowedAlgs = algs.length ? algs : [...DEFAULT_ALGS];
  const bad = allowedAlgs.filter(a => !(ASYMMETRIC_ALGS as readonly string[]).includes(a));
  if (bad.length) errors.push(`MCP_ALLOWED_ALGS has ${bad.join(', ')}: only asymmetric algorithms are allowed (${ASYMMETRIC_ALGS.join(', ')})`);
  // MCP_BODY_LIMIT: explicit, or `auto` (unset) = 512kb, or with the submit group on just enough for the largest
  // submittable file as base64 (decided below, once the feature settings are read). Parsed only after the token check.
  const bodyLimitRaw = (env.MCP_BODY_LIMIT ?? '').trim().toLowerCase();
  const bodyLimitAuto = bodyLimitRaw === '' || bodyLimitRaw === 'auto';
  const bodyLimitSet = bodyLimitAuto ? null : parseByteSize(bodyLimitRaw);
  if (!bodyLimitAuto && (bodyLimitSet === null || bodyLimitSet < 1024 || bodyLimitSet > MAX_BODY_LIMIT_BYTES)) {
    errors.push(`MCP_BODY_LIMIT="${bodyLimitRaw}" is not a size between 1kb and 16mb (or auto)`);
  }
  if (jwks && jwks.protocol === 'http:' && !LOOPBACK.has(jwks.hostname)) {
    errors.push('MCP_JWKS_URL must be https (whoever can alter the key list can mint accepted tokens)');
  }
  const allowedOrigins = list(env.MCP_ALLOWED_ORIGINS);
  for (const o of allowedOrigins) {
    if (o.includes('://')) {
      try { new URL(o); } catch { errors.push(`MCP_ALLOWED_ORIGINS entry "${o}" is not a valid origin`); }
    }
  }

  const mcp: McpConfig = {
    resourceUrl,
    issuer,
    jwksUrl: jwks ? jwks.href : '',
    audience,
    requiredScope,
    allowedAlgs,
    clockSkewSec: intSetting(env, 'MCP_CLOCK_SKEW_SEC', 30, 0, 300, errors),
    userGroup: (env.MCP_USER_GROUP ?? '').trim(),
    allowedOrigins,
    allowedHosts: list(env.MCP_ALLOWED_HOSTS).map(h => h.toLowerCase()),
    rateLimitPerMin: intSetting(env, 'MCP_RATE_LIMIT_PER_MIN', 120, 0, 100_000, errors),
    bodyLimit: bodyLimitAuto ? 'auto' : bodyLimitRaw,
    bodyLimitBytes: bodyLimitSet ?? SMALL_BODY_LIMIT_BYTES,
    toolTimeoutMs: intSetting(env, 'MCP_TOOL_TIMEOUT_MS', 45_000, 1_000, 600_000, errors),
    replyBudgetBytes: intSetting(env, 'MCP_REPLY_BUDGET_BYTES', 25_000, 4_000, 1_000_000, errors),
    resourceMetadataUrl: resource ? getOAuthProtectedResourceMetadataUrl(new URL(resourceUrl)) : '',
    resourcePath: resource ? resource.pathname.replace(/\/$/, '') : '',
    publicOrigin: resource ? resource.origin : '',
  };

  // ---- VMRay upstream
  const base = absoluteUrl(env, 'VMRAY_BASE_URL', errors, true);
  if (base && base.protocol === 'http:' && !LOOPBACK.has(base.hostname)) {
    warnings.push('VMRAY_BASE_URL is plain http: the API key travels unencrypted');
  }
  const key = readSecret(env, 'VMRAY_API_KEY');
  if (key.error) errors.push(key.error);
  else if (!key.value) errors.push('VMRAY_API_KEY is not set (value, file path starting with /, or a file VMRAY_API_KEY in SECRETS_DIR)');
  const tlsInsecure = boolSetting(env, 'VMRAY_TLS_INSECURE', false, errors);
  if (tlsInsecure) warnings.push('VMRAY_TLS_INSECURE=true: the VMRay certificate is NOT verified (anyone on the path can read the API key)');
  const vmray: VmrayConfig = {
    baseUrl: base ? base.href.replace(/\/+$/, '') : '',
    apiKey: key.value,
    apiKeySource: key.source,
    timeoutMs: intSetting(env, 'VMRAY_TIMEOUT_MS', 30_000, 1_000, 600_000, errors),
    maxResponseBytes: intSetting(env, 'VMRAY_MAX_RESPONSE_BYTES', 8 * MiB, 64 * 1024, 256 * MiB, errors),
    tlsInsecure,
    caFile: (env.VMRAY_CA_FILE ?? '').trim(),
    userAgent: (env.VMRAY_USER_AGENT ?? '').trim(),
  };

  // ---- features (submit / manage gates, submission defaults, media caps)
  const cap = intSetting(env, 'VMRAY_MCP_MAX_RECURSIVE_SAMPLES_CAP', 5, 0, 1000, errors);
  const defRec = intSetting(env, 'VMRAY_MCP_DEFAULT_MAX_RECURSIVE_SAMPLES', 1, 0, 1000, errors);
  if (defRec > cap) errors.push(`VMRAY_MCP_DEFAULT_MAX_RECURSIVE_SAMPLES (${defRec}) is above VMRAY_MCP_MAX_RECURSIVE_SAMPLES_CAP (${cap})`);
  const mode = (env.VMRAY_MCP_ANALYZER_MODE ?? '').trim();
  if (mode && !(ANALYZER_MODES as readonly string[]).includes(mode)) errors.push(`VMRAY_MCP_ANALYZER_MODE="${mode}" is not one of ${ANALYZER_MODES.join(', ')}`);
  const scopeName = (name: string): string => {
    const v = (env[name] ?? '').trim();
    if (/\s/.test(v)) errors.push(`${name} must be one scope name`);
    return v;
  };
  // Fail closed: an unknown VMRAY_MCP_* variable (retired name, typo) is an error, named but never echoed
  for (const name of unknownServerVars(env)) errors.push(`${name} is not a setting of this server (retired name or typo?); remove or rename it`);
  const features: FeatureConfig = {
    groups: Object.fromEntries(GROUP_NAMES.map(g => [g, {
      enabled: boolSetting(env, enableVar(g), TOOL_GROUPS[g].default, errors),
      scope: scopeName(scopeVar(g)),
      userGroup: (env[userGroupVar(g)] ?? '').trim(),
    }])) as Record<ToolGroup, GroupGate>,
    defaultMaxRecursiveSamples: Math.min(defRec, cap),
    maxRecursiveSamplesCap: cap,
    analyzerMode: (ANALYZER_MODES as readonly string[]).includes(mode) ? mode as AnalyzerMode : '',
    defaultTags: list(env.VMRAY_MCP_DEFAULT_TAGS),
    quotaHoldBaseMs: intSetting(env, 'VMRAY_MCP_QUOTA_HOLD_BASE_MS', 15 * 60_000, 5_000, 24 * 3_600_000, errors),
    quotaMaxHoldMs: intSetting(env, 'VMRAY_MCP_QUOTA_MAX_HOLD_MS', 6 * 3_600_000, 5_000, 7 * 24 * 3_600_000, errors),
    rateLimitHoldMs: intSetting(env, 'VMRAY_MCP_RATE_LIMIT_HOLD_MS', 60_000, 1_000, 3_600_000, errors),
    maxSubmitFileBytes: intSetting(env, 'VMRAY_MCP_MAX_SUBMIT_FILE_BYTES', 4 * MiB, 1, 64 * MiB, errors),
    maxImagesPerReply: intSetting(env, 'VMRAY_MCP_MAX_IMAGES', 5, 0, 20, errors),
    maxImageBytes: intSetting(env, 'VMRAY_MCP_MAX_IMAGE_BYTES', 2 * MiB, 16 * 1024, 16 * MiB, errors),
    maxImageReplyBytes: intSetting(env, 'VMRAY_MCP_MAX_IMAGE_REPLY_BYTES', 6 * MiB, 64 * 1024, 32 * MiB, errors),
    maxArchiveBytes: intSetting(env, 'VMRAY_MCP_MAX_ARCHIVE_BYTES', 64 * MiB, MiB, 512 * MiB, errors),
    maxArchiveEntries: intSetting(env, 'VMRAY_MCP_MAX_ARCHIVE_ENTRIES', 2_000, 10, 100_000, errors),
    maxReportBytes: intSetting(env, 'VMRAY_MCP_MAX_REPORT_BYTES', 32 * MiB, MiB, 512 * MiB, errors),
    auditAdminGroup: (env.VMRAY_MCP_AUDIT_ADMIN_GROUP ?? '').trim(),
  };

  // ---- request body limit vs. the largest submittable file
  if (features.groups.submit.enabled) {
    if (bodyLimitAuto) {
      mcp.bodyLimitBytes = Math.min(MAX_BODY_LIMIT_BYTES, Math.max(SMALL_BODY_LIMIT_BYTES, bodyBytesFor(features.maxSubmitFileBytes)));
      mcp.bodyLimit = `auto (${mcp.bodyLimitBytes} bytes)`;
    }
    const carried = fileBytesFor(mcp.bodyLimitBytes);
    if (carried < features.maxSubmitFileBytes) {
      warnings.push(`MCP_BODY_LIMIT (${mcp.bodyLimitBytes} bytes) cannot carry a VMRAY_MCP_MAX_SUBMIT_FILE_BYTES (${features.maxSubmitFileBytes} bytes) file as base64: `
        + `the effective submit file cap is ${carried} bytes (raise MCP_BODY_LIMIT to at least ${bodyBytesFor(features.maxSubmitFileBytes)} bytes, or lower the file cap)`);
    }
  }

  // ---- local cache DB
  const cache: CacheConfig = {
    dbPath: (env.VMRAY_MCP_DB_PATH ?? '').trim() || '/data/vmraymcp.db',
    ttlSec: intSetting(env, 'VMRAY_MCP_CACHE_TTL_SEC', 24 * 3600, 0, 365 * 24 * 3600, errors),
    retentionDays: intSetting(env, 'VMRAY_MCP_RETENTION_DAYS', 180, 0, 3650, errors),
  };

  const selftest = readSecret(env, 'VMRAY_MCP_SELFTEST_TOKEN');
  if (selftest.error) errors.push(selftest.error);
  if (selftest.value && selftest.value.length < 24) errors.push('VMRAY_MCP_SELFTEST_TOKEN must be at least 24 characters');

  return {
    errors,
    warnings,
    port: intSetting(env, 'PORT', 3000, 1, 65_535, errors),
    mcp,
    vmray,
    features,
    cache,
    selftestToken: selftest.value,
    diagnose: readDiagnoseConfig(env, errors),
  };
}
