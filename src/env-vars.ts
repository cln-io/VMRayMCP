/**
 * THE table of every environment variable the server reads (besides the per-group ones derived from
 * src/groups.ts). docs/CONTRACT.md §10, README and .env.example are generated from it (`npm run gen:groups`), and
 * a test holds src/config.ts (and the few other readers) to exactly this set.
 *
 * Fail closed: ANY variable starting with `VMRAY_MCP_` that is neither here nor a group variable is a configuration
 * error (/mcp answers 503 naming the variable, never its value): a retired name (e.g. an old gate) or a typo must
 * never silently drop an authorization or safety setting.
 */
import { enableVar, GROUP_NAMES, scopeVar, userGroupVar } from './groups.js';

export interface EnvVar { name: string; default: string; secret?: boolean; required?: boolean; meaning: string }

export const ENV_VARS: readonly EnvVar[] = [
  { name: 'PORT', default: '3000', meaning: 'HTTP port' },
  { name: 'LOG_LEVEL', default: 'info', meaning: 'debug / info / warn / error' },
  { name: 'SECRETS_DIR', default: '/run/secrets', meaning: 'folder searched for a secret named like its variable when the variable is unset' },
  { name: 'MCP_RESOURCE_URL', default: '', required: true, meaning: 'public URL of /mcp (the token audience)' },
  { name: 'MCP_ISSUER', default: '', required: true, meaning: 'authorization server issuer' },
  { name: 'MCP_JWKS_URL', default: '', required: true, meaning: 'JWKS URL of the authorization server (https unless loopback)' },
  { name: 'MCP_AUDIENCE', default: '', meaning: 'expected token audience (default: MCP_RESOURCE_URL)' },
  { name: 'MCP_REQUIRED_SCOPE', default: 'vmray-mcp', meaning: 'scope every token must carry (empty = none)' },
  { name: 'MCP_ALLOWED_ALGS', default: 'RS256,ES256', meaning: 'accepted token algorithms (asymmetric only)' },
  { name: 'MCP_CLOCK_SKEW_SEC', default: '30', meaning: 'token clock tolerance' },
  { name: 'MCP_USER_GROUP', default: '', meaning: 'identity-provider group required for any access' },
  { name: 'MCP_ALLOWED_HOSTS', default: '', meaning: 'extra Host names (the resource host is always allowed)' },
  { name: 'MCP_ALLOWED_ORIGINS', default: '', meaning: 'allowed browser Origins' },
  { name: 'MCP_BODY_LIMIT', default: 'auto', meaning: 'request body limit, read only after the token check (e.g. 6mb; max 16mb). auto = 512kb, or with the submit group on just enough for a VMRAY_MCP_MAX_SUBMIT_FILE_BYTES file as base64 + 64 KiB (5 657 944 bytes with the defaults). A set limit too small for the file cap logs a startup warning with the effective cap' },
  { name: 'MCP_RATE_LIMIT_PER_MIN', default: '120', meaning: 'requests per user per minute (0 = off)' },
  { name: 'MCP_TOOL_TIMEOUT_MS', default: '45000', meaning: 'time limit of one tool call' },
  { name: 'MCP_REPLY_BUDGET_BYTES', default: '25000', meaning: 'byte budget of one JSON reply' },
  { name: 'VMRAY_BASE_URL', default: '', required: true, meaning: 'VMRay base URL, e.g. https://vmray.example.test' },
  { name: 'VMRAY_API_KEY', default: '', required: true, secret: true, meaning: "the server's VMRay API key (value starting with / = file)" },
  { name: 'VMRAY_TIMEOUT_MS', default: '30000', meaning: 'budget of one VMRay request (headers and body)' },
  { name: 'VMRAY_MAX_RESPONSE_BYTES', default: '8388608', meaning: 'byte cap of one VMRay JSON reply' },
  { name: 'VMRAY_CA_FILE', default: '', meaning: 'extra CA bundle (PEM) for VMRay' },
  { name: 'VMRAY_TLS_INSECURE', default: 'false', meaning: 'skip TLS verification (never in production; warns)' },
  { name: 'VMRAY_USER_AGENT', default: '', meaning: 'User-Agent sent to VMRay' },
  { name: 'HTTPS_PROXY', default: '', meaning: 'outbound proxy (also HTTP_PROXY, NO_PROXY)' },
  { name: 'HTTP_PROXY', default: '', meaning: 'outbound proxy for http' },
  { name: 'NO_PROXY', default: '', meaning: 'hosts reached without the proxy' },
  { name: 'VMRAY_MCP_DEFAULT_MAX_RECURSIVE_SAMPLES', default: '1', meaning: 'child samples analysed when the caller gives none (the quota lever)' },
  { name: 'VMRAY_MCP_MAX_RECURSIVE_SAMPLES_CAP', default: '5', meaning: 'upper bound a caller may ask for' },
  { name: 'VMRAY_MCP_ANALYZER_MODE', default: '', meaning: 'analyzer_mode sent when the caller gives none (empty = account default)' },
  { name: 'VMRAY_MCP_DEFAULT_TAGS', default: '', meaning: 'tags added to every submission (comma list)' },
  { name: 'VMRAY_MCP_QUOTA_HOLD_BASE_MS', default: '900000', meaning: 'first submission hold after a quota refusal (doubles)' },
  { name: 'VMRAY_MCP_QUOTA_MAX_HOLD_MS', default: '21600000', meaning: 'longest submission hold' },
  { name: 'VMRAY_MCP_RATE_LIMIT_HOLD_MS', default: '60000', meaning: 'hold after a 429 without Retry-After' },
  { name: 'VMRAY_MCP_MAX_SUBMIT_FILE_BYTES', default: '4194304', meaning: 'largest file a caller may submit (base64-decoded)' },
  { name: 'VMRAY_MCP_MAX_IMAGES', default: '5', meaning: 'images per reply' },
  { name: 'VMRAY_MCP_MAX_IMAGE_BYTES', default: '2097152', meaning: 'bytes per image' },
  { name: 'VMRAY_MCP_MAX_IMAGE_REPLY_BYTES', default: '6291456', meaning: 'all image bytes of one reply together (before base64; 64 KiB to 32 MiB)' },
  { name: 'VMRAY_MCP_MAX_ARCHIVE_BYTES', default: '67108864', meaning: 'bytes of one archive download' },
  { name: 'VMRAY_MCP_MAX_ARCHIVE_ENTRIES', default: '2000', meaning: 'entries read from one archive' },
  { name: 'VMRAY_MCP_MAX_REPORT_BYTES', default: '33554432', meaning: 'bytes of one report download' },
  { name: 'VMRAY_MCP_DB_PATH', default: '/data/vmraymcp.db', meaning: 'local SQLite DB (:memory: in tests)' },
  { name: 'VMRAY_MCP_CACHE_TTL_SEC', default: '86400', meaning: 'cache lifetime of finished objects (0 = cache off)' },
  { name: 'VMRAY_MCP_AUDIT_ADMIN_GROUP', default: '', meaning: "identity-provider group whose members see every caller's rows in list_audit_log (unset = each caller sees only their own)" },
  { name: 'VMRAY_MCP_RETENTION_DAYS', default: '180', meaning: 'history / audit rows kept (0 = forever)' },
  { name: 'VMRAY_MCP_SELFTEST_TOKEN', default: '', secret: true, meaning: 'bearer token for GET /selftest (unset = endpoint off; >= 24 chars)' },
  { name: 'VMRAY_MCP_DIAGNOSE_ENABLED', default: 'false', meaning: 'the /diagnose troubleshooting page and its JSON API (off = every /diagnose path answers 404); on needs VMRAY_MCP_DIAGNOSE_TOKEN or VMRAY_MCP_DIAGNOSE_USER_GROUP' },
  { name: 'VMRAY_MCP_DIAGNOSE_TOKEN', default: '', secret: true, meaning: 'dedicated token for /diagnose (Bearer header, or the login form of the page; >= 32 chars)' },
  { name: 'VMRAY_MCP_DIAGNOSE_USER_GROUP', default: '', meaning: 'identity-provider group whose MCP access tokens also open /diagnose (Bearer header)' },
  { name: 'VMRAY_MCP_EVENTS_MAX_ROWS', default: '20000', meaning: 'diagnostics events (tool calls, VMRay calls, auth refusals, warnings) kept in the DB (0 = in memory only)' },
  { name: 'VMRAY_MCP_EVENTS_RETENTION_DAYS', default: '14', meaning: 'diagnostics events older than this are pruned' },
  { name: 'NO_COLOR', default: '', meaning: 'diagnose CLI only: any value turns colour off (colour is used only on a terminal anyway)' },
  { name: 'VMRAY_MCP_VERSION', default: '', meaning: 'build info (set by the image build)' },
  { name: 'VMRAY_MCP_GIT_SHA', default: '', meaning: 'build info (set by the image build)' },
  { name: 'VMRAY_MCP_BUILD_DATE', default: '', meaning: 'build info (set by the image build)' },
];

/** Every name the server knows: the table plus the derived group variables. */
export function knownEnvNames(): Set<string> {
  const s = new Set(ENV_VARS.map(v => v.name));
  for (const g of GROUP_NAMES) { s.add(enableVar(g)); s.add(scopeVar(g)); s.add(userGroupVar(g)); }
  return s;
}

/** VMRAY_MCP_* variables that are set but unknown (names only). */
export function unknownServerVars(env: NodeJS.ProcessEnv): string[] {
  const known = knownEnvNames();
  return Object.keys(env).filter(n => n.startsWith('VMRAY_MCP_') && !known.has(n)).sort();
}

export const ENV_TABLE_BEGIN = '<!-- BEGIN GENERATED: environment (npm run gen:groups) -->';
export const ENV_TABLE_END = '<!-- END GENERATED: environment -->';
export const ENV_FILE_BEGIN = '# BEGIN GENERATED: environment (npm run gen:groups)';
export const ENV_FILE_END = '# END GENERATED: environment';

export function envMarkdown(): string {
  return ['| variable | default | meaning |', '|---|---|---|',
    ...ENV_VARS.map(v => `| \`${v.name}\` | ${v.required ? 'required' : v.default ? `\`${v.default}\`` : '—'} | ${v.meaning}${v.secret ? ' (secret: docker-secret file supported)' : ''} |`)].join('\n');
}

export function envFile(): string {
  return ENV_VARS.map(v => `# ${v.meaning}${v.required ? ' (required)' : ''}${v.secret ? ' (secret)' : ''}\n${v.required ? '' : '#'}${v.name}=${v.required ? (v.name === 'VMRAY_BASE_URL' ? 'https://vmray.example.test' : v.name === 'MCP_RESOURCE_URL' ? 'https://vmray-mcp.example.test/mcp' : v.name === 'MCP_ISSUER' ? 'https://auth.example.test/application/o/vmray-mcp/' : v.name === 'MCP_JWKS_URL' ? 'https://auth.example.test/application/o/vmray-mcp/jwks/' : v.name === 'VMRAY_API_KEY' ? '/run/secrets/vmray_api_key' : '') : v.default}`).join('\n');
}
