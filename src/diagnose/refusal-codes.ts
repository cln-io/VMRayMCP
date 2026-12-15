/**
 * The reason CODE of an MCP request refusal, from the reason text the check chain logs (src/mcp/endpoint.ts and
 * src/mcp/auth.ts write one `request refused` line per refusal). The text can quote attacker-chosen values (an
 * unverified issuer, a Host header); the code cannot, so counts and the paste-safe report use codes only.
 * tests/diagnose/refusal-codes.test.ts drives every refusal through the real check chain and holds this table to it.
 */

export interface RefusalCode { code: string; meaning: string; fix: string }

/** Order matters: the first match wins. */
const RULES: ReadonlyArray<readonly [RegExp, RefusalCode]> = [
  [/^configuration incomplete/, { code: 'config_incomplete', meaning: 'the server configuration has errors, /mcp answers 503', fix: 'Fix the problems the config card lists (or the startup line names), then restart.' }],
  [/^method .* not allowed/, { code: 'method', meaning: 'not a POST (the endpoint is stateless: no GET stream, no DELETE)', fix: 'The client must use Streamable HTTP POST; an old SSE-only client cannot connect.' }],
  [/^host ".*" not allowed/, { code: 'host', meaning: 'the Host header is neither the host of MCP_RESOURCE_URL nor in MCP_ALLOWED_HOSTS', fix: 'A gateway calling an internal service name: add that name to MCP_ALLOWED_HOSTS.' }],
  [/^origin ".*" not allowed/, { code: 'origin', meaning: 'a browser Origin that is not in MCP_ALLOWED_ORIGINS', fix: 'Add the web client\'s origin to MCP_ALLOWED_ORIGINS (server-to-server calls send no Origin).' }],
  [/^no bearer token/, { code: 'no_token', meaning: 'no Authorization header', fix: 'Normal for the first request of an OAuth client (it reads WWW-Authenticate and signs in). Repeated: the client or a gateway drops the header.' }],
  [/^Authorization header is not a Bearer/, { code: 'not_bearer', meaning: 'an Authorization header that is not `Bearer <token>`', fix: 'A gateway replaced the header (e.g. with its own key): let the user\'s bearer token through.' }],
  [/^encrypted token/, { code: 'jwe', meaning: 'an encrypted token (JWE)', fix: 'Configure the provider to issue signed (JWS) access tokens without encryption.' }],
  [/^not a compact JWS/, { code: 'not_jwt', meaning: 'an opaque (non-JWT) access token', fix: 'The provider must issue JWT access tokens for this client.' }],
  [/^malformed/, { code: 'malformed', meaning: 'a JWT whose header or payload cannot be decoded', fix: 'Something between client and server altered the token.' }],
  [/^alg .* not allowed/, { code: 'alg', meaning: 'the token algorithm is not in MCP_ALLOWED_ALGS', fix: 'HS256 = the provider has no signing key selected: select an RSA/EC signing key in the provider.' }],
  [/^issuer mismatch/, { code: 'issuer', meaning: 'the token `iss` differs from MCP_ISSUER', fix: 'Copy the exact issuer (trailing slash included) from the provider into MCP_ISSUER; or the token is from another provider/application.' }],
  [/^kid .* not in JWKS|several JWKS keys match/, { code: 'kid', meaning: 'the signing key of the token is not in the JWKS', fix: 'MCP_JWKS_URL points at another application, or the provider rotated keys (the JWKS is re-read after a 30 s cooldown).' }],
  [/^JWKS unreachable/, { code: 'jwks_unreachable', meaning: 'the JWKS could not be fetched (503 to the client)', fix: 'Check that this server reaches MCP_JWKS_URL (DNS, proxy, TLS); see the OAuth card.' }],
  [/^expired/, { code: 'expired', meaning: 'the access token has expired', fix: 'The client must refresh. Fails "a few minutes after connecting" = a gateway hides the 401 from the client (see docs/DIAGNOSE.md).' }],
  [/^not yet valid/, { code: 'not_yet_valid', meaning: 'nbf lies in the future', fix: 'Clock drift between provider and server: sync time (NTP) or raise MCP_CLOCK_SKEW_SEC.' }],
  [/^aud mismatch/, { code: 'audience', meaning: 'the token audience is not MCP_AUDIENCE', fix: 'The provider puts the client id into `aud`: the client id must equal MCP_AUDIENCE (default MCP_RESOURCE_URL).' }],
  [/^signature verification failed/, { code: 'signature', meaning: 'the signature does not verify with the JWKS key', fix: 'The token was signed by another key with the same kid, or altered in transit.' }],
  [/^claim .* invalid|^token rejected|^token check failed/, { code: 'invalid_token', meaning: 'the token failed another claim check', fix: 'Paste the token into the token explainer to see which claim.' }],
  [/^empty sub/, { code: 'no_sub', meaning: 'the token has no subject', fix: 'Check the provider\'s claim mappings.' }],
  [/^not an access token/, { code: 'id_token', meaning: 'an ID token was sent (no scope / azp)', fix: 'The client sends the ID token instead of the access token: fix the client configuration.' }],
  [/^missing scope/, { code: 'scope', meaning: 'the token lacks MCP_REQUIRED_SCOPE (403)', fix: 'Add the scope to the client\'s requested scopes and to the provider (scope mapping), then reconnect.' }],
  [/^user not in group/, { code: 'user_group', meaning: 'the caller is not in MCP_USER_GROUP (403)', fix: 'Add the user to the group in the identity provider (and make sure `groups` is in the token).' }],
  [/^rate limit/, { code: 'rate_limit', meaning: 'over MCP_RATE_LIMIT_PER_MIN for this caller (429)', fix: 'A client loop, or raise MCP_RATE_LIMIT_PER_MIN.' }],
  [/^body over/, { code: 'body_too_large', meaning: 'request body over MCP_BODY_LIMIT (413)', fix: 'A submitted file too large for MCP_BODY_LIMIT: raise it (see the config card) or lower the file cap.' }],
  [/^empty body|Content-Type|unsupported body encoding|invalid JSON body/, { code: 'bad_body', meaning: 'the body is not JSON (400 / 415)', fix: 'A client or gateway sends a non-JSON body.' }],
];

const OTHER: RefusalCode = { code: 'other', meaning: 'another refusal', fix: 'See the log line of the request.' };

export function classifyRefusal(reason: string): RefusalCode {
  for (const [re, c] of RULES) if (re.test(reason)) return c;
  return OTHER;
}

export const REFUSAL_CODES: readonly RefusalCode[] = [...RULES.map(r => r[1]), OTHER];

export function refusalCode(code: string): RefusalCode | undefined {
  return REFUSAL_CODES.find(c => c.code === code);
}
