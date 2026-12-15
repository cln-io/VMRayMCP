# bdhelper MCP server: architecture notes for VMRayMCP

Source studied: the bdhelper repo (local checkout `~/git/the-missing-bitdefender-api`), read-only, December 2026.
All host names below are placeholders (`bdhelper.example.test`, `auth.example.test`, `chat.example.test`,
`litellm.example.test`). No credentials, tokens or internal addresses are reproduced.

bdhelper is a large app: a reverse-engineered GravityZone web-console client, a REST API, a dashboard, SQLite
stores, background "lanes", a file-request queue. The MCP server is one optional module (`src/mcp/`, about 3,300
lines plus 2,100 lines of tests) mounted into that Express app. It is **off by default** (`MCP_ENABLED=false`
mounts nothing, `/mcp` is a 404). Everything below is about that module and what it leans on.

Key files (paths relative to the bdhelper repo):

| File | Role |
|---|---|
| `src/mcp/index.ts` | `registerMcp(app, deps)`: the gate chain on `POST /mcp`, RFC 9728 metadata routes, header stripping, rate limiter, access log line |
| `src/mcp/config.ts` | `readMcpConfig(env)`: every `MCP_*` variable, validated once; errors collected, never thrown |
| `src/mcp/auth.ts` | JWT access-token verifier (jose + remote JWKS), group gate, `WWW-Authenticate` builder |
| `src/mcp/server.ts` | `createMcpServer({ user, deps })` factory; `TOOLS` list; `INSTRUCTIONS`; resources and the prompt |
| `src/mcp/registry.ts` | `defineTool` / `registerTools`: annotations, limit clamp, timeout, error mapping, audit per call |
| `src/mcp/deps.ts` | `McpDeps`: the ports the tools get (fakes in tests) |
| `src/mcp/log.ts` | `[mcp]` console lines, `safe()` sanitiser, refusal recorder |
| `src/mcp/console.ts` | upstream view for tools: never logs in, refuses to send after the tool's abort signal fired |
| `src/mcp/docs.ts` | the curated documentation topics (compiled into the image) |
| `src/mcp/skills-doc.ts`, `skills-formats.ts` | SKILLS.md generator (narrative + generated reference) and download formats |
| `src/mcp/tools/*.ts` | tools, grouped by domain (not strictly one file per tool) + `util.ts` (budget, list envelope) |
| `src/dashboard/mcp-skills-routes.ts` | serves SKILLS.md and its downloads behind the dashboard's auth |
| `docs/mcp.md`, `docs/mcp-skills.md` | operator docs: Authentik setup, LiteLLM / LibreChat, troubleshooting table |
| `tests/mcp/*.test.ts` | in-process tests with a local JWKS server and minted tokens |

---

## 1. Stack

- **Language / runtime**: TypeScript 5.8, strict, ESM (`"type": "module"`, `module: ESNext`, `moduleResolution: bundler`, imports written with `.js` suffix). Node `>=24` (engines), images use `node:26-alpine`.
- **MCP SDK**: the v2 split packages: `@modelcontextprotocol/server` `^2.5.0` (`McpServer`, `createMcpHandler`, `AuthInfo`, `OAuthTokenVerifier`, `getOAuthProtectedResourceMetadataUrl`) and `@modelcontextprotocol/node` `^2.1.2` (`toNodeHandler`, bridges the fetch-style handler to Node req/res). Speaks protocol `2026-07-28` (per-request `_meta` envelope) and the 2025 `initialize` handshake through the SDK's stateless legacy fallback (LibreChat speaks 2025-11-25 at most).
- **Schemas**: `zod` `^4.6`.
- **JWT**: `jose` `^6.3` (ESM-only; Jest transforms it to CJS, see section 7).
- **HTTP**: Express 4 (`^4.22`), `cors`. Also `yaml` (LibreChat YAML export), `swagger-jsdoc` (REST docs, not MCP).
- **Other app deps not needed for MCP**: `sqlite3`, `socket.io-client`, `nodemailer`.
- **Build**: `tsc` to `dist/` (+ OpenAPI and API-docs asset build steps irrelevant to MCP). Dev: `tsx watch src/server/index.ts`.
- **Test**: Jest 30 + `ts-jest` (ESM preset `ts-jest/presets/default-esm`), `supertest`. `tsconfig.test.json` for tests.
- **Lint**: ESLint 9 flat config + `typescript-eslint` (type-aware on `src/**`; `no-unused-vars` error with `^_` ignore, `explicit-function-return-type` warn, `no-explicit-any` warn).
- **package.json scripts** (MCP-relevant subset):
  ```json
  "start": "node dist/server/index.js",
  "dev": "tsx watch src/server/index.ts",
  "build": "tsc && …",
  "lint": "eslint", "lint:fix": "eslint --fix",
  "test": "jest", "test:coverage": "jest --coverage",
  "type-check": "tsc --noEmit",
  "verify": "tsc --noEmit && jest"
  ```
  `allowScripts` lists the few packages whose install scripts may run (sqlite3, esbuild…).
- **Dockerfile**: two stages on `node:26-alpine`. Builder: `npm ci`, `COPY . .`, build args `VERSION GIT_SHA BUILD_DATE IMAGE_TAG`, `npm run build`, then `rm -rf node_modules && npm ci --only=production`. Production: same args exported as `BDHELPER_*` env, non-root user (uid 1001), copy `dist/` + prod `node_modules` + `package*.json`, `apk add curl`, `EXPOSE 3000`, a `HEALTHCHECK` that does an in-process `http.request` to `/api/health`, OCI labels, `CMD ["node","dist/server/index.js"]`.
- **Compose / deployment**: Docker Swarm stack behind Traefik with Authentik forward auth for the dashboard. The MCP paths get a **separate Traefik router without forward auth** (section 3). The service is not published on a host port.

## 2. Transport, endpoints, server factory, registration

**Transport**: MCP Streamable HTTP, **stateless**: a fresh `McpServer` per HTTP request, no session ids, no SSE GET stream. `GET`/`DELETE /mcp` answer 405. Responses are JSON or SSE as the SDK decides.

**Endpoints** (all built from `MCP_RESOURCE_URL`, never from the request's Host, because LiteLLM calls the service by an internal name):

| Path | Method | Answer |
|---|---|---|
| `/mcp` | POST | MCP. 401 + `WWW-Authenticate` without a valid token; 403 insufficient_scope / group / Host / Origin; 429; 413/415/400 body; 503 JWKS unreachable or config incomplete |
| `/.well-known/oauth-protected-resource` and `…/oauth-protected-resource/mcp` | GET/HEAD/OPTIONS | RFC 9728 metadata, `Access-Control-Allow-Origin: *`, `Cache-Control: public, max-age=300` |

**Gate chain** (`src/mcp/index.ts`), registered as one Express route:

```ts
app.all(MCP_PATH, methodGate, hostGate, originGate, authGate, rateGate, bodyGate, serve);
```

1. `methodGate`: POST only (405 with `Allow: POST`).
2. `hostGate`: Host must be the host of `MCP_RESOURCE_URL` or in `MCP_ALLOWED_HOSTS` (DNS-rebinding defence; internal service names go there).
3. `originGate`: absent `Origin` (server-to-server) passes; a present one must be in `MCP_ALLOWED_ORIGINS`.
4. `authGate`: `Bearer` regex, `verifier.verifyAccessToken`, then `groupRefusal`; sets `req.auth` (the SDK reads `AuthInfo` from there).
5. `rateGate`: fixed one-minute window per token `sub` (`RateLimiter` class, in-memory, sweeps expired windows at most once a minute). 429 + `Retry-After`.
6. `bodyGate`: `express.json({ limit })` run **after** auth (unauthenticated callers cannot make it parse big bodies); the app's global body parser skips `/mcp` (`skipsGlobalBodyParser`). Non-JSON = 415, empty = 400, too large = 413; JSON-RPC-shaped error bodies.
7. `serve`: calls the SDK handler with the already-parsed body; writes one access line on `finish`/`close`.

The SDK wiring:

```ts
const handler = createMcpHandler(ctx => {
  const extra = ctx.authInfo?.extra as McpAuthExtra | undefined;
  if (!extra?.user) throw new Error('MCP request without a verified user');
  return createMcpServer({ user: extra.user, via: 'mcp', deps: fullDeps, trace: extra.trace, tools: opts.tools });
}, { legacy: 'stateless', onerror: e => mcpWarn(`request rejected by the MCP layer: ${safe(e.message, 300)}`) });
const node = toNodeHandler(handler, { maxRequestBodySize: cfg.bodyLimitBytes, onerror: … });
// in serve(): await node(req, res, body)
```

Config errors never crash the process: `MCP_ENABLED=true` with a bad config mounts a 503 responder on all MCP paths and prints one startup line naming every problem. The three startup lines are documented (off / NOT available / on with a summary of resource, issuer, JWKS, audience, scope, algs, hosts, rate).

**Server factory** (`src/mcp/server.ts`):

```ts
export function createMcpServer(opts: CreateMcpServerOptions): McpServer {
  const server = new McpServer(
    { name: SERVER_NAME, title: BRAND_NAME, version: buildInfo().version },
    { instructions: INSTRUCTIONS },
  );
  registerTools(server, opts.tools ?? TOOLS, { user: opts.user, isAdmin: userIsAdmin(opts.user), deps: opts.deps, trace: opts.trace ?? {} });
  for (const topic of DOC_TOPICS) server.registerResource(`docs-${topic}`, `bdhelper://docs/${topic}`, {...}, async uri => ({ contents: [...] }));
  server.registerPrompt('investigate_incident', { title, description, argsSchema: z.object({ incident: z.string().min(1).max(64) }) }, ({ incident }) => ({ messages: [...] }));
  return server;
}
```

- `TOOLS` is one ordered array (the order `tools/list` shows: incidents, hosts, quarantine, rules, status, docs). A test override (`opts.tools`) lets tests register a fake tool.
- `INSTRUCTIONS` is a ~600-character server instruction string: what the service is, which tool for what, "console_unavailable: get_status", "field meanings: get_documentation".
- **Tool files**: grouped by domain, one exported `defineTool(...)` constant per tool: `tools/incidents.ts` (`listIncidents`, `getIncident`), `tools/hosts.ts` (`listHosts`, `getHost`), `tools/investigate.ts`, `tools/quarantine.ts`, `tools/rules.ts` (two tools), `tools/status.ts`, `tools/docs.ts`, plus helpers `tools/hostref.ts`, `tools/util.ts`.
- **Resources**: one per documentation topic, `bdhelper://docs/<topic>`, `text/markdown`.
- **Prompt**: `investigate_incident { incident }` returns a user message "call the tool, follow its `next`, then report" + the `investigation` doc topic (prompts and tools are separate namespaces, so the shared name is fine).

**Dependency injection** (`src/mcp/deps.ts`): `McpDeps = { config, audit?, status?, inventory?, incidents?, quarantine?, rules? }`. Every source is optional: a tool whose source is missing throws `ToolError('unavailable', …)` rather than crashing. Wired from the real app in `src/server/app.ts`, faked in tests.

## 3. Auth: OAuth resource server against Authentik

bdhelper is an **OAuth 2.1 resource server** only (MCP authorization spec): it validates JWT access tokens locally, publishes protected-resource metadata, and answers 401 with a `WWW-Authenticate` challenge. Authentik is the authorization server. No dynamic client registration; the chat client is a pre-registered confidential client.

**Flow**:

```
LibreChat ──(OAuth pop-up per user)──> Authentik provider "bdhelper MCP"
   │ Authorization: Bearer <user access token>   (+ x-litellm-api-key when via LiteLLM)
   ▼
LiteLLM (auth_type: oauth_delegate, forwards Authorization)  ── optional hop
   ▼
bdhelper POST /mcp  → validates JWT itself, runs tools as that user
```

**Traefik**: a second router for `Path(/mcp) || PathPrefix(/.well-known/oauth-protected-resource)`, priority above the main router, **no forward-auth middleware, no compression**, plus a header middleware that blanks `X-authentik-*`. The app also strips them itself (`stripMcpHeaders`, mounted first, removes `x-authentik-*` and `x-litellm-api-key` from `req.headers` **and** `req.rawHeaders`) so a forged header never yields an identity.

**Token check order** (`createTokenVerifier`, each refusal has a distinct log reason):

1. compact JWS, 3 parts (5 parts = JWE, refused; else "opaque token?").
2. `alg` in `MCP_ALLOWED_ALGS` (default `RS256,ES256`; config refuses HS* and `none` outright; HS256 gets the hint "select a signing key in the provider").
3. `iss` exactly `MCP_ISSUER` (checked on the unverified payload **before** the signature so the reason says "issuer mismatch", with a "trailing slash differs" hint).
4. Signature via `createRemoteJWKSet(jwksUrl, { timeoutDuration: 5_000, cooldownDuration: 30_000, cacheMaxAge: 600_000 })`. Unknown `kid` = 401; JWKS unreachable = **503** + `Retry-After: 30` (our fault, not the token's).
5. `aud` contains `MCP_AUDIENCE` (default `MCP_RESOURCE_URL`).
6. `exp`/`nbf` with `MCP_CLOCK_SKEW_SEC` (default 30); `requiredClaims: ['exp','sub']`.
7. Access-token shape: `scope` (string) and `azp` present, so an ID token is refused.
8. `MCP_REQUIRED_SCOPE` (default `bdhelper-mcp`) in `scope`, else **403 `insufficient_scope`**.
9. Groups (in `authGate`): `DASHBOARD_USER_GROUP` if set **and** `MCP_USER_GROUP` if set; admin-group members always pass.

The user is built from claims: `preferred_username` (fallback `sub`), `name`, `email`, `groups`, `sub`. Returned as the SDK's `AuthInfo` with `extra = { user, sub, trace }`, `resource`, `resourceMetadataUrl`, `scopes`, `expiresAt`, `clientId = azp`.

A name read from a token that failed its signature check is logged as `(token claims user X, unverified)`, never as the user.

**401 / WWW-Authenticate**:

```ts
export function wwwAuthenticate(cfg, error: 'invalid_token' | 'insufficient_scope' | null): string {
  let v = `Bearer resource_metadata="${cfg.resourceMetadataUrl}"`;
  if (cfg.requiredScope) v += `, scope="${cfg.requiredScope}"`;
  if (error) v += `, error="${error}"`;
  return v;
}
```

No token: `error` omitted. Bad token: `error="invalid_token"`. Body `{ error, error_description }`, `Cache-Control: no-store`.

**Metadata** (RFC 9728):

```json
{ "resource": "<MCP_RESOURCE_URL>", "authorization_servers": ["<MCP_ISSUER>"],
  "scopes_supported": ["openid","email","profile","offline_access","<required scope>"],
  "bearer_methods_supported": ["header"], "resource_name": "<brand name>" }
```

**Authentik setup** (docs/mcp.md, four steps): (1) a Scope Mapping named for the required scope, expression `return {}`; (2) a dedicated OAuth2/OpenID provider: confidential client, **Client ID = exactly `MCP_RESOURCE_URL`** (Authentik puts the client id into `aud`), only Authorization Code + Refresh token grants, one strict redirect URI (LibreChat's `/api/mcp/<server>/oauth/callback`), an **RSA signing key** (without one Authentik signs HS256 with the client secret and every token is refused), issuer mode "each provider has a different issuer" (`https://auth.example.test/application/o/<slug>/`), scopes openid/email/profile/offline_access + the custom one; (3) an Application with that provider (slug is part of the issuer and JWKS paths); (4) bind the analysts' group to the application. Check the token in the provider's Preview tab.

**Env vars**: `MCP_ENABLED`, `MCP_RESOURCE_URL` (required), `MCP_ISSUER` (required), `MCP_JWKS_URL` (required, https only except loopback), `MCP_AUDIENCE`, `MCP_REQUIRED_SCOPE`, `MCP_ALLOWED_ALGS`, `MCP_CLOCK_SKEW_SEC` (0..300), `MCP_USER_GROUP`, `MCP_ALLOWED_ORIGINS`, `MCP_ALLOWED_HOSTS`, `MCP_RATE_LIMIT_PER_MIN` (default 120, 0 = off), `MCP_BODY_LIMIT` (default `512kb`, 1kb..16mb), `MCP_TOOL_TIMEOUT_MS` (default 45000, below Traefik's 60 s read timeout). Plus the shared `DASHBOARD_USER_GROUP` / `DASHBOARD_ADMIN_GROUP`. Proxy/CA: the container must reach the JWKS (`NO_PROXY`, `NODE_EXTRA_CA_CERTS`).

**LibreChat / LiteLLM**:

- LiteLLM `config.yaml`: `mcp_servers.<name>: { url: "http://<internal-service>:3000/mcp", transport: "http", auth_type: "oauth_delegate", allow_all_keys: true }`. LiteLLM forwards the user's `Authorization` only when its own key travels in `x-litellm-api-key`. Leave LiteLLM's own OAuth/DCR bridge off.
- LibreChat `librechat.yaml`: `mcpServers.<name>: { type: streamable-http, url, startup: false, requiresOAuth: true, headers: { x-litellm-api-key: "${LITELLM_MCP_KEY}" }, oauth: { authorization_url: <authentik>/application/o/authorize/, token_url: <authentik>/application/o/token/, client_id: <MCP_RESOURCE_URL>, client_secret: "${…_MCP_CLIENT_SECRET}", scope: "openid email profile offline_access <scope>", redirect_uri: https://chat.example.test/api/mcp/<name>/oauth/callback, token_exchange_method: default_post } }`. Authorize/token are Authentik's **global** endpoints; issuer/JWKS are per provider. `default_post` because the client id is a URL that does not survive Basic auth well.
- **Token-refresh caveat (important)**: LiteLLM with `oauth_delegate` (without `managed_reauth`) turns the upstream 401 on a `tools/call` into an **HTTP 200 tool error** ("upstream authentication required (HTTP 401)") and drops `WWW-Authenticate`. LibreChat refreshes only on a real 401, so tool calls fail one access-token lifetime (default 5 min) after connecting; a reconnect fixes it for one lifetime. Diagnosis: server logs `401 expired Ns ago`, LiteLLM logs 200. Options: (1) workaround: raise Authentik's access token validity (e.g. `hours=8`; trade-off: revocation lag, no introspection); (2) clean: LibreChat connects to the MCP server directly (public router), so the 401 reaches it; (3) later: a LiteLLM release with local JWT validation per server (`accepted_audiences`…, merged upstream Dec 2026, unreleased then); (4) LiteLLM as OAuth front (`auth_type: oauth2`), a redesign.
- After renaming tools, users must reconnect so the client re-reads `tools/list`.
- **No Claude Desktop format**: it is stdio-only; `mcp-remote` would need its own redirect URI on the user's machine, which the single-redirect provider does not allow.

## 4. Tool design conventions

**Definition shape** (`src/mcp/registry.ts`):

```ts
export interface ToolDefinition<I extends z.ZodObject> {
  name: string; title: string; description: string; input: I;
  readOnly: boolean; role: 'user' | 'admin'; destructive?: boolean; idempotent?: boolean;
  limit?: { min: number; max: number; default: number };   // clamp of args.limit
  handler: (ctx: ToolContext, args: z.infer<I>) => Promise<unknown>;
}
export const defineTool = <I extends z.ZodObject>(def: ToolDefinition<I>) => def;
```

`ToolContext = { user, via: 'mcp', isAdmin, deps, signal, dashboardUrl(path) }`.

**Example tool** (`tools/hosts.ts`):

```ts
export const listHosts = defineTool({
  name: 'list_hosts',
  title: 'List hosts',
  description: 'List endpoints (hosts) from the inventory, matching part of a host name, FQDN, IP or logged-in user; every filter is optional. '
    + 'Args: query, state (online | offline | unknown), page.',
  input: z.object({
    query: z.string().max(200).optional().describe('Part of a host name, FQDN, IP or user name; empty = all hosts.'),
    state: z.enum(['online', 'offline', 'unknown']).optional().describe('Only hosts in this state.'),
    page: z.number().int().min(1).max(1000).optional().describe('Page, from 1.'),
    limit: z.number().int().optional().describe('Rows, 1-50 (default 10).'),
  }),
  readOnly: true, role: 'user',
  limit: { min: 1, max: 50, default: 10 },
  handler: async (ctx, args) => { … return listResult(items, total, limit, { page, truncated: more, next: `list_hosts with the same arguments and page ${page + 1}` }); },
});
```

**Naming**: snake_case; `list_*` = filtered list, every filter optional; `get_*` = one item by id or name; one bundle tool (`investigate_incident`) = the "start here" first look. Shared row field names across all tools (`number`, `status`, `severity`, `host`, `created`, `updated`); argument aliases (`hostname` accepted for `host`).

**Descriptions**: one or two sentences plus the key args. The whole `tools/list` is about 9.7 KB for 10 tools (cut from 14.2 KB for 9). Long guidance lives in `get_documentation { topic }` (topic is a zod enum) and in SKILLS.md. Annotations omit `title` to save bytes.

**Annotations** (set centrally by the registry):

```ts
annotations: {
  readOnlyHint: def.readOnly,
  destructiveHint: def.readOnly ? false : def.destructive ?? true,
  idempotentHint: def.idempotent ?? def.readOnly,
  openWorldHint: false,
}
```

All bdhelper tools are read-only. Retrieval, isolation, tag edits are deliberately not tools; the docs point users at the dashboard.

**Reply contracts**:

- Results are `content: [{ type: 'text', text: JSON.stringify(payload) }]` (compact JSON, no structuredContent).
- **List envelope** (`listResult`): `{ total, limit, returned, truncated, ...extra, items }`, plus `page` and `next` = the literal follow-up call ("list_hosts with the same arguments and page 3"), and `hint` when empty ("status: \"any\" includes closed ones").
- **Paged sections** inside one item: `{ offset, returned, total, truncated, next_offset, items }`.
- **Byte budget**: `RESULT_BUDGET_BYTES = 25_000`. `fitBudget(out, keys, more)` halves the largest paged section until it fits, then shortens strings (300, then 100 chars), then drops items; adds `budget: { limitBytes, bytes, reduced, cutSections, howToGetMore: [<exact calls>] }`.
- `compact(value, depth=3, maxItems=10, maxString=300)` trims unknown upstream objects (drops null/empty, marks "… N more").
- Scan bounds are reported: `scanned`, `scan_complete: false`, `countIsLowerBound`.
- Freshness of local data reported (`indexLastSyncAt`, `indexStale`, a `sync` block).
- Every row that has a UI page carries `dashboardUrl` (origin of `MCP_RESOURCE_URL` + path).
- **Partial degradation** in the bundle tool: each part resolves to its value or `{ error, message }`; parts share a deadline at 80 % of the tool timeout (`PART_DEADLINE_SHARE = 0.8`), so a slow part says `timeout` and the finished parts are still returned.

**Error contract**: tool errors are `isError: true` results (HTTP 200), body:

```json
{ "error": "<code>", "message": "<human text naming the next call>", "retryable": true, "retry_after_sec": 30, "detail": { … } }
```

Codes in use: `not_found` (with `suggestions`), `ambiguous` / `ambiguous_host` (with `candidates`), `host_not_found`, `invalid_argument`, `unavailable` (dependency not wired), `console_unavailable` (no upstream session; retryable; "call get_status"), `console_error`, `timeout` (retryable), `rate_limited` (from the service layer), `forbidden` (admin-only tool), `internal_error` (unknown throw). `class ToolError(code, message, retryable=false, detail?, retryAfterSec?)`. A shared service layer's `ServiceError` maps to `ToolError` in one place (`fromServiceError`). Upstream HTTP errors map in `consoleCall(what, fn)`: 400 → `invalid_argument`, 404 → `not_found`, 503 → `console_unavailable`, other → `console_error` (retryable when ≥ 500).

**Per-call wrapper** (`registerTools`), for every tool:

1. role check (admin tools refused → isError + log + audit);
2. `args.limit = clampLimit(args.limit, def.limit)`;
3. `Promise.race` against `MCP_TOOL_TIMEOUT_MS`; an `AbortController` whose signal is put into `AsyncLocalStorage` (`currentToolSignal()`) so upstream calls deep in shared helpers refuse to send after a timeout (no background page reads after the client gave up);
4. error mapping as above;
5. one **audit event** `mcp_tool_call`: subject `mcp:<uuid>`, actor = username, detail `{ tool, via: 'mcp', args_digest, outcome: ok|error|refused, code?, ms }`. `argsDigest` = sha256 of canonical (sorted-key) JSON, 16 hex: "same arguments?" without storing them;
6. fills `trace` for the per-request access line.

**Logging** (`src/mcp/log.ts`): every line prefixed `[mcp]`. One access line per request: `[mcp] tools/call list_hosts -> 200 ok 12 ms user alice` (`not run (unknown tool or invalid arguments)` when the SDK refused before the handler). Every refusal one line `[mcp] <status> <reason> (user X)`. `safe(value, max)` = redact secrets + strip control chars + truncate (header and token values are attacker-controlled). Refusals and tool errors also go to the app's error log store.

**PII / secrets rules**: never log the token, the `Authorization` header, LiteLLM's key, or tool arguments. Codes whose message quotes arguments (`not_found`, `ambiguous`, `invalid_argument`, `ambiguous_host`, `host_not_found`) get a fixed log text ("the arguments did not match (details in the answer only)"); the caller still sees the detail. The JSON parser's error message can quote the body, so only its type is logged. Docs and tests use example values only (test checks the doc text).

## 5. Upstream API client

bdhelper's upstream is **not** a public API: it drives the GravityZone web console's private JSON-RPC (cookie session, CSRF token, RSA-encrypted login, TOTP). Most of `src/client/edr-client.ts` (~2,000 lines) is login and session handling and is irrelevant for VMRay (VMRay has a documented REST API with an API key). The transferable patterns:

- **Secrets** (`src/server/secret-env.ts`, `loadSecretFiles(env)` called once before config is read). One variable name per setting, two conventions: (a) the variable's value is a path under the secrets dir (`/run/secrets/...`, `SECRETS_DIR` override) → replaced by the file contents (trailing newline trimmed); (b) variable unset/empty and a same-named file exists in the secrets dir → filled from it. Path-valued vars (`NODE_EXTRA_CA_CERTS`, `*_FILE`, `*_PATH`, `*_DIR`) are never replaced. `..` refused. A path that does not exist is remembered and reported by diagnostics.
- **HTTP**: Node `https` with a keep-alive `https.Agent` (`rejectUnauthorized` true unless an explicit insecure opt-out that warns at startup). A **hard wall-clock timer** per request (`RPC_TIMEOUT_MS`, default 15 s) that destroys the request, because socket timeouts do not fire during a silently dropped TCP connect; long downloads get 120 s.
- **Tool-scoped behaviour** (`src/mcp/console.ts`): a Proxy over the client so that inside a tool call (a) no login is ever started (no session = `console_unavailable`, retryable), (b) a read is refused once the tool's abort signal has fired. Generalised: tools only ever use a read-only, already-authenticated view of the upstream.
- **Rate limiting**: per-user in-memory limit on `/mcp` (above); the shared service layer has its own per-actor limiters (`rateKey(actor)` = `u:<username>`) that surface as `rate_limited` + `retry_after_sec`.
- **Retries**: no generic retry loop on upstream reads; errors carry `retryable` so the model or user decides. JWKS refetch is jose's cooldown. (Login retries exist but stop after one rejection to avoid account lockout, irrelevant here.)
- **Caching**: most MCP reads hit **local SQLite copies** filled by background lanes (inventory, quarantine, rules), with freshness fields in replies; live reads only for incidents. The reference doc is cached per process. JWKS cached 10 min.
- **Byte caps**: on the reply side (25 KB budget, `compact`, string clips up to 2,000 chars for command lines); on the request side the MCP body limit. The upstream client itself does not cap response bytes (bodies are buffered whole), which is a gap not worth copying.
- **Redaction**: `redactForLog` masks CSRF tokens, cookies, TOTP codes everywhere before logging; HTTP body debug logging is opt-in (`DEBUG_LOG_BODIES`).

## 6. SKILLS.md briefing, docs tool, status

**SKILLS.md** (`src/mcp/skills-doc.ts`, contract `docs/mcp-skills.md`): a Markdown document an operator pastes into the chat client's system prompt / project knowledge.

- **Narrative, hand-written** (`renderNarrative`), sections 0 to 9: ground rules (tool results are the only truth, read-only, audited, cite ids and links, say when data is partial); what the service and upstream are (live reads vs local copies); connecting (OAuth, what 401/403/429/503 mean); identifiers and reply contracts (paging, `next`, `next_offset`, `budget.howToGetMore`, error shape); tools by task; resources and prompts; workflows; pitfalls (time zones, lower-bound counts, lag of local copies, same-name hosts, severity words); answer style; a quick tool chooser table. It **reuses** text from `src/mcp/docs.ts` (error codes from the `tools` topic, the procedure from `investigation`) so the tool docs, resources, prompt and briefing say the same thing.
- **Reference, generated** (section 10 heading `## 10. Reference (generated from the live server)`): a server from the same `createMcpServer` factory is queried **in process** through `createMcpHandler(...).fetch(new Request('http://localhost/mcp', …))` for `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` (cursor-paged, 2026-07-28 envelope, placeholder user, disabled config). Renders title, description and a parameter table (type, required, default, enum, bounds) from the advertised JSON Schema. Cached per process; a failed build is not cached and renders a marked "REFERENCE UNAVAILABLE" section. A registered tool the narrative never names (as `` `name` ``) is listed under "Tools without narrative guidance yet" and fails a test.
- **URLs** in the document: from `MCP_RESOURCE_URL`, else another configured base URL, else the request origin, sanitised (http/https and `host[:port]` charset only; never echo a hostile header into text pasted into a bot).
- **Serving** (`src/dashboard/mcp-skills-routes.ts`, behind the dashboard's own auth, `Cache-Control: no-store`): `GET /dashboard/api/mcp/skills.md` (inline markdown), `GET /dashboard/api/mcp/skills` (JSON: markdown, bytes, lines, counts, mcpUrl, mcpUrlSource, formats…), `GET /dashboard/api/mcp/skills/download?format=<key>`.
- **Formats** (`SKILLS_FORMATS` in `src/mcp/skills-formats.ts`, the one list): `md`, `txt` (system prompt), `skill-zip` and `skill` (an Agent Skill archive: `<name>/SKILL.md` with YAML frontmatter `name` + third-person `description` under 260 chars and under 500 lines, `REFERENCE.md` split off at the reference heading, `README.md` with install notes for LibreChat / claude.ai / Claude Code), `librechat-yaml` (the `mcpServers` block with the OAuth settings derived from config and the briefing as `serverInstructions`, built with the `yaml` package's `Document` API, LiteLLM variant as a comment). The zip is written by a small built-in `buildZipArchive` (deflate via `zlib`, `zlib.crc32`), no archive dependency.
- **UI**: a "MCP briefing" card on the dashboard's Status page (counts, URL, show/copy/download), state in the URL (`/dashboard/status/mcp`).

**Docs tool**: `get_documentation { topic? }` with `topic: z.enum(DOC_TOPICS)` (12 short topics, ~20 KB total, compiled into the image as a TS module because the image has no `docs/` folder). Same text as resources `bdhelper://docs/<topic>`. `{dashboard}` placeholder replaced with the public origin. The doc explains why not search+read tools: for a small corpus an enum topic is better for mid-size models (no wrong-keyword misses, one tool less).

**Status / self-test**: `get_status` tool = the service's own health from local state only (never an upstream call): health level + reasons, version/git sha/build date/uptime, upstream configured / session held / login blocked, background lanes, queue, storage. It is the call every `console_unavailable` message names. There is **no** dedicated MCP self-test endpoint or page in bdhelper; operator checks are the documented curl "quick check" (404 off / 503 misconfigured / 405 mounted / 401 with challenge / metadata JSON) and the troubleshooting table keyed by `[mcp]` log reason. (Separately, bdhelper has `/api/diagnose`, a token-gated HAR-replay diagnostics API for the console login, `DIAGNOSE.md`; not MCP.)

## 7. Tests

All in-process, no network beyond loopback, no real upstream.

- **Helpers** (`tests/mcp/helpers.ts`): `startJwks()` starts a local HTTP server on 127.0.0.1 serving a JWKS with an RSA and an EC key (plus an "other" key whose kid is unknown); `mint(key, claims, { alg, expSec, nbfSec })` signs tokens with jose `SignJWT`; `accessClaims()` gives a valid access-token claim set (iss, aud, sub, azp, scope, preferred_username, groups…); `unsignedToken()` builds an `alg: none` token; `makeApp(env, deps, tools?)` builds a bare Express app with `stripMcpHeaders` + `registerMcp`; `post(app, body, token, headers)` via **supertest**; `rpcBody(res)` reads JSON or the first SSE `data:` frame; `legacyInit()` (2025 `initialize`) and `modern(method, params)` (2026-07-28 envelope + `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` headers); `toolJson(msg)` parses the first text block. The JWKS URL is plain http on loopback, which the config deliberately allows.
- **No MCP client SDK** is used in tests: raw JSON-RPC over supertest.
- `tests/mcp/auth.test.ts` (~400 lines): every refusal reason and status (alg none/HS256, wrong iss, trailing slash, unknown kid, wrong aud, expired, nbf, ID-token shape, missing scope → 403, groups, Host/Origin gates, rate limit, body limits, 503 on unreachable JWKS and on incomplete config, metadata document, forged `X-Authentik-*` never logged).
- `tests/mcp/tools.test.ts`: each tool through the endpoint with **fake `McpDeps`** (in-memory inventory, an `IncidentHelpers` over a mocked console, thrown `ConsoleSessionUnavailableError`), checking limit clamp, error mapping, `[mcp]` lines (console spied), error log and audit.
- `investigate-tool.test.ts`, `investigation.test.ts`, `rules.test.ts`: bundle tool degradation, deadlines, budget.
- `server-wiring.test.ts`: the endpoint inside the real server class with `jest.mock` of the upstream client; asserts the 401 comes from the MCP gate (not the catch-all), metadata served, a valid token runs tools against real (empty) sources, audit rows written with the right actor.
- `docs.test.ts` (every tool has a `### <name>` section, example values only), `skills-doc.test.ts` (reference = live registry, every tool/prompt/resource named in the narrative, unavailable path), `skills-formats.test.ts` (zip layout and CRCs, frontmatter, < 500 lines, YAML parsed back), `tests/dashboard/mcp-skills-routes.test.ts`.
- **Jest config**: `ts-jest/presets/default-esm`, `moduleNameMapper` strips `.js` suffixes, `jose` (ESM-only) transformed to CommonJS by a dedicated `transform` entry and `transformIgnorePatterns: ['node_modules/(?!(jose/|.*\\.mjs$))']`, `.claude/` and `dist/` ignored.
- **CI** (`.github/workflows/build-and-push-to-dockerhub.yml`): on push to main (paths filter on src/tests/package files/Dockerfile/workflow), `v*` tags and manual dispatch; `concurrency` cancels older runs. Job `test`: checkout, setup-node 26 with npm cache, `npm ci`, `npm test`. Job `build-and-push` (needs test): full-history checkout (version = `<major>.<minor>.<commit count>`, refuses a shallow clone), `npm run build`, buildx, registry login, push with build args. No lint or type-check job in CI (type errors are caught by `tsc` in the build). Another workflow wipes history (irrelevant).

## 8. What to copy for VMRayMCP, what to leave

### Copy (patterns, mostly near-verbatim)

1. **Stack**: TypeScript ESM, Node 24+, `@modelcontextprotocol/server` v2 + `@modelcontextprotocol/node`, Express (4 or 5), zod 4, jose, Jest + ts-jest ESM + supertest, ESLint flat config. Same Dockerfile shape (two stages, non-root, healthcheck on `/healthz`, version build args).
2. **Stateless Streamable HTTP**: `createMcpHandler(ctx => createMcpServer(...), { legacy: 'stateless' })` + `toNodeHandler`, POST only, fresh server per request.
3. **The gate chain** exactly: method → Host → Origin → bearer token → group → per-user rate limit → JSON body (after auth, own limit) → serve; header stripping (`x-authentik-*`, `x-litellm-api-key`, also from `rawHeaders`).
4. **`config.ts` style**: read env once, collect all errors, never crash; enabled-but-broken = 503 + one startup line naming every problem; three documented startup lines.
5. **`auth.ts` verbatim in spirit**: the 9-step check order, distinct reasons, 503 for JWKS unreachable, asymmetric algs only, ID-token refusal, `insufficient_scope` 403, metadata from config only, `WWW-Authenticate` builder. Rename the scope (e.g. `vmray-mcp`) and drop the dashboard-group coupling (keep `MCP_USER_GROUP` + optional `MCP_ADMIN_GROUP`).
6. **`registry.ts`**: `defineTool`, central annotations, limit clamp, timeout via `Promise.race` + AbortController + AsyncLocalStorage signal, `ToolError` with `{ error, message, retryable, retry_after_sec?, detail? }`, argument-quoting codes not logged, args digest audit.
7. **Reply contracts**: list envelope + `next`, paged sections with `next_offset`, 25 KB `fitBudget` + `compact`, freshness / lower-bound flags, links back to the VMRay web UI per row (`analysisUrl`).
8. **`[mcp]` logging** with `safe()`, one access line per request, one line per refusal, never tokens/arguments. For a first version, an audit **log line** (JSON to stdout, channel `audit`) is enough instead of a DB-backed audit table.
9. **Docs-as-code**: `docs.ts` topics + `get_documentation { topic: enum }` + resources `vmray://docs/<topic>`; one investigation-style prompt.
10. **SKILLS.md generator**: narrative + in-process generated reference + the "tool without narrative fails the test" rule. Start with `md` and `librechat-yaml` formats; add the Agent Skill zip later (the zip writer is small and self-contained if wanted).
11. **Secrets loader** (`secret-env.ts`) as is: `VMRAY_API_KEY` from env or `/run/secrets/VMRAY_API_KEY` or a path value.
12. **Test harness**: local JWKS server + minted tokens + supertest + fake upstream ports; plus a stub VMRay HTTP server on loopback (or an injected `fetch`) for client tests.
13. **Docs**: copy the structure of `docs/mcp.md` (how it works, endpoints, tools table, Authentik 4 steps, LiteLLM, LibreChat direct, token lifetime caveat, Traefik router, troubleshooting by log reason) with placeholders.

### Leave (Bitdefender-specific or over-built for v1)

- The whole console client (`src/client/edr-client.ts`): RSA login, TOTP, CSRF, cookie jar, Socket.IO remote shell, login lockout guards, HAR-replay `/api/diagnose`. VMRay is a REST API with a static API key header (`Authorization: api_key <key>`): one small `fetch`-based client.
- `console.ts` Proxy machinery ("never log in inside a tool"): not needed; keep only "refuse to send after the tool's signal aborted" by passing `ctx.signal` to `fetch`.
- Dashboard, Status page UI, setup page, Scalar/Swagger/Redoc API docs, OpenAPI build, REST API.
- SQLite stores, background lanes (inventory, quarantine, rules sync), presence modelling, file-request queue, orchestrator, mailer, tags. For v1 every tool is a **live, bounded read** of VMRay; add a cache only if the API quota bites.
- The shared service layer / `Actor` abstraction (exists because dashboard and MCP share rules). One entry point = call the client directly.
- DB-backed audit table and error-log store; use structured stdout lines.
- Admin-role tools: none in v1 (all read-only). Keep the `role` field in the type for later write tools (e.g. sample submission), which would then need `destructiveHint`, explicit confirmation guidance and a separate scope.

### Additions bdhelper lacks (worth doing in VMRayMCP)

- **Upstream byte cap**: read VMRay responses with a cap (e.g. 2 to 8 MB) and stream-abort beyond it; reports and archives can be large.
- **Upstream timeout + retry policy**: per-request wall-clock timeout (`VMRAY_TIMEOUT_MS`), at most one retry on 502/503/504/ECONNRESET for idempotent GETs, honour `Retry-After` on 429 and surface `rate_limited` + `retry_after_sec`.
- A small in-memory TTL cache for immutable things (finished analyses, sample metadata by hash) keyed by URL.
- A `/healthz` (process) and a `get_status` tool that does **one** cheap authenticated VMRay call (cached 60 s) to say "API key works / VMRay reachable / version".
- A CI job that runs `npm run lint` and `tsc --noEmit` too.

### Recommended file tree

```
VMRayMCP/
├── package.json            # type: module; scripts: dev, build, start, test, lint, type-check, verify
├── tsconfig.json  tsconfig.test.json  eslint.config.js  jest.config.js
├── Dockerfile              # 2-stage node alpine, non-root, HEALTHCHECK /healthz
├── docker-compose.example.yml   # placeholders only; Traefik router for /mcp + /.well-known/* without forward auth
├── README.md
├── docs/
│   ├── mcp.md              # setup: Authentik provider, LibreChat/LiteLLM, token caveat, troubleshooting
│   └── skills.md           # SKILLS.md contract
├── src/
│   ├── index.ts            # loadSecretFiles(); express app; /healthz; registerMcp(app, deps); listen
│   ├── secret-env.ts       # copied pattern
│   ├── log.ts              # [mcp] lines, safe(), audit line (stdout JSON)
│   ├── vmray/
│   │   ├── config.ts       # VMRAY_BASE_URL, VMRAY_API_KEY, VMRAY_TIMEOUT_MS, VMRAY_MAX_RESPONSE_BYTES, TLS opts
│   │   ├── client.ts       # fetch + api_key header, signal, timeout, byte cap, retry/429 mapping → VmrayError
│   │   └── types.ts        # the few response shapes the tools use
│   └── mcp/
│       ├── index.ts        # registerMcp: gates, metadata, handler (from bdhelper)
│       ├── config.ts       # MCP_* (from bdhelper, minus dashboard coupling)
│       ├── auth.ts         # JWT verifier, WWW-Authenticate (from bdhelper)
│       ├── rate-limit.ts   # RateLimiter
│       ├── registry.ts     # defineTool, registerTools, ToolError, timeout, audit
│       ├── server.ts       # createMcpServer, TOOLS, INSTRUCTIONS, resources, prompt
│       ├── deps.ts         # { config, vmray: VmrayClient, audit? }
│       ├── docs.ts         # DOC_TOPICS + text
│       ├── skills-doc.ts   # narrative + generated reference
│       ├── skills-formats.ts  # md, librechat-yaml (zip later)
│       └── tools/
│           ├── util.ts          # listResult, compact, fitBudget
│           ├── samples.ts       # e.g. lookup_sample (by hash), get_sample
│           ├── analyses.ts      # e.g. list_analyses, get_analysis (verdict, VTIs, IOCs, paged sections)
│           ├── submissions.ts   # e.g. list_submissions, get_submission
│           ├── investigate.ts   # e.g. investigate_sample: bundle with 80 % part deadline + next calls
│           ├── status.ts        # get_status
│           └── docs.ts          # get_documentation
├── tests/
│   ├── helpers.ts          # startJwks, mint, makeApp, post, rpcBody, modern/legacy envelopes, fake VMRay server
│   ├── auth.test.ts  tools.test.ts  vmray-client.test.ts  skills-doc.test.ts  docs.test.ts
└── .github/workflows/ci.yml   # lint + type-check + test; image build/push on main
```

(Tool names above are suggestions to be checked against the VMRay REST API's actual resources; keep the `list_*` / `get_*` / one bundle convention and shared field names.)

Env vars for v1: `PORT`, `VMRAY_BASE_URL`, `VMRAY_API_KEY` (secret), `VMRAY_TIMEOUT_MS`, `VMRAY_MAX_RESPONSE_BYTES`, `VMRAY_TLS_INSECURE` (warns), `MCP_ENABLED`, `MCP_RESOURCE_URL`, `MCP_ISSUER`, `MCP_JWKS_URL`, `MCP_AUDIENCE`, `MCP_REQUIRED_SCOPE` (default e.g. `vmray-mcp`), `MCP_ALLOWED_ALGS`, `MCP_CLOCK_SKEW_SEC`, `MCP_USER_GROUP`, `MCP_ALLOWED_ORIGINS`, `MCP_ALLOWED_HOSTS`, `MCP_RATE_LIMIT_PER_MIN`, `MCP_BODY_LIMIT`, `MCP_TOOL_TIMEOUT_MS`, `SECRETS_DIR`, plus proxy/CA (`HTTPS_PROXY`, `NO_PROXY`, `NODE_EXTRA_CA_CERTS`).

One design point to settle early: bdhelper uses **one service account** upstream while the MCP caller is identified per user (audit says who asked). VMRayMCP will likely do the same (one VMRay API key, per-user OAuth identity for gating and audit). Never pass the user's OAuth token on to VMRay (the MCP spec forbids token passthrough).
