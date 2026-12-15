# Contract for tool authors

Read this before adding a tool. It is short on purpose; where it and the code disagree, the code's tests decide,
so fix the one that is wrong in the same change.

## 1. File tree and ownership

```
src/
  index.ts            entry: config → store → client → app → listen        (foundation)
  app.ts              /healthz, /selftest, /mcp, JSON 404                    (foundation)
  config.ts secrets.ts log.ts build-info.ts topics.ts selftest.ts            (foundation)
  groups.ts           THE tool-group table (switches, defaults, kinds)       (foundation)
  mcp/                endpoint (check chain), auth, registry, errors, reply, server, rate-limit  (foundation)
  vmray/              client.ts (the ONLY upstream door), errors, classify, types, hashes,
                      quota-hold.ts (submission hold), api/*.ts (one typed function per endpoint)
                      api/<area>.ts: add functions for your endpoints here (one area file per endpoint family)
  cache/              db (schema/migrations), cache (cacheability rule), history, audit   (foundation)
  tools/
    index.ts          imports every group index (foundation; do not edit)
    shared/           helpers shared by groups (sample-state.ts: resolve/load samples)  (foundation)
    <group>/index.ts  ONE line per tool, alphabetical (the group's owner edits it)
    <group>/<name>.ts ONE tool per file
docs/topics/*.md      get_documentation topics (folder = topic list; overview.md required)
tests/helpers/        harness (app.ts), fake VMRay (fake-vmray.ts), JWKS (jwks.ts), logs.ts
```

A group's owner edits only `src/tools/<group>/`, `src/vmray/api/<area>.ts` files for its endpoints,
`tests/tools/`, and `docs/topics/`. Anything else under `src/` is foundation: change it only with a reason in the
commit message, keeping every test green.

## 2. Adding a tool

1. Create `src/tools/<group>/<tool-name>.ts` exporting one definition:

```ts
export const getThing = defineTool({
  name: 'get_thing',                 // §4 naming
  title: 'Get a thing',
  description: 'What it returns, key facts, how to chain it (the model reads this).',
  group: 'analyses',                 // §3: decides registration; must be in src/groups.ts
  kind: 'read',                      // must equal the group's kind
  input: z.object({ analysis_id: z.number().int().positive() }),
  limit: { min: 1, max: 100, default: 20 },   // only if the input has `limit`
  handler: async (ctx, args) => ({ ... }),     // ToolContext, validated args
});
```

2. Add ONE line to `src/tools/<group>/index.ts` (alphabetical by export name).
3. Endpoint calls go in `src/vmray/api/<area>.ts` as typed functions taking `ctx.vmray` (never `fetch`).
4. Test in `tests/tools/<tool-name>.test.ts` with `startHarness()` + the fake VMRay (§9).

Never declare `confirm` (the registry adds it to non-read tools). `validateTools` (startup + tests) refuses a bad
name, a duplicate, an unknown group, a kind that differs from the group's, a missing `destructive: true` in a
destructive group, and a `limit` clamp without a `limit` argument.

### ToolContext (`ctx`)

| field | use |
|---|---|
| `vmray` | VMRay client bound to this call's AbortSignal: pass to `src/vmray/api/*` functions |
| `cache` | `ObjectCache` (§6) |
| `store` | the local store (`db`, `cache`, `history`, `audit`): only for tools that read this server's own records (`local`, `briefing`) |
| `history.record(entry)` | one local-history row per object returned |
| `log` | `tool` channel tagged with the tool name (§8) |
| `signal`, `deadline` | aborted at the time limit; epoch-ms deadline |
| `caller` | `{ username, sub, groups, scopes, clientId }` (from the token; read-only) |
| `config` | the whole configuration (read-only) |
| `submitHold` | submit tools only: `admit()` → `settle(outcome)` exactly once |
| `budgetBytes` | reply byte budget |

Return a plain object (JSON reply) or `withContent(json, blocks)` for extra content (images). Throw `ToolError`
for a refusal; let `VmrayError` escape (the registry maps it). Anything else becomes `internal_error`.

## 3. Tool groups and enable switches

Every tool belongs to ONE group. A tool of a disabled group is NOT registered (absent from `tools/list`); a group
may also require an OAuth scope and/or an identity-provider group. A tool naming an unknown group stops startup;
an env switch naming an unknown group is a configuration error (`/mcp` answers 503). New group = one entry in
`src/groups.ts` + `npm run gen:groups` (rewrites the tables below, in README.md and .env.example; a test holds them
equal).

<!-- BEGIN GENERATED: tool groups (npm run gen:groups) -->
| Group | Switch | Default | Kind | Tools |
|---|---|---|---|---|
| `samples` | `VMRAY_MCP_ENABLE_SAMPLES` | on | read | sample lookups (hash, id, URL), search, child-sample tree |
| `analyses` | `VMRAY_MCP_ENABLE_ANALYSES` | on | read | submissions, analyses, jobs, VTIs, IOCs, MITRE, summaries |
| `media` | `VMRAY_MCP_ENABLE_MEDIA` | on | read | screenshots (image content) and bounded report/archive access |
| `quota` | `VMRAY_MCP_ENABLE_QUOTA` | on | read | quota and billing reads (free) |
| `local` | `VMRAY_MCP_ENABLE_LOCAL` | on | read | local history, cache statistics, audit-trail reads |
| `briefing` | `VMRAY_MCP_ENABLE_BRIEFING` | on | read | documentation topics and briefing resources |
| `submit` | `VMRAY_MCP_ENABLE_SUBMIT` | off | submit, audited | submit URLs, files and emails (spends quota; includes re-analysis) |
| `tags` | `VMRAY_MCP_ENABLE_TAGS` | off | manage, audited | add and remove tags on analyses and submissions |
| `delete` | `VMRAY_MCP_ENABLE_DELETE` | off | manage, destructive, audited | delete submissions (irreversible) |
| `downloads` | `VMRAY_MCP_ENABLE_DOWNLOADS` | off | read, audited | anything that returns sample or dropped-file bytes (live malware) |

Each group also takes `VMRAY_MCP_SCOPE_<GROUP>` (an OAuth scope the token must carry) and `VMRAY_MCP_USER_GROUP_<GROUP>` (an identity-provider group the caller must be in), both optional. Non-read groups always need `confirm: true` per call.
<!-- END GENERATED: tool groups -->

Annotations are derived, never declared: `readOnlyHint = kind === 'read'`, `destructiveHint = destructive`,
`idempotentHint = idempotent ?? (kind === 'read')`, `openWorldHint = kind === 'submit'`.
Non-read calls without `confirm: true` answer `confirmation_required` and send nothing. Non-read groups and
groups marked audited write one audit-table row per call (outcome ok / error / refused).

## 4. Naming and identifiers

- Tool names: snake_case, first word one of `get list search submit reanalyze delete add remove set cancel
  download` (`get_` one object, `list_` a bounded page, `search_` a query). Reply and argument keys snake_case.
- `sample_id`, `submission_id`, `analysis_id`, `job_id`: positive integers. Hashes: one `hash` argument typed by
  length (32 md5, 40 sha1, 64 sha256) through `parseHash` (refuses non-hex and empty-file digests).
- Times in replies: ISO-8601 UTC (`vmrayTimeIso`; VMRay's zone-less times are UTC).
- Every reply that shows a VMRay object carries its `web_url`.

## 5. Replies

### 5.1 Success

- Lists: `listResult(items, total, limit, next, extra)` → `{ total, limit, returned, truncated, next, ...extra,
  items }`. `next` is the literal next call or `null`. A total you did not count: `total_is_lower_bound: true`.
  Paged sections inside one object: `paged()`. VMRay lists go through `listBounded()` (always `_limit`,
  continuations followed only within a ceiling).
- Every reply that can come from the cache carries `source: 'cache' | 'live'` and `fetched_at` (when VMRay
  answered, not when the cache did).
- `next` and `follow_up`, the same in every reply (a test scans the tools for it):
  - `next`: `string | null`, the literal call that returns the NEXT PAGE of this same reply (next `after_id` /
    `before_id` / `offset`, the remaining images, the next slice of a file), or `null` when there is no more. Only
    replies that page carry it; a list always does. When several paged sections are cut, `next` continues the first
    and `more_pages: string[]` lists the others.
  - `follow_up`: `string[]`, suggested OTHER calls that usually come next (the verdict, the behaviour, polling).
    Never the next page; may be empty.
- Budget: the reply must fit `MCP_REPLY_BUDGET_BYTES` (default 25 000). Bound it yourself (limits, `compact`);
  the registry's `fitBudget` is a last resort that cuts the largest sections and adds
  `budget: { limitBytes, bytes, reduced, cutSections, howToGetMore }`.

### 5.2 Errors

`isError: true` with `{ error, message, retryable, retry_after_sec?, detail? }`. `message` names the next step.
VMRay's own text goes only into `detail.vmray_message`. The closed vocabulary (a test holds this table equal to
`ERROR_CODES` in `src/mcp/errors.ts`):

| code | meaning |
|---|---|
| `invalid_argument` | an argument is wrong or missing (also every schema violation) |
| `not_found` | VMRay does not know the object |
| `confirmation_required` | non-read call without `confirm: true` |
| `forbidden` | the caller lacks the group's scope / user group |
| `unsupported` | this VMRay does not offer the function |
| `quota_exceeded` | quota refusal or local quota hold; `retry_after_sec` |
| `rate_limited` | 429 or local rate hold; `retry_after_sec` |
| `upstream_unavailable` | VMRay unreachable, or a proxy/SSO/HTML page answered (never "nothing found") |
| `upstream_auth` | VMRay refused the server's API key |
| `upstream_forbidden` | VMRay 403 for this key |
| `upstream_rejected` | VMRay said the request is invalid |
| `upstream_too_large` | reply over the byte cap |
| `timeout` | no complete answer in time |
| `audit_unavailable` | the audit attempt row could not be written: nothing was sent to VMRay; retryable |
| `internal_error` | a bug in this server |

## 6. VMRay client and cache rules

- Only `src/vmray/client.ts` talks to VMRay, with the server's API key (`Authorization: api_key …`). The user's
  token is never forwarded. Dynamic path segments go through `seg()`.
- A 2xx counts only with `{ result: 'ok', data }` of the declared shape (`object` / `array` /
  `object_or_array`); anything else is `not_envelope` → `upstream_unavailable`. A 404 is `not_found` only with
  VMRay's error envelope. An unknown hash is `200` with `data: []`: your tool says `not_found`.
- Every body read is byte-capped (`VMRAY_MAX_RESPONSE_BYTES`, `maxBytes` per call; error bodies 16 KiB).
- Reads are retried once on network errors and 502/503/504, never on a timeout (the tool deadline would pass).
  POSTs and DELETEs are never retried (a lost reply may already have spent quota or deleted).
  Manage endpoints without a form (tag POST, DELETE) go through `ctx.vmray.mutate(method, path, opts)`: the 2xx
  envelope is `{ result: 'ok' }` with `data` optional (null when absent).
- **Quota classification runs on the FULL, untruncated error text** (bounded only by the body byte cap); every
  echo of what we sent is stripped first, and a text that ends in a cut echo is never a quota refusal (fail
  closed). Truncate only the copy kept for display (`vmrayMessage`), after classifying. Pass every value you
  sent that VMRay may echo as `echoes`.
- Cache (`ctx.cache`): `put` only when VMRay says the object is finished (`final: true`); never an in-progress
  sample, never an empty lookup, never a reply that failed the envelope check (it cannot reach you). TTL
  `VMRAY_MCP_CACHE_TTL_SEC`; read tools that cache take `fresh: true`; manage tools call `invalidateSample`
  after an accepted change. Keys only via `cacheKey.*`.

## 7. Submit and manage tools

Submit: free pre-lookup first (return the existing object unless `reanalyze: true`, or `force: true` on submit_url); `ctx.submitHold.admit()` before
the POST and `settle()` exactly once; `max_recursive_samples` defaulted from config and bounded by the cap; the
caller's username goes into the VMRay comment. Manage: confirm the target exists, act, invalidate the cache,
return the ids acted on (they are copied into the audit row: `AUDIT_ID_KEYS`).

## 8. Logging and audit

- One audit LOG line per call (tool, group, kind, actor, `args_digest` = sha256 of the sorted arguments, 16 hex,
  outcome, code, ms). Arguments themselves are NEVER logged: no hash, URL, filename, comment or tag in any log
  line. Log ids and counts as fields; messages are fixed text.
- Never log the bearer token, the VMRay API key or a VMRay error text (it can echo arguments).
- Audit table rows (non-read and audited groups): actor, tool, kind, group, args digest, outcome, code, ms, ids
  (`AUDIT_ID_KEYS`, plus the strict-pattern identity keys `sample_sha256` and `submission_created`), taken from the
  reply, or from a `ToolError`'s `detail` on failure (a tool puts its target's ids there so a failed or lost
  change still names what it touched).
  The row is written as `attempt` BEFORE the upstream call; if that write fails the call is refused
  (`audit_unavailable`) and VMRay is not contacted. The outcome replaces it after the call; a failed outcome write
  is logged at error level (the call cannot be undone) and the row stays `attempt`.
- DB schema: numbered migrations in `src/cache/db.ts`. From the first release on, schema changes are NEW
  migrations; a migration body is never edited (deployed databases already ran it).

## 9. Tests

In process, no network: `startHarness(env, { tools })` starts the app on 127.0.0.1 with a local JWKS, an
in-memory DB and `FakeVmray`. Override a route in one test with `h.fake.route(method, path, handler)` (cleared by
`h.fake.reset()`). A group's route file `tests/helpers/fake-vmray-<group>.ts` exports `install<X>(fake)`, which calls
`fake.plug('<group>', r => r.route(...))`: a plug survives `reset()`, so a test file installs it ONCE after starting
its harness (a variant world is plugged under the same name and the default plugged back in a `finally`). The most
specific path answers first (a literal segment beats a `:param`), then override > plug > default, then the most
recent. Bad cases are in `REPLIES` (HTML with 200, proxy JSON, quota refusals in each form, 429, oversized, stalled
body). Assert on
`h.fake.requests` / `h.fake.count()`. Each tool test covers: the happy path, not found, an outage reply
(`REPLIES.html200`), argument refusal before any upstream call, and (cached tools) cache vs `fresh`.

## 10. Environment

Generated from `src/env-vars.ts` (the only list; `src/config.ts` reads exactly these plus the group variables of
§3). Any set variable starting with `VMRAY_MCP_` that is in neither list is a configuration error: `/mcp` answers 503,
`/healthz` shows `mcp_configured: false`, and the startup line names the variable (the 503 body does not: an
unauthenticated caller learns nothing about the configuration). Retired names and typos fail closed.

<!-- BEGIN GENERATED: environment (npm run gen:groups) -->
| variable | default | meaning |
|---|---|---|
| `PORT` | `3000` | HTTP port |
| `LOG_LEVEL` | `info` | debug / info / warn / error |
| `SECRETS_DIR` | `/run/secrets` | folder searched for a secret named like its variable when the variable is unset |
| `MCP_RESOURCE_URL` | required | public URL of /mcp (the token audience) |
| `MCP_ISSUER` | required | authorization server issuer |
| `MCP_JWKS_URL` | required | JWKS URL of the authorization server (https unless loopback) |
| `MCP_AUDIENCE` | — | expected token audience (default: MCP_RESOURCE_URL) |
| `MCP_REQUIRED_SCOPE` | `vmray-mcp` | scope every token must carry (empty = none) |
| `MCP_ALLOWED_ALGS` | `RS256,ES256` | accepted token algorithms (asymmetric only) |
| `MCP_CLOCK_SKEW_SEC` | `30` | token clock tolerance |
| `MCP_USER_GROUP` | — | identity-provider group required for any access |
| `MCP_ALLOWED_HOSTS` | — | extra Host names (the resource host is always allowed) |
| `MCP_ALLOWED_ORIGINS` | — | allowed browser Origins |
| `MCP_BODY_LIMIT` | `auto` | request body limit, read only after the token check (e.g. 6mb; max 16mb). auto = 512kb, or with the submit group on just enough for a VMRAY_MCP_MAX_SUBMIT_FILE_BYTES file as base64 + 64 KiB (5 657 944 bytes with the defaults). A set limit too small for the file cap logs a startup warning with the effective cap |
| `MCP_RATE_LIMIT_PER_MIN` | `120` | requests per user per minute (0 = off) |
| `MCP_TOOL_TIMEOUT_MS` | `45000` | time limit of one tool call |
| `MCP_REPLY_BUDGET_BYTES` | `25000` | byte budget of one JSON reply |
| `VMRAY_BASE_URL` | required | VMRay base URL, e.g. https://vmray.example.test |
| `VMRAY_API_KEY` | required | the server's VMRay API key (value starting with / = file) (secret: docker-secret file supported) |
| `VMRAY_TIMEOUT_MS` | `30000` | budget of one VMRay request (headers and body) |
| `VMRAY_MAX_RESPONSE_BYTES` | `8388608` | byte cap of one VMRay JSON reply |
| `VMRAY_CA_FILE` | — | extra CA bundle (PEM) for VMRay |
| `VMRAY_TLS_INSECURE` | `false` | skip TLS verification (never in production; warns) |
| `VMRAY_USER_AGENT` | — | User-Agent sent to VMRay |
| `HTTPS_PROXY` | — | outbound proxy (also HTTP_PROXY, NO_PROXY) |
| `HTTP_PROXY` | — | outbound proxy for http |
| `NO_PROXY` | — | hosts reached without the proxy |
| `VMRAY_MCP_DEFAULT_MAX_RECURSIVE_SAMPLES` | `1` | child samples analysed when the caller gives none (the quota lever) |
| `VMRAY_MCP_MAX_RECURSIVE_SAMPLES_CAP` | `5` | upper bound a caller may ask for |
| `VMRAY_MCP_ANALYZER_MODE` | — | analyzer_mode sent when the caller gives none (empty = account default) |
| `VMRAY_MCP_DEFAULT_TAGS` | — | tags added to every submission (comma list) |
| `VMRAY_MCP_QUOTA_HOLD_BASE_MS` | `900000` | first submission hold after a quota refusal (doubles) |
| `VMRAY_MCP_QUOTA_MAX_HOLD_MS` | `21600000` | longest submission hold |
| `VMRAY_MCP_RATE_LIMIT_HOLD_MS` | `60000` | hold after a 429 without Retry-After |
| `VMRAY_MCP_MAX_SUBMIT_FILE_BYTES` | `4194304` | largest file a caller may submit (base64-decoded) |
| `VMRAY_MCP_MAX_IMAGES` | `5` | images per reply |
| `VMRAY_MCP_MAX_IMAGE_BYTES` | `2097152` | bytes per image |
| `VMRAY_MCP_MAX_IMAGE_REPLY_BYTES` | `6291456` | all image bytes of one reply together (before base64; 64 KiB to 32 MiB) |
| `VMRAY_MCP_MAX_ARCHIVE_BYTES` | `67108864` | bytes of one archive download |
| `VMRAY_MCP_MAX_ARCHIVE_ENTRIES` | `2000` | entries read from one archive |
| `VMRAY_MCP_MAX_REPORT_BYTES` | `33554432` | bytes of one report download |
| `VMRAY_MCP_DB_PATH` | `/data/vmraymcp.db` | local SQLite DB (:memory: in tests) |
| `VMRAY_MCP_CACHE_TTL_SEC` | `86400` | cache lifetime of finished objects (0 = cache off) |
| `VMRAY_MCP_AUDIT_ADMIN_GROUP` | — | identity-provider group whose members see every caller's rows in list_audit_log (unset = each caller sees only their own) |
| `VMRAY_MCP_RETENTION_DAYS` | `180` | history / audit rows kept (0 = forever) |
| `VMRAY_MCP_SELFTEST_TOKEN` | — | bearer token for GET /selftest (unset = endpoint off; >= 24 chars) (secret: docker-secret file supported) |
| `VMRAY_MCP_DIAGNOSE_ENABLED` | `false` | the /diagnose troubleshooting page and its JSON API (off = every /diagnose path answers 404); on needs VMRAY_MCP_DIAGNOSE_TOKEN or VMRAY_MCP_DIAGNOSE_USER_GROUP |
| `VMRAY_MCP_DIAGNOSE_TOKEN` | — | dedicated token for /diagnose (Bearer header, or the login form of the page; >= 32 chars) (secret: docker-secret file supported) |
| `VMRAY_MCP_DIAGNOSE_USER_GROUP` | — | identity-provider group whose MCP access tokens also open /diagnose (Bearer header) |
| `VMRAY_MCP_EVENTS_MAX_ROWS` | `20000` | diagnostics events (tool calls, VMRay calls, auth refusals, warnings) kept in the DB (0 = in memory only) |
| `VMRAY_MCP_EVENTS_RETENTION_DAYS` | `14` | diagnostics events older than this are pruned |
| `NO_COLOR` | — | diagnose CLI only: any value turns colour off (colour is used only on a terminal anyway) |
| `VMRAY_MCP_VERSION` | — | build info (set by the image build) |
| `VMRAY_MCP_GIT_SHA` | — | build info (set by the image build) |
| `VMRAY_MCP_BUILD_DATE` | — | build info (set by the image build) |
<!-- END GENERATED: environment -->
