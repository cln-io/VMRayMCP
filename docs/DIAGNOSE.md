# Troubleshooting: the /diagnose page and the diagnose CLI

Two views of one diagnosis core (`src/diagnose/`):

- **`/diagnose`**: a web page and a JSON API in the running server. Off by default.
- **the diagnose CLI**: `npm run diagnose -- <command>`, `vmray-mcp-diagnose <command>`, or
  `node dist/cli/index.js <command>` in the container. It reads the configuration from the environment and the
  SQLite file read-only, or a running server's API with `--url`.

`GET /selftest` also gains a `diagnosis` key: the warnings and errors of the local areas (config, store).

Every finding has the shape `{ id, severity: ok | info | warn | error, title, detail, fix }`. They are grouped
in five areas:

| Area | What it checks |
|---|---|
| config | every variable as NAME + `default` / `set` / `secret-set` / `missing` / `error`, never a value; configuration errors and warnings; unknown `VMRAY_MCP_*` names; the body limit against the file cap; tool groups (on/off, scope, user group); open sensitive groups |
| vmray | DNS, TLS (certificate validity and days left), reach (`system_info`: is it VMRay's envelope, is the key accepted, version, latency), the license and API-key quota pools, the local submission hold (reason, when it lifts). Read-only and free, 8 s bound, never a submit |
| oauth | the protected-resource metadata as served; resource and audience consistency; the issuer's discovery document; the JWKS (reachable, usable keys for `MCP_ALLOWED_ALGS`); when this process last fetched the keys; refused `/mcp` requests in the last 24 h, by reason code |
| store | DB file and size, free disk, schema version, row counts, cache hit rate, the events table, the last write error |
| activity | tool calls in the last 24 h per tool (errors, refusals, p50/p95/max, cache share, error codes); VMRay calls per endpoint TEMPLATE (outcome kinds, latency, bytes); the slowest calls; findings for a failing tool, answers that were not VMRay's, a refused key, timeouts |

## Access to /diagnose

The page is **off** unless `VMRAY_MCP_DIAGNOSE_ENABLED=true`. While it is off, every `/diagnose` path answers the
server's plain 404.

When it is on, a request needs one of these:

1. **The diagnose token**, `VMRAY_MCP_DIAGNOSE_TOKEN`: at least 32 characters (e.g. `openssl rand -hex 32`). It
   can be a Docker secret (a value starting with `/` is a file path, or a file named like the variable in
   `SECRETS_DIR`). It is compared in constant time. Send it in one of two ways:
   - as `Authorization: Bearer <token>` (the CLI, curl);
   - in the page's sign-in form. This gives a session cookie: `HttpOnly`, `SameSite=Strict`, and `Secure` with
     the `__Host-` prefix when `MCP_RESOURCE_URL` is https. The session lasts 8 h, ends after 60 min idle, and is
     kept in memory, so a restart signs everyone out.
2. **An MCP access token of a member of `VMRAY_MCP_DIAGNOSE_USER_GROUP`**, as `Authorization: Bearer`. It passes
   the same checks as `/mcp`: issuer, audience, signature, scope, expiry. This form has no browser sign-in.

**Fail closed:** if the page is enabled without a token or a user group, that is a configuration error. `/mcp`
answers 503 and `/diagnose` stays 404. A token shorter than 32 characters is also a configuration error.

**Other protections:**

- **Sign-in limits:** 5 attempts a minute per client address and 30 a minute in total; more answer 429 with
  `Retry-After`.
- **Same origin:** sign-in, sign-out and the token explainer (the only POSTs) refuse another site's `Origin` or
  `Sec-Fetch-Site`. A cookie POST without an `Origin` is refused too.
- **Host check:** the `Host` must be the host of `MCP_RESOURCE_URL`, a name in `MCP_ALLOWED_HOSTS`, or
  loopback (for the CLI inside the container).
- **Headers on every response:** a CSP with `script-src 'self'`, no inline script or style, and
  `frame-ancestors 'none'`; `nosniff`, `Referrer-Policy: same-origin` (so the sign-in form's POST carries its `Origin`), `Cache-Control: no-store`, `X-Frame-Options: DENY`.

**Why this model:** the server trusts only the bearer token and strips gateway identity headers. Trusting a
forward-auth header for this page would let anyone who reaches the port directly claim to be an admin.

## What never appears

The following never appear on the page, in the API, in the report or in CLI output:

- the API key, a bearer token, the diagnose token;
- tool arguments (the audit table keeps only a digest);
- a sample URL or filename, VMRay's error text;
- a configured URL. URLs are shown as `scheme://<host class>#<6-hex fingerprint>[:port]`. The host class is one
  of `loopback`, `private-ip`, `public-ip`, `service-name`, `internal-name`, `dns-name`, so two variables can be
  compared ("same host?") without naming either.

VMRay ids and sample hashes are object identifiers, not secrets: `cache list`, `cache show` and `history` show them
(the report and the page do not need them).

The **paste-safe report** goes further. It replaces user names with `user#<fingerprint>` and identity-provider
group and scope names with set / not set, and it scrubs every URL and every value of a configured secret. The
JSON replies are scrubbed once more as a last line of defence.

## Log capture

Every log line goes to stdout as before, and also to two places:

- **An in-memory ring buffer:** 5000 lines and 4 MiB. A line over 16 KiB is cut to its message. Use it for the
  page's live view and `logs --url`.
- **The persisted `diag_events` table** (migration 2): tool calls, VMRay calls, refused `/mcp` requests, and
  warn/error lines. The newest `VMRAY_MCP_EVENTS_MAX_ROWS` (20000) are kept, and nothing older than
  `VMRAY_MCP_EVENTS_RETENTION_DAYS` (14). It is pruned every 10 minutes on an unref'd timer and every 500
  inserts. Set max rows to 0 to persist nothing; events then live in a memory ring of 2000.

Every request gets a random 16-hex `X-Request-Id`. The server returns it as a response header and never adopts a
client's value. It is carried on every log line (`request_id`) and every event of that request. On the page,
click a request id to see all lines of that request; in the CLI, use `logs --request <id>`.

## The page

`/diagnose` opens on **Overview**, with one card per area. Quick checks are shown first; then the live checks
(VMRay and the identity provider) fill in. **Run live checks** repeats them.

The other tabs:

| Tab | What it shows |
|---|---|
| **Logs** | Filters for level, component, tool, caller, outcome, request id, time window and free text. Follow mode polls every 2 s and backs off up to 30 s on errors. Pause, copy as text, download as NDJSON. Click a line to see all its fields. |
| **Tool calls** | Per-tool statistics, recent calls, the slowest calls and audit rows. |
| **VMRay calls** | Per-endpoint statistics and recent calls. |
| **Auth refusals** | Counts by reason code, each with its meaning and fix, plus the recent refusals. |
| **Token explainer** | Paste an access token to see how this server judges it (below). |
| **Environment** | The variable table. |

**Copy paste-safe report** puts the report on the clipboard; **Download report** saves it as a file.

The token explainer decodes the header and the claims. It compares `iss`, `aud`, `exp` (and the token's
lifetime), `nbf`, `sub`, `scope`, `groups`, the algorithm and the `kid` with what this server expects. It does so
without showing the expected values. It lists which tool groups the caller would get. With "Also run the real
check chain", it then runs `/mcp`'s own verifier and names the refusal code. The token is neither stored nor
logged; the request body never reaches a logging middleware.

## Browser test

`e2e/diagnose.spec.ts` drives the page in headless Chromium against the **built** server (`node dist/index.js`), the
test suite's fake VMRay and a local JWKS, all on 127.0.0.1 (ports 39310-39311; `e2e/world.ts`):

```bash
npm run build
npx playwright install chromium     # once
npm run test:e2e                    # VMRAY_MCP_E2E_SHOTS=/some/dir also saves screenshots
npx tsx e2e/serve.ts                # the same world with some traffic, left running for a manual look
```

It covers the sign-in form and the cookie flags, every overview card, the log view (filter, follow, pause, a
request id → that request's lines), the tables, the token explainer (the pasted token never shows up again in an
API reply or the server log), copy / download of the report, light, dark and a 400 px window (no horizontal
scroll), zero console errors and CSP violations, hostile text (`<script>`, `<img onerror>`) rendered as text, a
wrong token refused and rate-limited, sign-out, and every `/diagnose` path 404 with the feature off. It is not part
of `npm test`; CI runs it as its own job.

## The CLI

`node dist/cli/index.js help` prints the commands grouped as below. An unknown command names the nearest real one
(`stor` → `did you mean: store`). Output is one fact per line and at most 120 columns, so a screenshot of a remote
console holds it.

**Health**

| Command | What it does |
|---|---|
| `doctor [--quick] [--verbose]` | Every check. Exits 1 on an error finding. `--quick` makes no network calls. |
| `config [--all]` | Configuration findings and the variable table. |
| `token explain <jwt\|->` | `-` reads stdin, so the token stays out of shell history. Exits 1 if the token would be refused. `--no-verify` skips the JWKS. |
| `live-check [--only L3,L8] [--full]` | The read-only live check of docs/LIVE-CHECKS.md (`src/live-check.ts`, the same code as `node dist/live-check.js`, which still prints its JSON report), one line per item: id, outcome, facts cut to the line. `--only` filters what is printed (every item still runs: later items reuse what earlier ones found); `--full` prints every fact wrapped; `--json` the raw items. Exits 1 when an item is `error` or `differs`. In-memory store, read groups only. |
| `version` | Build version, git sha, build date, Node version, schema version, tool groups on / off. |

**Store & cache** (the local DB, opened read-only; `--url` is refused: run them inside the container)

| Command | What it does |
|---|---|
| `store` | DB path; sizes of the db, `-wal` and `-shm` files; journal mode; schema version (and this build's); index count; rows per table; free disk; the newest write error in the events table (an `error` line of the `cache` / `audit` channel). Exits 1 when there is no DB to read, its schema is newer than the build, or the volume is almost full. |
| `cache stats` | Cache on/off and the TTL in force; objects, bytes and past-TTL entries; oldest / newest `fetched_at`; objects, bytes and hits per type; the hit share of tool calls over 1 h and 24 h (cache vs live); per tool over 24 h the calls answered from the cache and live with the median latency of each, and how many times faster the cache was. |
| `cache list [--type --limit --since]` | Cached objects, newest first: type, object id, `fetched_at`, age, expiry, bytes, hits. Ids are VMRay numeric ids or hashes (shortened on screen, whole in `--json`); a URL lookup is shown as `url#<fingerprint>`, never the URL. |
| `cache show <type> <id> [--body]` | One object: metadata and its top-level key names (array: row count and the first row's key names). `--body` prints the stored JSON with every string under a name / URL / file / path / tag / mail / … key replaced by `<redacted N chars>`, URLs replaced, cut at 16 KiB. A hash takes its shortened form; a URL lookup its `url#…` id. |
| `cache probe <tool> <json>` | Proof of the cache: runs ONE read tool twice in process (first with `fresh: true` when the tool has it = a live read, then normally) and prints source and latency of each call and the speed-up, or why the object was not cached (`analysis not judged final: submission_unknown`, cache off, the tool never caches, …). It uses an in-memory store and the read groups only: the server's DB is neither read nor written. Refuses non-read tools, audited groups (downloads) and the `local` / `briefing` tools. |

**Activity**

| Command | What it does |
|---|---|
| `logs [--follow] [--level --component --tool --caller --outcome --request --since 15m --until --q --type --limit]` | Locally from `diag_events`; with `--url`, from the ring buffer. |
| `calls [--tool --caller --outcome --since --limit]` | Tool calls with per-tool statistics. |
| `audit [--limit]` | Recent audit rows. |
| `history [--limit --since --action --type]` | The lookup / submit history table, newest first: id, time, caller as `user#<fingerprint>`, tool, action, object type and id, sample id, verdict, cache / live. Never the URL of a URL sample (`--json` says `has_url`). |
| `report [--quick]` | The paste-safe report. |

**VMRay**

| Command | What it does |
|---|---|
| `vmray ping` | DNS, TLS, reach, the key, the version and latency. |
| `vmray quota` | Both quota pools. The submission hold appears only with `--url`, because it lives in the server's memory. |
| `vmray get <path> [--query k=v …] [--values]` | ONE raw GET with the server's own key, to check an endpoint's shape: HTTP status, outcome, envelope, whether a continuation follows, the shape (array length and the first row's key names, or the object's key names). Values only with `--values`, cut at 16 KiB and redacted like `cache show --body`. GET only, paths under `/rest/` only, plain segments; refuses anything that looks like a download (`archive`, `report`, `file`, `download`, `screenshots`, `*.zip`, …). One `audit` log line on stderr (`operator vmray get`: endpoint template, query key names, status, outcome, ms; never an id, a hash or a query value). The DB stays read-only, so there is no audit row. |

**MCP**

| Command | What it does |
|---|---|
| `mcp list --token-file <f\|->` | The tools the caller gets. |
| `mcp call <tool> [json] --token-file <f\|->` | Calls ONE tool as that caller, in process, or against `<url>/mcp` with `--url`. Non-read tools and tools of audited groups need `--allow-mutating`; a tool outside the caller's list is refused either way. |

Every command takes `--json`. Colour is used only on a terminal, and never with `NO_COLOR` or `--no-color`.
No control character reaches a terminal: every byte the CLI writes (text and `--json`) passes one filter that turns C0 controls other than tab and newline (ESC, CR, BEL), DEL and the C1 range (a lone U+009B is a CSI) into `?` — every ESC, colour codes included. The CLI's own colour travels as a private sentinel carrying a per-process random nonce and becomes an SGR code only after that pass, and only with colour on. Text from VMRay, the DB or the command line can therefore not move the cursor, clear the screen, retitle the window, or recolour, hide or fake a line.

**Remote:** `--url https://vmray-mcp.example.test` with `--token-file` (or `VMRAY_MCP_DIAGNOSE_TOKEN`) uses the
server's `/diagnose` API. Tokens are never taken from a flag value.

**Inside the container:** `docker exec <c> node dist/cli/index.js doctor`. It sees the same environment and opens
the DB read-only: no migration, no prune, and no cache read that counts a hit or drops an expired entry
(`tests/diagnose/cli-inspect.test.ts` snapshots every table and the file before and after every local command).
`cache probe`, `live-check` and `vmray get` talk to VMRay with free reads only and use an in-memory store.

**HEALTHCHECK** stays `wget /healthz`. `doctor --quick` would turn a configuration error, which needs a person,
into a restart loop, and would start a second Node process every 30 s. Run `doctor` from monitoring instead if
you want it scheduled.

## Symptom → look → fix

### Client gets 401 at connect / "authorization failed"
- **Look:** the Auth refusals tab or `logs --type auth_refusal`, and the code each refusal carries. Then paste the
  client's token into the token explainer (`token explain -`).
- **Fix by code:**

  | Code | Fix |
  |---|---|
  | `no_token` once | Normal: the first request of an OAuth client. |
  | `no_token` repeated, or `not_bearer` | A gateway drops or replaces `Authorization`. |
  | `issuer` | Copy the exact issuer, trailing slash included, into `MCP_ISSUER`. |
  | `audience` | The provider's client id must equal `MCP_AUDIENCE` (default `MCP_RESOURCE_URL`). |
  | `kid` | `MCP_JWKS_URL` belongs to another application. |
  | `alg` with HS256 | The provider has no signing key selected. |
  | `not_jwt` / `jwe` | The provider must issue signed JWT access tokens. |
  | `scope` | Add `MCP_REQUIRED_SCOPE` to the client's requested scopes. |
  | `jwks_unreachable` | This server cannot reach the JWKS; see the OAuth card. |

### Tool calls fail a few minutes after connecting (behind an LLM gateway)
- **Look:** the OAuth card shows `oauth.refusal.expired` with a count, and `token explain` shows the lifetime.
- **Cause:** the token expired. The gateway turned the 401 into a tool error, so the client never refreshed.
- **Fix:** let the gateway pass the 401 / `WWW-Authenticate` through or refresh tokens itself, or raise the access
  token lifetime in the provider.

### "not a VMRay answer" (`not_envelope`)
- **Look:** the VMRay card's reach finding, and the VMRay calls table (`outcome not_envelope`).
- **Cause:** something other than VMRay answered with 2xx: an SSO page, a proxy, a maintenance page.
- **Fix:** point `VMRAY_BASE_URL` at the REST host, or exempt this server from the SSO / proxy in front of VMRay
  (`NO_PROXY` for an internal VMRay).

### Submissions answer `quota_exceeded` / `rate_limited` without contacting VMRay
- **Look:** the VMRay card's `vmray.submit_hold`: the reason, the pool, the time it lifts and the step. Also look
  at the quota pools.
- **Cause:** the local hold set by an earlier refusal.
- **Fix:** nothing, if the pool is drained: when the hold lifts, one submission is let through as a re-test. A
  restart clears the hold. Read tools keep working.

### Tools missing from tools/list
- **Look:** the config card's `config.groups` (on/off, scope, user group per group). Run `token explain` on the
  caller's token: its "tool groups" table says per group why it is or is not available.
- **Fix:**
  - `VMRAY_MCP_ENABLE_<GROUP>=true` for an off group;
  - give the caller the group's scope / user group;
  - an unknown `VMRAY_MCP_*` name (a typo) is a configuration error and shows in the config card.

### Empty screenshots
- **Look:** call `list_analysis_screenshots` through `mcp call` and look at its `note`; also the VMRay calls table
  for the archive endpoint's outcome.
- **Cause and fix:**
  - "no screenshots for this analysis" is normal for static / reputation-only analyses, and is also the answer
    for an unknown analysis id (check `get_analysis`);
  - "archive holds no frames": a web analysis with another layout, so open its `web_url`;
  - `not_envelope` / `upstream_auth`: see above.

### Submit refused
- **Look:** the tool-calls table (`code`) and the audit rows. A non-read call writes its audit row before
  contacting VMRay.
- **Fix by code:**

  | Code | Fix |
  |---|---|
  | `confirmation_required` | The model must ask the user and send `confirm: true`. |
  | `audit_unavailable` | The audit row could not be written: the store card, disk space. |
  | `too_large` / refusal `body_too_large` | The file exceeds the cap or `MCP_BODY_LIMIT` (config card `config.body_limit`). |
  | `quota_exceeded` / `rate_limited` | See the hold above. |
  | `upstream_rejected` | VMRay refused the parameters. |
  | tool missing | The submit group is off (`VMRAY_MCP_ENABLE_SUBMIT`). |

### /mcp answers 503 "configuration incomplete"
- **Look:** `doctor` or the config card: every configuration error by name. The startup log line names them too.
- **Fix:** each error's fix line, then restart. The 503 body names nothing on purpose: an unauthenticated caller
  learns nothing about the configuration.

### Is the cache working? (was the database built, and is the cache fast?)
- **Look:**
  1. `store`: the DB path and file size, journal mode `wal`, schema = this build, `cache_objects` rows > 0. No DB =
     the server never wrote here: check `VMRAY_MCP_DB_PATH` and the `/data` volume.
  2. `cache stats`: cache `on` and the TTL; objects per type; the hit share over 1 h / 24 h; per tool the median
     latency from the cache vs live and how many times faster (`get_analysis 2 3 ms 2 400 ms 133.3x`). A tool with
     only `live` calls never repeats an object, or its objects are not final.
  3. `cache probe get_analysis '{"analysis_id":<id>}'`: the proof. `call 1 live …`, `call 2 cache …`, `speed-up` =
     the cache works for that object. `NOT CACHED` names the reason.
  4. `cache list --type analysis` and `cache show analysis <id>`: what is stored, how old, when it expires.
- **Fix:**
  - cache `OFF`: `VMRAY_MCP_CACHE_TTL_SEC` is 0;
  - `analysis not judged final: submission_unknown` / `no_result_field`: VMRay gave no job status and the finish
    rule could not prove the analysis finished (docs/LIVE-CHECKS.md L8, L16); nothing unproven is ever cached;
  - `object not final`: VMRay is still working on it; ask again later;
  - many `past TTL` entries: normal, they are removed at their next read;
  - `write err` in `store`: disk space and volume permissions.

### Slow answers
- **Look:**
  - per-tool p95 / max and the slowest calls;
  - per-endpoint latency on the VMRay calls tab;
  - the cache share (cache vs live);
  - `vmray.slow` (`system_info` over 3 s);
  - `activity.tool_slow.*` (near `MCP_TOOL_TIMEOUT_MS`).
- **Fix:**
  - VMRay is slow: check its load and the network path;
  - many live calls for finished objects: check the cache TTL (`VMRAY_MCP_CACHE_TTL_SEC`);
  - big pages: ask for smaller `limit`s;
  - raise `MCP_TOOL_TIMEOUT_MS` only when VMRay is just slow.
