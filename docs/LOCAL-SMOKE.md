# Local smoke test: the image as a real container

`npm test` runs everything in one process. The smoke test is the other half: it builds the Docker image, starts it
as a real container next to a fake VMRay and a fake identity provider, and drives it from the host over HTTP the way
an MCP client does. Run it before a deployment and after any change to the Dockerfile, the startup path, the auth
chain or the configuration.

```bash
npm ci
npm run smoke              # build the image, run every scenario, remove the containers; exit 1 on any FAIL
npm run smoke -- --no-build  # reuse the image vmraymcp:smoke
npm run smoke -- --keep      # leave the containers running afterwards (inspect them, then run again to clean up)
```

Needs Docker (the daemon running) and `openssl` on the host; about two minutes. Everything it creates is named
`vmraymcp-smoke-*` (containers `-server`, `-vmray`, `-idp`, `-diag`, `-diagcli`, `-badcfg`, `-livecheck`, network `-net`, volume `-data`);
the image is `vmraymcp:smoke`. It removes only those (at the start, leftovers of an earlier run; at the end, all of
them except the image) and never touches other containers. Host ports 39300–39305, bound to 127.0.0.1 only; the run
refuses to start if one is taken by something else. Working files (throwaway CA, secrets, compiled fakes) go to
`scripts/smoke/.work/` (git-ignored).

## What runs

| Container | What it is |
|---|---|
| `vmraymcp-smoke-server` | the image under test: non-root, read-only root file system, `--cap-drop ALL`, `no-new-privileges`, a named volume on `/data`, the API key and the self-test token as files under `/run/secrets` |
| `vmraymcp-smoke-vmray` | `scripts/smoke/fake-vmray-server.ts`: the test suite's fake VMRay (`tests/helpers/fake-vmray*.ts`) behind a TLS listener, plus a control port for the driver (request log, modes `html200` / `oversized` / `quota`) |
| `vmraymcp-smoke-idp` | `scripts/smoke/fake-idp-server.ts`: the test suite's JWKS helper behind a TLS listener (the JWKS) and a control port that mints tokens with chosen claims |

Both fakes run in the same image (`node` + the compiled fakes mounted read-only), so the smoke needs nothing pulled.

**TLS, not a shortcut.** The server refuses a plain-http `MCP_JWKS_URL` unless it is loopback, and a container's
loopback is itself. The smoke therefore makes a throwaway CA per run and gives both fakes a certificate for their
container names; the server trusts it the way a deployment with a private CA does: `VMRAY_CA_FILE` for VMRay and
Node's `NODE_EXTRA_CA_CERTS` for the JWKS. No check of the product is relaxed for the smoke.

The image is built from a clean context: the files git tracks or would track (never `node_modules`, `dist`,
`.env*`), so it is what CI and a deployment would build. A plain `docker build .` sends the same set (`.dockerignore`
is an allow-list of what the Dockerfile copies).

## What it proves

Run 1, the default configuration (read groups only):

- the image builds, its size; it runs as a non-root user; its own HEALTHCHECK turns healthy; `/healthz` answers;
  exactly one startup line, listing the enabled groups; no secret in `docker logs` (API key, self-test token, any
  minted token or its signature);
- the auth chain from outside: no token → 401 with `WWW-Authenticate` naming the protected-resource metadata, the
  metadata document itself, and wrong audience / expired / wrong issuer / missing scope / missing group / key not in
  the JWKS / ID token / foreign Host each refused, with its reason in the log; `/selftest` with the operator token;
- MCP: the 2025 `initialize` handshake (stateless), `tools/list` = exactly the default read tools (derived from
  `src/tools` and `src/groups.ts`, no submit / tag / delete tool), `resources/list`, `prompts/list`;
- every read path end to end: `get_sample` by sha256 live then from the cache (the fake sees no request), an unknown
  hash = `not_found` and not cached, an unfinished sample marked not final and never cached, the child tree,
  submissions, an analysis, VTIs, IOCs, the summary digest, screenshots as real image content (PNG / JPEG magic
  bytes checked), quota, local history, cache statistics, documentation, SKILLS.md (tool and `/skills.md`);
- failure modes: an HTML page with 200 in front of VMRay → "something in front of VMRay answered" and nothing
  cached; a 9 MiB reply → `upstream_too_large`; VMRay down → retryable `upstream_unavailable` well inside the tool
  timeout;
- a container restart: the cache on the volume survives (served from cache, no upstream request);
- `/diagnose` is off by default: every path (page, API, assets, sign-in) answers 404 (D1).

Run 2, with `submit`, `tags` and `delete` on and `VMRAY_MCP_DEFAULT_TAGS=vmraymcp-smoke` (same volume):

- the mutating tools appear; `submit_url` without `confirm` is refused and nothing reaches the fake; with `confirm`
  exactly one POST and an audit row with the submission ids; a URL VMRay already knows returns the existing sample
  without a POST; `submit_file` with a small base64 file; `add_tag` / `remove_tag` (and the marker tag refused by
  hand); `delete_submission` deletes a finished submission that carries the marker and refuses one that does not
  (no DELETE sent); a quota refusal → `quota_exceeded`, the hold visible in `get_quota`, and the next submission held
  without a POST; the audit log has the ok / refused / error rows and none left at `attempt`.

The diagnose run, a fresh container with `VMRAY_MCP_DIAGNOSE_ENABLED=true`, the diagnose token as a file under
`/run/secrets` and `submit` on (D2-D9):

- the sign-in form: a wrong token 401 without a cookie; the right one 303 and a `__Host-` cookie with `HttpOnly`,
  `SameSite=Strict`, `Secure`, `Path=/`, which opens the API; the page's CSP;
- every `/mcp` response carries a fresh 16-hex `X-Request-Id` (a client's own id is never adopted), and the same id
  is on that request's log lines (access line, audit line; a refusal line too);
- the CLI inside the container (`docker exec … node dist/cli/index.js`): `doctor --quick` exits 0 on the healthy
  server; after traffic (not found, refused sign-ins, an HTML page with 200, a quota refusal) `config`,
  `vmray ping`, `logs`, `logs --request <id>`, `report` and `mcp list --token-file -` answer with exit 0;
  `doctor --quick` with a malformed `VMRAY_BASE_URL` and `doctor` with an unreachable one exit 1;
- the inspection commands in the container (D9): `store` (journal `wal`, `cache_objects` rows), `cache stats`,
  `cache list`, `cache probe get_sample` (second call from the cache), `history`, `version`,
  `vmray get /rest/system_info` exit 0; `vmray get` of an archive path exits 1 (looks like a download); `stor`
  exits 2 naming `store`; every line ≤ 120 columns, no secret; the server's cache rows (hits included) are unchanged
  afterwards (the probe uses an in-memory store);
- summary (with the live checks), logs, events, activity, refusals, report and env answer 200 and the summary holds
  the findings the traffic should cause (`activity.not_envelope`, `vmray.submit_hold`, `oauth.refusal.expired`,
  `oauth.refusal.user_group`); no API reply, CLI output or `docker logs` line carries the API key, the self-test or
  diagnose token, or any minted token or its signature.

Then: `VMRAY_MCP_DIAGNOSE_ENABLED=true` without a token or user group → `/mcp` 503, `/diagnose` 404, the startup
line names the variable (K2). A typo variable (`VMRAY_MCP_ENABEL_DELETE=true`) → `/mcp` 503, `/healthz` `mcp_configured: false`, the
startup line names the variable; `node dist/live-check.js` in the image and `npm run live-check` on the host, both
against the fake, both print one JSON report on stdout with no `error` item.

## What it cannot prove

The VMRay side is a **fake**, built from the same assumptions as the code (docs/TOOLS-PLAN.md, column
"confidence"). A green smoke says the container, its configuration, the auth chain, the cache, the audit trail and
the error handling work as designed; it says nothing about whether a real VMRay uses the field names, paging,
status words, error texts, quota replies and archive layout the fake uses. That is what docs/LIVE-CHECKS.md is for:
run `npm run live-check` and items M1–M7 against a real instance before relying on a deployment. Against the fake,
live-check item L8 answers `differs` on purpose (the fake carries an unknown job status word) and L7 is `skipped`.

Also outside the smoke: the real identity provider (claims, group claim name, token lifetime, audience it issues),
a reverse proxy / TLS termination in front of the server, the compose file as such (the smoke uses `docker run`
with the same hardening options), and load.
