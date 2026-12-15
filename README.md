# vmray-mcp

An MCP (Model Context Protocol) server that gives chatbots and agents access to a **VMRay** malware-analysis
sandbox: look up samples by hash or id, read verdicts and evidence, and (only when the operator enables it) submit
URLs and files or manage objects.

- Stateless Streamable HTTP endpoint `POST /mcp`, protected as an OAuth 2.0 resource server (local JWT validation
  against your identity provider's JWKS, protected-resource metadata, per-user rate limit).
- VMRay is called with the **server's own API key**; the user's token is never forwarded.
- Local SQLite DB (built-in `node:sqlite`, no native dependency): a cache of finished VMRay objects, a searchable
  history of what was looked up and submitted, and an audit table of every submission and change.
- Every upstream read is byte-capped, envelope-checked, time-limited; quota and rate-limit refusals are classified
  and turned into a submission hold.

## Quick start

```bash
npm ci
cp .env.example .env       # fill in the required values
npm run build && node --env-file=.env dist/index.js
curl http://localhost:3000/healthz
```

Docker: see `Dockerfile` and `docker-compose.example.yml` (non-root, `/data` volume for the DB).

Requires Node.js 24 or newer.

## Configuration

Every variable, with defaults: `.env.example` and docs/CONTRACT.md §10. A required value missing or invalid does
not stop the process: `/healthz` answers and `/mcp` answers 503 with one startup line naming the problems. An
unknown `VMRAY_MCP_*` variable (a retired name or a typo) is such a problem too.

### Tool groups (what is switched on)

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

## Connecting a client

The endpoint is `https://<your host>/mcp`. Clients that support MCP authorization discover the authorization
server from `/.well-known/oauth-protected-resource/mcp` and sign the user in. The token must be issued for the
resource URL (`MCP_RESOURCE_URL`) and carry the scope `MCP_REQUIRED_SCOPE` (default `vmray-mcp`).

```bash
claude mcp add vmray --transport http https://vmray-mcp.example.test/mcp
```

Operators can check the deployment end to end with `GET /selftest` (`Authorization: Bearer
<VMRAY_MCP_SELFTEST_TOKEN>`; off when unset): configuration, local DB, the MCP tool list in process, VMRay
reachability and both quota pools. It never submits anything.

## Safety model

- **Off by default**: every group that changes VMRay state, spends quota or hands out sample bytes (`submit`,
  `tags`, `delete`, `downloads`) is off until its own `VMRAY_MCP_ENABLE_<GROUP>` is set. A disabled tool is not
  registered at all: the model never sees it.
- **Per-group permission**: `VMRAY_MCP_SCOPE_<GROUP>` / `VMRAY_MCP_USER_GROUP_<GROUP>` restrict a group to callers
  with that scope or identity-provider group.
- **Explicit confirmation**: every non-read call needs `confirm: true`; tools say to ask the user first.
  Deletes are marked `destructiveHint: true`.
- **Audit before acting**: the audit row of a non-read call is written before VMRay is contacted; if it cannot be
  written the call is refused. Arguments are stored only as a digest; no log line contains arguments, tokens or
  the API key.
- **Quota protection**: submissions look the object up first (free) and return an existing sample instead of
  spending quota; `max_recursive_samples` defaults low and is capped; submissions are never retried; after a quota
  refusal further submissions are held until the reset or a backoff.
- **No fetching for the model**: files are submitted as bytes from the conversation (size-capped); the server
  never downloads a URL on the model's behalf.

## Development

`npm run typecheck` · `npm run lint` · `npm test` (in process, fake VMRay, no network) · `npm run gen:groups`
after changing `src/groups.ts` or `src/env-vars.ts`. Contributors: docs/CONTRACT.md, docs/TOOLS-PLAN.md.
