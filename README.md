<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/vmraymcp-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo/vmraymcp-logo-light.svg">
    <img alt="VMRay MCP" src="docs/logo/vmraymcp-logo-light.svg" height="84">
  </picture>
</p>

<h1 align="center">VMRay MCP</h1>

<p align="center"><b>Ask your malware sandbox a question. Get the verdict and the evidence back.</b></p>

<p align="center"><a href="https://cln.io/blog/vmray-mcp-ask-your-malware-sandbox-a-question/">Read the blog post</a></p>

VMRay MCP connects chatbots and AI agents to your **VMRay** sandbox through the Model Context Protocol. An analyst
types "is this hash malicious?" and the assistant looks up the sample, reads the verdict, the behaviour findings,
the IOCs and the screenshots, and answers in plain words.

- **34 tools, read-only out of the box.** Submitting, tagging and deleting are separate groups that stay off until
  you switch them on, and every such call is confirmed and audited.
- **Fast on the second ask.** Finished analyses are cached locally, so a repeat read takes milliseconds and spends
  no VMRay call.
- **Built for a real SOC.** Single sign-on through your identity provider, one container, no extra database.

### Under the hood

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

Requires Node.js 26 or newer.

## Configuration

Every variable, with defaults: `.env.example` and docs/CONTRACT.md §10. A required value missing or invalid does
not stop the process: `/healthz` answers and `/mcp` answers 503 with one startup line naming the problems. An
unknown `VMRAY_MCP_*` variable (a retired name or a typo) is such a problem too.

**Private CA.** `MCP_JWKS_URL` must be https (plain http only on loopback). When VMRay or the identity provider uses
a certificate from a private CA: `VMRAY_CA_FILE=/path/ca.pem` for VMRay, and Node's own
`NODE_EXTRA_CA_CERTS=/path/ca.pem` for the JWKS (read once at process start). The local smoke
test runs exactly this way (docs/LOCAL-SMOKE.md).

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

### Tools

<!-- BEGIN GENERATED: tool list (npm run gen:groups) -->
34 tools. Endpoints and how sure each one is: docs/TOOLS-PLAN.md.

**samples** (on by default; read): 5 tools

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `get_sample` | read |  | Get sample |
| `get_sample_by_url` | read |  | Get sample by URL |
| `get_sample_threat_names` | read |  | Get sample threat names and classifications |
| `get_sample_tree` | read |  | Get child-sample tree |
| `list_samples` | read |  | List samples |

**analyses** (on by default; read): 12 tools

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `get_analysis` | read |  | Get analysis |
| `get_analysis_summary` | read |  | Get analysis summary (digest) |
| `get_jobs` | read |  | Get running jobs |
| `get_reputation` | read |  | Get reputation lookups |
| `get_sample_iocs` | read |  | Get IOCs |
| `get_sample_mitre` | read |  | Get MITRE ATT&CK techniques |
| `get_sample_vtis` | read |  | Get VTIs (behaviour findings) |
| `get_submission` | read |  | Get submission |
| `list_analyses` | read |  | List analyses |
| `list_submissions` | read |  | List submissions |
| `list_submissions_finished` | read |  | List submissions finished in a time range |
| `search_submissions` | read |  | Search submissions by URL |

**media** (on by default; read): 4 tools

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `get_analysis_file` | read |  | Get analysis report file |
| `get_analysis_screenshots` | read |  | Get analysis screenshots |
| `get_sample_report` | read |  | Get sample PDF report availability |
| `list_analysis_screenshots` | read |  | List analysis screenshots |

**quota** (on by default; read): 1 tool

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `get_quota` | read |  | Get VMRay quota |

**local** (on by default; read): 3 tools

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `get_cache_stats` | read |  | Local cache statistics |
| `list_audit_log` | read |  | List audit log |
| `search_local_history` | read |  | Search local history |

**briefing** (on by default; read): 2 tools

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `get_documentation` | read |  | Documentation |
| `get_skills` | read |  | Briefing (SKILLS.md) |

**submit** (off by default; submit): 4 tools

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `reanalyze_sample` | submit | `confirm: true` | Re-analyse a URL sample |
| `submit_email` | submit | `confirm: true` | Submit an email (EML) for analysis |
| `submit_file` | submit | `confirm: true` | Submit a file for analysis |
| `submit_url` | submit | `confirm: true` | Submit a URL for analysis |

**tags** (off by default; manage): 2 tools

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `add_tag` | manage | `confirm: true`, idempotent | Add a tag to an analysis or submission |
| `remove_tag` | manage | `confirm: true`, idempotent | Remove a tag from an analysis or submission |

**delete** (off by default; manage, destructive): 1 tool

| Tool | Kind | Notes | What it does |
|---|---|---|---|
| `delete_submission` | manage | `confirm: true`, destructive | Delete a submission (irreversible) |

**downloads** (off by default; read): 0 tools

_No tools: the group exists so that such a tool would be off by default and audited._
<!-- END GENERATED: tool list -->

## Connecting a client

Step by step, for the operator and for the chat user (VMRay account, secrets, identity provider, LibreChat entry,
what to check when sign-in fails): docs/SETUP-GUIDE.md.

The endpoint is `https://<your host>/mcp`. Clients that support MCP authorization discover the authorization
server from `/.well-known/oauth-protected-resource/mcp` and sign the user in. The token must be issued for the
resource URL (`MCP_RESOURCE_URL`) and carry the scope `MCP_REQUIRED_SCOPE` (default `vmray-mcp`).

```bash
claude mcp add vmray --transport http https://vmray-mcp.example.test/mcp
```

**The briefing comes with the connection.** The server serves its briefing (which tools to use when, pitfalls,
answer style) as the Agent Skill `skill://vmray-mcp/SKILL.md` through the MCP Skills extension
(`io.modelcontextprotocol/skills`), generated for the signed-in user. Claude Code (public beta; also in VS Code and
the Desktop app) lists it as `vmray:vmray-mcp` and asks once per version before loading it; after an upgrade or a
permission change it asks again. Clients without the extension are pointed at the same URI by the server's
instructions, or use the downloads (`GET /skills/download`, LibreChat block). Details: docs/mcp-skills.md.

Operators can check the deployment end to end with `GET /selftest` (`Authorization: Bearer
<VMRAY_MCP_SELFTEST_TOKEN>`; off when unset): configuration, local DB, the MCP tool list in process, VMRay
reachability and both quota pools. It never submits anything.

First run against a real VMRay: docs/LIVE-CHECKS.md. `npm run live-check` (in the image: `node dist/live-check.js`;
read-only, spends no quota) checks the API assumptions the tests cannot; the rest of the list is manual. The last
recorded production run is in docs/LIVE-CHECKS.md.

## Troubleshooting

Two views of one diagnosis core, every finding with a fix (docs/DIAGNOSE.md, symptom → look → fix):

- **`/diagnose`** (off unless `VMRAY_MCP_DIAGNOSE_ENABLED=true`): status, per-area findings (configuration, VMRay
  reachability and quota, OAuth and JWKS, local store, recent activity), a live log view with filters and
  per-request correlation (`X-Request-Id`), tool-call / VMRay-call / refusal tables, a token explainer and a
  paste-safe report. Access: `VMRAY_MCP_DIAGNOSE_TOKEN` (Bearer, or the sign-in form → session cookie) or an MCP
  token of a member of `VMRAY_MCP_DIAGNOSE_USER_GROUP`. Enabled without either is a configuration error.
- **CLI**: `npm run diagnose -- <command>`, or `node dist/cli/index.js <command>` in the container. Every command
  takes `--json`; `help` lists them grouped.

| Area | Command | What it shows |
|---|---|---|
| Health | `doctor [--quick]` | Every finding with its fix; exit 1 on an error finding |
| Health | `config` | The configuration in effect (names and states, no secret values) |
| Health | `token explain -` | Why a pasted token is accepted or refused |
| Health | `live-check [--only L3,L8] [--full]` | Read-only checks of what this VMRay really answers (docs/LIVE-CHECKS.md) |
| Health | `version` | Version, git sha, build date, schema, tool groups on and off |
| Store & cache | `store` | Database file, journal mode, tables, row counts, free disk |
| Store & cache | `cache stats` | Cache size, lifetime, share of calls answered from cache, per-tool latency |
| Store & cache | `cache list` / `cache show` | The cached objects, and one of them |
| Store & cache | `cache probe` | Proves live-then-cached on a throwaway store |
| Activity | `logs [--follow]` | Recent log lines |
| Activity | `calls` | Tool calls and VMRay calls |
| Activity | `audit` | The audit trail of submit, tag and delete calls |
| Activity | `history` | What was looked up, by whom (caller shown as a tag) |
| Activity | `report` | A paste-safe report of all of the above |
| VMRay | `vmray ping` / `vmray quota` | Reachability and quota |
| VMRay | `vmray get <path>` | One read-only GET; prints the shape of the reply, not its values |
| MCP | `mcp list` / `mcp call` | The tools a client would see, and one call |

  The store and cache commands open the database read-only. `--url <server>` reads a running server's `/diagnose`
  API instead of the local database (health and activity commands only).

No value of a secret, no token, no tool argument, sample URL or filename, and no configured host name appears in
either (URLs show a host class and a fingerprint).

Turn the page on with a token from a Docker secret:

```bash
openssl rand -hex 32 > diagnose_token     # VMRAY_MCP_DIAGNOSE_TOKEN=/run/secrets/diagnose_token
docker exec <container> node dist/cli/index.js doctor --quick     # exit 0 healthy, 1 on an error finding
```

The page is tested in a real browser (`npm run test:e2e`, docs/DIAGNOSE.md "Browser test") and in the container
smoke (`npm run smoke`, docs/LOCAL-SMOKE.md).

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
after changing `src/groups.ts` or `src/env-vars.ts`. `npm run smoke` builds the image and drives it as a real
container against a fake VMRay and a fake identity provider (needs Docker and openssl; docs/LOCAL-SMOKE.md). Contributors: docs/CONTRACT.md, docs/TOOLS-PLAN.md.
