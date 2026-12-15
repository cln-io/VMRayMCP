# Agent progress — foundation

## Done
- Foundation code: config + env table (`src/env-vars.ts`, unknown `VMRAY_MCP_*` = config error), secrets, logger,
  tool groups (`src/groups.ts`, per-group `VMRAY_MCP_ENABLE_/SCOPE_/USER_GROUP_<GROUP>`), VMRay client (envelope,
  byte caps, timeouts, read-only retry, quota/429 classification on untruncated text + cut-echo fail-closed),
  `api/*` endpoint functions + `listBounded` paging, submission hold, SQLite store (cache rule, history, audit with
  attempt-before-call), MCP endpoint + check chain, OAuth verification, registry (gates, confirm, validation in
  contract shape, timeout, budget, audit), `/healthz`, `/selftest`, protected-resource metadata.
- Reference tools: `get_sample`, `submit_url`, `get_documentation` (+ doc resources); topics in `docs/topics/`.
- Tests (105, in process, fake VMRay): client, auth chain, registry/groups, cache, config, selftest, tools, contract.
- Docs: CONTRACT.md, TOOLS-PLAN.md, README.md, CLAUDE.md, .env.example (generated blocks: `npm run gen:groups`).
- Tooling: tsconfig (strict), ESLint type-aware, Jest ESM, Dockerfile, compose example, CI (pinned SHAs).

## In progress
- nothing

## Next (other agents)
- Build the groups of docs/TOOLS-PLAN.md, one folder each under `src/tools/<group>/`.
- Live checks for the unverified endpoints (delete_submission, paging, finish_time ranges).
