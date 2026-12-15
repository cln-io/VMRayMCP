# vmray-mcp — notes for agents

MCP server for a VMRay sandbox. TypeScript ESM, Node ≥ 24, Express 5, MCP SDK v2, zod 4, jose, undici,
`node:sqlite`. Read **docs/CONTRACT.md** before adding a tool; the plan of remaining tools is docs/TOOLS-PLAN.md.

## Layout
- `src/tools/<group>/<name>.ts` one tool per file; `src/tools/<group>/index.ts` one line per tool, alphabetical.
- `src/groups.ts` THE group table (switch, default, kind); `src/env-vars.ts` THE env table. Docs blocks are
  generated from both: `npm run gen:groups`.
- `src/vmray/client.ts` is the only door to VMRay; endpoint functions in `src/vmray/api/*.ts`.
- `src/mcp/registry.ts` wraps every tool (gates, confirm, validation, timeout, error mapping, budget, audit).
- `src/diagnose/` troubleshooting core (findings per area, log ring + `diag_events`, /diagnose page + API); `src/cli/` its CLI; docs/DIAGNOSE.md.
- `src/cache/` SQLite: cache (finished objects only), history, audit. Schema = numbered migrations in `db.ts`;
  after the first release never edit a migration body, add a new one.

## Rules
- No real hostnames, IPs, keys, company names: placeholders like `vmray.example.test`.
- Never log arguments, tokens, the API key or VMRay error text; log ids/counts with fixed messages.
- Classify quota on the full error text before truncating; pass every sent value as `echoes`.
- Never retry a POST/DELETE. Never cache an unfinished object or an empty lookup.
- New env var → `src/env-vars.ts`; new group → `src/groups.ts`; then `npm run gen:groups`.
- Tests are in process with `tests/helpers/app.ts` + `fake-vmray.ts`; no network.

## Commands
`npm run typecheck` · `npm run lint` · `npm test` · `npm run build` · `npm run gen:groups` ·
`npm run smoke` (Docker: the image end to end against fake VMRay + IdP containers; docs/LOCAL-SMOKE.md)
Commit with explicit paths (never `git add -A`); keep AGENT_PROGRESS.md current.
