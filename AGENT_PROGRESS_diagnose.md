# Agent progress — diagnose (feature/diagnose)

Goal: troubleshooting surface: diagnosis core (src/diagnose/), log capture (ring + events table), /diagnose web
page + JSON API, CLI (src/cli/), docs/DIAGNOSE.md, tests. Worktree .claude/worktrees/diagnose, branch
feature/diagnose (from main e52b97b). Rebase onto origin/main once the tools/* integration has landed.

## Decisions
- Access: OFF by default (VMRAY_MCP_DIAGNOSE_ENABLED); when on, a dedicated token (docker-secret capable,
  constant-time) as Bearer or via a login form → HttpOnly SameSite=Strict session cookie (Secure when the public
  origin is https), OR an MCP access token (same verifier) of a caller in VMRAY_MCP_DIAGNOSE_USER_GROUP. Not the
  forward-auth header model: this server treats the bearer token as the only identity and strips gateway identity
  headers; trusting them would be forgeable by anyone reaching the port.
- URLs in config views: scheme + host class + short host fingerprint, never the host.
- Correlation id: X-Request-Id per request (AsyncLocalStorage), on every log line (`request_id`) and event.
- Upstream events via a hook in VmrayClient.bind/send (endpoint TEMPLATE, status, ms, bytes, outcome kind).
- Events table = migration 2 (diag_events), pruned by age + rows on an unref'd timer.
- HEALTHCHECK stays wget /healthz (doctor --quick would turn a config error into a restart loop); documented.

## Done
- core (src/diagnose/*: types, redact, ring, events, capture, context, upstream-tap, settings, config/vmray/oauth/
  store/activity checks, token-explain, refusal-codes, run, report, selftest-hook), web (web/access, routes,
  login-page, public/*), CLI (src/cli/index, commands, output), hooks in app/log/config/secrets/env-vars/cache-db/
  client/selftest, package.json build copy + diagnose script + bin. typecheck + lint + existing tests green.

- tests/diagnose/{web,core,cli-redaction}.test.ts; docs/DIAGNOSE.md, README Troubleshooting, CLAUDE.md layout line.
- Rebased onto origin/main (31c02f5) after the tools/* merges + docs/LIVE-CHECKS.md landed; one conflict in
  package.json scripts (kept live-check + smoke + diagnose). After rebase: typecheck, lint, 518 tests, build green;
  built server served /diagnose with a fake env; built CLI ran doctor --quick / logs --url / vmray ping.

## Next
- Pushed as feature/diagnose; not merged (owner/integrator decides).
