# Agent progress — local + briefing groups (branch tools/briefing)

## Done
- env var VMRAY_MCP_AUDIT_ADMIN_GROUP (own commit), dependency `yaml` (own commit).
- cache: history/audit `page()` (count capped at 10 000 → total_is_lower_bound, hasMore via limit+1), until /
  object_type / actor_sub / group filters, indexes in migration 1, `src/cache/stats.ts`, `storeOf(cache)`.
- local tools: search_local_history, get_cache_stats, list_audit_log (own rows by token sub; admin group sees all);
  tests/tools/local-tools.test.ts.
- briefing: skills-doc / skills-guide / skills-url / skills-formats / skills-routes / get-skills / resources
  (prompts triage_hash, explain_verdict, hunt_iocs, submit_and_follow; resource vmray://briefing/skills.md);
  app.ts mounts the routes (own commit); docs/mcp-skills.md; tests/briefing/*.
- typecheck, lint, full jest green.

## Doing
- nothing

## Next (integrator)
- After merging the other groups: run tests/briefing/skills-doc.test.ts — every new tool must have a TOOL_GUIDE line
  in its own group (it already has one for every planned name).
