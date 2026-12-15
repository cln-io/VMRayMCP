# Agent progress — local + briefing groups (branch tools/briefing)

## Done
- env var VMRAY_MCP_AUDIT_ADMIN_GROUP (own commit), dependency `yaml` (own commit).
- cache: history/audit `page()` (count capped at 10 000 → total_is_lower_bound, hasMore via limit+1), until /
  object_type / actor_sub / group filters, indexes in migration 1, `src/cache/stats.ts`, `storeOf(cache)`.
- local tools: search_local_history, get_cache_stats, list_audit_log (own rows by token sub; admin group sees all);
  tests/tools/local-tools.test.ts.

## Doing
- briefing: SKILLS.md generator, formats, HTTP routes, prompts, get_skills, docs/mcp-skills.md.

## Next
- tests for the briefing; typecheck + lint + full jest; push.
