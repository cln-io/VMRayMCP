# Agent progress — integration (main)

Integrator: merge the five tool branches, apply the decided fixes, consistency pass, clean up, CI.

## Done
- STEP 1: merged tools/samples, analyses, media, mutate, briefing (--no-ff, commits 68f31d5..7649b6a); gen:groups,
  typecheck, tests green after each.
- STEP 2 fixes:
  - a fake route ranking + plug seam (b53cc67)
  - b summary only via get_analysis_summary (b3aba10)
  - c VMRAY_MCP_MAX_IMAGE_REPLY_BYTES (884df95)
  - d MCP_BODY_LIMIT auto (ea39e19)
  - e ctx.store (49854bf)
  - f next / follow_up (f7e098f)
  - g ValidatedFile + putDerived (0a5e9bd)
  - h verified as built
  - i briefing coverage + overview lists every tool/topic (018301b)
  - j TOOLS-PLAN as built, README tool list generated, drift test; tags take analysis_id / submission_id (e52b97b)
  - k docs/LIVE-CHECKS.md + npm run live-check (974b733)
- Also: src comments name source kinds, not companies (e15c989); force/reanalyze doc fix (018301b).

- STEP 3: typecheck, lint, 454 tests, build green; `node dist/index.js` with a placeholder env: /healthz 200,
  /mcp 503 without JWKS / 401 without a token with it; tests/mcp/all-groups.test.ts (34 tools, hints, confirm,
  audit row, matrix coverage); naming review (ids sample_id / analysis_id / submission_id / job_id everywhere,
  `hash`, VMRay lists after_id, local lists before_id, page-local offset).
- STEP 4: five worktrees removed, tools/* branches deleted (local + remote); the per-branch progress files
  folded in here / docs/LIVE-CHECKS.md / docs/TOOLS-PLAN.md and deleted. (`feature/diagnose` worktree is not
  ours: left alone.)

- CI green on main (run 49551410584: npm ci, typecheck, lint, 454 tests, build; actions pinned by SHA).

## Diagnose (2026-12-15)
- feature/diagnose merged --no-ff into main (clean; the branch sat on main 31c02f5); worktree, local and remote
  branch removed. /diagnose page + JSON API + CLI as in docs/DIAGNOSE.md.
- First real browser run (e2e/diagnose.spec.ts, `npm run test:e2e`, own CI job) found and fixed: browser sign-in
  refused (Referrer-Policy no-referrer → Origin: null → 403); the log mask turned "no bearer token" into
  "no bearer ***" (every missing-token refusal counted as `other`) — the mask is fail-closed with a fixed prose
  allow-list (PROSE_AFTER_KEYWORD in src/log.ts) and the CLI output now passes the page's redaction; the token
  explainer said "accepted" for a caller /mcp refuses (MCP_USER_GROUP); layout (cards in columns, narrow window,
  dark-mode buttons, env defaults hidden behind a toggle, log line alignment); body-limit wording.
- Smoke: diagnose scenarios D1-D8 + K2 (docs/LOCAL-SMOKE.md); 59/59 PASS.

## Skills over MCP (2026-12-15, branch skills-over-mcp)
- The briefing is also served as the Agent Skill skill://vmray-mcp/SKILL.md (+ REFERENCE.md) through the MCP Skills
  extension (SDK 2.5.0 `ext/skills`, SkillsExtension over a per-caller SkillSource; src/tools/briefing/skills-mcp.ts):
  capability, skills/list, skills/get, resources/read; same generator and split as the skill zip, generated without a
  time stamp (delivery 'mcp') so digests hold across stateless requests; attached only behind the briefing gate;
  instructions name the skill URI. Downloads, get_skills and vmray://briefing/skills.md unchanged.
- Checks: typecheck, lint, 547 tests, build, e2e (10) green. Not run: `npm run smoke` (Docker).
- Owner: merge the branch; try it once in Claude Code (v2.1.331+, `/skills` shows `vmray:vmray-mcp`).

## Open (owner)
- research/*.md (committed before the integration) names other projects and vendors' customers as sources;
  src/, docs/ and README no longer do. Decide whether research/ stays in this repo.
- docs/LIVE-CHECKS.md: run `npm run live-check` and M1-M7 on the first real deployment.

## Live-check fixes (2026-12-15, first production run on VMRay 2026.4.0)
Plan: (1) listBounded cursor fallback `_last_id` → `_min_id` (remembered per endpoint), both refused = unsupported;
(2) newest-first `order: "newest"` behind a runtime capability check + live-check probe P1 (sample/submission:
`_min_id` accepted, `_order=desc` accepted + descending); (3) L8 (analysis_job_status absent?) and L14 (vtis/mitre
upstream_unavailable: shape 'array' assumption?) — facts added; (4) docs; (5) tests; (6) commits.
Status: DONE except the push/CI glance. Commits: 7a10bb7 (cursor seam + order newest), 376bc7e (VTIs / MITRE
object-or-array), bc7146a (live-check L3/L8/L11-L15 facts), docs commit after it. Checks: typecheck, lint (0),
555 tests, build green. Unverified until the next production `node dist/live-check.js`: `_min_id` honoured on
/rest/sample (L3 cursor_form, L15), `_order=desc` (L15), where analysis_job_status went (L8 *_status_keys),
/vtis + /mitre_attack shape (L14 raw_*).

## Second production run: analysis finish rule + cache proof (2026-12-15)
Input: second `node dist/live-check.js` on 2026.4.0 (image f33ab4a): L3 min_id ok, L14 object shapes ok, L15 cursor +
`_order=desc` honoured on /rest/sample and /rest/submission, L8 NO analysis job status on list row or record (only
`analysis_{ioc,mitre_attack}_aggregation_state`, `analysis_lock_status`), so no analysis was ever final, nothing
analysis-derived cached, L11-L13 skipped.
Status: DONE. Commits: 2c19076 (judgeAnalysisFinal: own status word, else finished parent submission + a result
field + no aggregation in progress; unproven = not final, never cached; finished_by on get_analysis / list_analyses),
d7a8b2e (live-check L8 record_keys / state words / parent flag / record_final, L11-L13 pick by the rule, new L16 cache
end to end), 9a290f6 (LIVE-CHECKS second run, newest-first proven wording). Checks (after rebase on c346731): typecheck, lint, 572 tests, build.
Unverified until the next run: record carries `analysis_submission_id` + a result field (L8 record_keys /
record_final), the aggregation-state words, L11-L13 on a real finished analysis, L16 live → cache.

## Diagnose CLI inspection commands (2026-12-15, main)
Goal: `store`, `cache stats|list|show|probe`, `history`, `live-check`, `vmray get`, `version`; nearest-command
suggestion; grouped help; tests; docs/DIAGNOSE.md + README; smoke D9.
Plan: (1) src/cli/common.ts (helpers moved out of commands.ts); (2) src/cli/inspect.ts (store, cache stats/list/show,
history, version: read-only SQL, never ObjectCache.get which bumps hits / deletes); (3) src/cli/live.ts (cache probe
on an in-memory store + read groups only like live-check; live-check in process; vmray get: GET, /rest/ only, no
download-looking segment, audit line on the `audit` log channel — the DB stays read-only); (4) tests
tests/diagnose/cli-inspect.test.ts (+ read-only proof); (5) docs; (6) smoke.
Status: DONE. Commits: dd7bb64 (commands + tests), 5107bcb (docs), cac770e (smoke D9), be09a8a (terminal-escape fix). Checks: typecheck, lint (0),
592 tests, build green. Not run: `npm run smoke` (Docker; D9 is new and unproven in a container) and `npm run test:e2e`
(the /diagnose page is unchanged).
Decisions: cache probe uses an in-memory store (the DB stays read-only, so it proves the rule + latency in process,
not the production cache's contents); vmray get is audited by an `audit` log line on stderr (no DB row: read-only);
history/user names as user#<tag>, URL lookups as url#<tag>; --url refused for the local-only commands.

## Third production run: L12 per-analysis VTIs, L13 web screenshots; CLI colour hardening (2026-12-15, main)
- Security finding (be09a8a): terminalSafe let any SGR through with colour on → 381e2f9: every control char (ESC
  included) becomes ?, then paint()'s private-use sentinels (per-process random nonce) become its own SGR codes;
  test plants SGR 8 / 30;40 / fake OK + sentinel chars (fails without the fix); 170770d latency-proofs that test.
- L12 cause: the item read the ARCHIVE FILE additional/vti_result.json (not a VTI endpoint), absent in a web
  analysis. 97303bb: get_sample_vtis { analysis_id } tries /rest/analysis/{id}/vtis, on 404 for an existing analysis
  the sample's /vtis filtered by analysis_ids (remembered per process), vti_source in the reply.
- L13 cause: frame rule only screenshots/<n>.png; BaitBox resolves via index.log basenames (screen_<n>.png).
  cf1a658: any image basename under screenshots/, ignored_shapes (name patterns only).
- Live check L12/L13 + LIVE-CHECKS third run + topic/TOOLS-PLAN docs: next commit.
Unverified until the next run: /rest/analysis/{id}/vtis on 2026.4.0 (L12 analysis_vtis_route), the filtered rows vs
summary_vtis, the real web-archive member names (L13 ignored_shapes / total).

## Upgrade: Node + dependencies (2026-12-16)
- [x] Node 24 → 26 (26 is the current LTS "Lithium"; 27 is only alpha): Dockerfile, engines, CI node-version,
      @types/node ^26, README/CLAUDE.md "requires" lines. typecheck, lint, 600 tests, build green locally (Node 26.13).
- [x] deps: @playwright/test 1.66, lockfile refreshed (npm update). HELD: typescript 7 (typescript-eslint 8.76 peer
      <6.1, ts-jest 29.4 peer <7; lint fails "typescript-eslint does not support TS 7.0").
- [x] CI pins: checkout v7.0.1, setup-node v7.2.0; docker actions already latest (comments now exact). actionlint ok.
- [x] overrides glob ^14.0.6, minimatch ^11.0.8 → npm audit 0. typecheck, lint, 600 tests, coverage run, build,
      docker image (node v26.15.0, `version` ok) green. e2e not run locally (1.66 browsers not installed).
- [x] pushed 02c244b..9679b74; CI run 49670716922 green (check, e2e 10 passed, image pushed ghcr :latest :main :sha-9679b74); Dependabot alerts 1-5 fixed, 0 open.

## Fix: /iocs reply shape (branch fix/ioc-shape, 2026-12-18; not pushed — owner reviews)
Bug: `GET /rest/sample/{id}/iocs` answers `data: { iocs: { <category>: [...] }, status }` (verified from stored
production data of another system; field names only), `ioc` is a BOOLEAN flag, the email category is `emails`.
The tool read categories at the top of `data` and `str(r.ioc)` as the value → L14 `iocs: 0`.
Plan: (1) `iocCategories()` reader (nested + flat) + `iocValue()` in samples.ts; tool + cache through it; request-graph
fields per URL row; (2) fake VMRay answers nested by default, one legacy-flat case; tests; (3) live check L14
raw_iocs facts; (4) research §1.7, TOOLS-PLAN, topic doc, LIVE-CHECKS.
Status: DONE (two commits on fix/ioc-shape, not pushed). typecheck, lint (0), 605 tests, build green. Not run: smoke
(Docker), e2e. The fake's shadowed-route problem was already fixed (specificity ranking), untouched.
Decisions: the cache keeps storing the RAW reply, so entries stored before the fix read correctly through the new
reader; `reply_shape` in the reply says which shape was read; a row whose only value candidate is the boolean flag
is dropped. UNVERIFIED until the next run: non-URL value fields, all_artifacts shape (`ioc: false` rows), `status`.
