# Agent progress — analyses group (branch tools/analyses)

## Done
- Worktree + node_modules symlink; baseline tests green (105).
- Foundation commit: cache kinds analysis / analysis_vtis / analysis_summary + cacheKey spellings.

## Doing
- Endpoint files (new): src/vmray/api/analysis-reads.ts, submission-lists.ts, jobs.ts, reputation.ts, analysis-summary.ts
- Shared: src/tools/shared/analysis-state.ts
- Tools in src/tools/analyses/ (12): get_submission, list_submissions, search_submissions, list_submissions_finished,
  get_analysis, list_analyses, get_jobs, get_sample_vtis, get_sample_iocs, get_sample_mitre, get_reputation,
  get_analysis_summary

## Next
- Fake routes tests/helpers/fake-vmray-analyses.ts (installed with fake.route() after each reset; no foundation seam)
- One test file per tool; docs/topics/analyses.md; typecheck + lint + test; push.

## Skipped
- get_sample_threat_names: TOOLS-PLAN puts it in the samples group (a duplicate name would fail validateTools).
