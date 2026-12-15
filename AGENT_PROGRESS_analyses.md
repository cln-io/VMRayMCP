# Agent progress — analyses group (branch tools/analyses)

## Done
- Foundation commit (isolated): cache kinds analysis / analysis_vtis / analysis_summary + cacheKey spellings.
- Endpoint files (new): src/vmray/api/analysis-reads.ts, submission-lists.ts, jobs.ts, reputation.ts, analysis-summary.ts
- Shared (new): src/tools/shared/analysis-state.ts (finish rule, loaders, normalisers, list envelopes),
  src/tools/shared/summary-digest.ts (bounded summary v2/v1 digest)
- Tools (12, src/tools/analyses/): get_submission, list_submissions, search_submissions, list_submissions_finished,
  get_analysis, list_analyses, get_jobs, get_sample_vtis, get_sample_iocs, get_sample_mitre, get_reputation,
  get_analysis_summary
- Tests: tests/helpers/fake-vmray-analyses.ts (routes via fake.route, no foundation seam), tests/helpers/analyses-kit.ts,
  one tests/tools/<tool>.test.ts per tool. typecheck + lint + test green (192 tests).
- Doc topic: docs/topics/analyses_and_findings.md

## Doing
- nothing

## Skipped
- get_sample_threat_names: TOOLS-PLAN puts it in the samples group (a duplicate name would fail validateTools).

## Next (owner / live checks)
- Live check: finish_time range filter, reputation per sample, summary v2 field names, job status words.
