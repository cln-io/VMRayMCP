# Analyses and findings

> Submissions, analyses and jobs; VTIs, IOCs, MITRE; the analysis summary digest; when a result is final.

## The objects
- **Submission** (`submission_id`): one act of submitting. `get_submission` polls it; `state` is `finished`,
  `running`, or either `_with_errors`. Errors while still running are not a failure yet.
- **Analysis** (`analysis_id`): one analyzer run on a sample — Dynamic (a VM), Web (a browser), Static. A submission
  usually has several. `list_analyses { sample_id | submission_id }`, `get_analysis { analysis_id }`.
- **Job** (`job_id`): work VMRay has not finished. Jobs disappear when done, so `get_jobs` answering
  `running: false` means "finished, or unknown id" — read the submission for the outcome.

## Is it finished?
Every reply that shows a verdict or findings says `verdict_final`:
- `true`: the sample has a finished submission / the submission or analysis is finished. Only these are cached.
  An analysis is judged by its own job status; where VMRay gives none (2026.4.0), it counts as finished only when
  its submission is finished and it carries a result (`finished_by: "submission_finished"`).
- `false` with `pending: true`: still running. Findings can still grow; poll `get_submission` (every 30-60 s).
- `false` without `pending`: the state could not be determined; treat the result as preliminary.
`unknown` is a verdict of its own (VMRay has none) and is **never** clean. An empty VTI or IOC list is not clean either:
verdicts often come from a child sample.

## Findings
- `get_sample_vtis { sample_id | analysis_id }`: behaviour findings, score 1-5 each (5 strongest), strongest first.
- `get_sample_iocs { sample_id, verdicts?, category? }`: indicators by category. VMRay lists benign infrastructure
  too: filter `verdicts: ["malicious","suspicious"]` before calling anything an indicator of compromise.
  `counts_by_verdict` and `counts_by_category` always cover everything. Categories are VMRay's (`urls`, `domains`,
  `ips`, `files`, `emails`, ...). `is_ioc` is VMRay's own flag (false = a plain artifact, mostly with
  `all_artifacts: true`). URL rows also carry how the URL was seen: `methods`, `content_types`, `referrers_count`
  (+ up to 3 `referrers`), `original_urls_count` (+ up to 3), `sources` (e.g. Web Engine, PCAP, QR Code) and
  `categories` (e.g. Contacted, Extracted, Attempted To Contact).
- `get_sample_mitre { sample_id }`: ATT&CK techniques with tactics.
- `get_reputation { submission_id | sample_id }`: reputation-source lookups — not the sandbox verdict.

## The analysis summary
`get_analysis_summary { analysis_id }` reads VMRay's summary file of one run (summary_v2.json, or summary.json on
older servers) and returns a **digest**, never the raw file: `overview`, `vtis`, `mitre`, `network`, `files`,
`processes`, `remarks`. Ask for fewer with `sections`; each list section is paged (`limit` per section,
`truncated`, `next_offset`); page one section with `sections: ["files"], offset: N`. Very large summaries keep the
first 300 items per section (malicious / strongest first) and say so in `capped_sections`. `files[*].archive_path`
names a dropped file inside the analysis archive (the files themselves are live malware and not served here).

## Lists and paging
VMRay lists are ordered by id ascending and paged with `after_id` (the `next` field is the literal next call);
`total_is_lower_bound: true` means VMRay had more than this page. Lists are always read live (never cached).
The last N submissions: `list_submissions { order: "newest", limit: N }`, one call, one page (no `next`; VMRay
2026.4.0 sorts newest first). If it answers `unsupported` (this VMRay version does not), use `list_submissions_finished { from, to }` (UTC;
may itself be `unsupported` on some deployments) over a recent window. Never page from the oldest to find the newest.
A list error `unsupported` on page two means this VMRay offers no cursor for that list: only the first page is
readable (raise `limit`, or narrow with a filter).
