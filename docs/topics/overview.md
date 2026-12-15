# VMRay MCP server: overview

> What this server is, how the tools fit together, and what it cannot do.

This server gives you access to a **VMRay** malware-analysis sandbox. VMRay runs files and URLs in instrumented
virtual machines and browsers and reports what they did: a verdict, scores, behaviour findings (VTIs), indicators
(IOCs), MITRE ATT&CK techniques, screenshots and reports.

Every call runs **as the signed-in user** and is written to the server's audit log. The server talks to VMRay with
its own API key; your sign-in token is never passed on.

## What you can do
Which of these you have depends on the tool groups the operator switched on (and your account): `get_skills` lists
exactly your tools.
- **Look things up (free)**: `get_sample { hash }` / `{ sample_id }` for the verdict and scores of a file or URL VMRay
  already knows; `get_sample_by_url`, `list_samples`, `get_sample_tree` (child samples), `get_sample_threat_names`.
- **Follow an analysis (free)**: `get_submission`, `list_submissions`, `search_submissions`,
  `list_submissions_finished`, `list_analyses`, `get_analysis`, `get_jobs`.
- **What did it do (free)**: `get_sample_vtis`, `get_sample_iocs`, `get_sample_mitre`, `get_reputation`,
  `get_analysis_summary` (the summary report as a digest).
- **Show me (free)**: `list_analysis_screenshots`, `get_analysis_screenshots`, `get_analysis_file` (VTI / YARA /
  STIX report files), `get_sample_report` (the PDF report's size and checksum).
- **Quota (free)**: `get_quota`.
- **Submit (costs quota, off unless enabled)**: `submit_url`, `submit_file`, `submit_email`, `reanalyze_sample`. Every
  submission needs `confirm: true` after you asked the user.
- **Change VMRay (off unless enabled)**: `add_tag`, `remove_tag`, `delete_submission` (irreversible, only
  submissions this server made). `confirm: true` after you asked the user.
- **This server's own records**: `search_local_history`, `list_audit_log`, `get_cache_stats`.
- **Read the docs**: `get_documentation { topic }`. Topics: analyses_and_findings, cache_and_history, errors,
  identifiers, quota_and_cost, samples_and_children, screenshots_and_reports, submit_options, submitting,
  tags_and_delete, verdicts_and_scores.

## How to chain the tools
1. A hash or sample id from the user → `get_sample`.
2. `pending: true` → the analysis is still running: `get_submission { submission_id: <pending_submission_id> }`
   until it says finished, then `get_sample { sample_id, fresh: true }`.
3. Explain a verdict → the sample's VTIs and its child samples (verdicts often come from a child, e.g. the link
   inside a PDF inside an email).
4. `follow_up` lists the calls that usually come next; `next` (on replies that page) is the literal call for the
   next page, or null when there is no more.

## What it cannot do
- Change VMRay configuration, users or quotas.
- Fetch files from the internet for you (no "submit by download URL": that would let the server be pointed at
  internal addresses).
- Guarantee that "clean" means safe: a sandbox sees one run in one environment.
