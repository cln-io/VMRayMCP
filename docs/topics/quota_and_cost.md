# Quota and cost

> What costs VMRay quota (submitting) and what is free (every read).

- **Reads are free**: lookups, sample details, VTIs, IOCs, analyses, screenshots, reports, quota reads.
- **Submitting costs quota**: VMRay bills per report, i.e. per analysis, **child samples included**. A submitted
  URL that leads to five more pages can cost six reports.
- `max_recursive_samples` limits how many children VMRay analyses per submission. It is the main cost lever. The
  server's default is low; a higher value needs a reason. `0` disables child analysis (a verdict then means little
  for emails and archives).
- Two quota pools exist: the license pool (the whole account, every key and user, with a reset date) and the API
  key pool (this server's key only). Either can block submissions.
- After a quota refusal the server holds further submissions until the reset time or a backoff (15 minutes,
  doubling, at most 6 hours), then lets one submission through to test. During a hold submit tools answer
  `quota_exceeded` with `retry_after_sec`.
- Before submitting, the submit tools look the URL or file up (free) and return the existing sample instead of
  spending quota, unless you pass `reanalyze: true` (or, for `submit_url`, `force: true`).
