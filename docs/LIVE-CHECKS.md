# Live checks: the first run against a real VMRay

VMRay's API reference is not public. Every tool was built from vendor code, third-party client code and an earlier
client's observations (docs/TOOLS-PLAN.md, column "confidence"), and tested only against the in-process fake
(`tests/helpers/fake-vmray*.ts`), which is built FROM those assumptions. This list is every assumption that the
fake cannot test. Work through it once per new deployment (and after a VMRay upgrade).

## How

1. **Read-only part, automatic**: `npm run live-check` (or `node dist/live-check.js` after `npm run build`) with
   the server's environment (`VMRAY_BASE_URL`, `VMRAY_API_KEY`, ...). It registers only the read groups, calls the
   shipped read tools in process plus a few raw GETs, spends no quota and changes nothing. It prints one JSON report on stdout (the tool calls' log lines go to stderr, so `npm run --silent live-check | jq` works):
   per item below (`L1` … `L14`) an outcome and bounded facts (ids, counts, key names, status words; never a URL,
   file name, tag, comment, address or VMRay error text):
   - `as_built`: VMRay answered the way the code assumes.
   - `differs`: look at the facts and the item's "adjust" line.
   - `unsupported`: the deployment does not offer it; the tool already says so to the model. Nothing to fix
     unless you expected the function.
   - `skipped`: there was nothing to test it on (e.g. no running submission). Test it by hand later, or rerun.
   - `error`: the call failed (network, auth, a bug). Fix that first.
   Exit code 0 = no `error` / `differs`. The account needs some history (a few finished submissions, ideally one URL
   sample and one web analysis); on an empty account most items are `skipped`.
2. **Manual part** (`M1` … `M7`): these spend quota or change VMRay state, so nothing runs them automatically. Do
   them on a throw-away sample with the matching group switched on, through an MCP client, and look at VMRay's web
   UI as described.

After a `differs`: fix the code named under "adjust", make the fake answer the way the real VMRay did, and add the
case to the tool's test so the fake stays true.

## Read-only items (`npm run live-check`)

| id | assumption | what the check calls / looks at | adjust if it differs |
|---|---|---|---|
| L1 | `GET /rest/system_info` answers `version` and `api_items_per_request` (403 for a key without admin rights) | raw GET | `src/vmray/api/system.ts`, `systemVersion()`; `get_quota` server section |
| L2 | `quota_info` (license pool, with a reset date), `api_key/quota` (an object, a one-element list or typed pools), `billing_info` (`verdict_*` / `report_*` / `end_date`) are readable | `get_quota`: status of each pool, number of key pools, whether a reset date was found | `src/vmray/api/quota.ts` (`readLicensePool`, `RESET_KEYS`), `src/vmray/api/billing.ts` (`readBilling`, `readKeyPools`) |
| L3 | `GET /rest/sample` honours `_limit`, `_order=asc` and `_last_id` (ids greater than it), third-party code only | `list_samples` twice: limit respected, ascending ids, second page starts after `after_id` | `src/vmray/api/paging.ts` (`listBounded`), `src/vmray/api/sample-lists.ts`; if `_last_id` is ignored, `after_id` paging of every list tool is wrong |
| L4 | `GET /rest/sample/type/{sample_type}` filters by type (path form, third-party code only) | `list_samples { type }` with a type seen in L3 | `listSamples()` in `src/vmray/api/sample-lists.ts` (try `?sample_type=`), or drop the `type` argument |
| L5 | submission records carry `submission_tags` (list or comma string) and a boolean `submission_finished`; a raw list honours `_limit`; whether `continuation_id` appears | `list_submissions` + raw `GET /rest/submission/{id}` + raw `GET /rest/submission?_limit=2` | `tagsOf()` in `src/tools/tags/tag-target.ts` and in `delete-submission.ts` (delete refuses when the tags cannot be read); `listBounded()` |
| L6 | `GET /rest/submission/finish_time/{from}~{to}` exists (third-party code only); times `YYYY-MM-DDTHH:MM:SS`, zone-less UTC | `list_submissions_finished` over the last 7 days | `listSubmissionsFinishedBetween()` in `src/vmray/api/submission-lists.ts` (time format, `_min_id` instead of `_last_id`) |
| L7 | `GET /rest/sample?sample_url=` finds a URL sample; `submission/search` takes `url like "…"` (vendor) and `url == "…"` (third-party) | `get_sample_by_url` + `search_submissions` both modes, with the URL of a URL sample from L3 | `lookupSampleByUrl()` in `src/vmray/api/samples.ts`, `searchSubmissionsByUrl()` in `submission-lists.ts` (query text) |
| L8 | `analysis_job_status` words are in the finished / in-progress sets; analysis records carry `analysis_tags` | `list_analyses { sample_id }` + raw `GET /rest/analysis/{id}` | `FINISHED_STATES` / in-progress set in `src/tools/shared/analysis-state.ts` (an unknown word = "not final", never cached); `tagsOf()` |
| L9 | job records and their `job_status` words (`inwork`, …); "No such element" when nothing runs | `get_jobs { submission_id }` of a running submission (skipped when none) | `normalizeJob()` in `analysis-state.ts` |
| L10 | reputation lookups per submission (vendor) and per sample (third-party code only) | `get_reputation` both ways | `src/vmray/api/reputation.ts`; the sample form answers `unsupported` already |
| L11 | `logs/summary_v2.json` field names match the digest (`analysis_metadata`, `vti`, `mitre_attack`, `extracted_files`, `processes`, network parts, remarks) | `get_analysis_summary` on a finished analysis: version, overview verdict, section totals | `src/tools/shared/summary-digest.ts` (all-zero totals on a malicious analysis = field names differ) |
| L12 | `additional/vti_result.json` exists in a finished analysis archive | `get_analysis_file { path: "additional/vti_result.json" }` | `ARCHIVE_FILES` in `src/tools/media/get-analysis-file.ts` |
| L13 | screenshots are `screenshots/<n>.png` (+ `index.log`) inside `archive?filenames=screenshots/*`, for dynamic AND web analyses | `list_analysis_screenshots` on one finished `vmray` and one `vmray_web` analysis | `FRAME_NAME_RE` / `INDEX_NAME` in `src/tools/shared/screenshots.ts`; the archive filter in `src/vmray/api/archives.ts` |
| L14 | per-sample reads: `/vtis` (array), `/iocs` (object by category), `/mitre_attack`, `/threat_names`, `/classifications`, `/report` (PDF) | the matching tools on a finished sample | `src/vmray/api/samples.ts`, `analysis-reads.ts`, `sample-lists.ts`, `reports.ts` |

## Manual items (spend quota or change state)

| id | assumption | what to do | what to look at | adjust if it differs |
|---|---|---|---|---|
| M1 | `POST /rest/sample/submit` for a URL: reply has `samples[]`, `submissions[]`, `jobs[]`; in-body `errors[]` on refusal; "no jobs were created" when VMRay's cache answered | `submit_url` (group `submit`) with a harmless URL, `max_jobs: 1` | the reply's ids, `jobs`, `no_jobs_created`; the submission in the web UI | `submitSample()` in `src/vmray/api/submit.ts` |
| M2 | a file name travels as `sample_filename_b64enc` (also for plain ASCII names) and VMRay shows the real name | `submit_file` with a small text file named `live-check ü.txt` | the sample's file name in the web UI; the sha256 VMRay computed equals the reply's | `submit.ts` (`B64_FILENAME_MARKER`) |
| M3 | `submit_email` (EML) is analysed as an email | `submit_email` with a small test message | sample type in the web UI | `file-submit.ts` (`.eml` naming) |
| M4 | `reanalyze=true` creates a new submission of an existing URL sample | `reanalyze_sample` on the URL sample of M1 | a second submission on the same sample | `reanalyze-sample.ts` |
| M5 | quota refusal wording / HTTP status (the quota hold depends on it) | only if a key with a tiny quota is at hand: submit until refused | reply `error: quota_exceeded` and `retry_after_sec`; the hold in `get_quota` | `QUOTA_PHRASES` in `src/vmray/classify.ts`; `src/vmray/quota-hold.ts` |
| M6 | `POST` / `DELETE /rest/{analysis\|submission}/{id}/tag/{tag}` answer `{result:"ok"}` and the record then lists the tag | `add_tag` then `remove_tag` (group `tags`) on the M1 submission and one of its analyses | `get_submission` / `get_analysis` tags before and after (L5 / L8 shape) | `src/vmray/api/manage.ts`; `tagsOf()` |
| M7 | `DELETE /rest/submission/{id}` deletes a finished submission (third-party code only); what else disappears is UNKNOWN | `delete_submission` (group `delete`) on the M1 submission (it carries the marker tag) | afterwards: `get_submission` (404 expected), `list_analyses { sample_id }`, `get_sample`, the PDF report: write down what is gone | `delete-submission.ts` (the `caveat` text, docs/topics/tags_and_delete.md) |

## Also unverified, not checked by anything

- Ordering of every list without `_order=asc` (the tools always send it).
- `GET /rest/continuation/{id}` behaviour beyond the first hop (`listBounded` follows at most 3 requests).
- Range filters on `created` (`/rest/sample/created/{a}~{b}`): not built.
- `GET /rest/analysis/{id}/archive/screenshots` (≥ 2023.4): not built.
- `DELETE /rest/job/{id}` (cancel), `DELETE /rest/sample/{id}`, `DELETE /rest/analysis/{id}`: not built (path
  unknown or never seen).
