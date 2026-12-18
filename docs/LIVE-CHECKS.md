# Live checks: the first run against a real VMRay

VMRay's API reference is not public. Every tool was built from vendor code, third-party client code and an earlier
client's observations (docs/TOOLS-PLAN.md, column "confidence"), and tested only against the in-process fake
(`tests/helpers/fake-vmray*.ts`), which is built FROM those assumptions. This list is every assumption that the
fake cannot test. Work through it once per new deployment (and after a VMRay upgrade).

## How

1. **Read-only part, automatic**: `npm run live-check` (or `node dist/live-check.js` after `npm run build`) with
   the server's environment (`VMRAY_BASE_URL`, `VMRAY_API_KEY`, ...). It registers only the read groups, calls the
   shipped read tools in process plus a few raw GETs, spends no quota and changes nothing. It prints one JSON report on stdout (the tool calls' log lines go to stderr, so `npm run --silent live-check | jq` works):
   per item below (`L1` … `L16`) an outcome and bounded facts (ids, counts, key names, status words; never a URL,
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
| L3 | `GET /rest/sample` honours `_limit`, `_order=asc` and a cursor: `_last_id` (ids greater than it), else `_min_id` = after_id + 1 (`listBounded` falls back once on a 400 naming `_last_id` and remembers the form per endpoint) | `list_samples` twice: limit respected, ascending ids, second page starts after `after_id`; fact `cursor_form` | `src/vmray/api/paging.ts` (`listBounded`, the one cursor seam), `src/vmray/api/sample-lists.ts`; see L15 for the raw facts |
| L4 | `GET /rest/sample/type/{sample_type}` filters by type (path form, third-party code only) | `list_samples { type }` with a type seen in L3 | `listSamples()` in `src/vmray/api/sample-lists.ts` (try `?sample_type=`), or drop the `type` argument |
| L5 | submission records carry `submission_tags` (list or comma string) and a boolean `submission_finished`; a raw list honours `_limit`; whether `continuation_id` appears | `list_submissions` + raw `GET /rest/submission/{id}` + raw `GET /rest/submission?_limit=2` | `tagsOf()` in `src/tools/tags/tag-target.ts` and in `delete-submission.ts` (delete refuses when the tags cannot be read); `listBounded()` |
| L6 | `GET /rest/submission/finish_time/{from}~{to}` exists (third-party code only); times `YYYY-MM-DDTHH:MM:SS`, zone-less UTC | `list_submissions_finished` over the last 7 days (page one only) | `listSubmissionsFinishedBetween()` in `src/vmray/api/submission-lists.ts` (time format); its cursor goes through `listBounded` like every list |
| L7 | `GET /rest/sample?sample_url=` finds a URL sample; `submission/search` takes `url like "…"` (vendor) and `url == "…"` (third-party) | `get_sample_by_url` + `search_submissions` both modes, with the URL of a URL sample from L3 | `lookupSampleByUrl()` in `src/vmray/api/samples.ts`, `searchSubmissionsByUrl()` in `submission-lists.ts` (query text) |
| L8 | how an analysis is judged finished (`judgeAnalysisFinal`): by its own `analysis_job_status` word when present; with NO status word (2026.4.0) by its parent submission (`analysis_submission_id` → `submission_finished === true`) plus a result field (`analysis_verdict` / `_severity` / `_result_str` / `_vti_score` / `_result_code`, each used only when present) and no `*_aggregation_state` naming work in progress; analysis records carry `analysis_tags` | `list_analyses { sample_id }` and `{ submission_id }` + raw `GET /rest/analysis/{id}` + raw `GET /rest/analysis/sample/{id}?_limit=1` + raw `GET /rest/submission/{analysis_submission_id}`; facts `job_status_words`, `unknown_status_words`, `job_status_missing`, `rows_judged` (per rule: `final_by_job_status` / `final_by_submission_finished` / `running` / `unproven`), `analyses_of_finished_submission`, `record_keys` (EVERY key name of one record, never values), `record_state_words` (the words of its `*_state` / `*_status` keys), `record_submission_id_present`, `parent_submission_finished`, `record_final` `{ finished, rule, reason }`; `as_built` = every listed analysis was judged finished or running | `judgeAnalysisFinal()` in `src/tools/shared/analysis-state.ts` (field names, result fields, the aggregation words), `FINISHED_STATES` / in-progress set there (unproven = not final, never cached); `normalizeAnalysis()` in `src/vmray/types.ts`; `tagsOf()` |
| L9 | job records and their `job_status` words (`inwork`, …); "No such element" when nothing runs | `get_jobs { submission_id }` of a running submission (skipped when none) | `normalizeJob()` in `analysis-state.ts` |
| L10 | reputation lookups per submission (vendor) and per sample (third-party code only) | `get_reputation` both ways | `src/vmray/api/reputation.ts`; the sample form answers `unsupported` already |
| L11 | (L11-L13 pick an analysis the L8 rule judged finished; fact `picked_by` = the rule: `job_status` or `submission_finished`; none judged finished = skipped) `logs/summary_v2.json` field names match the digest (`analysis_metadata`, `vti`, `mitre_attack`, `extracted_files`, `processes`, network parts, remarks) | `get_analysis_summary` on a finished analysis: version, overview verdict, section totals | `src/tools/shared/summary-digest.ts` (all-zero totals on a malicious analysis = field names differ) |
| L12 | the VTIs of ONE analysis are readable: `GET /rest/analysis/{id}/vtis` (vendor code only), else (404 for an analysis that exists; remembered per process) the sample's `/vtis` rows whose `analysis_ids` name it; whether `additional/vti_result.json` is in the archive | `get_sample_vtis { analysis_id, fresh }` on the L11 analysis + raw `GET /rest/analysis/{id}/vtis` + `get_analysis_file { path: "additional/vti_result.json" }`; facts `vti_source` (`analysis_vtis` / `sample_vtis_filtered`), `vtis`, `summary_vtis` (L11's count), `analysis_vtis_route` (HTTP status / shape), `analysis_vtis_capability`, `vti_result_file`; `differs` = the read failed, or the summary counts VTIs and the read found none | `get-sample-vtis.ts` (`isAbsent`, the fallback), `vtiRowsOfAnalysis` / `analysisVtisRoute` in `src/vmray/api/analysis-reads.ts`; `ARCHIVE_FILES` in `src/tools/media/get-analysis-file.ts` |
| L13 | screenshots are image members (`.png` / `.jpg`, any basename, e.g. `<n>.png` or `screen_<n>.png`, ≤ 3 folders) under `screenshots/` (+ `index.log`) inside `archive?filenames=screenshots/*`, for dynamic AND web analyses | `list_analysis_screenshots` on one finished `vmray` and one `vmray_web` analysis; per analysis `total`, `readable`, `ignored_entries` and `ignored_shapes` (name PATTERNS of the members it did not read: digits `<n>`, hex `<hex>`, any stem that is not id-like `<name>`, extension kept; never names or content). No finished `vmray` analysis = judged on the web one, with a note | `FRAME_NAME_RE` / `INDEX_NAME_RE` in `src/tools/shared/screenshots.ts` (the shapes say what to add); the archive filter in `src/vmray/api/archives.ts` |
| L14 | per-sample reads: `/vtis` and `/mitre_attack` (an array, or an object holding it: read either way since 2026-12-15), `/iocs` (categories under `data.iocs`, VERIFIED from stored production replies since 2026-12-18; the legacy flat shape still read; `ioc` a boolean flag, the value in `url` / `domain` / an IP field / `hashes[0].sha256_hash`), `/threat_names`, `/classifications`, `/report` (PDF) | the matching tools on a finished sample; on a tool error its HTTP status (`vtis_error` / `mitre_error`); always the raw shape of `/vtis` and `/mitre_attack` (`raw_vtis` / `raw_mitre`: HTTP status or error kind, `shape`, top-level key names, the first row's key names); for `/iocs` the tool's `iocs_reply_shape` and, raw, without and with `all_artifacts=true` (`raw_iocs` / `raw_iocs_all_artifacts`): the top-level key names of `data` (`keys`), the key names under `data.iocs` (`iocs_keys`), which shape the reader took (`reader_shape`), the rows per category (`counts`), the first URL row's key names (`first_url_row_keys`) and the type of its `ioc` field (`first_url_ioc_flag`) — names and counts only, never a value. `differs` on `iocs: 0` with rows in `raw_iocs.counts` | `iocCategories()` / `iocValue()` in `src/vmray/api/samples.ts`, `normalizeIoc` in `src/tools/shared/analysis-state.ts`; `mitreRows` (samples.ts), `vtiRows` (`analysis-reads.ts`), `normalizeVti` / `normalizeMitre`, `sample-lists.ts`, `reports.ts` |
| L15 | list capabilities of `GET /rest/sample` and `GET /rest/submission`: which cursor spelling is accepted AND honoured, whether `_order=desc` is accepted and returns descending ids | raw GETs (≤ 4 per list, 2-3 rows each): page one ascending, then `_last_id=<first id>`, `_min_id=<first id + 1>`, `_order=desc`; facts per list: `asc_ids`, and for `last_id` / `min_id` / `order_desc` `{ accepted, honoured, ids }` or `{ accepted: false, error_kind, status }` | `listBounded()` in `src/vmray/api/paging.ts`: the tools learn the same at run time (cursor fallback, newest-first check); `differs` = no cursor at all on a list: page two of that list answers `unsupported` |
| L16 | the cache stores a finished object and serves it back | `get_analysis { fresh: true }` then `get_analysis` on the L11 analysis; facts `first_source` / `second_source` (`live` then `cache`), `first_ms` / `second_ms`, `finished_by`, `verdict_final` (skipped when no analysis is judged finished or `VMRAY_MCP_CACHE_TTL_SEC=0`) | the cacheability rule in `src/cache/cache.ts` and `readThrough()` in `src/tools/shared/sample-state.ts`; `differs` with `second_source: live` = the object was not stored (judged not final, or the store refused it) |

## Recorded runs

Facts only (no hostnames, keys or account names). Re-run after a change to the items above and append a row set.

### 2026-12-15, VMRay Platform 2026.4.0, first production run (`node dist/live-check.js`)

| id | outcome | facts / reading | what changed in the code |
|---|---|---|---|
| L1 | as_built | version 2026.4.0, `api_items_per_request` 50 | — |
| L2 | as_built | | — |
| L3 | **differs** | page one fine (limit respected, ascending ids); page two `GET /rest/sample?_limit=..&_order=asc&_last_id=N` → HTTP 400 "Unknown parameter '_last_id'", tool `upstream_rejected` | `listBounded` falls back to `_min_id = N + 1` on that 400, once, and remembers the form per endpoint; both refused → `unsupported` (no cursor on this list). Next run: L3 `cursor_form`, L15 |
| L4 | as_built | | — |
| L5 | as_built | `_limit` honoured, no `continuation_id` seen | — |
| L6 | as_built | page one only (no cursor was exercised) | — |
| L7 | skipped | no URL sample among the first samples listed | — |
| L8 | **differs** | `job_status_words: [null]`, `analysis_tags: "array"`, analyzers `["vmray_web"]`: every listed analysis row had NO job status word (the old check counted a missing word as an unknown one) | the check now reports `job_status_missing` and the status-like key names of the list row and of the record. UNVERIFIED until the next run: whether `analysis_job_status` is absent from list rows only, from records too, or renamed. Until then every analysis reads `finished: null` (verdict "not final", nothing cached): safe, but L11-L13 found no finished analysis, so they now fall back to the analyses of a finished submission |
| L9 | skipped | no running submission | — |
| L10 | as_built | | — |
| L11 | skipped | no finished analysis (see L8) | fallback `picked_by: finished_submission` |
| L12 | skipped | (see L8) | as L11 |
| L13 | skipped | (see L8) | as L11 |
| L14 | **differs** | `vtis: upstream_unavailable`, `mitre: upstream_unavailable`, `iocs: 0`, `threat_names: ok`, `report: true` | most likely the array-only reply check (`upstream_unavailable` is how a VMRay envelope of the wrong shape surfaces; `/threat_names`, an object, worked): both are now read as object or array, rows under known keys (`threat_indicators` / `vtis`, `mitre_attack_techniques` / `techniques`). UNVERIFIED: it could also be an HTTP 404 without envelope or a 5xx; the next run's `raw_vtis` / `raw_mitre` and `vtis_error.status` settle it |
| L15 | (new) | — | added for the next run |

Usage seen the same day: a chat model asked for "the 3 most recent submissions" needed six tool calls (every list
oldest first). `list_samples` / `list_submissions` now take `order: "newest"` (one page), used only where VMRay
accepts `_order=desc` AND returns descending ids (checked on every unverified reply; refused or ignored =
`unsupported`, remembered). `_order=desc` is not seen in any client code: L15 `order_desc` says whether this
deployment offers it.

### 2026-12-15, VMRay Platform 2026.4.0, second production run (image from f33ab4a)

| id | outcome | facts / reading | what changed in the code |
|---|---|---|---|
| L3 | as_built | `cursor_form: "min_id"`, `after_id_continues: true` | — (the `_min_id` fallback of the first run's fix works) |
| L8 | **differs** | `analyses: 1`, `job_status_words: []`, `job_status_missing: 1`, `record_job_status: null`; status-like keys on the list row AND the record: only `analysis_ioc_aggregation_state`, `analysis_lock_status`, `analysis_mitre_attack_aggregation_state` (strings); `analysis_tags: "array"`, analyzers `["vmray_web"]`. So 2026.4.0 has NO analysis job status anywhere: every analysis read "unknown", nothing analysis-derived was ever cached (the server's store: 0 objects, 0 % hits) and L11-L13 never ran | one finish rule, `judgeAnalysisFinal` (`src/tools/shared/analysis-state.ts`): own status word when present (unchanged); else final only with a finished parent submission + a result field + no aggregation naming work in progress; else not final, never cached. The same evidence BaitBox's sandbox integration relies on (it never reads an analysis status: it waits for `submission_finished`, then reads the analyses). L8 now reports every key name of the record, the parent submission's flag, the state words and which rule judged it. UNVERIFIED until the next run: that the record carries `analysis_submission_id` and a result field, and the words of the two aggregation states |
| L7, L9 | skipped | no URL sample / no running submission listed | — |
| L11-L13 | skipped | "no finished analysis listed" (see L8; the old fallback "analyses of a finished submission" found none either: the listed submission's own analysis list was apparently empty, fact `analyses_of_finished_submission` added) | they now take an analysis the L8 rule judged finished; `picked_by` names the rule |
| L14 | as_built | `vtis: 1`, `mitre: 0`; raw `/vtis` = object `{ status, threat_indicators }` (rows: `analysis_ids, category, classifications, id, operation, score`); raw `/mitre_attack` = object `{ mitre_attack_techniques, status }` | — (the object-or-array read of the first run's fix is right; the MITRE row shape is still unseen: 0 rows) |
| L15 | as_built | `/rest/sample`: `_last_id` refused (400), `_min_id` accepted and honoured, `_order=desc` accepted and honoured (descending ids). `/rest/submission`: `_last_id` accepted and honoured, `_min_id` accepted and honoured, `_order=desc` accepted and honoured | newest first is proven on this version for both lists (docs and tool texts no longer call it unverified there); the runtime check per endpoint stays for other versions |
| L16 | (new) | — | the cache end to end, added for the next run |
| store | — | SQLite healthy (WAL, schema 1, 17 indexes), `cache_objects` 0, cache answered 0 % (only lists and quota had been called, both never cached; and with L8 no analysis could ever be stored) | see L8 / L16 |

### 2026-12-15, VMRay Platform 2026.4.0, third production run (image 74577a4)

| id | outcome | facts / reading | what changed in the code |
|---|---|---|---|
| L8 | as_built | the analysis judged final `by submission_finished` (no job status, finished parent, a result field) | — (the second run's rule works) |
| L11 | as_built | summary v2, analyzer `vmray_web`, overview verdict clean, section totals vtis 1, mitre 0, network 176, files 210 | — |
| L12 | **differs** | `{ picked_by: submission_finished, vti_result: not_found }`. The item called `get_analysis_file { path: "additional/vti_result.json" }`, i.e. `GET /rest/analysis/{id}/archive/additional/vti_result.json`, NOT a VTI endpoint: that web analysis's archive has no such file (the path is from one third-party connector; never seen for a web analysis), while its summary counts 1 VTI and L14's per-sample `/vtis` works | L12 now tests the per-analysis VTI read (`get_sample_vtis { analysis_id }`): `/rest/analysis/{id}/vtis` first; on a 404 for an existing analysis the sample's `/vtis` filtered by `analysis_ids` (remembered per process; `vti_source` says which served). The archive file is a fact (`vti_result_file`), and `get_analysis_file`'s not_found points at `get_sample_vtis`. UNVERIFIED until the next run: whether `/rest/analysis/{id}/vtis` exists on 2026.4.0 (`analysis_vtis_route`), and that the sample's rows name the analysis (`vtis` vs `summary_vtis`) |
| L13 | **differs** | `{ dynamic: "none listed", web: { available: true, total: 0, readable: 0, ignored_entries: 10 } }`: the screenshot archive of the web analysis came back with 10 members, none named `screenshots/<n>.png`, so none read | the frame rule was narrower than the evidence: BaitBox's integration (in production) resolves frames through the basenames `index.log` lists, `screen_<n>.png` in its fixtures. A frame is now any image basename under `screenshots/` (≤ 3 folders), the index any `index.log` there; bytes must still be PNG/JPEG. The check reports `ignored_shapes` (name patterns only) and treats "no finished dynamic analysis" as a note, judging the web one. UNVERIFIED: the real member names (the next run's `ignored_shapes` / `total` show them) |
| L16 | as_built | live 180 ms, then cache 2 ms | — (the cache works end to end on a real analysis) |

### 2026-12-18, no run: /iocs reply shape corrected from stored production data (branch fix/ioc-shape)

The first run's L14 `iocs: 0` on a finished sample is explained: the real reply carries the categories one level
deeper (`data = { iocs: { <category>: [...] }, status }`) and `ioc` is a boolean flag, while the tool read the
categories at the top of `data` and took `ioc` as the value. VERIFIED (stored production replies of another system,
field names only): the nested shape, the URL row's key names, `ioc` boolean, the `emails` category name, the
`type` / `ioc_type` / `categories` / `sources` words. UNVERIFIED until the next run: the value fields of non-URL rows
(`domain`, the IP field, `hashes[0].sha256_hash`), whether `all_artifacts=true` keeps the nested shape and adds
`ioc: false` rows (`raw_iocs_all_artifacts`), the `status` value. Next run: L14 `iocs` > 0, `iocs_reply_shape:
nested`, `raw_iocs` / `raw_iocs_all_artifacts` (names and counts only).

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

- Ordering of every list without `_order=asc` (the tools always send it). `_order=desc`: honoured by `/rest/sample`
  and `/rest/submission` on 2026.4.0 (L15); still checked by the tools on every reply until verified per endpoint
  (other versions may differ); the meaning of a cursor combined with `_order=desc` is unknown, so newest first is
  one page only.
- `_min_id` (the fallback cursor) on lists other than `/rest/sample` and `/rest/submission`: L15 covers those two.
- The analysis finish rule without a job status (L8): which result field 2026.4.0 records carry, the
  `*_aggregation_state` words (only words naming work in progress hold an analysis back; any other word is
  accepted), and whether a submission can read `submission_finished: true` while one of its analyses still changes.
- `GET /rest/continuation/{id}` behaviour beyond the first hop (`listBounded` follows at most 3 requests).
- Range filters on `created` (`/rest/sample/created/{a}~{b}`): not built.
- `GET /rest/analysis/{id}/archive/screenshots` (≥ 2023.4): not built.
- `DELETE /rest/job/{id}` (cancel), `DELETE /rest/sample/{id}`, `DELETE /rest/analysis/{id}`: not built (path
  unknown or never seen).
