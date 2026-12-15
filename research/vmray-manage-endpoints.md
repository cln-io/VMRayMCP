# VMRay REST API: endpoints beyond the known set (management, lists, deletes)

Research date: 2026-12-15. Public material only; no VMRay instance was used. Companion to
`vmray-api-knowledge.md`. Its §1 endpoints (`system_info`, `quota_info`, `api_key/quota`,
sample by hash / URL / id, `iocs`, `vtis`, `mitre_attack`, `analysis/sample/{id}`,
`submission/{id}`, `submission/sample/{id}`, `sample/{id}/report`, `analysis/{id}/archive`,
`sample/submit`) are **not** repeated here except where a new parameter or a new fact was found.

## 0. How to read this file

**Confidence labels**

| Label | Meaning |
|---|---|
| **V** (vendor code) | Seen in code VMRay wrote and ships: the official `vmray-rest-api` package, repos in the `vmray` GitHub org, the Splunk SOAR app (file headers say "Copyright (c) VMRay GmbH"), the Cortex XSOAR pack (`pack_metadata.json`: author "VMRay", support "partner"). |
| **T** (third-party code) | Seen in working code by someone else (Netskope, TheHive/Cortex, MISP, OpenCTI, Google SecOps, Rapid7, IBM, assemblyline, ...). |
| **D** (doc only) | Named in a third-party product's documentation or a TODO list, but no code that calls it was found. The path is not known. |
| **I** (inferred) | Our guess. Do not build on it without a live check. |

**VMRay's own API reference is not public.** `docs.vmray.com` did not answer, and
`cloud.vmray.com/static/apidoc/` returns 404. VMRay's v3.2 blog post
(https://vmray.com/?p=1871) says the REST API docs ship **with the product** (HTML + PDF), so
the reference is on each instance or behind the customer portal. Before building any tool marked
D or I, read that reference on the target instance.

**Sources** (short codes are used below)

| Code | Source | Kind |
|---|---|---|
| S1 | `vmray-rest-api` 6.0.0 on PyPI (https://pypi.org/project/vmray-rest-api/), files `vmray/rest_api/rest_api.py` and `vmray/integration_kit/integration_kit.py` in the sdist (https://files.pythonhosted.org/packages/df/f9/178601d32af22e6de7ccf4b4faeb1a6b6bb6fe80d9c46f1ffc1ae5e7855c/vmray_rest_api-6.0.0.tar.gz) | V |
| S2 | Cortex XSOAR VMRay integration: https://github.com/demisto/content/blob/master/Packs/VMRay/Integrations/VMRay/VMRay.py and `VMRay.yml` in the same folder | V |
| S3 | Splunk SOAR VMRay app: https://github.com/splunk-soar-connectors/vmray (`rest_cmds.py`, `vmray_connector.py`, `vmray.json`); older copy https://github.com/phantomcyber/phvmray | V |
| S4 | https://github.com/vmray/crowdstrike-falcon/blob/HEAD/app/lib/VMRay.py | V |
| S5 | https://github.com/vmray/ms-defender-azure/blob/HEAD/Source/VMRayDefender/lib/VMRay.py (same code family: `vmray/ms-defender-ep-vmray-connector`, `vmray/sentinelone-singularity-vmray-connector`, `app/lib/VMRay.py`) | V |
| S6 | https://github.com/vmray/chronicle-soar-python3/blob/HEAD/Managers/VMRayApiManager.py (+ `ActionsScripts/*.def` and README) | V |
| S7 | https://github.com/vmray/ms-sentinel/tree/HEAD/Source/VMRayEnrichmentApp (`VMRayUploadSample/app.py`, `UplaodURL/app.py`) | V |
| S8 | https://github.com/vmray/vmray-misp-feed/blob/HEAD/src/lib/vmray/api_wrapper.py | V |
| T1 | Netskope Cloud Exchange VMRay plugin: https://github.com/netskopeoss/ta_cloud_exchange_plugins/tree/main/vmray (`main.py`, `utils/constants.py`, `utils/helper.py`) | T |
| T2 | TheHive Cortex analyzer: https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/analyzers/VMRay (`vmrayclient.py`, `vmray.py`, `VMRay.json`) | T |
| T3 | MISP modules: https://github.com/MISP/misp-modules/blob/main/misp_modules/modules/expansion/vmray_submit.py and `misp_modules/lib/_vmray/parser.py` | T |
| T4 | Google SecOps (Chronicle) marketplace integration: https://github.com/chronicle/content-hub/tree/main/content/response_integrations/google/vm_ray (`core/constants.py`, `core/VMRayClientManager.py`) | T |
| T5 | Rapid7 InsightConnect plugin: https://github.com/rapid7/insightconnect-plugins/tree/master/plugins/vmray (`komand_vmray/util/api.py`, `plugin.spec.yaml`) | T (code) / D (its TODO list) |
| T6 | assemblyline service: https://github.com/TKCERT/assemblyline-service-vmray/blob/HEAD/vmray_service.py | T |
| T7 | IBM QRadar SOAR function: https://github.com/ibmresilient/resilient-community-apps/blob/main/fn_vmray_analyzer/fn_vmray_analyzer/util/vmrapi.py | T |
| T8 | OpenCTI connector: https://github.com/OpenCTI-Platform/connectors/blob/master/internal-enrichment/vmray-analyzer/src/vmray-analyzer.py | T |
| T9 | Sekoia connector (by a VMRay integration partner, not the vmray org): https://github.com/jayeshprajapaticrest/vmray-sekoia (`VMRay/vmray_modules/`, README) | T |
| T10 | Hobby CLI: https://github.com/y0ug/shiny-spork/blob/HEAD/maltools/vmray_tools.py | T (low weight) |
| T11 | https://github.com/threatcat-ch/malware-analysis-pipeline/blob/HEAD/plugins/vmray.py | T |
| T12 | Syncurity IR-Flow pack: https://github.com/syncurity-exchange/index/blob/HEAD/v1/packs/vmray/actions/submit_file.json | T |
| T13 | https://github.com/wrhalpin/GNAT/blob/HEAD/gnat/connectors/vmray/client.py | T (low weight, looks machine-written) |
| D1 | FortiSOAR VMRay connector doc: https://docs.fortinet.com/document/fortisoar/1.1.0/vmray | D |

Not useful: `scusi/vmray` (Go) talks to the **legacy pre-REST API** (`POST get_jobs_info`,
`find_sample` with email/password), not `/rest`. `kevalsabhani/vmray-mcp-server` is a 40-line
stub with one tool (`list_samples`). The Shuffle OpenAPI file
(`frikky/security-openapi-unverified/Investigation/vmray_cloud.yaml`) has no real paths.
No Maltego, Elastic or IntelOwl VMRay source was found publicly.

---

## 1. Endpoint inventory (beyond the known set)

All paths are under the instance base, e.g. `https://<instance>/rest/...`. Envelope as in the
knowledge file (`{result:"ok", data}` / `{result:"error", error_msg}`).

### 1.1 Pagination and filtering (applies to every list endpoint)

| Item | Detail | Conf. | Where |
|---|---|---|---|
| `continuation_id` | A list reply may carry a top-level `continuation_id` next to `data`. Fetch the rest with `GET /rest/continuation/{continuation_id}` and **repeat while the reply still carries `continuation_id`**, appending each `data`. The official client does this inside `call()`, so every list call can turn into several requests. | V | S1 `rest_api.py`; also T2, S3 `rest_api.py` |
| Server page size | `GET /rest/system_info` → `data.api_items_per_request` is the server's soft cap per reply ("Items Per Request" in VMRay's system settings, default 100). | V | S3 `rest_cmds.py` `VMRay.__init__` |
| `_limit` | Max items. `GET /rest/analysis?_limit=1` is the connection test used by S2, S3, S8, T4. | V | S1, S2, S3 |
| `_order` | `asc` (only value seen). Order is by id. | V | S1, S3, S8, T1 |
| `_last_id` | "Greater than" cursor: items with id > value. Added in 4.0 for analyses, **fixed in 4.0.1 for submissions**. | V | S1 `get_submissions`, S3 `get_analyses` / `get_submissions` (comments say so) |
| `_min_id` | "Greater than or equal" cursor; the fallback before 4.0 / 4.0.1. Netskope uses it as its cursor (`last_id + 1`). | V | S1, S3, T1 |
| `_offset` | Only in T13 (looks machine-written). | I | T13 |
| Field filter as query string | `?<object>_<field>=<value>`: `analysis_submission_id`, `submission_sample_id`, `submission_parent_submission_id` (≥ 4.2.0), `job_submission_id`, `submission_verdict`, `sample_url` (known). | V (first three), T (`job_submission_id` T6, `submission_verdict` T1) | S1, S3, T1, T6 |
| Field filter as path | `GET /rest/<object>/<field>/<value>`: e.g. `/rest/analysis/sample/{id}`, `/rest/analysis/submission/{id}`, `/rest/job/sample/{id}`, `/rest/job/submission/{id}`, `/rest/submission/sample/{id}`, `/rest/reputation_lookup/submission/{id}`. Rapid7 builds `/rest/analysis/{field}/{value}` for `analyzer, configuration, static_config, created, job, jobrule, job_started, prescript, result_code, sample, size, snapshot, submission, user, vm, vmhost, vti_score` and `/rest/sample/{field}/{value}` for `created, filesize, md5, sha1, sha256, type`. | V for the named paths; T for the generic form | S2, S4, S5, S3; T5 `get_analysis` / `get_samples` |
| Range with `~` | `GET /rest/submission/finish_time/{start}~{end}`, timestamps `%Y-%m-%dT%H:%M:%S` (no zone), combined with `submission_verdict=`, `_limit=50`, `_order=asc`, `_min_id`. So a path filter value may be a range `a~b`. Other fields (`created`, `sample_created`, ...) probably take ranges the same way. | T (finish_time); I (other fields) | T1 `constants.py` `SUBMISSION_FINISH_TIME_ENDPOINT`, `main.py` |
| Search with a query language | `GET /rest/submission/search?query=<expr>`, expressions seen: `url like "<value>"` and `url == "<value>"`. Reply `data` is a list of submission records (carry `submission_id`, `submission_tags`). | V (`like`), T (`==`) | S5 `get_submission_by_query`; T1 retraction code |

**MCP guidance:** always send `_limit`, page with `_last_id` + `_order=asc`, and follow
`continuation_id` with a hard item/request ceiling. Remember a list endpoint without `_limit`
on a big account may answer with a continuation chain of the whole table.

### 1.2 Sample

| Method + path | Purpose / reply | Conf. | Where |
|---|---|---|---|
| `GET /rest/sample` | List samples (filters as §1.1). | T | T5, T13 |
| `GET /rest/sample/{created\|filesize\|type}/{value}` | Filtered list. | T | T5 |
| `GET /rest/sample/{id}/file` | **Download the sample itself** (raw bytes, malware). | V | S3 `get_sample_file`; T10 |
| `GET /rest/sample/{id}/threat_indicators` | VTIs, reply `data.threat_indicators: [{id, analysis_ids, category, classifications, operation, ...}]`. Older/alternative to `/vtis`. | V | S2, S3, S7; T2, T4 |
| `GET /rest/sample/{id}/iocs?all_artifacts=true` | IOCs **plus** non-IOC artifacts. | V | S2, S3 |
| `GET /rest/sample/{id}/iocs/all_artifacts/{true\|false}` | Same, path form. | V | S1 `get_artifacts` |
| `GET /rest/sample/{id}/iocs/verdict/{verdict}` | IOCs filtered to one verdict (`malicious`, `suspicious`, ...). | V | S4, S5, S6 |
| `GET /rest/sample/{id}/threat_names` | `{sample_threat_names, children_threat_names}`. | V | S4 |
| `GET /rest/sample/{id}/classifications` | `{sample_classifications, children_classifications}`. | V | S4 |
| `GET /rest/sample/{id}` fields not in the knowledge file | `sample_parent_sample_ids`, `sample_md5hash`, `sample_sha1hash`, `sample_ssdeephash`, `sample_filesize`, `sample_priority`, `sample_password`, `sample_shareable` (some from the legacy API struct, so check). | V (parent ids, hashes, size); I (rest) | S3, S2, S5 |
| `DELETE /rest/sample/{id}` | **Not seen anywhere.** | I | — |

### 1.3 Submission

| Method + path | Purpose / reply | Conf. | Where |
|---|---|---|---|
| `GET /rest/submission` | List submissions (`_order`, `_limit`, `_last_id`/`_min_id`). Used to poll "new finished submissions". | V | S1, S3, S8 |
| `GET /rest/submission?submission_sample_id={id}` | Same as `/submission/sample/{id}`. | V | S1 |
| `GET /rest/submission?submission_parent_submission_id={id}` | Child submissions (VMRay ≥ 4.2.0). | V | S3 `get_child_submissions` |
| `GET /rest/submission/search?query=...` | See §1.1. | V/T | S5, T1 |
| `GET /rest/submission/finish_time/{a}~{b}` | See §1.1. | T | T1 |
| `DELETE /rest/submission/{id}` | **Deletes a submission.** Netskope calls it to retract submissions it created (it only deletes ones carrying its own tag). Success = HTTP 200; on failure it tells the operator to "Ensure the API Token has delete permissions". Reply body not inspected by the caller. What else goes (analyses, sample, reports) is **not documented anywhere public**. | T (code); D (FortiSOAR "Delete Submission") | T1 `main.py` + `helper.py handle_delete_response`; D1 |
| Submission record fields seen | `submission_tags` (list), `submission_metadata` (echo of the submit field), `submission_finish_time`, `submission_prescript_id`, `submission_priority`, `submission_type` (API or WEB) — the last four are FortiSOAR filter names. | T / D | T1, S8 test data, D1 |

### 1.4 Analysis

| Method + path | Purpose / reply | Conf. | Where |
|---|---|---|---|
| `GET /rest/analysis` | List analyses (filters as §1.1). | V | S3, S8 |
| `GET /rest/analysis/{id}` | One analysis record. | V | S2, S8 |
| `GET /rest/analysis?analysis_submission_id={id}` and `GET /rest/analysis/submission/{id}` | Analyses of one submission. | V | S1, S3, S4, S5 |
| `GET /rest/analysis/{id}/vtis` | VTIs of one analysis. | V | S3 `get_analysis_threat_indicators` |
| `GET /rest/analysis/{id}/archive/{rel_path}` | **One file out of the analysis archive** (no ZIP). Paths seen below. | V | S3 `get_file_from_archive`, S8; T6, T11 |
| `GET /rest/analysis/{id}/archive/screenshots` | Screenshots in one call, "only available on VMRay Platform Server 2023.4.0 and later". | V | S1 `get_analysis_screenshots` |
| `GET /rest/analysis/{id}/archive?filenames=screenshots/*` | Known (screenshots ZIP). | V | S2, S3 |
| `DELETE /rest/analysis/{id}` | **Not seen anywhere.** | I | — |

Archive paths seen (all under `/rest/analysis/{id}/archive/`):

| Path | Content | Where |
|---|---|---|
| `logs/summary_v2.json` | Summary v2 (current; reference-based JSON, `_type: "summary"`) | S1 `get_report`, S2 `vmray-get-summary`, S3, T3, T13 |
| `logs/summary.json` | Summary v1 (older servers; S3 falls back to it when v2 fails; T4 sends it as `logs%2fsummary.json`) | S3, T3, T4, T7 |
| `logs/flog.txt`, `logs/glog.xml`, `logs/stix-report.xml` | Function log, generic log, STIX 1 | S3 |
| `additional/timing.json`, `additional/vti_result.json`, `additional/yara_result.json`, `additional/archive_size.json` | Extra JSON | S3 |
| `additional/analysis.pcap` | Network capture | T11 (commented-out call) |
| `report/report.pdf` | Per-analysis PDF | T6 |
| `report/stix-report-2-1.json` | STIX 2.1 | T11 (commented-out call) |
| `screenshots/index.log`, `screenshots/<n>.png` | Screenshots | T6, T9 |
| any `archive_path` taken from summary v2 `files[*].archive_path` | Dropped / extracted files (malware) | T6 `_download_file` (checks the hash after download) |

Summary v1 vs v2: v2 is the one to use; S3 contains a complete v2 → v1 converter
(`SummaryV2.to_v1`) that shows the v2 layout (`artifacts.ref_*`, `extracted_files`, `vti.matches`,
`mitre_attack.v4.techniques`) and the `_type: "reference"` / `path` resolution scheme.

### 1.5 Jobs and the other analyzer queues

| Method + path | Purpose / reply | Conf. | Where |
|---|---|---|---|
| `GET /rest/job/{id}` | One job (pending/running work item). Not found = `{result:"error", error_msg:"No such element"}` — also what you get **once the job has finished** (jobs disappear when done; S2 says "Either the job completed, or does not exist"). | V | S2 `get_job`, T4 |
| `GET /rest/job/sample/{id}` | Jobs of a sample. | V | S2 |
| `GET /rest/job/submission/{id}` | Jobs of a submission; each has `job_status` (e.g. `inwork`). | V | S4, S5 |
| `GET /rest/job?job_submission_id={id}` | Same, query form. | T | T6 |
| `GET /rest/job` (list), filters `configuration, created, jobrule, prescript, priority, sample, snapshot, status, statuschanged, submission, user, vm, vmhost` | Job list. | D | D1 "Get Job Analysis" |
| Job record fields | `job_id, job_created, job_sample_id, job_vm_name, job_vm_id, job_jobrule_sampletype, job_status, job_analyzer_name, job_prescript_force_admin, ...` (also returned in the submit reply `data.jobs[]`). | V | S2 `build_submission_data`, `build_job_data`; T5 spec |
| `GET /rest/reputation_lookup/submission/{id}` | Reputation results of a submission: `reputation_lookup_verdict` / `reputation_lookup_severity`. | V | S3 `get_reputation_by_submission` |
| `GET /rest/reputation_lookup/sample/{id}` | Same per sample. | T | T7 |
| `DELETE /rest/job/{id}` | Delete (cancel) a dynamic/static job. Named "Delete Job" (D1) and "Delete dynamic or static analysis job" (T5 TODO list); path not seen. | D / I | D1, T5 |
| Reputation jobs, MetaDefender jobs/analyses, VirusTotal jobs/analyses, WHOIS jobs/lookups, prescripts (list + file download), tags (list, tag→analyses, tag→submissions), "Get billing information", "Get quota information", "Get cached continuation items" | All named as operations in D1 and/or the T5 TODO list (which is plainly a copy of VMRay's API reference table of contents). Likely paths `/rest/reputation_job`, `/rest/md_job`, `/rest/vt_job`, `/rest/md_analysis`, `/rest/vt_analysis`, `/rest/whois_job`, `/rest/whois_lookup`, `/rest/prescript`, `/rest/prescript/{id}/file`, `/rest/tag`, `/rest/tag/{name}/analysis` — **all guessed**. | D (operation exists) / I (path) | D1, T5 `api.py` comment block |

### 1.6 Tags

| Method + path | Purpose | Conf. | Where |
|---|---|---|---|
| `POST /rest/analysis/{analysis_id}/tag/{tag}` | Add a tag to an analysis. No body. Reply `{result:"ok"}`. | V | S2 `post_tags_to_analysis` |
| `POST /rest/submission/{submission_id}/tag/{tag}` | Add a tag to a submission. | V | S2; T4 `add_tag_to_submission` |
| `DELETE /rest/analysis/{analysis_id}/tag/{tag}` | Remove a tag from an analysis. | V | S2 `delete_tags_from_analysis` |
| `DELETE /rest/submission/{submission_id}/tag/{tag}` | Remove a tag from a submission. | V | S2 `delete_tags_from_submission` |
| Tags on a **sample** | Only via the submit field `tags` (comma list, "tags to add to the sample", S2). No sample tag endpoint seen. | V (submit) / I (endpoint) | S2 yml |
| List tags | D1 "Get Tags" (filter by name), T5 TODO. Path unknown. | D | D1 |

URL-encode `{tag}` (it is a path segment).

### 1.7 System, quota, billing

| Method + path | Reply | Conf. | Where |
|---|---|---|---|
| `GET /rest/system_info` (extra fields) | `version`, `version_major`, `version_minor`, `version_revision`, `api_items_per_request`; FortiSOAR adds "upload and sample size limits". **Can answer 403 for a key without admin rights** (S3 code falls back to defaults on 403). | V | S3, S1 |
| `GET /rest/billing_info` | `{verdict_quota, verdict_remaining, report_quota, report_remaining, end_date}` — two separate pools: **verdicts** (FinalVerdict-style) and **reports** (TotalInsight-style full reports). | V | S2 `vmray-get-license-usage-verdicts` / `-reports` |
| `GET /rest/quota_info`, `GET /rest/api_key/quota` | Known (knowledge file §1.2–1.3). | — | — |

### 1.8 Not found anywhere (treat as absent until a live check)

- A re-analysis endpoint (`POST /rest/sample/{id}/reanalyze` or similar). Re-analysis is done by
  **submitting again** (see §2 `reanalyze`).
- Delete sample, delete analysis, archive/purge.
- Manual verdict override / analyst verdict, whitelist/blacklist management.
- Jobrule, configuration, VM, VM host, snapshot, analyzer, user, user_config or API-key
  management endpoints (only their **names** appear as filter fields: `jobrule`, `configuration`,
  `vm`, `vmhost`, `snapshot`, `user`).
- Webhook management endpoints (webhooks are per submission, §2).

---

## 2. `POST /rest/sample/submit` parameters

Body: `multipart/form-data` (S1 sends every non-file param as a form field; S2 and T2 send them
as **query parameters** on the POST and that also works; T1 sends a JSON body with a
query-string `sample_url`, an outlier). Booleans are sent as `"true"`/`"false"` or Python
`True`/`False` stringified; ints as strings.

| Field | Meaning | Conf. | Where | Quota effect |
|---|---|---|---|---|
| `sample_file` | The file (multipart). Exactly one of `sample_file` / `sample_url`. | V | all | yes |
| `sample_url` | URL to analyse. | V | all | yes |
| `sample_filename_b64enc` | Base64 of the real file name (UTF-8). The official client puts it in automatically when the name is not ASCII and sends `@param=sample_filename_b64enc` as the multipart filename. | V | S1 `call()`, S3 connector; T2 | no |
| `comment` | Free text, echoed. | V | S2–S7 | no |
| `tags` | Comma-separated tags for the sample/submission. | V | S2–S7 | no |
| `shareable` | Allow sharing the **hash** with VirusTotal and MetaDefender (T2: "if TLP is white or green"). Privacy-relevant. | V | S2, S7; T2, T3, T6 | no |
| `max_jobs` | Cap on jobs the jobrules may create for this submission. FortiSOAR: "allows you to control the consumption of the quota of jobs". | V | S2, S7; T2, T6 | **caps spend** |
| `sample_type` | Force the sample type (e.g. "Windows Script File"); default auto. | V | S2, S3, S7 | indirect (which jobrules match) |
| `document_password` | Password for an encrypted document. | V | S2, S7; T6 | no |
| `archive_password` | Password for an archive (T2 default `malware`). | V | S2, S6, S7; T2, T6 | no |
| `user_config` | JSON string. Keys seen: `timeout` (analysis seconds, V: S4, S5, S6; T6), `net_scheme_name` (network scheme, V: S2, S7). XSOAR offers `Isolated`, `Random VPN` and per-country `<Country> (VPN)` values. | V | S2, S4–S7 | `timeout` may affect cost (I) |
| `jobrule_entries` | Explicit VM/configuration choice instead of the account's jobrules. Format `<analyzer>:<vm>:<snapshot>:<configuration>`, e.g. `vmray:win10_64:def:winnt_exe`, `vmray_web:win7_64_sp1-web:def:web_root`. Several entries probably comma-separated (I). | V (field), T (format) | S3 connector; T11, T12, T10 | **yes, one job per entry** (I) |
| `analyzer_mode` | `reputation`, `reputation_static`, `reputation_static_dynamic`, `static_dynamic`, `static`; unset = the user's analyzer setting. | V | S6 (default `reputation_static_dynamic`); T2, T5, T9 | **yes**: decides whether a dynamic (report-quota) run happens |
| `max_recursive_samples` | Cap on recursive child samples (T2: "0 disables recursion", default 10). | T + BaitBox | T2, T9 | **yes**: each child can be a full analysis |
| `reanalyze` | "Analyze even if analyses already exist." **Deprecated per VMRay's own XSOAR pack**: "To control analysis caching, use the API Key settings instead, which are available via the Analysis Settings page" (the per-key *Analysis Caching* mode). S2 still lists it but does not send it. Many third parties still send it (T2 default true, T3, T6, T8, T11). | V (deprecation text) / T (use) | S2 yml; T2, T3, T6, T8 | **yes**: true = a cached sample is analysed again |
| `enable_reputation` | Reputation lookups (file hash / URL) by VMRay's cloud and third parties; default = user setting. Sends hashes/URLs outside. | T | T2 (`VMRay.json` text), T1, T9 | verdict pool (I) |
| `enable_whois` | WHOIS lookups for domains seen; default = user setting. | T | T2, T9 | no (I) |
| `known_malicious` | Triage: pre-filter known-malicious samples by reputation + static, skipping the dynamic run; default = user setting. | T | T2, T9 | **saves** spend |
| `known_benign` | Triage: pre-filter known-benign samples likewise. | T | T2, T9 | **saves** spend |
| `archive_action` | `compound_sample` (archive = one sample) or `separate_samples` (each member its own sample). | T | T2; T10 | **yes** with `separate_samples` (I) |
| `webhook_notification` | JSON `{url, verify_tls?, timeout?, retries?, headers?}`; VMRay POSTs submission info to `url` when every analysis has finished or failed for good. `headers` can carry a secret. | V | S1 `VMRaySubmissionKit.set_webhook` | no |
| `submission_metadata` | JSON string stored with the submission (echoed as `submission_metadata`). | T | T1; S8 test data | no |
| `live_interaction` | Netskope sends `"false"`. Meaning undocumented (probably interactive "live" analysis). | T | T1 | unknown |
| `prescript_file` | A prescript (script run in the VM before the sample). | T (low weight) | T10 | unknown |
| `cmd_line`, `entry_point`, `compound_sample` | Command line for the sample, DLL entry point, compound flag. | T (low weight) | T10 | no (I) |
| `priority`, `timeout` (top level), `triage`, `verdict_only`, `enable_local_av` | Not seen as submit fields (`priority` is a filter field; `verdict_only` is a Cortex-local option; `timeout` is always inside `user_config`). | I | — | — |

Submit reply (new fields vs the knowledge file): `data.jobs[]` (`job_id, job_created,
job_sample_id, job_vm_name, job_vm_id, job_jobrule_sampletype`), samples carry
`sample_webif_url, sample_created, submission_filename, sample_filesize, sample_ssdeephash,
sample_sha1hash`, submissions carry `submission_webif_url, submission_sample_id` (S2).
`data.errors[]` with `"no jobs were created"` = the sample was analysed before and the key's
Analysis Caching mode is "Legacy" (S2 rewrites the message to say so). `"Submission not stored"`
is treated as benign by T3; `"not stored"` means "URL already exists" in T4.

---

## 3. Destructive, irreversible, quota-spending, role-gated

| Operation | Destructive? | Spends quota? | Role / key rights |
|---|---|---|---|
| `POST /rest/sample/submit` | No, but it **uploads the sample to VMRay** and, with `shareable`, `enable_reputation`, `net_scheme_name` = VPN, sends data further. | **Yes** (report and/or verdict pool; `analyzer_mode`, `max_jobs`, `jobrule_entries`, `max_recursive_samples`, `archive_action`, `reanalyze` change the amount) | Submit right |
| `DELETE /rest/submission/{id}` | **Yes, irreversible** (no undelete seen). Scope of what is removed is unknown. | No | "delete permissions" on the key (T1); VMRay's names unknown |
| `DELETE /rest/job/{id}` (unverified) | Cancels pending/running work. | Unknown whether the slot is refunded | Unknown |
| `POST`/`DELETE …/tag/{tag}` | Reversible metadata change, visible to colleagues. | No | Unknown; probably normal user |
| `GET /rest/sample/{id}/file`, archive file downloads (`archive_path`, pcap, memory) | Not destructive, but **hands out live malware**; treat as egress. | No (knowledge file: reads are free) | Normal |
| `GET /rest/system_info` | No | No | **May need admin** (403 otherwise, S3) |
| `GET /rest/billing_info`, `quota_info`, `api_key/quota` | No | No | Unknown; 404/403 on older servers or narrow keys |

API-key settings that change behaviour without a parameter: the per-key **Analysis Caching**
mode (S2) and the user's **analyzer settings** (defaults for `analyzer_mode`, `enable_reputation`,
`enable_whois`, `known_*`) (T2). No REST endpoint to read or change them was found.

## 4. Rate limits and quota signals

- **429 + `Retry-After`** (seconds): VMRay's own XSOAR code checks `Retry-After` on 429 and
  retries 429 up to 10 times (S2 `RATE_LIMIT_REACHED = 429`, `MAX_RETRIES = 10`,
  `status_list_to_retry=[429]`); Netskope honours `Retry-After` (default wait 60 s) (T1
  `helper.py`). No published request-rate numbers were found.
- **401 / 405** → "Token may be invalid" (S2).
- Page size cap = `system_info.api_items_per_request` (§1.1).
- Quota: `billing_info` (verdict vs report pools, `end_date`), plus the two pools of the
  knowledge file. No quota headers on replies were seen in any source.

---

## 5. Recommended MCP "manage" tools

Only endpoints with V or T confidence. All go through the knowledge file's envelope check
(`requireVmrayData`), URL-encode every path segment, and are audited.

| Tool | Endpoint | Params | Risk / hints |
|---|---|---|---|
| `vmray_list_submissions` | `GET /rest/submission` (+ `?submission_sample_id=`, `?submission_parent_submission_id=`) | `limit` (≤ server cap), `after_id` (→ `_last_id`, `_order=asc`), `sample_id?`, `parent_submission_id?` | read; bound pages + continuation chain |
| `vmray_search_submissions` | `GET /rest/submission/search?query=` | `url`, `match: exact\|like` (build `url == "…"` / `url like "…"` server-side, escape quotes; never accept a raw query string) | read |
| `vmray_list_submissions_finished_between` | `GET /rest/submission/finish_time/{a}~{b}` | `from`, `to` (UTC, `YYYY-MM-DDTHH:MM:SS`), `verdict?`, `limit`, `after_id` (`_min_id`) | read; T only, check on first use |
| `vmray_list_analyses` | `GET /rest/analysis` (+ `?analysis_submission_id=`) | `limit`, `after_id`, `submission_id?` | read |
| `vmray_get_analysis` | `GET /rest/analysis/{id}` (+ `/vtis`) | `analysis_id`, `include_vtis?` | read |
| `vmray_get_analysis_file` | `GET /rest/analysis/{id}/archive/{path}` | `analysis_id`, `path` from an **allow list** (`logs/summary_v2.json`, `logs/summary.json`, `additional/vti_result.json`, `additional/yara_result.json`, `report/report.pdf`, `logs/stix-report.xml`); byte cap; JSON returned as bounded excerpts | read, large; refuse arbitrary paths (dropped files = malware) |
| `vmray_get_jobs` | `GET /rest/job/{id}`, `/rest/job/sample/{id}`, `/rest/job/submission/{id}` | one of `job_id` / `sample_id` / `submission_id` | read; "No such element" = finished or unknown, not an error |
| `vmray_get_reputation` | `GET /rest/reputation_lookup/submission/{id}` (V), `/rest/reputation_lookup/sample/{id}` (T) | `submission_id` or `sample_id` | read |
| `vmray_get_sample_detail` | `/rest/sample/{id}/threat_names`, `/classifications`, `/iocs/verdict/{v}`, `/iocs?all_artifacts=true` | `sample_id`, `part`, `verdict?` | read |
| `vmray_billing_info` | `GET /rest/billing_info` | — | read |
| `vmray_add_tag` | `POST /rest/{analysis\|submission}/{id}/tag/{tag}` | `target: analysis\|submission`, `id`, `tag` (length + charset limit) | write, reversible; `destructiveHint: false`, `idempotentHint: true` |
| `vmray_remove_tag` | `DELETE /rest/{analysis\|submission}/{id}/tag/{tag}` | same | write, reversible-ish (re-add); `destructiveHint: true` (removes data others may rely on); confirm |
| `vmray_submit` (extend the known one) | `POST /rest/sample/submit` | add: `analyzer_mode` (enum), `max_jobs`, `max_recursive_samples` (send 0 when 0), `jobrule_entries` (validate `a:b:c:d`), `user_config.timeout`, `user_config.net_scheme_name`, `sample_type`, `archive_password`, `document_password`, `shareable` (default **false**), `tags`, `comment`, `known_malicious`, `known_benign`, `enable_reputation`, `archive_action`, `reanalyze` (default false; mark deprecated) | **spends quota**; `openWorldHint: true`; require explicit confirm; show the quota read before and the effective options after; never expose `webhook_notification` to the model (SSRF + secret headers) |
| `vmray_delete_submission` | `DELETE /rest/submission/{id}` | `submission_id`, `confirm: "<id>"` (must echo the id) | **destructive, irreversible**; off by default behind a server env switch; T-only confidence (Netskope) → do one live check on a throw-away submission first and record what disappears (analyses? sample? reports?); refuse unless the submission carries a tag this MCP server set, as Netskope does |

### Unverified — do not build without a live check against the instance's API reference

- `DELETE /rest/job/{id}` (cancel a job) — operation named in D1 and T5's TODO list only.
- `DELETE /rest/sample/{id}`, `DELETE /rest/analysis/{id}`, any purge/archive — never seen.
- Any re-analysis endpoint — never seen; use `submit` (+ `reanalyze` / the key's caching mode).
- Listing endpoints for prescripts, tags, reputation/MetaDefender/VirusTotal/WHOIS jobs and
  analyses, static/web job queues — operations named (D1, T5), paths guessed.
- Prescript upload (`prescript_file`), `cmd_line`, `entry_point`, `compound_sample`,
  `live_interaction`, `submission_metadata` submit fields — one low-weight or one outlier source each.
- Manual verdict override, whitelist management, jobrule / VM / user / API-key management — not
  seen in any public source.
- `_offset` paging — only in a machine-written client.
- Range (`a~b`) filters on fields other than `submission/finish_time`.
- `GET /rest/sample/{id}/file` and dropped-file downloads exist (V), but they hand out malware:
  build only with an explicit owner decision, a byte cap, and never inline the bytes to the model.
