# Tools plan

Every planned tool, by group (the groups and their switches: `src/groups.ts`, docs/CONTRACT.md §3). Built today:
`get_sample`, `submit_url`, `get_documentation` (marked ✅). Each line: name · kind · endpoint(s) · inputs ·
bounds. "Unverified" = from public client code only (research/vmray-manage-endpoints.md): build it behind a
first live check, and report `unsupported` on a 404/405 from VMRay.

All lists: `limit` (clamped), `after_id` cursor (→ `_last_id`, `_order=asc`) via `listBounded()`, honest
`truncated` / `total_is_lower_bound`. All replies of cacheable objects: `source`, `fetched_at`, `fresh` argument.

## samples (read, default on)

| tool | endpoint(s) | inputs | bounds / notes |
|---|---|---|---|
| ✅ `get_sample` | `GET /rest/sample/{id}`, `GET /rest/sample/{type}/{hash}`, `GET /rest/submission/sample/{id}` | `sample_id` \| `hash`, `fresh?` | empty list = not_found; pending noted; cache only when finished |
| `get_sample_by_url` | `GET /rest/sample?sample_url=` | `url` (≤ 2048) | 400 = `unsupported` (older servers) |
| `list_samples` | `GET /rest/sample` (+ `/rest/sample/{created\|type}/{v}`, unverified) | `limit` ≤ 100, `after_id?`, `type?`, `created_from?`/`created_to?` | ranges unverified |
| `get_sample_tree` | `GET /rest/sample/{id}` recursively (children + `sample_parent_sample_ids`) | `sample_id`, `depth` ≤ 4, `max_nodes` ≤ 50 | per-node fetch with deadline split; cached per (id, depth, nodes) when every node final |
| `get_sample_threat_names` | `GET /rest/sample/{id}/threat_names`, `/classifications` | `sample_id` | small |

## analyses (read, default on)

| tool | endpoint(s) | inputs | bounds / notes |
|---|---|---|---|
| `get_submission` | `GET /rest/submission/{id}` | `submission_id`, `fresh?` | finished state; cache only when finished |
| `list_submissions` | `GET /rest/submission` (+ `?submission_sample_id=`, `?submission_parent_submission_id=`) | `limit` ≤ 100, `after_id?`, `sample_id?`, `parent_submission_id?` | |
| `search_submissions` | `GET /rest/submission/search?query=` | `url`, `match: exact\|like` | query built server-side, quotes escaped, never a raw query |
| `list_submissions_finished` | `GET /rest/submission/finish_time/{a}~{b}` | `from`, `to` (UTC), `verdict?`, `limit`, `after_id?` | unverified |
| `list_analyses` | `GET /rest/analysis/sample/{id}`, `/rest/analysis/submission/{id}` | `sample_id` \| `submission_id`, `limit` | drops `analysis_user_email` |
| `get_analysis` | `GET /rest/analysis/{id}` | `analysis_id` | |
| `get_jobs` | `GET /rest/job/submission/{id}`, `/rest/job/sample/{id}`, `/rest/job/{id}` | one id | "No such element" = finished or unknown, not an error |
| `get_sample_vtis` | `GET /rest/sample/{id}/vtis` (fallback `/threat_indicators`), `GET /rest/analysis/{id}/vtis` | `sample_id` \| `analysis_id`, `limit` ≤ 100 | |
| `get_sample_iocs` | `GET /rest/sample/{id}/iocs` (`/verdict/{v}`, `?all_artifacts=true`) | `sample_id`, `verdict?`, `all_artifacts?`, `limit` per type ≤ 100 | paged per IOC type |
| `get_sample_mitre` | `GET /rest/sample/{id}/mitre_attack` | `sample_id` | |
| `get_reputation` | `GET /rest/reputation_lookup/submission/{id}`, `/sample/{id}` (unverified) | one id | |
| `get_analysis_summary` | `GET /rest/analysis/{id}/archive/logs/summary_v2.json` (fallback `summary.json`) | `analysis_id`, `section?` | byte cap `VMRAY_MCP_MAX_REPORT_BYTES`; reply = bounded excerpts per section |

## media (read, default on)

| tool | endpoint(s) | inputs | bounds / notes |
|---|---|---|---|
| `list_analysis_screenshots` | `GET /rest/analysis/{id}/archive?filenames=screenshots/*` (ZIP) | `analysis_id`, `offset`, `limit` ≤ 100 | metadata only, no image bytes |
| `get_analysis_screenshots` | `GET /rest/analysis/{id}/archive/screenshots` (≥ 2023.4) or `archive?filenames=screenshots/*` (ZIP) | `analysis_id`, `offset`, `limit` ≤ `VMRAY_MCP_MAX_IMAGES` | MCP image content; per-file cap `VMRAY_MCP_MAX_IMAGE_BYTES`; ZIP entry count ≤ `VMRAY_MCP_MAX_ARCHIVE_ENTRIES`; total ≤ `VMRAY_MCP_MAX_ARCHIVE_BYTES` |
| `get_analysis_file` | `GET /rest/analysis/{id}/archive/{path}` | `analysis_id`, `path` from an ALLOW LIST (`logs/summary_v2.json`, `logs/summary.json`, `additional/vti_result.json`, `additional/yara_result.json`, `logs/stix-report.xml`) | JSON as bounded excerpt; arbitrary paths refused (dropped files = malware → `downloads`) |
| `get_sample_report` | `GET /rest/sample/{id}/report` (PDF) | `sample_id` | not inlined: an MCP resource link with size; cap `VMRAY_MCP_MAX_REPORT_BYTES` |

## quota (read, default on)

| tool | endpoint(s) | inputs | bounds / notes |
|---|---|---|---|
| `get_quota` | `GET /rest/quota_info`, `GET /rest/api_key/quota`, `GET /rest/billing_info` | — | never cached; 404 per pool = "unknown, never headroom"; includes the local submission-hold state |

## local (read, default on; this server's own DB, no VMRay call)

| tool | source | inputs | bounds / notes |
|---|---|---|---|
| `search_local_history` | `history` table | `text?`, `sample_id?`, `sha256?`, `actor?`, `verdict?`, `since?`, `limit` ≤ 100, `before_id?` | keyset paging |
| `get_cache_stats` | `ObjectCache.stats()` | — | |
| `list_audit_log` | `audit` table | `actor?`, `tool?`, `outcome?`, `since?`, `limit`, `before_id?` | analysts see all rows (to decide: own rows only?) |

## briefing (read, default on)

| item | kind | notes |
|---|---|---|
| ✅ `get_documentation` | tool | topics = `docs/topics/*.md` |
| ✅ `vmray://docs/<topic>` | resources | same text |
| `get_skills` | tool | generated SKILLS.md from the LIVE registry of this caller: lists only enabled tools |
| prompts `triage_hash`, `explain_verdict`, `hunt_iocs` | prompts | chain the read tools |

## submit (submit, default OFF; audited; `confirm: true`)

| tool | endpoint(s) | inputs | bounds / notes |
|---|---|---|---|
| ✅ `submit_url` | pre-lookup `GET /rest/sample?sample_url=`, `POST /rest/sample/submit` | `url`, `max_recursive_samples?` ≤ cap, `analyzer_mode?`, `tags?` ≤ 10, `comment?` ≤ 200, `force?` | never retried; quota hold; cost estimate |
| `submit_file` | pre-lookup by sha256, `POST /rest/sample/submit` (`sample_file`, `sample_filename_b64enc`) | `content_base64` ≤ `VMRAY_MCP_MAX_SUBMIT_FILE_BYTES`, `filename` (≤ 255, no path), `archive_password?`, `document_password?`, same options as submit_url | the chatbot supplies the bytes (base64, hard cap). **No fetch-by-URL** (SSRF). Empty file refused |
| `submit_email` | as `submit_file` with type EML | `eml_base64` ≤ cap | MIME sniff: must parse as RFC 5322 headers |
| `reanalyze_sample` | `POST /rest/sample/submit` with the sample's bytes is NOT available; resubmit by URL (URL samples) or `reanalyze=true` on a file submission | `sample_id`, options | re-analysis is a SUBMIT (spends quota). There is no re-analysis endpoint (research §1.8). Invalidates the sample's cache |

Not exposed, ever: `webhook_notification` (SSRF + secret headers), `jobrule_entries`, `prescript_file`,
`shareable=true` (default false, not settable in v1).

## tags (manage, default OFF; audited; `confirm: true`)

| tool | endpoint(s) | inputs | bounds / notes |
|---|---|---|---|
| `add_tag` | `POST /rest/{analysis\|submission}/{id}/tag/{tag}` | `target: analysis\|submission`, `id`, `tag` (`^[A-Za-z0-9_.:-]{1,64}$`) | idempotent; tag URL-encoded |
| `remove_tag` | `DELETE /rest/{analysis\|submission}/{id}/tag/{tag}` | same | never retried |

(If `remove_tag` should count as destructive, move it to `delete` or mark it: owner decision; today it is in
`tags`, not destructive.)

## delete (manage, destructive, default OFF; audited; `confirm: true`)

| tool | endpoint(s) | inputs | bounds / notes |
|---|---|---|---|
| `delete_submission` | `DELETE /rest/submission/{id}` | `submission_id` | **endpoint to be confirmed by `research/vmray-manage-endpoints.md`** (code-level confidence only; what else disappears is unknown — one live check on a throw-away submission first). Refuse unless the submission carries a tag this server set (VMRAY_MCP_DEFAULT_TAGS); never retried; invalidate the sample's cache |
| `delete_sample`, `delete_analysis`, `cancel_job` | not seen anywhere / unverified (`DELETE /rest/job/{id}`) | — | do not build until a live check against the instance's API reference |

## downloads (read, default OFF; audited)

| tool | endpoint(s) | inputs | bounds / notes |
|---|---|---|---|
| `download_sample` | `GET /rest/sample/{id}/file` | `sample_id` | hands out LIVE MALWARE: needs an explicit owner decision; never inlined to the model; a password-protected ZIP resource with a byte cap |
| `download_dropped_file` | `GET /rest/analysis/{id}/archive/{archive_path}` | `analysis_id`, `archive_path` from summary v2 `files[*]` | same; hash checked after download |
