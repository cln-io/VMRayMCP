# Tools as built

Every tool this server ships, by group (groups, switches and defaults: `src/groups.ts`, docs/CONTRACT.md §3; the
README carries the same list generated from the registry). A test holds the tool rows below equal to the live
registry (name, group, kind): a new tool adds its row here in the same change.

**Confidence** of the VMRay endpoint behind each tool (VMRay's own API reference is not public; sources in
`research/`):
- **V** vendor code: seen in code VMRay wrote and ships.
- **O** observed: seen answering on a real deployment by an earlier client (and in vendor code).
- **T** third-party code only: seen in someone else's working client. The tool reports `unsupported` on a
  404/405 without VMRay's envelope, and the endpoint is on the first-run list in docs/LIVE-CHECKS.md.

All lists are bounded (`limit`, clamped) and paged (`after_id` → VMRay `_last_id`, or `_min_id` = after_id + 1 where
VMRay refuses `_last_id` (production 2026.4.0 on `/rest/sample`), remembered per endpoint, + `_order=asc` via
`listBounded()`; `before_id` on this server's own tables; `offset` where the tool pages locally); `next` is the
literal next-page call, `follow_up` the suggested other calls (CONTRACT §5.1). Tools that can answer from the cache
take `fresh: true` and say `source` / `fetched_at`.

## samples (read, default on)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `get_sample` | read | `GET /rest/sample/{id}`, `GET /rest/sample/{md5\|sha1\|sha256}/{hash}`, `GET /rest/submission/sample/{id}` | O | `sample_id` or `hash`; empty lookup = `not_found` (never cached); cached only when a submission finished |
| `get_sample_by_url` | read | `GET /rest/sample?sample_url=` + the record | O | 400 = `unsupported` (older servers); the URL → sample mapping is cached once found |
| `get_sample_threat_names` | read | `GET /rest/sample/{id}/threat_names`, `/classifications` | V | own vs. children's names; not cached |
| `get_sample_tree` | read | `GET /rest/sample/{id}` per node (children + `sample_parent_sample_ids`) | O | `depth` ≤ 4, `max_nodes` ≤ 50, deadline split; each finished node cached |
| `list_samples` | read | `GET /rest/sample`, `GET /rest/sample/type/{type}` | T | `after_id` paging (cursor form decided in `listBounded`); `order: "newest"` = one page via `_order=desc`, only where VMRay returns descending ids (else `unsupported`); `total_is_lower_bound`; never cached |

## analyses (read, default on)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `get_submission` | read | `GET /rest/submission/{id}` | O | cached only when finished |
| `list_submissions` | read | `GET /rest/submission[?submission_sample_id= \| ?submission_parent_submission_id=]` | V | parent filter needs VMRay ≥ 4.2.0; `order: "newest"` as `list_samples` (desc honoured on VMRay 2026.4.0, live-check L15; still checked per reply on other versions) |
| `search_submissions` | read | `GET /rest/submission/search?query=url like "…"` / `url == "…"` | V (`like`) / T (`==`) | the query is built by the server from `url` + `match`, never taken raw |
| `list_submissions_finished` | read | `GET /rest/submission/finish_time/{from}~{to}[?submission_verdict=]` | T | UTC window; 404/405 = `unsupported` |
| `list_analyses` | read | `GET /rest/analysis/sample/{id}`, `GET /rest/analysis/submission/{id}` | V | `analysis_user_email` never carried; not cached |
| `get_analysis` | read | `GET /rest/analysis/{id}` | V | cached only when finished: its job status, or (no status, VMRay 2026.4.0) a finished parent submission + a result field |
| `get_jobs` | read | `GET /rest/job/{id}`, `/rest/job/sample/{id}`, `/rest/job/submission/{id}` | V | "No such element" = nothing running, not an error; never cached |
| `get_sample_vtis` | read | `GET /rest/sample/{id}/vtis` (fallback `/threat_indicators`), `GET /rest/analysis/{id}/vtis` (404 for an existing analysis → the sample's `/vtis` rows naming it, remembered per process; `vti_source`) | O / V | paged locally |
| `get_sample_iocs` | read | `GET /rest/sample/{id}/iocs[?all_artifacts=true]` | O / V | categories under `data.iocs` (V, from stored production replies; the legacy flat shape is still read, `reply_shape`); `ioc` is a boolean flag, the value comes from `url` / `domain` / an IP field / `hashes[0].sha256_hash`; URL rows carry methods, content types, referrers, original URLs, sources, categories (capped); paged per category, verdict filter applied locally; `all_artifacts` shape UNVERIFIED (L14) |
| `get_sample_mitre` | read | `GET /rest/sample/{id}/mitre_attack` | O | |
| `get_reputation` | read | `GET /rest/reputation_lookup/submission/{id}`, `/sample/{id}` | V (submission) / T (sample) | never cached |
| `get_analysis_summary` | read | `GET /rest/analysis/{id}/archive/logs/summary_v2.json` (fallback `logs/summary.json`) | V | THE tool for the summary file: a bounded digest by section; the digest is cached when the analysis finished |

## media (read, default on)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `list_analysis_screenshots` | read | `GET /rest/analysis/{id}/archive?filenames=screenshots/*` (ZIP) | V | metadata only (index, size, time, duplicates) |
| `get_analysis_screenshots` | read | same ZIP | V | MCP image content; ≤ `VMRAY_MCP_MAX_IMAGES` per reply, ≤ `VMRAY_MCP_MAX_IMAGE_BYTES` each, ≤ `VMRAY_MCP_MAX_IMAGE_REPLY_BYTES` together; ZIP entry and byte caps before inflating |
| `get_analysis_file` | read | `GET /rest/analysis/{id}/archive/{path}` | V | closed allow list: `additional/vti_result.json`, `additional/yara_result.json`, `logs/stix-report.xml`; bounded excerpts; never cached |
| `get_sample_report` | read | `GET /rest/sample/{id}/report` (PDF) | O | size + sha256 only, never inlined |

## quota (read, default on)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `get_quota` | read | `GET /rest/quota_info`, `GET /rest/api_key/quota`, `GET /rest/billing_info`, `GET /rest/system_info` | O / O / V / V | never cached; an unreadable pool is "unknown", never headroom; includes the local submission hold |

## local (read, default on; this server's own DB, no VMRay call)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `search_local_history` | read | `history` table | — | keyset paging (`before_id`); total capped at 10 000 (`total_is_lower_bound`) |
| `get_cache_stats` | read | the cache, history and audit tables | — | |
| `list_audit_log` | read | `audit` table | — | the caller's own rows (by token `sub`); members of `VMRAY_MCP_AUDIT_ADMIN_GROUP` see all |

## briefing (read, default on)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `get_documentation` | read | `docs/topics/*.md` | — | also resources `vmray://docs/<topic>` |
| `get_skills` | read | generated from the live registry of this caller | — | also resource `vmray://briefing/skills.md`, the Agent Skill `skill://vmray-mcp/SKILL.md` (MCP Skills extension), `GET /skills.md`, downloads (docs/mcp-skills.md) |

Prompts: `triage_hash`, `explain_verdict`, `hunt_iocs`, `submit_and_follow` (the last only when submitting is on).

## submit (submit, default OFF; audited; `confirm: true`)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `submit_url` | submit | pre-lookup `GET /rest/sample?sample_url=`, `POST /rest/sample/submit` | O | returns the known sample unless `reanalyze` / `force`; never retried; quota hold |
| `submit_file` | submit | pre-lookup `GET /rest/sample/sha256/{hash}`, `POST /rest/sample/submit` (`sample_file`, `sample_filename_b64enc`) | O / V | base64 in the argument, ≤ the effective file cap (`VMRAY_MCP_MAX_SUBMIT_FILE_BYTES`, bounded by `MCP_BODY_LIMIT`); never a download URL |
| `submit_email` | submit | as `submit_file` | O / V | must start with RFC 5322 headers; `.eml` name |
| `reanalyze_sample` | submit | `POST /rest/sample/submit` with `reanalyze=true` (URL samples) | V | there is no re-analysis endpoint; file samples go through `submit_file` with `reanalyze: true` |

Shared options: `max_recursive_samples` (default `VMRAY_MCP_DEFAULT_MAX_RECURSIVE_SAMPLES`, ≤ the cap), `max_jobs`
(≤ 10, hard-coded), `analyzer_mode`, `tags` (≤ 10; `VMRAY_MCP_DEFAULT_TAGS` added), `comment` (≤ 200; the caller's
username is put in front), passwords for archives/documents (file tools). Unknown fields are refused.

## tags (manage, default OFF; audited; `confirm: true`)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `add_tag` | manage | `POST /rest/{analysis\|submission}/{id}/tag/{tag}` | V | `analysis_id` or `submission_id`; reads first, skips a no-op; refuses the server's marker tag |
| `remove_tag` | manage | `DELETE /rest/{analysis\|submission}/{id}/tag/{tag}` | V | same; never retried |

## delete (manage, destructive, default OFF; audited; `confirm: true`)

| tool | kind | endpoint(s) | confidence | notes |
|---|---|---|---|---|
| `delete_submission` | manage | `DELETE /rest/submission/{id}` | T | only FINISHED submissions carrying this server's marker tag (`VMRAY_MCP_DEFAULT_TAGS`; none configured = refused); identity in the audit row; never retried; side effects unverified (docs/LIVE-CHECKS.md) |

## downloads (read, default OFF; audited)

No tools (owner decision): the group exists so that a future tool handing out sample or dropped-file bytes is off by
default and audited.

## Not built, and why

| item | why |
|---|---|
| `download_sample` (`GET /rest/sample/{id}/file`), `download_dropped_file` (archive paths of dropped files) | hand out live malware; needs an explicit owner decision (the `downloads` group stays empty) |
| `delete_sample`, `delete_analysis`, `cancel_job` | endpoint never seen in working code (`DELETE /rest/sample/{id}`, `/analysis/{id}`) or path unknown (`DELETE /rest/job/{id}`) |
| `list_samples` created-time ranges (`/rest/sample/created/{a}~{b}`) | range filters on samples unverified |
| `GET /rest/analysis/{id}/archive/screenshots` (≥ 2023.4) | reply format undocumented; the `?filenames=screenshots/*` ZIP covers it |
| archive files outside the allow list (`report/report.pdf`, STIX 2.1 JSON, `additional/analysis.pcap`, memory dumps) | pcap / dumps are malware traffic or memory; the rest not seen in working code |
| submit options `webhook_notification`, `shareable`, `known_malicious` / `known_benign`, `user_config`, `prescript_file`, raw `jobrule_entries` | SSRF / secret headers, data leaving to third parties, triage switches, network egress settings |
| submit by download URL | SSRF: the server never fetches a file for the caller |
