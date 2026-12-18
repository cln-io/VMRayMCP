# VMRay REST API: knowledge extracted from BaitBox

Purpose: the reference a builder agent uses to write a standalone **VMRay MCP server**
(`~/git/VMRayMCP`) without reading BaitBox. Everything here was learned by BaitBox's
VMRay plugin (`src/plugins/vmray/` in the BaitBox repo), mostly the hard way: live
captures, production incidents, and a recorded test harness.

Sources read (BaitBox repo, read-only): `src/plugins/vmray/README.md`, `client.ts`
(the whole REST client), `worker.ts` (submit / poll / child walk), `timeout.ts`,
`limits.ts`, `lookup-failure.ts`, `verdict-category.ts`, `quota-gate.ts`, `budget.ts`,
`config.ts`, `eml-upload.ts`, `detonation-match.ts`, `screenshots.ts`,
`db-spend-attribution.ts`, `diag-plan.ts`, the e2e stub `tests/e2e/stubs/routes/vmray.js`,
the recorded harness `tests/vmray-harness/scenarios/*/replies.json`, the memory note
`vmray_rest_api_facts.md`, `docs/enricher-diagnose.md`, `docs/mcp-skills.md` and `src/mcp/`.

All hosts, ids, hashes and addresses below are **placeholders**. `<base>` is the VMRay
base URL (e.g. `https://vmray.example`); the client appends `/rest/...` to it.

Confidence markers used below:
- **[observed]**: seen on a real VMRay deployment (live captures / outbound-call log).
- **[harness]**: from BaitBox's recorded or stubbed replies (shape written by BaitBox
  from what it learned; values synthetic).
- **[assumed]**: what BaitBox's code assumes, not confirmed against more than one
  deployment. Builders should log and tolerate deviation.

---

## 0. Wire basics (apply to every call)

| Item | Value |
|---|---|
| Auth header | `Authorization: api_key <API_KEY>` (literal word `api_key`, a space, then the key) |
| Accept | `application/json` for JSON GETs; `application/zip` for archives; `application/pdf` for the report |
| Submit body | `multipart/form-data` (POST) |
| Success envelope | `{ "result": "ok", "data": <object or array> }` |
| Error envelope | `{ "result": "error", "error_msg": "<text>" }` (seen pretty-printed, keys in that order) [observed] |
| In-body rejection (submit) | HTTP 200, `data.samples` / `data.submissions` empty, `data.errors: [{ "error_msg": "..." }]` |
| Pagination | **BaitBox never paginates.** It never sends `_limit`, `_last_id`, `_order_by` or any continuation field and treats each list reply as complete. VMRay's public API docs describe such parameters; if the MCP server lists anything open-ended (submissions, samples by tag, analyses of a big sample), it must add its own bound and verify VMRay's pagination behaviour live first. |
| Timestamps | Strings. Quota resets come in two spellings on the same reply: `"2026-08-01 00:00 (UTC)"` and `"2026-08-01T00:00:00"` (no zone). Parse zone-less values as **UTC**, never local (see §3.7). |

### The reply-origin rule (most important lesson)

A 2xx is a VMRay answer **only** if the body is a JSON object carrying `data` of the
expected shape: an **object** for single-record reads (sample, submission, quota,
system_info) and an **array** for list reads (search, analyses, submissions-of-sample,
VTIs, MITRE). Anything else came from something in front of VMRay (SSO page,
maintenance page, TLS-inspecting proxy, wrong base path) and must be treated as an
**outage**, never as "unknown verdict / score 0 / no children / not found".
BaitBox's bug history: a gateway's `{"status":"ok"}` was read field-by-field into
`verdict:'unknown'` and then **overwrote a stored malicious result**. Implement this as one
helper, `requireVmrayData(body, 'object' | 'array')`, and call it on every read.

---

## 1. Endpoints BaitBox calls

Cost column: **READ (free)** means BaitBox's experience is that it does not consume VMRay
quota. The owner confirmed (2026-11-03): *quota is consumed per report generated, i.e.
per sample submitted / analysis run; read-only REST calls do not cost quota.*
Screenshot backfill, resync, lookups and diagnose are all free.

| # | Method + path | Purpose | Cost |
|---|---|---|---|
| 1 | `GET /rest/system_info` | Connectivity + version probe | READ |
| 2 | `GET /rest/quota_info` | License-wide quota pool | READ |
| 3 | `GET /rest/api_key/quota` | Per-API-key quota pool | READ |
| 4 | `GET /rest/sample/{sha256\|sha1\|md5}/{hash}` | Look a sample up by hash | READ |
| 5 | `GET /rest/sample?sample_url={url}` | Look a URL sample up by URL | READ |
| 6 | `GET /rest/sample/{sample_id}` | Sample details, verdict, children | READ |
| 7 | `GET /rest/sample/{sample_id}/iocs` | IOCs | READ |
| 8 | `GET /rest/sample/{sample_id}/vtis` | VMRay Threat Indicators | READ |
| 9 | `GET /rest/sample/{sample_id}/mitre_attack` | MITRE ATT&CK techniques | READ |
| 10 | `GET /rest/analysis/sample/{sample_id}` | Analyses (analyzer runs) of a sample | READ |
| 11 | `GET /rest/submission/{submission_id}` | Submission status (poll) | READ |
| 12 | `GET /rest/submission/sample/{sample_id}` | All submissions of a sample | READ |
| 13 | `GET /rest/sample/{sample_id}/report` | PDF report | READ |
| 14 | `GET /rest/analysis/{analysis_id}/archive?filenames=screenshots/*` | Screenshots ZIP | READ |
| 15 | `GET /rest/analysis/{analysis_id}/archive` | Full analysis archive (diagnose listing only) | READ (large) |
| 16 | `POST /rest/sample/submit` | Submit a file or a URL | **WRITE, COSTS QUOTA** |

BaitBox does **not** call: re-analysis/re-submit endpoints, delete endpoints, job
endpoints, tag endpoints, user/admin endpoints, or any `/rest/...` write other than
`sample/submit`. "Cancel" in BaitBox is purely local (it stops caring; the VMRay
analysis keeps running). Anything beyond #16 that writes is unexplored territory for the
MCP server and must be verified live before shipping.

### 1.1 `GET /rest/system_info`
- Use: health probe. Unauthenticated call answers 401 when VMRay is reachable (a useful
  "path works, key not checked" step); authenticated answers the envelope.
- A 2xx is "connected" **only** if the body passes the envelope check (a maintenance
  page answers 200 text/html). BaitBox probes with a 5 s timeout.
- Reply [harness]: `{ "result": "ok", "data": { "version": "<string>", "version_major": <int>, ... } }`

### 1.2 `GET /rest/quota_info` (license pool)
- Reply [observed field names]:
  ```json
  { "result": "ok", "data": {
      "quota": 1000,              // number: max per interval
      "remaining": 250,           // number: left before reset
      "interval": "monthly",      // string
      "next_reset": "2026-08-01 00:00 (UTC)",   // human string
      "next_reset_date": "2026-08-01T00:00:00"  // machine string, zone-less = UTC
  } }
  ```
- Used = `quota - remaining`. Drained when `quota > 0 && remaining <= 0`.
- This pool covers the **whole account**: every API key and every human user. Spend by
  colleagues shows up here.
- 5 s timeout in BaitBox. Missing `data` = unreadable, not "zero".

### 1.3 `GET /rest/api_key/quota` (per-key pool)
- Reply [observed]: `{ "result": "ok", "data": { "quota_limit": 100, "used_quota": 37 } }`
- Drained when `quota_limit > 0 && used_quota >= quota_limit`.
- **No reset field** is documented or observed on this pool. BaitBox scans a list of
  candidate keys anyway (`next_reset_date`, `next_reset`, `quota_reset`, `reset_time`,
  `reset_at`, `valid_until`, `expires`) and treats a hit as a bonus.
- May 404 on older VMRay versions or when the key lacks the scope: treat as **unknown**,
  never as headroom.
- Shape caveat [harness]: one recorded scenario has `data` as an **array**
  `[{ "quota_limit": 100, "used_quota": 100, "quota_type": "report", "interval": "month" }]`.
  BaitBox's reader only accepts an object with numeric `quota_limit` (else "unreadable").
  An MCP server should accept both an object and a one-element array.
- A key can be drained while the license pool still has headroom: submits then fail with
  `APIKey quota limit reached`.

### 1.4 `GET /rest/sample/{hashType}/{hash}` (lookup by hash)
- `hashType` ∈ `sha256`, `sha1`, `md5`. **URL-encode the hash segment**: a caller-supplied
  value must never be able to add `../`, `?` or `#` to a request carrying the API key.
- Not found [observed]: **HTTP 200 with `{ "result": "ok", "data": [] }`**, not a 404.
- Found: `data` is an array of sample records; BaitBox reads `data[0]`:
  `{ sample_id: number, sample_verdict: string, sample_vti_score: number, ... }` (the full
  sample record fields of §1.6 are generally present too).
- A 404 here is rare. Treat it as "not found" only if the body is VMRay's error envelope
  (`result: "error"` + non-empty `error_msg`); any other 404 body means a proxy or a wrong
  base path → outage-shaped error. BaitBox checked this against **one** deployment; for
  automatic lookups it counts an unrecognised 404 as a miss marked `unverified` (so lookup
  frequency doesn't depend on the guess), while a manual search answers with an error.
- Ignore the empty-content digest (sha256 of zero bytes, `e3b0c442...b855`, and the
  md5/sha1 equivalents): it identifies nothing and VMRay may answer about an unrelated
  empty file. Refuse it up front.
- A hit may be a sample **still being analysed** by someone else's submission (see §1.12).

### 1.5 `GET /rest/sample?sample_url={url}` (lookup by URL)
- `url` fully URL-encoded. Same reply shape as §1.4 (`data: []` = never seen).
- [observed] A deployment without VMRay's "internal API" answers this with **HTTP 400** in
  the error envelope. Treat as "URL lookup unsupported here", not as a bad request by the user.

### 1.6 `GET /rest/sample/{sample_id}` (sample details)
Reply [observed + harness], trimmed:
```json
{ "result": "ok", "data": {
  "sample_id": 1101,
  "sample_verdict": "malicious",            // malicious | suspicious | clean | not_suspicious | whitelisted | unknown | ...
  "sample_score": 100,                      // 0-100 severity, what the VMRay UI shows
  "sample_vti_score": 95,                   // 0-100 evidence score (20 = 1/5 chip, 100 = 5/5)
  "sample_severity": "malicious",           // e.g. malicious | suspicious | not_suspicious
  "sample_sha256hash": "<sha256>",
  "sample_filename": "<sha256>.eml",        // URL samples: literally "sample.url"
  "sample_type": "Email (EML)",             // "ZIP Archive", "Excel Document", URL types ...
  "sample_url": null,                       // the real URL for URL samples
  "sample_webif_url": "<base>/user/sample/view?id=1101",
  "sample_created": "2026-01-01T00:00:00",
  "sample_child_sample_ids": [1302, 1305],
  "sample_child_relations": [
    { "relation_child_sample_id": 1302, "relation_type": "<string>" }
    // newer servers also carry per-relation verdict / score / reason
  ],
  "sample_threat_names": ["<name>"],
  "sample_classifications": ["Downloader", "Spyware"],
  "sample_verdict_reason_description": "Raised based on a child sample."   // optional, newer servers
} }
```
- Validate every array field's **shape** (`sample_threat_names` has arrived as a string;
  `.join()` on it crashed BaitBox). Coerce to `string[]` / `number[]`, drop the rest.
- `sample_verdict_reason_description` and `sample_child_relations` are optional (older
  servers): fall back gracefully.
- If `sample_webif_url` is missing, BaitBox builds `<base>/user/sample/view?id=<sample_id>`.

### 1.7 `GET /rest/sample/{id}/iocs`
**Corrected 2026-12-18.** The categories are NOT at the top of `data`. VERIFIED from stored production replies of
another system (VMRay 2026.4.0; field names only, no values copied):
```json
{ "result": "ok", "data": {
  "iocs": {
    "urls":    [ { "analysis_ids": [9101], "categories": ["Contacted"], "content_types": ["text/html"],
                   "countries": [], "country_codes": [], "id": 11, "ioc": true, "ioc_type": "url",
                   "ip_addresses": ["192.0.2.10"], "methods": ["GET"], "numeric_severity": 4,
                   "original_urls": ["https://c2.example.test/gate.php"], "parent_files": [], "parent_processes": [],
                   "parent_processes_ids": [], "parent_processes_names": [], "referrers": ["https://ref.example.test/"],
                   "severity": "malicious", "sources": ["Web Engine", "PCAP"], "type": "url_artifact",
                   "url": "https://c2.example.test/gate.php", "user_agents": ["..."], "verdict": "malicious",
                   "verdict_reason_code": null, "verdict_reason_description": null, "version": 1 } ],
    "domains": [ ... ], "ips": [ ... ], "files": [ ... ], "emails": [ ... ], ...
  },
  "status": "..."
} }
```
- `ioc` is a **boolean flag** (is this artifact an indicator), NOT the value. The value is type-specific: `url`
  (VERIFIED), `domain`, an IP field, `hashes[0].sha256_hash` for files (these three from the vendor's row model,
  UNVERIFIED live). The email category is named **`emails`** (not `email_addresses`).
- Observed vocabulary: `type: "url_artifact"`, `ioc_type: "url"`; `categories`: "Contacted", "Extracted", "Sample",
  "Attempted To Contact"; `sources`: "Web Engine", "PCAP", "Embedded in File", "Static Engine", "QR Code",
  "Config Extractor".
- The OLD assumption (categories at the top of `data`, a string `ioc`) came from client code; it is still read as the
  legacy shape. This server reads both through ONE reader, `iocCategories()`, and takes the value through
  `iocValue()` (`src/vmray/api/samples.ts`); a row whose only candidate is the flag is dropped, never shown as "true".
  The old flat-only read explains live check L14's `iocs: 0` on a finished sample (docs/LIVE-CHECKS.md).
- `?all_artifacts=true`: assumed to keep the nested shape and add rows with `ioc: false` — UNVERIFIED (L14
  `raw_iocs_all_artifacts`).
- `data.iocs: {}` = no IOCs. Every category is optional.
- IOC entries include **clean** ones (`verdict: "clean"`, `severity: "not_suspicious"`),
  e.g. benign CDNs. Don't present every IOC as malicious; group or filter by verdict.

### 1.8 `GET /rest/sample/{id}/vtis`
Reply: `data` is an array.
```json
[ { "id": 1, "category": "Network Connection", "operation": "Connects to remote host",
    "score": 4, "classifications": ["Downloader"], "analysis_ids": [9101] } ]
```
`score` is a small integer (seen 1..5). `data: []` = none.

### 1.9 `GET /rest/sample/{id}/mitre_attack`
Reply: `data` is an array.
```json
[ { "technique_id": "T1566.001", "technique_name": "Spearphishing Attachment",
    "tactic_id": "TA0001", "tactic_name": "Initial Access", "analysis_ids": [9101] } ]
```

### 1.10 `GET /rest/analysis/sample/{sample_id}`
Reply: `data` is an array, about 65 fields per analysis [observed]. The ones BaitBox uses:
```json
[ { "analysis_id": 9101,
    "analysis_sample_id": 1101,
    "analysis_analyzer_name": "vmray",            // vmray = Dynamic, vmray_web = Web, vmray_static = Static
    "analysis_job_type": "full dynamic analysis", // also "email analysis", "static analysis", "url", ...
    "analysis_job_status": "finished",
    "analysis_verdict": "malicious",
    "analysis_severity": "malicious",
    "analysis_vti_score": 95,
    "analysis_vm_name": "<vm name>",
    "analysis_platform": "windows",
    "analysis_webif_url": "<base>/user/analysis/view?id=9101",
    "analysis_created": "2026-01-01T00:00:00",
    "analysis_job_started": "2026-01-01T00:00:10",  // with created: duration
    "analysis_yara_match_count": 2,
    "analysis_result_str": "Operation completed successfully",
    "analysis_configuration_name": "web_root",
    "analysis_verdict_reason_description": "...",
    "analysis_user_email": "<submitter address>",   // PII: "Submitted by"
    "analysis_quota_type": "report",                // which quota it consumed
    "analysis_max_recursive_samples_reached": false // the child-recursion cap cut the walk short
} ]
```
- `analysis_user_email` is a person's address: keep it out of logs; consider redacting it
  in MCP replies by default.
- `analysis_quota_type: "report"` appears on static analyses too, but on BaitBox's
  instance the API-key counter did **not** move for `vmray_static` analyses (see §3.5).

### 1.11 `GET /rest/submission/{submission_id}` (poll)
```json
{ "result": "ok", "data": {
  "submission_id": 5101,
  "submission_finished": true,
  "submission_has_errors": false,
  "submission_sample_id": 1101,
  "submission_verdict": "malicious",
  "submission_score": 100,
  "submission_severity": "malicious",
  "submission_webif_url": "<base>/user/submission/view?id=5101",
  "submission_created": "2026-01-01T00:00:00",
  "submission_analyzer_mode_max_recursive_samples": 3   // echo of the requested value, when sent
} }
```
- `finished` defaults to false, so without the envelope check a foreign 2xx reads as
  "still running" forever.
- `submission_has_errors` can be true while other analyses of the same submission still
  run. BaitBox treats "errored and unfinished" as terminal only after **1 hour** since submit.
- "Finished but no sample id anywhere" happens (rejected / garbage-collected / expired
  submission): terminal failure, or it is polled forever.
- A 404 on a just-submitted id can be eventual consistency: don't fail on it during the
  first hour. After retention expires, old submission ids 404 permanently.

### 1.12 `GET /rest/submission/sample/{sample_id}`
Reply: `data` is an array of `{ submission_id, submission_finished, submission_sample_id, ... }`.
Use: decide whether a sample found by lookup **has a verdict yet**.
- If **any** submission is finished → the sample's verdict is final (a later re-submission
  running beside it does not make it pending).
- If **every** submission is unfinished → verdict not in yet; return/poll that submission id
  instead of reporting the (empty) verdict. BaitBox froze `{success, unknown}` forever
  before learning this.
- 404 (older server without this listing) → treat as "unknown, assume finished".

### 1.13 `GET /rest/sample/{id}/report` (PDF)
- `Accept: application/pdf`, timeout 2x the normal budget, body capped (BaitBox default
  256 MiB, metered while streaming; a lying `Content-Length` is aborted mid-stream).
- Stub/harness answer 404 when no report exists.

### 1.14 `GET /rest/analysis/{analysis_id}/archive?filenames=screenshots/*`
- `filenames` value URL-encoded (`screenshots%2F*`). `Accept: application/zip`, timeout 2x.
- Reply: a ZIP holding `screenshots/index.log` + `screenshots/<n>.png`.
- `index.log` line format: `<timestamp>|<size>|md5=<..>,sha1=<..>,sha256=<..>|<filename>`
  (one line per frame; may list the same entry many times).
- 404 = "no screenshots" (normal for clean / static analyses). Not an error.
- Web (`vmray_web`) and VM (`vmray`) analyses lay archives out differently; if
  `screenshots/*` comes back empty for a web analysis, list the full archive to find them.
- Entries can be **encrypted** (archive password): they list fine but can't be read.
- Hardening BaitBox needed (all from incidents): byte cap on the download (64 MiB default),
  **declared entry count checked before parsing** (2,000 for screenshots; 500k empty entries
  fit in 37 MiB and OOM-killed the process), per-file cap checked on the declared size
  **before** inflating (2 MB default) and again after, each distinct entry inflated at most
  once, total inflations bounded (4x the kept count), the stored hash computed from the
  bytes (never trust the hash index.log claims), dedupe by sha256, keep at most N frames
  (default 20; when over, keep distinct frames + the last frame).
- A 4xx like 400/410 is a permanent answer about that analysis; 401/403/408/429/5xx are
  retryable. A 200 body without the `PK` ZIP signature is a proxy page, not a corrupt archive.

### 1.15 `GET /rest/analysis/{analysis_id}/archive` (full)
- Diagnose only in BaitBox (lists names + sizes). Timeout 3x, 128 MiB cap, 10,000-entry cap.
- The deep report content (Network, Behaviour, Files, WHOIS) is **not** in REST objects; it
  lives in this per-analysis archive (`summary_v2.json` among others; archives ~10 MB).
  BaitBox deliberately never parsed it ("Open in VMRay" covers it). An MCP tool that wants
  it should extract and return bounded excerpts only.

### 1.16 `POST /rest/sample/submit` (COSTS QUOTA)
Multipart fields BaitBox sends:

| Field | When | Value |
|---|---|---|
| `sample_file` | file submit | the file, `application/octet-stream`, with a filename |
| `sample_url` | URL submit | the URL string |
| `comment` | always (BaitBox) | free text, e.g. `"<tool> id: <ref>"`; VMRay echoes it |
| `tags` | if configured | comma-joined string |
| `analyzer_mode` | if configured | `reputation`, `reputation_static`, `reputation_static_dynamic`, `static_dynamic`, `static` (unset = account default) |
| `max_recursive_samples` | if configured | integer `0..1000` as a string; **send `0` when 0** (test for undefined, not truthiness) |

Success reply:
```json
{ "result": "ok", "data": {
  "samples":     [ { "sample_id": 1101, "sample_sha256hash": "<sha256>", "sample_filename": "<name>" } ],
  "submissions": [ { "submission_id": 5101 } ],
  "errors": []
} }
```
- URL submissions return `sample_filename: "sample.url"` and often `sample_sha256hash: ""`.
- VMRay files the sample under the hash **it** computed. BaitBox warns when it differs from
  the uploaded bytes' sha256 (it did when BaitBox rewrote the EML before upload).
- In-body rejection: HTTP 200, empty `samples`/`submissions`, `errors: [{error_msg}]`
  (unsupported analyzer_mode, policy, or quota). If the error text is quota wording → quota;
  otherwise a permanent per-item rejection (do not retry).
- Error replies and their meaning: see §3.

---

## 2. Domain model

- **Sample**: a unique file or URL known to VMRay, keyed by `sample_id`, identified by
  hash (`sample_sha256hash`) or, for URLs, by `sample_url`. Carries the aggregated verdict.
  The same file submitted twice is the same sample.
- **Submission**: one act of submitting (`submission_id`). Produces or reuses a sample, and
  triggers analyses. Has `finished` / `has_errors`. Poll it to know when results are ready.
- **Analysis**: one analyzer run on a sample (`analysis_id`), e.g. a dynamic VM run, a web
  run, a static pass. A submission may produce several analyses (several VMs/configs).
  Analyzer names: `vmray` → Dynamic, `vmray_web` → Web (browsing a URL), `vmray_static` → Static.
- **Job**: VMRay's scheduling unit behind analyses. BaitBox never calls job endpoints; it
  sees jobs only through `analysis_job_type`, `analysis_job_started`, `analysis_job_status`.
- **Child samples**: what VMRay extracts from a sample and analyses in turn: email
  attachments, embedded/clicked URLs, files inside archives, dropped/downloaded files.
  Listed on the parent as `sample_child_sample_ids` and, on newer servers, as
  `sample_child_relations[]` with `relation_child_sample_id` + `relation_type`.
  - `relation_type` values seen: `"Attachment"`, `"Embedded URL"`, `"Downloaded File"`
    [observed 2026-08] and `"email_attachment"`, `"email_link"` [harness]. Treat it as
    **free text**; when absent, derive: has `sample_url` or type matches /url/ → URL child,
    else file child.
  - Children can be nested (archive → inner file → dropped file). BaitBox walks the tree
    breadth-first, **depth ≤ 5 and ≤ 50 samples**, de-duplicating visited ids.
  - The recursion VMRay itself performs is capped per submission by `max_recursive_samples`
    (§3.5); `analysis_max_recursive_samples_reached: true` says the cap cut it short.
- **Verdict**: `sample_verdict` strings. BaitBox's fold (owner decision):
  - `malicious` → malicious, `suspicious` → suspicious;
  - `clean`, `not_suspicious` (older spelling), `whitelisted` (known good) → clean;
  - anything else (`unknown`, `n/a`, missing, unexpected) → **unknown, never clean**.
- **Two scores** (this cost several debugging rounds):
  - `sample_score`: 0-100 **severity**, what the VMRay UI displays. A verdict propagated
    from a child keeps `sample_score: 100` even when the sample's own evidence is weak.
  - `sample_vti_score`: 0-100 **evidence** from VTIs (20 = one of five chips, 100 = five).
    Low on a parent whose verdict came from a child.
  - Display trees with `sample_score`; use `sample_vti_score` only as "how much evidence on
    this node". Analyses carry `analysis_vti_score`.
  - `sample_verdict_reason_description` explains it, e.g. `"Raised based on a child sample."`
- **VTIs** (VMRay Threat Indicators): behaviour findings (`category`, `operation`,
  `score` 1..5, `classifications`, `analysis_ids`).
- **IOCs**: per-category indicator lists with their own verdict/severity (§1.7).
- **Classifications and threat names live on deep children** (e.g. the phishing URL inside
  a PDF inside the email). VMRay's UI aggregates them up to the sample header; a client
  must aggregate the tree itself to show the same thing.
- **Artifacts / archives**: per-analysis ZIP (§1.14, §1.15): screenshots, logs, dumps,
  extracted files, `summary_v2.json`.
- **Reports**: per-sample PDF (§1.13).
- **URL samples**: `sample_filename` is literally `"sample.url"`; the real URL is in
  `sample_url`. **Always display `sample_url`** for URL samples.
- **Look up by hash**: §1.4 (`sha256` preferred). Then §1.12 to check it is finished, then
  §1.6 + §1.7-1.10 for the result. BaitBox's result set per sample = details + IOCs + MITRE
  + VTIs + analyses, fetched in parallel; a failed sub-fetch marks the result **partial**
  (`"Partial result: IOCs, VTIs could not be fetched"`), never "none found".
- **Webif links**: `<base>/user/sample/view?id=<sample_id>`,
  `<base>/user/analysis/view?id=<analysis_id>`, `<base>/user/submission/view?id=<submission_id>`.

---

## 3. Quota, rate limits, failure modes

### 3.1 Two quota pools
- **License pool** (`/rest/quota_info`): whole account, all keys and users, reports a reset date.
- **API-key pool** (`/rest/api_key/quota`): this key only, no reset date.
- Either can be the one that blocks. A hold caused by one pool may be cleared **only** by
  headroom on **that** pool. BaitBox's bug: a failed api-key read + healthy license released a
  hold the drained key caused, and submits went straight back into "APIKey quota limit
  reached". A pool that could not be read is **not** headroom (fail closed).
- Headroom returning can be a real reset (`used` dropped) or an operator raising the limit
  (`used` kept climbing). Only the first is a reset; the API-key pool's cadence can only be
  learned by watching for it.

### 3.2 Recognising a quota refusal on submit
- **402** → quota.
- **429** → rate limit **unless** the body names quota/usage limit (VMRay's
  `"APIKey quota limit reached"` can arrive as a 429) → then quota.
- **Any other 4xx** whose body mentions quota/rate limit/usage limit → quota.
  Observed real wording: HTTP 400 `{"result":"error","error_msg":"APIKey quota limit reached"}`.
- **HTTP 200 in-body** `errors[].error_msg` with quota wording → quota.
- Known VMRay quota phrases (regex BaitBox uses, case-insensitive):
  `api[ _-]?key quota limit reached`, `quota limit reached`, `quota (exceeded|exhausted)`,
  `usage limit (reached|exceeded)`.
- Pool from the text: `api key` → api_key pool, `license` → license pool, else unknown
  (unknown = must see headroom on both pools to clear).
- **Security pitfall (#3168)**: VMRay error messages echo the submitted value
  (`Invalid sample_url: https://evil.example/quota/renew`). Matching `\bquota\b` over the raw
  text let a hostile link arm a cluster-wide quota hold. Strip verified echoes of the
  submitted URL / filename / comment / tags (raw, URL-decoded, JSON-escaped spellings)
  before classifying; VMRay's own known phrase outside every echo still counts (fail closed).

### 3.3 Rate limit
- A 429 that does not name quota is a per-minute burst limit. BaitBox holds submissions for a
  **fixed 60 s** (configurable 5 s..), never escalating, released purely by expiry.
- GETs can also return 429 or 402: classify those as **transient** on read paths too (BaitBox
  once terminalised rows on a read-path 429).

### 3.4 Quota hold and recovery (BaitBox's model; simplify for an MCP server)
- Use VMRay's reset time when present and plausible (future, not further than the max hold),
  plus a 60 s clock-skew pad.
- Otherwise back off `15 min × 2^(n-1)`, capped at **6 h**. A reset time further out than the
  cap, or in the past, is rejected in favour of the backoff.
- When a hold lapses, do not assume the quota is back: let **one** submission through as a
  re-test. Accepted → clear. Refused → next backoff step.
- Probe both quota endpoints every 5 min while held (free) to detect an early reset.
- For a single-process MCP server, an in-memory hold with these rules is enough; BaitBox's
  Postgres-row machinery exists only because it runs many workers.

### 3.5 What actually costs quota (BaitBox's production fit, 2026-11)
- VMRay charges **per report generated**, i.e. per analysis, child samples included.
- 615 of 733 reports in one prod month were `vmray_web` analyses of **child URLs** VMRay
  browsed from submitted EMLs. The EML's own analysis is static and was effectively free.
- `max_recursive_samples` is **the** lever: each browsed child URL ≈ 1 report. `0` disables
  child analysis entirely (an EML verdict then means almost nothing); useful range 1-10.
- The API-key counter moved 733 against 710 `vmray` + `vmray_web` analyses (ratio 0.97);
  1.62x if `vmray_static` is counted. So on that instance static analyses were not billed,
  even though they carry `analysis_quota_type: "report"`. Treat as instance-specific; confirm
  with VMRay support.
- A cost estimate before submitting should therefore be "1 + up to max_recursive_samples
  reports per submission", and reported to the caller.

### 3.6 Transient vs permanent vs credential
| Error | Class | What to do |
|---|---|---|
| Timeout / connection refused / reset / DNS (no HTTP status) | transient | retry later |
| 5xx, 408, 425, 429, 402 | transient | retry later (429/402 on submit → hold, §3.2-3.3) |
| 2xx not JSON (HTML / SSO / maintenance page) | transient (outage) | report "something in front of VMRay answered" |
| 2xx JSON without `data` envelope | transient (outage) | same |
| 404 without VMRay's error envelope | outage-shaped | wrong base URL or proxy |
| 401 | credential | key revoked/wrong: stop and tell the operator; not a per-item failure |
| 403 | per-record (BaitBox decision) | may be account-wide; report it |
| 404 with VMRay error envelope on sample/submission | "gone" | sample purged / submission aged out; an answer, not an outage |
| 4xx other / in-body `errors` without quota wording | permanent | don't retry the same request |
Decide from the status code and typed errors, never by matching message text (except the
deliberate quota-phrase match in §3.2).

### 3.7 Timeouts and byte caps BaitBox uses
| What | Value |
|---|---|
| Default request budget | 30 s (`ENRICHER_SANDBOX_TIMEOUT_MS`), covering headers **and** body |
| Quota reads, system_info probe | 5 s |
| PDF report, screenshot archive | 2x budget |
| Full archive listing | 3x budget |
| JSON reply cap | 8 MiB |
| Error body cap (read for classification) | 16 KiB |
| Health probe reply cap | 1 MiB |
| Raw-reply cap per diagnose read | 2 MiB; 8 MiB total; ≤ 10 samples per live walk |
| Screenshot archive | 64 MiB; 2,000 entries; 2 MB per PNG; ≤ 20 kept |
| PDF report | 256 MiB, metered while streaming |
| Full archive listing | 128 MiB; 10,000 entries |
- Body-read pitfall: Node `fetch` resolves on **headers**. Keep the abort timer armed until
  the body is consumed, or a headers-then-stall upstream hangs the caller forever.
- Always consume or discard the body on early exits (non-2xx returns), or the connection
  slot stays pinned.
- Zone-less reset timestamps: `Date.parse("2026-08-01T00:00:00")` is **local time** in V8
  and `(UTC)` labels are ignored. Strip the label, normalise `"YYYY-MM-DD HH:MM"` to ISO,
  append `Z`. An epoch beyond the Date range makes `toISOString()` throw; guard it.

### 3.8 Polling cadence
- Analyses usually settle within about an hour.
- BaitBox re-polls by age since submit: every tick (~1 min) under 10 min, every 5 min under
  1 h, every 15 min under 6 h, hourly after. It gives up after **24 h** (keeps the ids so a
  later manual re-check can still collect a late verdict).
- Polling and result reads cost no quota.
- For an MCP server: prefer a `get_submission_status` tool the agent calls again, or a
  bounded `wait_seconds` (e.g. ≤ 120 s) server-side poll, never an unbounded wait.

### 3.9 Wrong assumptions BaitBox had to fix (checklist)
1. A 2xx is a VMRay answer → no, check the envelope (§0).
2. Unknown hash → 404 → no, it is `200 data: []`.
3. Any 404 = not found → no, only with VMRay's error envelope.
4. A sample found by lookup has a verdict → no, check its submissions (§1.12).
5. `sample_score` and `sample_vti_score` are the same thing → no (§2).
6. URL sample filename is meaningful → no, it is `sample.url`; use `sample_url`.
7. Threat names/classifications are on the root sample → mostly on deep children.
8. `unknown` verdict = clean → no.
9. A healthy license clears an api-key hold → no (§3.1).
10. A quota word in the error text = quota → not if it is the echo of user content (§3.2).
11. 429 always = quota → no, burst limit unless the body says quota.
12. Read-path 429/402 are permanent → no, transient.
13. Zone-less timestamps are local → no, UTC.
14. Backfilling screenshots / resyncing burns quota → no, reads are free.
15. Static analyses are billed → apparently not on the key counter (instance-specific).
16. Byte caps bound ZIP parsing → no, also cap the declared entry count and per-entry size.
17. index.log hashes can be trusted → no, hash the bytes.
18. An empty-file hash is a valid lookup key → no, refuse it.
19. `submission_has_errors` = failed → not within the first hour.
20. Array fields are arrays → validate shapes; a string arrived once.

---

## 4. Configuration names BaitBox uses (names only)

Connection:
- `ENRICHER_SANDBOX_URL`: VMRay base URL (trailing slashes trimmed; `/rest/...` appended).
- `ENRICHER_SANDBOX_KEY`: API key. Supports Docker secrets: a value starting with `/` is a
  file path whose contents are the key.
- `ENRICHER_SANDBOX_INSECURE`: skip TLS verification (self-signed/internal CA). Boolean,
  default false.
- `ENRICHER_SANDBOX_TIMEOUT_MS`: request budget (default 30000; invalid → default + warn).
- `ENRICHER_SANDBOX_USER_AGENT`: User-Agent override.

Shared transport (global, not VMRay-specific):
- `HTTP_PROXY` / `HTTPS_PROXY` (+ lowercase), `NO_PROXY` (+ lowercase): proxy routing.
- `CA_BUNDLE`: path to an extra CA bundle.
- `HTTP_TRANSPORT_TIMEOUT_MS`: transport ceiling (default 900000) that must exceed any
  request budget, or the transport aborts first.
- `HTTP_MAX_CONNECTIONS`: connection pool size (default 20).

Submission behaviour:
- `ENRICHER_SANDBOX_ANALYZER_MODE`: `analyzer_mode` sent on every submit (unset = account default).
- `ENRICHER_SANDBOX_MAX_RECURSIVE_SAMPLES`: `max_recursive_samples` sent on every submit
  (`0..1000`, unset = not sent).
- Tags come from YAML config (`tags`), not env.

Quota / limits (BaitBox-specific, useful defaults for the MCP server):
- `ENRICHER_SANDBOX_QUOTA_HOLD_BASE_MS` (900000), `ENRICHER_SANDBOX_QUOTA_MAX_HOLD_MS`
  (21600000), `ENRICHER_SANDBOX_RATE_LIMIT_HOLD_MS` (60000), `ENRICHER_SANDBOX_QUOTA_PROBE_MS`
  (300000), `ENRICHER_SANDBOX_UNBILLED_ANALYZERS` (`vmray_static`),
  `ENRICHER_SANDBOX_REPORT_MAX_BYTES`, `ENRICHER_SANDBOX_SCREENSHOT_MAX_BYTES`,
  `ENRICHER_SANDBOX_SCREENSHOT_MAX_ARCHIVE_BYTES`, `ENRICHER_SANDBOX_SCREENSHOT_MAX_COUNT`,
  `ENRICHER_SANDBOX_MAX_ANALYZING_HOURS` (24).

Suggested names for the standalone server: `VMRAY_URL`, `VMRAY_API_KEY` (file-path
support), `VMRAY_INSECURE_TLS`, `VMRAY_TIMEOUT_MS`, `VMRAY_ALLOW_SUBMIT` (default **off**),
`VMRAY_MAX_RECURSIVE_SAMPLES`, `VMRAY_ANALYZER_MODE`, `VMRAY_DEFAULT_TAGS`, plus the global
proxy/CA variables.

---

## 5. Proposed MCP tool list

Every tool: validate inputs with zod; bound every list; return `truncated: true` + `total`
when cut; set `readOnlyHint`; return VMRay's webif links so a human can open the sample;
never echo the API key or full request URLs into errors.

### (a) Read-only lookups (`readOnlyHint: true`, no quota)

| Tool | Purpose | Inputs | Endpoint(s) | Bounds |
|---|---|---|---|---|
| `vmray_status` | Connectivity, version, both quota pools, any active local hold | none | `system_info`, `quota_info`, `api_key/quota` | 5 s timeouts; report each pool as `ok` / `unreadable (why)` separately |
| `vmray_lookup_hash` | Is this file known? verdict + scores + finished? | `hash` (32/40/64 hex), `hash_type?` (inferred from length) | `sample/{type}/{hash}`, then `submission/sample/{id}` | refuse the empty-file digest; `{found:false}` on `data: []`; mark `pending` when no submission finished |
| `vmray_lookup_url` | Is this URL known? | `url` (http/https, ≤ 2048 chars) | `sample?sample_url=` (+ `submission/sample/{id}`) | 400 on that path = "URL lookup not supported on this deployment" |
| `vmray_get_sample` | Sample header: verdict, `sample_score`, `sample_vti_score`, type, filename/URL, threat names, classifications, verdict reason, child ids + relations, webif link | `sample_id` | `sample/{id}` | existence probe: VMRay-envelope 404 → `{error:'Sample not found'}` |
| `vmray_get_sample_iocs` | IOCs grouped by category | `sample_id`, `verdicts?` filter (default malicious+suspicious), `limit_per_category` (default 50, max 500) | `sample/{id}/iocs` | per-category `truncated` + `total` |
| `vmray_get_sample_vtis` | VTIs (behaviours) | `sample_id`, `min_score?`, `limit` (default 100) | `sample/{id}/vtis` | `truncated` |
| `vmray_get_sample_mitre` | ATT&CK techniques | `sample_id`, `limit` | `sample/{id}/mitre_attack` | `truncated` |
| `vmray_get_sample_analyses` | Analyses: analyzer (Dynamic/Web/Static), job type, VM, platform, verdict, VTI score, duration, quota type, recursion-cap flag | `sample_id`, `limit` (default 50) | `analysis/sample/{id}` | redact `analysis_user_email` by default; `truncated` |
| `vmray_get_sample_tree` | Child-sample tree with relation types, per-node verdict/score, aggregated threat names + classifications | `sample_id`, `max_depth` (default 3, max 5), `max_nodes` (default 25, max 50) | `sample/{id}` per node (BFS, de-duplicated) | `truncated` when caps hit; per-node failures listed, never dropped silently |
| `vmray_get_result` | One-call summary: details + IOCs + VTIs + MITRE + analyses, with a `partial: [...]` list of failed sub-fetches | `sample_id` or `hash` | 6-10 in parallel | sub-limits as above; total reply cap (e.g. 256 KiB) |
| `vmray_get_submission` | Poll one submission | `submission_id`, `wait_seconds?` (0-120) | `submission/{id}` | bounded server-side wait with the backoff of §3.8; report `has_errors` honestly |
| `vmray_list_sample_submissions` | All submissions of a sample (who's still running) | `sample_id`, `limit` | `submission/sample/{id}` | `truncated` |
| `vmray_get_screenshots` | Screenshot list (filename, sha256, taken_at) and optionally image content | `analysis_id`, `include_images?` (default false), `max_images` (default 3, max 10) | `analysis/{id}/archive?filenames=screenshots/*` | all ZIP caps of §1.14; return images as MCP image content only when asked |
| `vmray_get_report_pdf` | PDF report as a resource/blob or saved file path | `sample_id` | `sample/{id}/report` | streaming byte cap; consider returning size + a resource URI rather than inline bytes |
| `vmray_list_archive` | File names + sizes in a full analysis archive | `analysis_id`, `limit` (default 200, max 500) | `analysis/{id}/archive` | 128 MiB, 10k entries; names only |
| `vmray_get_archive_file` (optional, later) | Bounded excerpt of one archive file, e.g. `summary_v2.json` | `analysis_id`, `path`, `max_bytes` (≤ 256 KiB) | `analysis/{id}/archive` (optionally `?filenames=<path>`) | path allow-list or glob validation; text only |

Resources worth exposing: `vmray://sample/{sample_id}`, `vmray://submission/{submission_id}`,
`vmray://quota`.

### (b) Tools that submit, spend quota or mutate (`readOnlyHint: false`, `destructiveHint: false`, gated)

| Tool | Purpose | Inputs | Endpoint(s) | Required safeguards |
|---|---|---|---|---|
| `vmray_submit_url` | Detonate a URL | `url`, `comment?`, `tags?`, `analyzer_mode?`, `max_recursive_samples?`, `check_existing` (default true), `confirm: true` | lookup (§1.5) first, then `POST sample/submit` with `sample_url` | off unless `VMRAY_ALLOW_SUBMIT`; lookup first and return the existing sample instead of resubmitting unless `force: true`; quota pre-check (both pools) and local hold; report the expected cost (1 + recursion); classify refusals per §3.2 with echo stripping |
| `vmray_submit_file` | Detonate a file | `file` (base64 content or an allowed local path), `filename`, same options, `confirm: true` | lookup by sha256 first, then `POST sample/submit` with `sample_file` | same as above + an upload size cap; compute sha256 locally and refuse the empty file; warn if VMRay's `sample_sha256hash` differs |
| `vmray_quota_recheck` (optional) | Force a fresh read of both pools and clear/keep the local hold | none | `quota_info`, `api_key/quota` | read-only to VMRay, but changes the server's hold state, so mark it non-read-only |

Not proposed until verified live: re-analysis, delete sample/submission, tag edits, any
admin endpoint. BaitBox never exercised them, so their shapes and quota cost are unknown.

Prompts worth shipping: `triage_hash` (lookup → result → tree → summarise),
`explain_verdict` (verdict reason + top VTIs + child that raised it), `hunt_iocs`.

---

## 6. BaitBox MCP conventions worth keeping

1. **Existence probe first** (`src/mcp/tools/get-email-verdict.ts`, guard
   `tests/mcp-existence-probe-guard.test.ts`): a per-object tool checks the object exists
   before anything else and answers `{error:'<Thing> not found'}`; "exists but no result yet"
   is a different answer (`{scored:false}`) and the two are never conflated. For VMRay:
   `{error:'Sample not found'}` vs `{found:true, pending:true, submission_id}`.
2. **Bounded limits + `truncated`** (`src/mcp/tools/search-by-ioc.ts`): `limit` in the zod
   schema with a default and a max, pushed into the work; hard per-source row caps; every
   reply says `truncated`, `total`, `returned`. Short/broad inputs refused with `isError: true`.
3. **`readOnlyHint` on every tool** (`annotations: { readOnlyHint: true }` in each
   `server.registerTool(...)`); the one mutating BaitBox tool is gated and audited
   (`submit_arbiter_correction`). The assistant only exposes read-only tools
   (`tests/assistant-tool-allowlist-guard.test.ts`).
4. **One PII-safe log line per call** (`src/mcp/request-log.ts`): installed once, settles on
   the response `close` event so every exit path logs exactly once: method, tool name,
   status, JSON-RPC code, duration, reply size, username. Never arguments, results, bodies,
   addresses, hashes from user input, or URLs.
5. **Read audit through one wrapper** (`src/mcp/audit-reads.ts`): wraps `registerTool` /
   `registerResource` before anything registers, so new tools are covered automatically;
   records tool name + validated ids + counts, never caller-supplied text. For VMRay: always
   audit submissions (who, what kind, sample id returned).
6. **Stateless Streamable HTTP** (`src/mcp/transport.ts`): a new server + transport per POST,
   both closed on response `close` (registered before the first await); GET/DELETE answer
   405 JSON-RPC; body-parse errors answered as JSON-RPC errors; a readiness gate answers 503
   with `Retry-After` when the backend is down. Access gate mounted on the router.
7. **Compact JSON replies + tolerant parsing** (`src/mcp/json.ts`): `mcpJson()` compact by
   default (pretty via env); a malformed field degrades to a fallback instead of failing the
   whole page; never log the raw value or the parse error message (it embeds the input).
8. **SKILLS.md generated from the live registry** (`src/mcp/skills-doc.ts`,
   `src/mcp/skills-formats.ts`, `docs/mcp-skills.md`): a hand-written narrative (domain
   model, when to use each tool, workflows, pitfalls, answer style) plus a reference section
   generated from a real `createMcpServer()` (titles, descriptions, zod → JSON Schema
   parameter tables, resources, prompts). Tools the narrative doesn't mention are listed as a
   visible gap; `tests/mcp-skills-doc.test.ts` fails when a new tool isn't named. Download
   formats: `.md`, system-prompt `.txt`, Agent Skill zip (`SKILL.md` + `REFERENCE.md`),
   Claude Desktop `mcp-remote` snippet, LibreChat YAML.
9. **ESM interop** (`src/mcp/esm-import.ts`): only needed because BaitBox is CommonJS; a new
   project should simply be ESM.
10. **Tool descriptions are the reference**: each description states the reply contract
    (error shapes, `truncated`, what "unknown" means, which score is which). For VMRay, put
    the `sample_score` vs `sample_vti_score` and `sample.url` facts directly in the tool
    descriptions.
