# Submit options and their cost

> What submit_url, submit_file, submit_email and reanalyze_sample accept, what each option costs, and what is never offered.

All submit tools exist only when the operator enabled the `submit` group; every call needs `confirm: true` after you
asked the user, and is audited. A submission is sent once and never retried.

## The tools
- `submit_url { url }`: a web page. Looked up first (free); a known URL is returned instead of submitted.
- `submit_file { content_base64, filename }`: a file whose bytes you have in the conversation, as standard base64.
  The server computes the sha256 and looks it up first (free): when VMRay already has the file you get the existing
  sample (`submitted: false`, `analysis_state` finished / in_progress) and nothing is spent.
- `submit_email { eml_base64, filename? }`: a raw email (.eml); it must start with mail headers. Attachments and links
  become child samples. Same pre-lookup as files.
- `reanalyze_sample { sample_id }`: a URL sample analysed again. VMRay has no re-analysis endpoint and this server
  keeps no file bytes, so a FILE sample is re-analysed with `submit_file` / `submit_email` and `reanalyze: true`.

The server never downloads a file from a URL for you. The size limit of a file is stated in the error when a file is
too large.

## Options (all optional, all bounded)
| option | effect | cost |
|---|---|---|
| `max_recursive_samples` | children (extracted files, followed links) VMRay may analyse; default low, server cap | **the main lever**: about one report per child |
| `max_jobs` | at most this many analysis jobs (1-10); omitted = the account's job rules decide | caps spend |
| `analyzer_mode` | `reputation`, `reputation_static`, `reputation_static_dynamic`, `static_dynamic`, `static` | modes with `dynamic` run the sandbox (report quota) |
| `archive_password`, `document_password` | open encrypted archives / documents (files and emails only) | none |
| `tags` | up to 10, letters digits `_ . : -`; the server adds its own marker tag | none |
| `comment` | up to 200 characters, one line; the server prefixes who submitted | none |
| `reanalyze` | analyse again although VMRay has the sample; skips the pre-lookup | **spends again**. VMRay marks it deprecated: the API key's Analysis Caching may still answer from cache |

Never offered: webhooks, sharing hashes with third parties (`shareable`), triage switches (`known_malicious`,
`known_benign`), analysis timeouts / network schemes (`user_config`), prescripts and hand-picked VMs
(`jobrule_entries`). An argument the tool does not list is refused, never silently dropped.

## The reply
`sample_id`, `submission_id` (all ids also in `sample_ids` / `submission_ids`), `jobs_created` and `jobs` (null =
VMRay did not say), `no_jobs_created: true` when VMRay's cache answered (nothing new runs: read the existing results),
`cost_estimate`, `quota.hold` (the server's local submission hold) and `follow_up`: poll
`get_submission { submission_id }` until finished, then `get_sample { sample_id }`.
