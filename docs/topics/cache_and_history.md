# Local cache and history

> Why some answers say source: cache, what is cached, how to force a live read.

- Finished VMRay objects (a sample whose analysis is finished, its VTIs, IOCs, analyses, a finished submission,
  the hash → sample mapping) are kept in the server's local cache. A repeat question is then answered without a
  VMRay call: the reply says `source: "cache"` and `fetched_at` (when it was read from VMRay).
- Never cached: anything still being analysed, an unknown hash (it may be submitted a minute later), quota
  readings, failed or unrecognised replies.
- Cached entries expire (default 24 hours). Pass `fresh: true` to read VMRay live, e.g. after a re-analysis.
- The server also keeps a local history of what was looked up and submitted through it, and an audit trail of
  every submission and change (who, when, which tool, the ids; never the arguments themselves).
- Read them with the `local` tools (no VMRay call): `search_local_history` (who fetched or submitted what, when;
  verdicts there are snapshots), `get_cache_stats` (what the cache holds, its TTL and age), `list_audit_log` (your
  own audited calls; an audit admin sees everyone's). "Not in the history" says nothing about VMRay.
