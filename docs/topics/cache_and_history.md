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
