# VMRay MCP server: overview

> What this server is, how the tools fit together, and what it cannot do.

This server gives you access to a **VMRay** malware-analysis sandbox. VMRay runs files and URLs in instrumented
virtual machines and browsers and reports what they did: a verdict, scores, behaviour findings (VTIs), indicators
(IOCs), MITRE ATT&CK techniques, screenshots and reports.

Every call runs **as the signed-in user** and is written to the server's audit log. The server talks to VMRay with
its own API key; your sign-in token is never passed on.

## What you can do
- **Look things up (free)**: `get_sample { hash }` or `get_sample { sample_id }` for the verdict and scores of a file or
  URL VMRay already knows. Other read tools give the behaviour, indicators, child samples, analyses and screenshots.
- **Submit (costs quota, only when enabled)**: `submit_url` detonates a URL. Submitting is switched off unless the
  operator enabled it, and every submission needs `confirm: true` after you asked the user.
- **Read the docs**: `get_documentation { topic }`. Topics: verdicts_and_scores, identifiers, errors,
  quota_and_cost, submitting, cache_and_history.

## How to chain the tools
1. A hash or sample id from the user → `get_sample`.
2. `pending: true` → the analysis is still running: `get_submission { submission_id: <pending_submission_id> }`
   until it says finished, then `get_sample { sample_id, fresh: true }`.
3. Explain a verdict → the sample's VTIs and its child samples (verdicts often come from a child, e.g. the link
   inside a PDF inside an email).
4. `follow_up` lists the calls that usually come next; `next` (on replies that page) is the literal call for the
   next page, or null when there is no more.

## What it cannot do
- Change VMRay configuration, users or quotas.
- Fetch files from the internet for you (no "submit by download URL": that would let the server be pointed at
  internal addresses).
- Guarantee that "clean" means safe: a sandbox sees one run in one environment.
