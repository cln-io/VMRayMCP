# Errors

> Every error code, whether to retry, and what to tell the user.

A failed call returns `isError: true` with `{ error, message, retryable, retry_after_sec?, detail? }`.

| error | meaning | what to do |
|---|---|---|
| `invalid_argument` | an argument is wrong or missing | fix it; never retry unchanged |
| `not_found` | VMRay does not know the object (unknown hash, purged sample) | tell the user; do not guess |
| `confirmation_required` | a submit/manage tool without `confirm: true` | ask the user, then call again with `confirm: true` |
| `forbidden` | you lack the permission for this tool | tell the user to ask an administrator |
| `unsupported` | this VMRay does not offer the function | use another route (e.g. a hash instead of a URL) |
| `quota_exceeded` | VMRay quota used up, or a local hold after a quota refusal | wait `retry_after_sec`; do not resubmit in a loop |
| `rate_limited` | VMRay asked to slow down | wait `retry_after_sec` |
| `upstream_unavailable` | VMRay unreachable, or a proxy/maintenance page answered | retry later; it is not "no result" |
| `upstream_auth` | VMRay refused the server's API key | tell the user an operator must fix it |
| `upstream_forbidden` | VMRay refused this object for the server's key | tell the user |
| `upstream_rejected` | VMRay said the request is invalid (`detail.vmray_message`) | do not resend unchanged |
| `upstream_too_large` | the reply is larger than the server accepts | ask for less |
| `timeout` | no complete answer in time | retry once |
| `audit_unavailable` | the server could not record the change, so it did not attempt it | retry shortly; nothing was sent to VMRay |
| `internal_error` | a bug in this server | report it |

An outage is never "nothing found": when `upstream_unavailable` or `timeout` comes back, say the data could not be
read, not that there is none.
