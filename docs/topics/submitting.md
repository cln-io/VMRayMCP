# Submitting safely

> When to submit, how to confirm, what the submit tools need and return.

1. **Look up first.** `get_sample { hash }` for a file. The submit tools also look up before submitting and
   return the existing sample instead; pass `reanalyze: true` only when the user wants a fresh analysis (it spends
   quota; `submit_url` also takes `force: true`, which skips the lookup but lets VMRay's cache answer).
2. **Ask the user.** Submitting spends quota and sends the URL or file to the sandbox. Say what will be submitted
   and the expected cost (`1 + max_recursive_samples` reports at most), then call with `confirm: true`.
3. **Keep `max_recursive_samples` low** unless the user needs the children analysed.
4. **Poll.** The reply carries `submission_id`: call `get_submission { submission_id }` until it is finished
   (minutes, up to an hour), then `get_sample { sample_id }`.
5. **Never loop on errors.** A submission is never retried by the server (a lost reply may already have spent
   quota). On `quota_exceeded` or `rate_limited` wait `retry_after_sec`.

Submit tools exist only when the operator enabled them (and you have the submit permission). File submission takes
the file's bytes from the conversation (base64, size-capped); the server never downloads a file from a URL for
you.
