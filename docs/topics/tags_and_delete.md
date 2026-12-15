# Tags and deleting submissions

> add_tag / remove_tag on analyses and submissions, and delete_submission with its limits.

These tools exist only when the operator enabled the `tags` / `delete` groups. Every call needs `confirm: true`,
is audited (with the ids acted on) and is sent once, never retried.

## Tags
- `add_tag { analysis_id | submission_id, tag }` (exactly one id), `remove_tag { … }`. Tags: 1-64 letters, digits, `_ . : -`.
- The target is read first; when it already shows the wanted state nothing is sent (`changed: false`).
- Tags are shared VMRay data: colleagues see them. No quota is spent.
- The server's own marker tag (what it adds to every submission) cannot be added by hand: it decides what
  `delete_submission` may delete.

## delete_submission
- `delete_submission { submission_id }` is **irreversible**. Tell the user plainly before calling.
- Only submissions made through this server (carrying its marker tag) and already finished can be deleted.
- What VMRay removes together with a submission (its analyses, reports, possibly the sample) is **not documented**,
  and this tool has **not been verified against a live VMRay**. Afterwards `get_submission` / `get_sample` show
  what is left.
- If the reply was lost (timeout, 5xx) the error says the delete MAY have happened: check with `get_submission`
  before trying again.
- Deleting samples or analyses, cancelling jobs and overriding verdicts are not offered.
