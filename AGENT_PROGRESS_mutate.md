# Agent progress — groups submit, tags, delete (branch tools/mutate)

## Done
- foundation (own commit 93dc919): client.mutate (POST without form / DELETE, never retried, `{result:'ok'}`
  envelope with optional data); registry: identity keys (sample_sha256, submission_created) + ToolError.detail ids
  into the audit row. CONTRACT §6/§8 lines for both.
- submit: shared.ts (closed bounded option set, hold + settle), file-submit.ts (base64 cap, filename, EML sniff,
  sha256 pre-lookup), submit_file, submit_email, reanalyze_sample (URL samples only), submit_url + max_jobs/reanalyze.
- api: submit.ts (b64 filename, max_jobs, passwords as stripped echoes, reanalyze, jobs, "no jobs were created"),
  new manage.ts (tags, delete, analysis read).
- tags: add_tag / remove_tag. delete: delete_submission.
- tests: fake-vmray-mutate.ts, mutate-safety (matrix), submit-file, manage-tools, client-mutate. 227 green.
- docs/topics: submit_options.md, tags_and_delete.md.

## Next
- nothing; final report.
