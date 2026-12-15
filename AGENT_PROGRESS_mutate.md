# Agent progress — groups submit, tags, delete (branch tools/mutate)

## Done
- worktree + branch set up; baseline tests green (105).

## Doing
- foundation: client gets a never-retried POST/DELETE without a form (`mutate`), envelope `{result:'ok'}` with
  optional data; registry copies identity keys (sample_sha256, submission_created) and error-detail ids into the
  audit row.

## Next
- submit: shared submit helper, submit_file, submit_email, reanalyze_sample, submit_url extended (max_jobs, reanalyze).
- tags: add_tag, remove_tag. delete: delete_submission.
- fake routes in tests/helpers/fake-vmray-mutate.ts; tests per tool; docs/topics.
- typecheck, lint, test; push.
