# Agent progress — samples + quota groups (branch tools/samples)

## Done
- Worktree + branch; foundation read.
- Foundation change (own commit): `Sample.parent_sample_ids` in src/vmray/types.ts (needed by get_sample_tree).

## Doing
- samples: get_sample_by_url, list_samples, get_sample_tree, get_sample_threat_names; quota: get_quota.

## Next
- tests/helpers/fake-vmray-samples.ts (routes plugged in through fake.route()), one test file per tool.
- typecheck + lint + test, push tools/samples.
