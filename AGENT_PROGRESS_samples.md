# Agent progress — samples + quota groups (branch tools/samples)

## Done
- Foundation change (own commit 0d0e590): `Sample.parent_sample_ids` in src/vmray/types.ts.
- samples: get_sample_by_url, list_samples, get_sample_tree, get_sample_threat_names (get_sample existed).
- quota: get_quota (quota_info + api_key/quota object|list + billing_info + system_info 403-tolerant + local hold).
- New files only: src/vmray/api/sample-lists.ts, src/vmray/api/billing.ts, src/tools/shared/sample-rows.ts,
  tests/helpers/fake-vmray-samples.ts (plugs in via fake.route(), fake-vmray.ts untouched),
  docs/topics/samples_and_children.md.
- Tests: one file per tool + get-sample-hash-types (md5/sha1). typecheck, lint, 148/148 jest green.

## Doing
- nothing

## Next (owner / integration)
- TOOLS-PLAN.md not edited (shared file): mark the five tools built when merging.
- Live checks: /rest/sample list + /rest/sample/type/{t} path filter (T confidence), billing_info shape.
