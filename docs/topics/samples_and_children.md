# Samples, child samples and lists

> How to find a sample (hash, id, exact URL), walk its child samples, and page through lists without missing any.

- **Find one sample**: `get_sample` takes a `sample_id` or a hash (md5 32, sha1 40, sha256 64 hex characters; the type
  is read from the length). `get_sample_by_url` takes the **exact** URL: VMRay matches the string, so a different
  scheme, a trailing slash or another query is a different sample. Unknown = error `not_found` (never "clean").
- **Child samples** are what VMRay extracted while analysing: email attachments, URLs in a mail or page, archive
  members, dropped files. A parent's verdict is often raised by a child ("Raised based on a child sample").
  `get_sample_tree` walks them breadth first (depth ≤ 4, ≤ 50 nodes); each node names its `parent_sample_id` and
  `relation_type` (VMRay's own free text, passed through unchanged). A sample reached twice (a cycle, or two parents)
  is shown once, with `also_child_of`.
- **Threat names and classifications**: `get_sample_threat_names` separates the sample's own from its children's.
  Empty lists mean VMRay named nothing; that is not a clean verdict.
- **Lists are bounded and oldest first**: `list_samples` returns at most 100 samples by ascending `sample_id`.
  `next` is the exact next-page call (`after_id` = the last id shown); `null` means VMRay has no more. The total is
  never counted (`total_is_lower_bound`). A page cut to fit the reply size keeps a prefix, so `next` skips nothing.
- **The most recent samples**: `list_samples { order: "newest", limit: N }` in one call. Newest first is one page
  (no `next`; raise `limit` up to 100 for more). VMRay 2026.4.0 sorts samples and submissions newest first; on
  other versions the server checks the reply really comes back descending, and answers `unsupported` otherwise
  (then use `list_submissions_finished { from, to }` over a recent window). Never page from the oldest to find the newest.
- **Pending**: a node or sample with `pending: true` is still being analysed; its verdict can still change.
- **Not available**: listing by creation date range (unverified on VMRay; not built).
