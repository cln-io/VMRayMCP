# Agent progress — media group

Branch `tools/media`, worktree `.claude/worktrees/media`.

## Done
- worktree + node_modules symlink; baseline `npm test` green (105).
- Design decided:
  - ZIP: own pure-JS central-directory reader `src/util/zip-reader.ts` (node:zlib inflateRawSync with
    maxOutputLength, stored + deflate only, no ZIP64, no encryption, entry-count cap before parsing, per-entry
    declared-size cap before inflating, CRC32 check, unsafe names refused). No new package.
  - Media replies are NOT cached (foundation cache rule: binaries never cached; CACHE_KINDS closed).
  - Screenshot tools read `GET /rest/analysis/{id}/archive?filenames=screenshots/*` only; member names from a
    closed regex allow-list (`screenshots/<n>.(png|jpg|jpeg)`, `screenshots/index.log`).
  - get_analysis_file: closed enum of archive paths; get_sample_report: PDF size/sha256 only, never inlined.

## Doing
- implementation

## Next
- tests, docs topic, typecheck/lint/test, push
