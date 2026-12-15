# Screenshots and reports

> How to see what a sample showed on screen, read report files, and check the PDF report.

All of these are free reads in VMRay (they never spend quota). They never return the sample itself or files it
dropped: those are live malware and are not available through these tools.

## Screenshots
1. Find the analysis: `list_analyses { sample_id }` (dynamic runs have screenshots; static and reputation-only
   runs do not).
2. `list_analysis_screenshots { analysis_id }` lists the frames: `index`, `taken_at`, size, and `duplicate_of`
   (the same screen again: long runs repeat frames many times). No image bytes.
3. `get_analysis_screenshots { analysis_id, indexes: [..] }` returns those frames as images after the JSON
   block; without `indexes` it walks the frames from `offset`, skipping repeats (`distinct: true`, the default).
   A few images per call (the server's cap, usually 5) and a byte budget per reply: when `truncated: true`,
   `next` is the exact call for the rest. Frames that are not PNG/JPEG, too large, encrypted or damaged are listed
   under `skipped` with the reason, never returned.
- `available: false` = VMRay has no screenshots for that analysis (or the id is unknown: check `get_analysis`).
- `ignored_entries` / `ignored_shapes`: archive members that are not frames (never read), with their name patterns
  (digits shown as `<n>`); `total: 0` with ignored entries = the archive is laid out differently: open `web_url`.

## Report files
`get_analysis_file { analysis_id, path }` reads one report file out of the analysis archive. Only these paths:
`additional/vti_result.json`, `additional/yara_result.json`, `logs/stix-report.xml` (STIX 1). The behaviour summary
(`summary_v2.json` / `summary.json`) is read by `get_analysis_summary { analysis_id }`, as a digest by section.
- JSON: first call without `section` to see the top-level keys and their sizes; then `section: "<key>"` or a
  dotted path like `section: "a.b"`; arrays are paged with `offset` / `limit`.
- XML: 12 000 characters per call from `offset`; `next_offset` continues.
- `not_found` = the analysis has no such file (or the analysis id is unknown: check `get_analysis`). A web analysis
  may have no `vti_result.json`; its VTIs come from `get_sample_vtis { analysis_id }` (`vti_source` says whether
  VMRay's per-analysis read or the sample's VTIs naming that analysis served them).

## PDF report
`get_sample_report { sample_id }` checks the PDF report VMRay generated: `available`, `bytes`, `sha256`. The PDF is
never sent through the chat; `how_to_get` tells the user where to download it (the VMRay web UI at `web_url`).

## Not cached
Screenshots, report files and the PDF are read from VMRay on every call (the local cache keeps only finished JSON
objects, never images or files), so they always reflect VMRay's current state.
