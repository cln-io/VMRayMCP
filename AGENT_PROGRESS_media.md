# Agent progress — media group

Branch `tools/media`, worktree `.claude/worktrees/media`.

## Done
- Tools: `list_analysis_screenshots`, `get_analysis_screenshots`, `get_analysis_file`, `get_sample_report`
  (`src/tools/media/`), shared `src/tools/shared/screenshots.ts`, endpoint `src/vmray/api/media.ts`,
  ZIP reader `src/util/zip-reader.ts` (pure JS over node:zlib, no new package).
- Media replies are NOT cached (foundation rule: binaries never cached).
- Tests: `tests/util/zip-reader.test.ts`, `tests/tools/analysis-screenshots.test.ts`,
  `tests/tools/analysis-file-and-report.test.ts`; fixtures `tests/helpers/fake-vmray-media.ts` (plugs into
  FakeVmray via its existing `route()` seam; fake-vmray.ts unchanged).
- Doc topic `docs/topics/screenshots_and_reports.md`.
- typecheck, lint, test (146) green.

## Skipped
- `GET /rest/analysis/{id}/archive/screenshots` (≥ 2023.4): reply format not documented; the
  `?filenames=screenshots/*` ZIP covers it.
- `report/report.pdf`, `report/stix-report-2-1.json`, `additional/analysis.pcap`: not in the plan's allow list
  (pcap = network capture of malware traffic; STIX 2.1 seen only in a commented-out call).

## Next
- nothing (owner: merge; overview.md topic list mentions are left to the briefing agent)
