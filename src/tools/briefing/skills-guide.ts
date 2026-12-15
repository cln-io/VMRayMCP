/**
 * The hand-written guidance of SKILLS.md, per tool: which task it serves and one line of advice. Every tool of
 * docs/TOOLS-PLAN.md has an entry here by its planned name (tests/briefing/skills-doc.test.ts parses the plan and
 * holds the two equal), and every tool in the live registry must have one too: a registered tool without an entry
 * is listed under "Tools without narrative guidance" in the document itself and fails the test.
 *
 * The narrative (skills-doc.ts) renders only the entries of tools the caller actually has, so a disabled group's
 * tools never appear in the briefing.
 */
import type { ToolGroup } from '../../groups.js';

export type Task = 'lookup' | 'progress' | 'behaviour' | 'media' | 'quota' | 'submit' | 'manage' | 'downloads' | 'local' | 'briefing';

export const TASK_TITLES: Record<Task, string> = {
  lookup: 'Is it known? What is it? (samples, free)',
  progress: 'Is it finished? (submissions, analyses, jobs, free)',
  behaviour: 'What did it do? (behaviour, indicators, techniques, free)',
  media: 'Show me (screenshots, report files, free)',
  quota: 'How much quota is left? (free)',
  submit: 'Submit or re-analyse (SPENDS QUOTA, confirm first)',
  manage: 'Tags and deletion (changes VMRay, confirm first)',
  downloads: 'Sample bytes (LIVE MALWARE, audited)',
  local: 'This server\'s own records (no VMRay call)',
  briefing: 'Help and documentation',
};

export const TASK_ORDER: readonly Task[] = ['lookup', 'progress', 'behaviour', 'media', 'quota', 'submit', 'manage', 'downloads', 'local', 'briefing'];

export interface ToolGuide {
  group: ToolGroup;
  task: Task;
  /** One or two sentences: when to use it and the one fact that matters. Name other tools in backticks. */
  text: string;
}

export const TOOL_GUIDE: Readonly<Record<string, ToolGuide>> = {
  // samples
  get_sample: { group: 'samples', task: 'lookup', text: 'The first call for any hash (md5/sha1/sha256) or sample_id: verdict, `score` (severity), `vti_score` (evidence on this sample), threat names, child sample ids, `pending`, `web_url`. Unknown hash = `not_found` (VMRay has never seen it: that is not "clean").' },
  get_sample_by_url: { group: 'samples', task: 'lookup', text: 'Is this URL already known to VMRay? The URL sample, free. `unsupported` on older VMRay versions: then `search_submissions`.' },
  list_samples: { group: 'samples', task: 'lookup', text: 'Samples as a bounded page, oldest first and paged with `after_id`; the most recent N in ONE call with `order: "newest", limit: N` (one page; `unsupported` = this VMRay cannot sort newest first). Filter by exact type. For browsing, not for finding one hash: use `get_sample` for that.' },
  get_sample_tree: { group: 'samples', task: 'behaviour', text: 'The child-sample tree (attachments, extracted URLs, dropped files) with each node\'s verdict. Use it to explain a parent\'s verdict: it usually comes from a child.' },
  get_sample_threat_names: { group: 'samples', task: 'behaviour', text: 'Threat names and classifications of one sample (small). They mostly sit on deep children.' },
  // analyses
  get_submission: { group: 'analyses', task: 'progress', text: 'One submission: finished or not, its sample, its analyses. Poll this after a submit (or when `get_sample` says `pending: true`) until `finished`.' },
  list_submissions: { group: 'analyses', task: 'progress', text: 'Submissions as a bounded page, optionally of one sample or one parent submission ("who submitted this, when"); oldest first by default. "The last N submissions" = ONE call `list_submissions { order: "newest", limit: N }`; if that answers `unsupported`, use `list_submissions_finished` over a recent window instead of paging from the oldest.' },
  search_submissions: { group: 'analyses', task: 'lookup', text: 'Find submissions by URL (`match: exact | like`). The query is built by the server; never pass VMRay query syntax.' },
  list_submissions_finished: { group: 'analyses', task: 'progress', text: 'Submissions that finished in a UTC time window, optionally one verdict ("what finished overnight").' },
  list_analyses: { group: 'analyses', task: 'progress', text: 'The analyzer runs (Dynamic VM, Web browser, Static) of a sample or submission, with their analysis_id, which screenshots and report files need.' },
  get_analysis: { group: 'analyses', task: 'progress', text: 'One analysis: analyzer, environment, verdict, timing.' },
  get_jobs: { group: 'analyses', task: 'progress', text: 'Running or queued jobs of a submission/sample. "No such element" means finished (or unknown), not an error.' },
  get_sample_vtis: { group: 'analyses', task: 'behaviour', text: 'The behaviour findings (VTIs) behind a verdict, by severity. The main source for "what did it do".' },
  get_sample_iocs: { group: 'analyses', task: 'behaviour', text: 'Indicators (URLs, domains, IPs, files, registry, mutexes...) paged per type; filter by verdict. Give them defanged when quoting.' },
  get_sample_mitre: { group: 'analyses', task: 'behaviour', text: 'MITRE ATT&CK techniques observed.' },
  get_reputation: { group: 'analyses', task: 'lookup', text: 'Reputation-lookup results for a sample or submission (may be `unsupported`).' },
  get_analysis_summary: { group: 'analyses', task: 'behaviour', text: 'THE tool for an analysis\'s summary report (summary_v2.json / summary.json): bounded excerpts by section (processes, network, files), for detail beyond the VTIs.' },
  // media
  list_analysis_screenshots: { group: 'media', task: 'media', text: 'Which screenshots one analysis has (index, size, time, duplicates), no image bytes. Call it first and pick a few distinct frames for `get_analysis_screenshots`.' },
  get_analysis_screenshots: { group: 'media', task: 'media', text: 'Screenshots of one analysis as images (a few per call; `offset` for more). Take the analysis_id from `list_analyses`; Web and Dynamic analyses have them, Static never.' },
  get_analysis_file: { group: 'media', task: 'media', text: 'One report file of an analysis from a fixed allow list (VTI / YARA result JSON, STIX XML). Never dropped files; for the behaviour summary use `get_analysis_summary`.' },
  get_sample_report: { group: 'media', task: 'media', text: 'The sample\'s PDF report as a resource link with its size (not inlined).' },
  // quota
  get_quota: { group: 'quota', task: 'quota', text: 'Both quota pools (licence and this server\'s API key) and any local submission hold. Free; never cached. A pool the server cannot read is "unknown", never headroom.' },
  // local
  search_local_history: { group: 'local', task: 'local', text: 'What was fetched or submitted THROUGH THIS SERVER (who, when, ids, verdict as it was then). "Not in the history" says nothing about VMRay.' },
  get_cache_stats: { group: 'local', task: 'local', text: 'The local cache and history: entries, TTL, age span. Explains `source: "cache"` answers.' },
  list_audit_log: { group: 'local', task: 'local', text: 'The audit trail of submissions, tag changes and deletions: your own rows (an audit admin sees all; `scope` says which).' },
  // briefing
  get_documentation: { group: 'briefing', task: 'briefing', text: 'Short topics: verdicts and scores, identifiers, samples and children, analyses and findings, screenshots and reports, errors, quota and cost, submitting and its options, tags and delete, cache and history. Omit `topic` for the overview and the list.' },
  get_skills: { group: 'briefing', task: 'briefing', text: 'This briefing, generated for you (lists only the tools you have).' },
  // submit
  submit_url: { group: 'submit', task: 'submit', text: 'Detonate a URL. Looks the URL up first and returns the existing sample unless `force: true`. Needs `confirm: true` after the user agreed.' },
  submit_file: { group: 'submit', task: 'submit', text: 'Submit a file the user gave you (base64, size-capped; never a download URL). Looked up by sha256 first. Needs `confirm: true`.' },
  submit_email: { group: 'submit', task: 'submit', text: 'Submit an .eml (base64, size-capped). Attachments and links become child samples: keep `max_recursive_samples` in mind. Needs `confirm: true`.' },
  reanalyze_sample: { group: 'submit', task: 'submit', text: 'Analyse a known sample again. It IS a submission and spends quota like one. Needs `confirm: true`.' },
  // tags
  add_tag: { group: 'tags', task: 'manage', text: 'Tag an analysis or submission. Needs `confirm: true`.' },
  remove_tag: { group: 'tags', task: 'manage', text: 'Remove a tag. Needs `confirm: true`.' },
  // delete
  delete_submission: { group: 'delete', task: 'manage', text: 'Delete a submission: IRREVERSIBLE, and only submissions this server tagged. Ask twice; needs `confirm: true`.' },
};

/** Prompts of the server and what each is for (named in the narrative; registered in resources.ts). */
export const PROMPT_GUIDE: Readonly<Record<string, string>> = {
  triage_hash: 'Is this hash known, how bad is it, what did it do: one structured answer.',
  explain_verdict: 'Why a sample got its verdict: VTIs, children, the two scores.',
  hunt_iocs: 'The indicators of a sample, grouped and defanged, ready for blocking or hunting.',
  submit_and_follow: 'Look up, confirm the cost with the user, submit, then poll to the result (only when submitting is on for you).',
};
