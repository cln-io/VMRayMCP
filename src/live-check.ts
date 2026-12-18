/**
 * npm run live-check: the READ-ONLY part of docs/LIVE-CHECKS.md, run once against a real VMRay.
 *
 * It calls the shipped read tools in process (only the read groups are registered for it, so nothing can submit,
 * tag or delete) plus a few raw GETs, and prints one JSON report: per item of LIVE-CHECKS.md its outcome
 * (`as_built` = VMRay answered the way this server assumes, `differs` = it answered differently (see the item's
 * "what to adjust"), `unsupported`, `skipped` (nothing to test it on), `error`) and bounded facts: ids, counts,
 * booleans, key names, VMRay status words. Never a URL, file name, tag value, comment, address, the API key or
 * VMRay error text. It spends no quota (every call is a free read; the PDF report is fetched once, bounded).
 *
 * Usage: the same environment as the server (VMRAY_BASE_URL, VMRAY_API_KEY, ...); `npm run live-check` or
 * `node dist/live-check.js`. Exit 0 when no item is `error` / `differs`, else 1. stdout carries the report only (pipe it
 * to jq); the tool calls' own log lines go to stderr.
 */
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { openStore } from './cache/index.js';
import { readConfig, type Config } from './config.js';
import { GROUP_NAMES, TOOL_GROUPS } from './groups.js';
import type { Caller } from './mcp/auth.js';
import type { ServerDeps } from './mcp/registry.js';
import { inProcessRpc } from './selftest.js';
import { analysisVtisCapability } from './vmray/api/analysis-reads.js';
import { iocCategories } from './vmray/api/samples.js';
import { obj } from './vmray/types.js';
import { listCapabilities } from './vmray/api/paging.js';
import { setLogSink, type LogSink } from './log.js';
import { analysisFinished, judgeAnalysisFinal } from './tools/shared/analysis-state.js';
import { ALL_TOOLS } from './tools/index.js';
import { VmrayClient } from './vmray/client.js';
import { VmrayError } from './vmray/errors.js';
import { SubmitHold } from './vmray/quota-hold.js';

export type Outcome = 'as_built' | 'differs' | 'unsupported' | 'skipped' | 'error';
export interface LiveItem { id: string; outcome: Outcome; facts: Record<string, unknown> }

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- tool replies are read field by field, defensively
type Json = Record<string, any>;

/** A VMRay vocabulary word (status, type): kept only when it looks like one. */
const word = (v: unknown): string | null => (typeof v === 'string' && /^[A-Za-z0-9 _().\-/]{1,40}$/.test(v) ? v : typeof v === 'string' ? '<other>' : null);
const typeOf = (v: unknown): string => (v === undefined ? 'absent' : v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
/** Key NAMES of an object (never values), only name-shaped ones, at most 25. */
const keysOf = (v: unknown): string[] => (v && typeof v === 'object' && !Array.isArray(v) ? Object.keys(v).filter(k => /^[A-Za-z0-9_]{1,60}$/.test(k)).slice(0, 25) : []);
/** ALL key NAMES of an object (never values), name-shaped ones only, at most 150 (an analysis record has ~65). */
const allKeysOf = (v: unknown): string[] => (v && typeof v === 'object' && !Array.isArray(v) ? Object.keys(v).filter(k => /^[A-Za-z0-9_]{1,60}$/.test(k)).slice(0, 150) : []);
/** Ids of a list reply's rows (numbers only, at most 5). */
const idsIn = (data: unknown, key: string): number[] => (Array.isArray(data) ? data.map(r => (r && typeof r === 'object' ? (r as Json)[key] : undefined)).filter((x): x is number => typeof x === 'number').slice(0, 5) : []);

/** Only the read groups, every one on: the live check can never reach a tool that changes VMRay state. */
export function readOnlyConfig(cfg: Config): Config {
  const groups = Object.fromEntries(GROUP_NAMES.map(g => [g, { ...cfg.features.groups[g], enabled: TOOL_GROUPS[g].kind === 'read', scope: '', userGroup: '' }])) as Config['features']['groups'];
  return { ...cfg, features: { ...cfg.features, groups } };
}

export async function runLiveCheck(deps: ServerDeps): Promise<LiveItem[]> {
  const caller: Caller = { username: 'live-check', sub: 'live-check', clientId: 'live-check', groups: [deps.config.mcp.userGroup].filter(Boolean), scopes: [deps.config.mcp.requiredScope].filter(Boolean) };
  const items: LiveItem[] = [];
  const add = (id: string, outcome: Outcome, facts: Record<string, unknown> = {}): void => { items.push({ id, outcome, facts }); };

  /** One tool call: `{ ok, json }`; `json.error` is the closed error code on a refusal. */
  const tool = async (name: string, args: Record<string, unknown>): Promise<{ ok: boolean; json: Json }> => {
    try {
      const r = await inProcessRpc(caller, deps, 'tools/call', { name, arguments: args });
      const block = (r.content as Array<{ type: string; text?: string }> | undefined)?.find(c => c.type === 'text');
      const json = block?.text ? JSON.parse(block.text) as Json : {};
      return { ok: r.isError !== true, json };
    } catch (e) {
      return { ok: false, json: { error: 'internal_error', where: e instanceof Error ? e.name : 'unknown' } };
    }
  };
  const failed = (id: string, r: { json: Json }, extra: Record<string, unknown> = {}): void => {
    add(id, r.json.error === 'unsupported' ? 'unsupported' : 'error', { error: r.json.error ?? 'unknown', ...extra });
  };
  const vm = deps.client.bind(AbortSignal.timeout(Math.max(30_000, deps.config.vmray.timeoutMs * 4)));
  const raw = async (p: string, query?: Record<string, string | number>): Promise<{ data: unknown; continuation: boolean } | { error: string; status: number | null }> => {
    try {
      const r = await vm.getJson(p, 'object_or_array', query ? { query } : {});
      return { data: r.data, continuation: !!r.continuationId };
    } catch (e) {
      return { error: e instanceof VmrayError ? e.kind : 'unexpected', status: e instanceof VmrayError ? e.status ?? null : null };
    }
  };

  // L1 server version + page size
  const sys = await raw('/rest/system_info');
  if ('error' in sys) add('L1', sys.status === 403 ? 'as_built' : 'error', { system_info: sys.error, status: sys.status, note: sys.status === 403 ? 'key without admin rights: tolerated' : undefined });
  else { const d = sys.data as Json; add('L1', 'as_built', { version: word(d.version), api_items_per_request: typeof d.api_items_per_request === 'number' ? d.api_items_per_request : typeOf(d.api_items_per_request) }); }

  // L2 quota pools
  const q = await tool('get_quota', {});
  if (!q.ok) failed('L2', q);
  else {
    const pools = { license: q.json.license?.status, api_key: q.json.api_key?.status, billing: q.json.billing?.status };
    add('L2', pools.license === 'ok' && pools.api_key === 'ok' ? 'as_built' : 'differs', { ...pools, api_key_pools: Array.isArray(q.json.api_key?.pools) ? q.json.api_key.pools.length : 1, license_next_reset: !!q.json.license?.next_reset, billing_reason: q.json.billing?.status === 'ok' ? undefined : word(q.json.billing?.reason?.split(':')[0]) });
  }

  // L3 sample list + keyset paging (_limit, _order=asc, the cursor: _last_id, else _min_id = last id + 1)
  const s1 = await tool('list_samples', { limit: 3 });
  const samples: Json[] = s1.ok ? (s1.json.items ?? []) : [];
  if (!s1.ok) failed('L3', s1);
  else if (samples.length < 2) add('L3', 'skipped', { returned: samples.length, note: 'fewer than 2 samples' });
  else {
    const ids = samples.map(s => s.sample_id as number);
    const s2 = await tool('list_samples', { limit: 3, after_id: ids[0] });
    const ids2: number[] = s2.ok ? (s2.json.items ?? []).map((s: Json) => s.sample_id as number) : [];
    const ascending = ids.every((v, i) => i === 0 || v > ids[i - 1]);
    const after = s2.ok && ids2.every(v => v > ids[0]) && ids2[0] === ids[1];
    add('L3', ascending && after && samples.length <= 3 ? 'as_built' : 'differs', {
      returned: samples.length, limit_respected: samples.length <= 3, ascending, after_id_continues: after,
      cursor_form: listCapabilities().cursor['GET sample'] ?? null, second_page_error: s2.ok ? undefined : s2.json.error,
    });
  }

  // L4 sample list filtered by type (path form)
  const typed = samples.find(s => typeof s.type === 'string');
  if (!typed) add('L4', 'skipped', { note: 'no sample with a type' });
  else {
    const t = await tool('list_samples', { limit: 3, type: typed.type });
    if (!t.ok) failed('L4', t);
    else { const rows: Json[] = t.json.items ?? []; add('L4', rows.length > 0 && rows.every(r => r.type === typed.type) ? 'as_built' : 'differs', { returned: rows.length, all_of_that_type: rows.every(r => r.type === typed.type) }); }
  }

  // L5 submissions: list, _limit on a raw list, continuation_id, the submission_tags shape
  const sub = await tool('list_submissions', { limit: 5 });
  const subs: Json[] = sub.ok ? (sub.json.items ?? []) : [];
  if (!sub.ok) failed('L5', sub);
  else if (subs.length === 0) add('L5', 'skipped', { note: 'no submissions' });
  else {
    const rec = await raw(`/rest/submission/${subs[0].submission_id}`);
    const lim = await raw('/rest/submission', { _limit: 2, _order: 'asc' });
    const recData = 'error' in rec ? null : rec.data as Json;
    const limCount = 'error' in lim ? null : Array.isArray(lim.data) ? lim.data.length : -1;
    const tagsType = recData ? typeOf(recData.submission_tags) : `unreadable (${'error' in rec ? rec.error : '?'})`;
    add('L5', (tagsType === 'array' || tagsType === 'string') && limCount !== null && limCount <= 2 ? 'as_built' : 'differs', {
      returned: subs.length, submission_tags: tagsType, submission_finished: recData ? typeOf(recData.submission_finished) : 'unreadable',
      raw_limit_2_returned: limCount, continuation_id_seen: 'error' in lim ? null : lim.continuation,
    });
  }

  // L6 finished-in-range list (third-party code only)
  const to = new Date();
  const from = new Date(to.getTime() - 7 * 86_400_000);
  const fmt = (d: Date): string => d.toISOString().slice(0, 19);
  const fin = await tool('list_submissions_finished', { from: fmt(from), to: fmt(to), limit: 5 });
  if (!fin.ok) failed('L6', fin);
  else { const rows: Json[] = fin.json.items ?? []; add('L6', rows.every(r => r.finished === true) ? 'as_built' : 'differs', { returned: rows.length, all_finished: rows.every(r => r.finished === true) }); }

  // L7 URL lookup + URL search (needs a URL sample among the first samples)
  const urlSample = samples.find(s => s.is_url && typeof s.url === 'string');
  if (!urlSample) add('L7', 'skipped', { note: 'no URL sample among the first samples listed' });
  else {
    const byUrl = await tool('get_sample_by_url', { url: urlSample.url });
    const like = await tool('search_submissions', { url: urlSample.url, match: 'like', limit: 3 });
    const exact = await tool('search_submissions', { url: urlSample.url, match: 'exact', limit: 3 });
    add('L7', byUrl.ok && like.ok && exact.ok ? 'as_built' : 'differs', {
      get_sample_by_url: byUrl.ok ? (byUrl.json.sample?.sample_id ?? byUrl.json.sample_id) === urlSample.sample_id ? 'same_sample' : 'other_sample' : byUrl.json.error,
      search_like: like.ok ? (like.json.items ?? []).length : like.json.error, search_exact: exact.ok ? (exact.json.items ?? []).length : exact.json.error,
    });
  }

  // L8 analyses: how each one is judged finished. 2026.4.0 answered no status word at all (neither list row nor
  // record carries analysis_job_status), so the finish rule falls back to the parent submission + a result field
  // (judgeAnalysisFinal). Facts: every key NAME of one record (never values), whether it names its submission, that
  // submission's finished flag, which rule judged it and why, the words of its *_state / *_status keys (status
  // vocabulary, bounded by word()) and per row which rule judged the listed analyses.
  const finishedSub = subs.find(s => s.finished === true && typeof s.sample_id === 'number');
  let analyses: Json[] = [];
  /** Analyses listed for the finished submission itself (0 when its sample's analyses came from another submission). */
  let ofFinishedSubmission: Json[] = [];
  const statusKeys = (v: unknown): Record<string, string> => Object.fromEntries(keysOf(v).filter(k => /status|state|result|finish|done|complete/i.test(k)).map(k => [k, typeOf((v as Json)[k])]));
  const stateWords = (v: unknown): Record<string, string | null> => Object.fromEntries(allKeysOf(v).filter(k => /_(state|status)$/.test(k)).map(k => [k, word((v as Json)[k])]));
  if (!finishedSub) add('L8', 'skipped', { note: 'no finished submission listed' });
  else {
    const la = await tool('list_analyses', { sample_id: finishedSub.sample_id, limit: 20 });
    analyses = la.ok ? (la.json.items ?? []) : [];
    const bySub = await tool('list_analyses', { submission_id: finishedSub.submission_id, limit: 20 });
    ofFinishedSubmission = bySub.ok ? (bySub.json.items ?? []) : [];
    if (!la.ok) failed('L8', la);
    else {
      const words = [...new Set(analyses.map(a => word(a.job_status)).filter((w): w is string => w !== null))];
      const missing = analyses.filter(a => word(a.job_status) === null).length;
      const unknown = words.filter(w => analysisFinished(w) === null);
      const rec = analyses[0] ? await raw(`/rest/analysis/${analyses[0].analysis_id}`) : null;
      const recData = rec && !('error' in rec) ? rec.data as Json : null;
      const rawRow = await raw(`/rest/analysis/sample/${finishedSub.sample_id}`, { _limit: 1, _order: 'asc' });
      const rowData = 'error' in rawRow || !Array.isArray(rawRow.data) ? null : rawRow.data[0];
      const parentId = recData && typeof recData.analysis_submission_id === 'number' ? recData.analysis_submission_id : null;
      const parent = parentId !== null ? await raw(`/rest/submission/${parentId}`) : null;
      const parentFinished = parent && !('error' in parent) && typeof (parent.data as Json).submission_finished === 'boolean' ? (parent.data as Json).submission_finished as boolean : null;
      const judged = recData ? judgeAnalysisFinal(recData, parentFinished) : null;
      const byRule = (rows: Json[]): Record<string, number> => {
        const out: Record<string, number> = {};
        for (const a of rows) { const k = a.finished === true ? `final_by_${a.finished_by ?? 'unknown'}` : a.finished === false ? 'running' : 'unproven'; out[k] = (out[k] ?? 0) + 1; }
        return out;
      };
      const unproven = analyses.filter(a => a.finished !== true && a.finished !== false).length;
      add('L8', analyses.length === 0 ? 'skipped' : unproven === 0 ? 'as_built' : 'differs', {
        analyses: analyses.length, job_status_words: words, unknown_status_words: unknown, job_status_missing: missing,
        rows_judged: byRule(analyses), analyses_of_finished_submission: ofFinishedSubmission.length,
        list_row_status_keys: rowData ? statusKeys(rowData) : 'unreadable', record_status_keys: recData ? statusKeys(recData) : 'unreadable',
        record_job_status: recData ? word(recData.analysis_job_status) : null,
        record_keys: recData ? allKeysOf(recData) : 'unreadable', record_state_words: recData ? stateWords(recData) : 'unreadable',
        record_submission_id_present: parentId !== null,
        parent_submission_finished: parent === null ? 'not_read' : 'error' in parent ? { error_kind: parent.error, status: parent.status } : parentFinished,
        record_final: judged ? { finished: judged.finished, rule: judged.rule, reason: judged.reason } : 'unreadable',
        analysis_tags: recData ? typeOf(recData.analysis_tags) : 'unreadable', analyzers: [...new Set(analyses.map(a => word(a.analyzer)))],
      });
    }
  }

  // L9 jobs: status words of running work (often nothing is running)
  const running = subs.find(s => s.finished === false);
  if (!running) add('L9', 'skipped', { note: 'no running submission listed (start nothing just for this)' });
  else {
    const j = await tool('get_jobs', { submission_id: running.submission_id });
    if (!j.ok) failed('L9', j);
    else { const jobs: Json[] = j.json.items ?? []; add('L9', 'as_built', { jobs: jobs.length, status_words: [...new Set(jobs.map(x => word(x.status ?? x.job_status)))] }); }
  }

  // L10 reputation by submission (vendor) and by sample (third-party)
  if (!finishedSub) add('L10', 'skipped', { note: 'no finished submission listed' });
  else {
    const bySub = await tool('get_reputation', { submission_id: finishedSub.submission_id });
    const bySample = await tool('get_reputation', { sample_id: finishedSub.sample_id });
    add('L10', bySub.ok ? 'as_built' : 'differs', { by_submission: bySub.ok ? (bySub.json.items ?? []).length : bySub.json.error, by_sample: bySample.ok ? (bySample.json.items ?? []).length : bySample.json.error });
  }

  // L11 summary file: version, field names (sections non-empty). L11-L13 take an analysis the finish rule judged
  // finished (list_analyses `finished: true`; `finished_by` says by which rule: its own status word, or its finished
  // parent submission + a result field). Nothing judged finished = skipped (never guessed).
  const pool = [...analyses, ...ofFinishedSubmission.filter(b => !analyses.some(a => a.analysis_id === b.analysis_id))];
  const isDone = (a: Json): boolean => a.finished === true;
  const finishedAnalysis = pool.find(isDone);
  const pickedBy = finishedAnalysis ? finishedAnalysis.finished_by ?? 'unknown' : undefined;
  let summaryVtis: number | null = null;
  if (!finishedAnalysis) add('L11', 'skipped', { note: 'no finished analysis listed' });
  else {
    const s = await tool('get_analysis_summary', { analysis_id: finishedAnalysis.analysis_id, limit: 1 });
    if (!s.ok) failed('L11', s);
    else {
      const totals = Object.fromEntries(['vtis', 'mitre', 'network', 'files', 'processes', 'remarks'].map(k => [k, s.json[k]?.total ?? null]));
      summaryVtis = typeof totals.vtis === 'number' ? totals.vtis : null;
      const overviewVerdict = word(s.json.overview?.verdict);
      add('L11', overviewVerdict && overviewVerdict !== 'unknown' ? 'as_built' : 'differs', { picked_by: pickedBy, summary_version: s.json.summary_version ?? null, analyzer: word(finishedAnalysis.analyzer), overview_verdict: overviewVerdict, section_totals: totals });
    }
  }

  // L12 the VTIs of ONE analysis. 2026.4.0 (third run): the archive file additional/vti_result.json answered not_found
  // for a web analysis whose summary counts 1 VTI. get_sample_vtis { analysis_id } reads GET /rest/analysis/{id}/vtis
  // (vendor code only), and where that 404s for an existing analysis the sample's /vtis filtered by analysis_ids
  // (fact vti_source). Raw facts: the per-analysis route's HTTP status / shape, the archive file's presence.
  if (!finishedAnalysis) add('L12', 'skipped', { note: 'no finished analysis listed' });
  else {
    const aid = finishedAnalysis.analysis_id as number;
    const route = await raw(`/rest/analysis/${aid}/vtis`);
    const v = await tool('get_sample_vtis', { analysis_id: aid, limit: 1, fresh: true });
    const f = await tool('get_analysis_file', { analysis_id: aid, path: 'additional/vti_result.json', limit: 1 });
    const total = v.ok && typeof v.json.total === 'number' ? v.json.total as number : null;
    const short = summaryVtis !== null && summaryVtis > 0 && total === 0;
    add('L12', !v.ok ? (v.json.error === 'not_found' || v.json.error === 'upstream_unavailable' ? 'differs' : 'error') : short ? 'differs' : 'as_built', {
      picked_by: pickedBy, analyzer: word(finishedAnalysis.analyzer), vti_source: v.ok ? v.json.vti_source ?? null : undefined, vtis: v.ok ? total : v.json.error,
      summary_vtis: summaryVtis, analysis_vtis_route: 'error' in route ? { error_kind: route.error, status: route.status } : { status: 200, shape: typeOf(route.data), keys: keysOf(route.data) },
      analysis_vtis_capability: analysisVtisCapability(), vti_result_file: f.ok ? 'readable' : f.json.error,
      note: short ? 'the summary counts VTIs but the per-analysis read found none (rows without this analysis id in analysis_ids?)' : undefined,
    });
  }

  // L13 screenshots: archive layout of a dynamic and a web analysis. Members that are not frames are never read; their
  // NAME SHAPES (digits / hex replaced, odd segments masked, never content) show what the archive holds.
  const shotOf = async (a: Json | undefined): Promise<Record<string, unknown> | string> => {
    if (!a) return 'none listed';
    const r = await tool('list_analysis_screenshots', { analysis_id: a.analysis_id, limit: 1 });
    if (!r.ok) return String(r.json.error);
    const shapes = Array.isArray(r.json.ignored_shapes) ? (r.json.ignored_shapes as Json[]).map(x => ({ shape: String(x.shape).slice(0, 120), count: x.count })) : undefined;
    return { analysis_id: a.analysis_id, available: r.json.available, total: r.json.total ?? 0, readable: r.json.readable ?? 0, ignored_entries: r.json.ignored_entries ?? 0, ...(shapes?.length ? { ignored_shapes: shapes } : {}) };
  };
  const dynA = pool.find(a => a.analyzer === 'vmray' && isDone(a));
  const webA = pool.find(a => a.analyzer === 'vmray_web' && isDone(a));
  const dyn = await shotOf(dynA);
  const web = await shotOf(webA);
  /** A listed analysis whose archive is there but holds no frame = the layout differs (web analyses are the suspect). */
  const framesOk = (x: Record<string, unknown> | string): boolean => x === 'none listed' || (typeof x !== 'string' && (x.available === false || (x.total as number) > 0));
  const seenAnalyzers = [...new Set(pool.filter(isDone).map(a => word(a.analyzer)))];
  // no dynamic analysis among the finished ones is not a finding: the account ran web (or static) analyses only
  const l13Note = dyn === 'none listed' && web !== 'none listed' ? `no finished dynamic (vmray) analysis listed (finished analyzers: ${seenAnalyzers.join(', ') || 'none'}); judged on the web analysis only` : undefined;
  add('L13', dyn === 'none listed' && web === 'none listed' ? 'skipped' : framesOk(dyn) && framesOk(web) ? 'as_built' : 'differs', { picked_by: pickedBy, dynamic: dyn, web, note: l13Note });

  // L14 per-sample reads on a finished sample. 2026.4.0: /vtis and /mitre_attack answered upstream_unavailable while
  // /threat_names worked; both are now read as object-or-array. The raw facts (HTTP status, error kind, data shape,
  // key names of the object and of its first row) settle the shape on the next run. /iocs: categories are under
  // `data.iocs` (verified from stored production data); raw_iocs[_all_artifacts] record names and counts only.
  if (!finishedSub) add('L14', 'skipped', { note: 'no finished submission listed' });
  else {
    const id = finishedSub.sample_id;
    const [vtis, iocs, mitre, names, report] = [
      await tool('get_sample_vtis', { sample_id: id, limit: 1 }), await tool('get_sample_iocs', { sample_id: id, limit: 1 }),
      await tool('get_sample_mitre', { sample_id: id, limit: 1 }), await tool('get_sample_threat_names', { sample_id: id }),
      await tool('get_sample_report', { sample_id: id }),
    ];
    const shapeOf = async (p: string): Promise<Record<string, unknown>> => {
      const r = await raw(p);
      if ('error' in r) return { error_kind: r.error, status: r.status };
      const first = Array.isArray(r.data) ? r.data[0] : (() => { const k = keysOf(r.data).find(x => Array.isArray((r.data as Json)[x])); return k ? (r.data as Json)[k][0] : undefined; })();
      return { status: 200, shape: typeOf(r.data), keys: keysOf(r.data), rows: Array.isArray(r.data) ? r.data.length : undefined, first_row_keys: keysOf(first) };
    };
    // /iocs: top-level key names of `data`, the reader's shape, per-category counts (with and without all_artifacts)
    // and the key names of the first URL row: names and counts only, never a value
    const iocShape = async (q?: Record<string, string>): Promise<Record<string, unknown>> => {
      const r = await raw(`/rest/sample/${id}/iocs`, q);
      if ('error' in r) return { error_kind: r.error, status: r.status };
      const read = iocCategories(r.data);
      const urls = read.categories.urls ?? [];
      return {
        status: 200, shape: typeOf(r.data), keys: keysOf(r.data), reader_shape: read.shape,
        iocs_keys: keysOf((r.data as Json)?.iocs), counts: Object.fromEntries(Object.entries(read.categories).map(([k, v]) => [k, v.length])),
        first_url_row_keys: allKeysOf(urls[0]), first_url_ioc_flag: typeOf(obj(urls[0])?.ioc),
      };
    };
    const errOf = (r: { json: Json }): Record<string, unknown> => ({ error: r.json.error ?? 'unknown', status: typeof r.json.detail?.status === 'number' ? r.json.detail.status : null });
    const all = [vtis, iocs, mitre, names];
    add('L14', all.every(r => r.ok) ? 'as_built' : 'differs', {
      vtis: vtis.ok ? vtis.json.total ?? null : vtis.json.error, iocs: iocs.ok ? iocs.json.total ?? null : iocs.json.error,
      mitre: mitre.ok ? mitre.json.total ?? null : mitre.json.error, threat_names: names.ok ? 'ok' : names.json.error,
      threat_names_partial: names.ok ? names.json.partial ?? [] : undefined, report: report.ok ? (report.json.available ?? 'ok') : report.json.error,
      vtis_error: vtis.ok ? undefined : errOf(vtis), mitre_error: mitre.ok ? undefined : errOf(mitre),
      raw_vtis: await shapeOf(`/rest/sample/${id}/vtis`), raw_mitre: await shapeOf(`/rest/sample/${id}/mitre_attack`),
      iocs_reply_shape: iocs.ok ? iocs.json.reply_shape ?? null : undefined,
      raw_iocs: await iocShape(), raw_iocs_all_artifacts: await iocShape({ all_artifacts: 'true' }),
    });
  }

  // L15 list capabilities, raw GETs on /rest/sample and /rest/submission (2 items each): which cursor spelling is
  // accepted AND honoured (_last_id: ids > N; _min_id: ids >= N), and whether _order=desc is accepted and really
  // returns descending ids. Facts: ids, booleans, HTTP status of a refusal; never VMRay's text.
  const listCaps = async (p: string, idKey: string): Promise<Record<string, unknown>> => {
    const asc = await raw(p, { _limit: 2, _order: 'asc' });
    if ('error' in asc) return { asc: { error_kind: asc.error, status: asc.status } };
    const ascIds = idsIn(asc.data, idKey);
    const probe = async (q: Record<string, string | number>, ok: (ids: number[]) => boolean): Promise<Record<string, unknown>> => {
      const r = await raw(p, q);
      if ('error' in r) return { accepted: false, error_kind: r.error, status: r.status };
      const ids = idsIn(r.data, idKey);
      return { accepted: true, honoured: ids.length ? ok(ids) : null, ids };
    };
    const out: Record<string, unknown> = { asc_ids: ascIds };
    if (ascIds.length) {
      const first = ascIds[0];
      out.last_id = await probe({ _limit: 2, _order: 'asc', _last_id: first }, ids => ids.every(v => v > first));
      out.min_id = await probe({ _limit: 2, _order: 'asc', _min_id: first + 1 }, ids => ids.every(v => v > first));
    }
    out.order_desc = await probe({ _limit: 3, _order: 'desc' }, ids => ids.length < 2 ? ids[0] >= (ascIds[0] ?? 0) : ids.every((v, i) => i === 0 || v < ids[i - 1]));
    return out;
  };
  const capSample = await listCaps('/rest/sample', 'sample_id');
  const capSub = await listCaps('/rest/submission', 'submission_id');
  const cursorOk = (c: Record<string, unknown>): boolean | null => (!('last_id' in c) ? null : [c.last_id, c.min_id].some(x => (x as Json).accepted === true && (x as Json).honoured !== false));
  const both = [cursorOk(capSample), cursorOk(capSub)];
  add('L15', both.includes(false) ? 'differs' : both.every(x => x === null) ? 'skipped' : 'as_built', { sample: capSample, submission: capSub });

  // L16 the cache end to end: one finished analysis read twice through get_analysis. The first read is `fresh`
  // (VMRay, and stored because the rule judged it final), the second must come from the cache. Facts: both sources,
  // both latencies in ms, the rule that judged it. TTL 0 = the cache is off: skipped.
  if (deps.config.cache.ttlSec === 0) add('L16', 'skipped', { note: 'cache disabled (VMRAY_MCP_CACHE_TTL_SEC=0)' });
  else if (!finishedAnalysis) add('L16', 'skipped', { note: 'no analysis judged finished (see L8 record_final)' });
  else {
    const timed = async (args: Record<string, unknown>): Promise<{ r: { ok: boolean; json: Json }; ms: number }> => {
      const t0 = performance.now();
      const r = await tool('get_analysis', args);
      return { r, ms: Math.round(performance.now() - t0) };
    };
    const first = await timed({ analysis_id: finishedAnalysis.analysis_id, fresh: true });
    const second = await timed({ analysis_id: finishedAnalysis.analysis_id });
    if (!first.r.ok) failed('L16', first.r);
    else {
      add('L16', first.r.json.source === 'live' && second.r.json.source === 'cache' ? 'as_built' : 'differs', {
        object: 'analysis', finished_by: first.r.json.finished_by ?? null, verdict_final: first.r.json.verdict_final ?? null,
        first_source: first.r.json.source ?? null, second_source: second.r.ok ? second.r.json.source ?? null : second.r.json.error,
        first_ms: first.ms, second_ms: second.ms,
      });
    }
  }

  return items;
}

/** Every log line to stderr, whatever its level: stdout is the report alone. Returns the previous sink. */
export function logToStderr(): LogSink {
  return setLogSink(rec => { process.stderr.write(`${JSON.stringify(rec)}\n`); });
}

/**
 * The live check's world: the server's own configuration with an IN-MEMORY store (the server's DB is never touched)
 * and the read groups only. Shared by `npm run live-check` and the CLI's `live-check` / `cache probe`.
 */
export function readOnlyDeps(base: Config): ServerDeps & { close: () => Promise<void> } {
  const config = readOnlyConfig({ ...base, cache: { ...base.cache, dbPath: ':memory:' } });
  const store = openStore(config.cache);
  const client = new VmrayClient(config.vmray);
  const submitHold = new SubmitHold({ baseMs: config.features.quotaHoldBaseMs, maxMs: config.features.quotaMaxHoldMs, rateLimitMs: config.features.rateLimitHoldMs });
  return { config, client, store, submitHold, close: async () => { await client.close(); store.close(); } };
}

export const liveCheckOk = (items: LiveItem[]): boolean => items.every(i => i.outcome !== 'error' && i.outcome !== 'differs');

/** `npm run live-check`: the server's own configuration, an in-memory store, the read groups only. */
async function main(): Promise<void> {
  logToStderr();
  const base = readConfig(process.env);
  if (base.errors.length) {
    process.stdout.write(`${JSON.stringify({ ok: false, config_errors: base.errors }, null, 2)}\n`);
    process.exit(2);
  }
  const deps = readOnlyDeps(base);
  try {
    const items = await runLiveCheck(deps);
    const ok = liveCheckOk(items);
    process.stdout.write(`${JSON.stringify({ ok, see: 'docs/LIVE-CHECKS.md (item id -> what to adjust)', tools_available: ALL_TOOLS.filter(t => TOOL_GROUPS[t.group].kind === 'read').length, items }, null, 2)}\n`);
    process.exitCode = ok ? 0 : 1;
  } finally {
    await deps.close();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) void main();
