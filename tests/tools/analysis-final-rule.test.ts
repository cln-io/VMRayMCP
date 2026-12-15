/**
 * THE analysis finish rule (judgeAnalysisFinal, src/tools/shared/analysis-state.ts): its own job status when VMRay
 * gives one; otherwise (VMRay 2026.4.0: no `analysis_job_status` on list rows or records) a finished parent
 * submission AND a result field; anything unproven = not final and never cached.
 */
import { describe, expect, it } from '@jest/globals';
import { judgeAnalysisFinal } from '../../src/tools/shared/analysis-state.js';
import { useAnalysesHarness } from '../helpers/analyses-kit.js';
import { analysisRecord, pagedIds, summaryV2, rawJson } from '../helpers/fake-vmray-analyses.js';
import { ok, REPLIES, type FakeRequest } from '../helpers/fake-vmray.js';

/** A record the way 2026.4.0 sends it: no job status, the three state keys it does carry. */
function noStatus(id: number, submissionId: number, over: Record<string, unknown> = {}): Record<string, unknown> {
  const r: Record<string, unknown> = {
    ...analysisRecord(id, 1101, 'finished', { analysis_submission_id: submissionId }),
    analysis_ioc_aggregation_state: 'done', analysis_lock_status: 'unlocked', analysis_mitre_attack_aggregation_state: 'done',
    ...over,
  };
  delete r.analysis_job_status;
  return r;
}

const RESULTLESS = { analysis_verdict: null, analysis_severity: null, analysis_vti_score: null, analysis_result_str: null };

describe('judgeAnalysisFinal (pure)', () => {
  it('uses the job status when present and never looks further', () => {
    expect(judgeAnalysisFinal({ analysis_job_status: 'finished' }, null)).toEqual({ finished: true, rule: 'job_status', reason: 'job_status_finished' });
    expect(judgeAnalysisFinal({ analysis_job_status: 'inwork' }, true)).toEqual({ finished: false, rule: 'job_status', reason: 'job_status_running' });
    // an unknown word is not overruled by a finished submission
    expect(judgeAnalysisFinal({ analysis_job_status: 'something_new', analysis_submission_id: 1, analysis_verdict: 'clean' }, true)).toEqual({ finished: null, rule: null, reason: 'job_status_unknown_word' });
  });

  it('without a status: final only with a finished submission and a result', () => {
    const rec = noStatus(1, 5101);
    expect(judgeAnalysisFinal(rec, true)).toEqual({ finished: true, rule: 'submission_finished', reason: 'submission_finished_with_result' });
    expect(judgeAnalysisFinal(rec, false)).toMatchObject({ finished: false, reason: 'submission_running' });
    expect(judgeAnalysisFinal(rec, null)).toEqual({ finished: null, rule: null, reason: 'submission_unknown' });
    expect(judgeAnalysisFinal({ ...rec, analysis_submission_id: undefined }, true)).toEqual({ finished: null, rule: null, reason: 'no_submission_id' });
    expect(judgeAnalysisFinal({ ...rec, ...RESULTLESS }, true)).toEqual({ finished: null, rule: null, reason: 'no_result_field' });
    expect(judgeAnalysisFinal({ ...rec, analysis_mitre_attack_aggregation_state: 'in_progress' }, true)).toMatchObject({ finished: false, reason: 'aggregation_in_progress' });
  });

  it('counts each result field only when present', () => {
    const base = { ...noStatus(1, 5101), ...RESULTLESS };
    for (const extra of [{ analysis_verdict: 'clean' }, { analysis_severity: 'not_suspicious' }, { analysis_vti_score: 0 }, { analysis_result_code: 0 }, { analysis_result_str: 'Operation completed successfully' }]) {
      expect(judgeAnalysisFinal({ ...base, ...extra }, true).finished).toBe(true);
    }
    expect(judgeAnalysisFinal({ ...base, analysis_verdict: '  ' }, true).finished).toBeNull();
  });
});

const k = useAnalysesHarness();
const analysisRows = (): number => (k.h.store.db.prepare("SELECT COUNT(*) AS n FROM cache_objects WHERE key LIKE 'analysis:%'").get() as { n: number }).n;
const lastSeg = (req: FakeRequest): number => Number(req.path.split('/').pop());

/** Serve these records at GET /rest/analysis/{id} (other ids: VMRay's not-found envelope). */
function serve(records: Record<number, Record<string, unknown>>): void {
  k.h.fake.route('GET', '/rest/analysis/:id', req => (records[lastSeg(req)] ? ok(records[lastSeg(req)]) : REPLIES.notFoundEnvelope()));
}

describe('the rule through the tools', () => {
  it('status absent + finished submission + a result: final, judged by the submission, cached', async () => {
    serve({ 9201: noStatus(9201, 5101) });
    const first = await k.call('get_analysis', { analysis_id: 9201 });
    expect(first.json).toMatchObject({ verdict_final: true, pending: false, finished_by: 'submission_finished', source: 'live' });
    expect(analysisRows()).toBe(1);
    expect(k.h.fake.count('GET', '/rest/submission/5101')).toBe(1);
    const second = await k.call('get_analysis', { analysis_id: 9201 });
    expect(second.json).toMatchObject({ verdict_final: true, source: 'cache' });
    expect(k.h.fake.count('GET', '/rest/analysis/9201')).toBe(1);
  });

  it('status absent + running submission: pending, nothing cached', async () => {
    serve({ 9202: noStatus(9202, 5102) });
    const r = await k.call('get_analysis', { analysis_id: 9202 });
    expect(r.json).toMatchObject({ verdict_final: false, pending: true, finished_by: 'submission_finished' });
    expect(k.cacheRows()).toBe(0);
  });

  it('status absent + nothing proves it (submission unreadable, no result, aggregation running): not final, not cached', async () => {
    serve({
      9203: noStatus(9203, 5199),
      9204: noStatus(9204, 5101, RESULTLESS),
      9205: noStatus(9205, 5101, { analysis_ioc_aggregation_state: 'pending' }),
    });
    const unreadable = await k.call('get_analysis', { analysis_id: 9203 });
    expect(unreadable.json).toMatchObject({ verdict_final: false, pending: false });
    expect(unreadable.json.note).toContain('could not be determined');
    expect(unreadable.json.finished_by).toBeUndefined();
    const resultless = await k.call('get_analysis', { analysis_id: 9204 });
    expect(resultless.json).toMatchObject({ verdict_final: false, pending: false });
    const aggregating = await k.call('get_analysis', { analysis_id: 9205 });
    expect(aggregating.json).toMatchObject({ verdict_final: false, pending: true });
    expect(analysisRows()).toBe(0);
    // a second read goes to VMRay again
    await k.call('get_analysis', { analysis_id: 9204 });
    expect(k.h.fake.count('GET', '/rest/analysis/9204')).toBe(2);
  });

  it('a record WITH a status word never reads the submission', async () => {
    await k.call('get_analysis', { analysis_id: 9101 });
    expect(k.h.fake.count('GET', /^\/rest\/submission/)).toBe(0);
  });

  it('list_analyses judges status-less rows by their submission: one listing call for a sample', async () => {
    const rows: Record<number, Record<string, unknown>> = { 9201: noStatus(9201, 5101), 9204: noStatus(9204, 5101, RESULTLESS), 9206: noStatus(9206, 5102) };
    k.h.fake.route('GET', '/rest/analysis/sample/:id', req => pagedIds(req, [9201, 9204, 9206], id => rows[id]));
    k.h.fake.route('GET', '/rest/submission/sample/:id', () => ok([
      { submission_id: 5101, submission_finished: true, submission_sample_id: 1101 },
      { submission_id: 5102, submission_finished: false, submission_sample_id: 1101 },
    ]));
    const r = await k.call('list_analyses', { sample_id: 1101 });
    expect(r.json.items.map((a: Record<string, unknown>) => [a.analysis_id, a.finished, a.finished_by])).toEqual([
      [9201, true, 'submission_finished'], [9204, null, null], [9206, false, 'submission_finished'],
    ]);
    expect(r.json.running_count).toBe(1);
    expect(k.h.fake.count('GET', '/rest/submission/sample/1101')).toBe(1);
  });

  it('list_analyses of a submission: rows that do not repeat the submission id belong to it', async () => {
    const bare = noStatus(9201, 5101);
    delete bare.analysis_submission_id;
    k.h.fake.route('GET', '/rest/analysis/submission/:id', req => pagedIds(req, [9201], () => bare));
    const r = await k.call('list_analyses', { submission_id: 5101 });
    expect(r.json.items[0]).toMatchObject({ analysis_id: 9201, finished: true, finished_by: 'submission_finished' });
  });

  it('a status-less finished analysis gets its summary digest cached; an unproven one does not', async () => {
    serve({ 9201: noStatus(9201, 5101), 9204: noStatus(9204, 5101, RESULTLESS) });
    k.h.fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', () => rawJson(summaryV2()));
    expect((await k.call('get_analysis_summary', { analysis_id: 9201 })).json).toMatchObject({ verdict_final: true });
    expect((await k.call('get_analysis_summary', { analysis_id: 9204 })).json).toMatchObject({ verdict_final: false });
    const keys = (k.h.store.db.prepare('SELECT key FROM cache_objects ORDER BY key').all() as Array<{ key: string }>).map(x => x.key);
    expect(keys.filter(x => x.includes('9201')).length).toBe(2);
    expect(keys.filter(x => x.includes('9204'))).toEqual([]);
  });
});
