/**
 * Fake VMRay routes of the `analyses` group, plugged into FakeVmray through its public override seam
 * (`fake.route`). FakeVmray.reset() clears overrides, so call installAnalysesRoutes(fake) after every reset.
 * Values are synthetic; shapes follow research/vmray-api-knowledge.md and research/vmray-manage-endpoints.md.
 *
 * Objects:
 *   analyses  9101 finished (sample 1101, submission 5101) · 9102 inwork (sample 1102) · 9103 unknown status word ·
 *             9104 finished, only a v1 summary.json · 9105 finished, no summary at all
 *   submissions 5101 finished · 5102 running (sample 1102) · 5103 running with errors · list ids 6001..6045
 *   jobs      7001 inwork (submission 5102, sample 1102); any other job id = "No such element"
 */
import { ok, REPLIES, submissionRecord, type FakeReply, type FakeRequest, type FakeVmray } from './fake-vmray.js';

export const BIG_SAMPLE = 1150;

export function analysisRecord(id: number, sampleId: number, status: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    analysis_id: id, analysis_sample_id: sampleId, analysis_submission_id: 5101, analysis_analyzer_name: 'vmray',
    analysis_job_type: 'full dynamic analysis', analysis_job_status: status,
    analysis_verdict: status === 'finished' ? 'malicious' : 'unknown', analysis_severity: 'malicious', analysis_vti_score: 95,
    analysis_vm_name: 'win10-x64', analysis_platform: 'windows', analysis_created: '2026-01-01T00:00:00',
    analysis_webif_url: `https://vmray.example.test/user/analysis/view?id=${id}`,
    analysis_user_email: 'person@example.test', analysis_quota_type: 'report', ...over,
  };
}

const ANALYSES: Record<number, Record<string, unknown>> = {
  9101: analysisRecord(9101, 1101, 'finished'),
  9102: analysisRecord(9102, 1102, 'inwork'),
  9103: analysisRecord(9103, 1101, 'something_new'),
  9104: analysisRecord(9104, 1101, 'finished'),
  9105: analysisRecord(9105, 1101, 'finished', { analysis_analyzer_name: 'vmray_static' }),
};

/** A summary_v2.json document with `n` files / domains / VTIs (reference-based like the real thing). */
export function summaryV2(n = 3): Record<string, unknown> {
  const files: Record<string, unknown> = {};
  const filenames: Record<string, unknown> = {};
  const domains: Record<string, unknown> = {};
  const matches: Record<string, unknown> = {};
  for (let i = 0; i < n; i++) {
    filenames[`filename_${i}`] = { _type: 'filename', filename: `C:\\Users\\x\\AppData\\drop_${i}.exe` };
    files[`file_${i}`] = {
      _type: 'file', hash_values: { sha256: i.toString(16).padStart(64, '0') }, ref_filenames: [{ _type: 'reference', path: ['filenames', `filename_${i}`] }],
      verdict: i === 0 ? 'malicious' : i % 2 ? 'clean' : 'unknown', categories: ['dropped'], is_ioc: i === 0, size: 1024 + i, archive_path: `extracted/${i}`,
    };
    domains[`domain_${i}`] = { _type: 'domain', domain: `host${i}.example.test`, verdict: i === 0 ? 'malicious' : 'clean', is_ioc: i === 0 };
    matches[`vti_${i}`] = { _type: 'vti_rule_match', category_desc: `Category ${i}`, operation_desc: `Operation ${i} ${'detail '.repeat(10)}`, analysis_score: (i % 5) + 1, classifications: ['Downloader'] };
  }
  return {
    _type: 'summary',
    version: 2,
    analysis_metadata: { _type: 'analysis_metadata', verdict: 'malicious', analyzer_name: 'vmray', creation_time: '2026-01-01 00:00', user_email: 'person@example.test', is_execution_successful: true },
    vti: { _type: 'vti_summary', score: 5, matches },
    mitre_attack: { version: 'v4', v4: {
      tactics: { tactic_0: { _type: 'mitre_attack_tactic', name: 'Execution' } },
      techniques: { technique_0: { _type: 'mitre_attack_technique', technique_id: 'T1059', description: 'Command and Scripting Interpreter', ref_tactics: [{ _type: 'reference', path: ['mitre_attack', 'v4', 'tactics', 'tactic_0'] }] } },
    } },
    filenames,
    files,
    domains,
    ip_addresses: { ip_address_0: { _type: 'ip_address', ip_address: '192.0.2.10', verdict: 'suspicious' } },
    urls: { url_0: { _type: 'url', url: 'http://host0.example.test/payload', verdict: 'malicious' } },
    processes: { process_0: { _type: 'process', image_name: 'invoice.exe', cmd_line: '"C:\\invoice.exe" /run', monitor_reason: 'analysis_target', os_pid: 1234 } },
    remarks: { errors: [], warnings: [{ message: 'The analysis timed out' }] },
  };
}

/** A v1 summary.json (lists under artifacts). */
export function summaryV1(): Record<string, unknown> {
  return {
    analysis_details: { verdict: 'suspicious', analyzer: 'vmray' },
    vti: { vti_rule_matches: [{ category_desc: 'Anti Analysis', operation_desc: 'Delays execution', rule_score: 2 }] },
    artifacts: { domains: [{ domain: 'v1.example.test' }], files: [{ norm_filename: 'a.dll', hashes: [{ sha256_hash: 'f'.repeat(64) }] }] },
    mitre_attack: { techniques: [{ id: 'T1497', technique: 'Virtualization/Sandbox Evasion', tactics: ['Defense Evasion'] }] },
  };
}

/** A JSON reply that is NOT inside VMRay's envelope (the summary file is served raw). */
export const rawJson = (doc: unknown): FakeReply => ({ headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(doc) });

/** A paged array reply honouring _limit and _last_id over `ids` (ascending). */
export function pagedIds<T>(req: FakeRequest, ids: number[], make: (id: number) => T): FakeReply {
  const last = Number(req.query.get('_last_id') ?? '0');
  const limit = Number(req.query.get('_limit') ?? '1000');
  return ok(ids.filter(i => i > last).slice(0, limit).map(make));
}

const LIST_IDS = Array.from({ length: 45 }, (_, i) => 6001 + i);
const lastSeg = (req: FakeRequest): number => Number(req.path.split('/').pop());

export function installAnalysesRoutes(fake: FakeVmray): void {
  // FakeVmray's defaults for /rest/sample/{id}/iocs|vtis|mitre_attack are registered AFTER /rest/sample/:type/:hash,
  // which also matches them (hash = "iocs"): re-declare them as overrides so they are reachable. Same shapes.
  fake.route('GET', '/rest/sample/:id/iocs', () => ok({ domains: [{ id: 1, ioc: 'c2.example.test', verdict: 'malicious', severity: 'malicious', type: 'domain', analysis_ids: [9101] }] }));
  fake.route('GET', '/rest/sample/:id/vtis', () => ok([{ id: 1, category: 'Network Connection', operation: 'Connects to remote host', score: 4, classifications: ['Downloader'], analysis_ids: [9101] }]));
  fake.route('GET', '/rest/sample/:id/mitre_attack', () => ok([{ technique_id: 'T1566.001', technique_name: 'Spearphishing Attachment', tactic_id: 'TA0001', tactic_name: 'Initial Access', analysis_ids: [9101] }]));
  fake.route('GET', '/rest/analysis/:id', req => {
    const a = ANALYSES[lastSeg(req)];
    return a ? ok(a) : REPLIES.notFoundEnvelope();
  });
  fake.route('GET', '/rest/analysis/sample/:id', req => {
    const sid = lastSeg(req);
    if (sid === 999) return REPLIES.notFoundEnvelope();
    if (sid === 1102) return ok([analysisRecord(9102, 1102, 'inwork')]);
    return pagedIds(req, [9101, 9103, 9104, 9105], id => ANALYSES[id]);
  });
  fake.route('GET', '/rest/analysis/submission/:id', req => pagedIds(req, lastSeg(req) === 5101 ? [9101, 9104] : [], id => ANALYSES[id]));
  fake.route('GET', '/rest/analysis/:id/vtis', req => {
    const id = Number(req.path.split('/')[3]);
    if (!ANALYSES[id]) return REPLIES.notFoundEnvelope();
    return ok([{ id: 1, category: 'Persistence', operation: 'Installs a run key', score: 3, analysis_ids: [id] }, { id: 2, category: 'Injection', operation: 'Writes into another process', score: 5, analysis_ids: [id] }]);
  });
  fake.route('GET', '/rest/analysis/:id/archive/logs/summary_v2.json', req => {
    const id = Number(req.path.split('/')[3]);
    if (id === 9101 || id === 9102 || id === 9103) return rawJson(summaryV2());
    return REPLIES.notFoundEnvelope();
  });
  fake.route('GET', '/rest/analysis/:id/archive/logs/summary.json', req => (Number(req.path.split('/')[3]) === 9104 ? rawJson(summaryV1()) : REPLIES.notFoundEnvelope()));
  fake.route('GET', '/rest/sample/:id/threat_indicators', () => ok({ threat_indicators: [{ id: 9, category: 'Old Category', operation: 'Old operation', score: 2 }] }));

  fake.route('GET', '/rest/submission/:id', req => {
    const id = lastSeg(req);
    if (id === 5101) return ok(submissionRecord(5101, 1101, true, { submission_tags: ['triage'] }));
    if (id === 5102) return ok(submissionRecord(5102, 1102, false));
    if (id === 5103) return ok(submissionRecord(5103, 1102, false, { submission_has_errors: true }));
    return REPLIES.notFoundEnvelope();
  });
  fake.route('GET', '/rest/submission', req => {
    const sample = req.query.get('submission_sample_id');
    if (sample === '1102') return ok([submissionRecord(5102, 1102, false)]);
    if (sample !== null) return pagedIds(req, [5101], id => submissionRecord(id, Number(sample), true));
    return pagedIds(req, LIST_IDS, id => submissionRecord(id, 1101, id !== 6002, { submission_user_email: 'person@example.test' }));
  });
  fake.route('GET', '/rest/submission/search', req => (req.query.get('query') === 'url == "https://known.example.test/landing"'
    ? ok([submissionRecord(5101, 1201, true)])
    : ok([])));
  fake.route('GET', '/rest/submission/finish_time/:range', req => pagedIds(req, LIST_IDS.slice(0, 5), id => submissionRecord(id, 1101, true)));

  fake.route('GET', '/rest/job/:id', req => (lastSeg(req) === 7001
    ? ok({ job_id: 7001, job_status: 'inwork', job_sample_id: 1102, job_submission_id: 5102, job_analyzer_name: 'vmray', job_vm_name: 'win10-x64', job_created: '2026-01-01T00:00:00', job_user_email: 'person@example.test' })
    : REPLIES.notFoundEnvelope()));
  const jobsOf = (match: number) => (req: FakeRequest): FakeReply => (lastSeg(req) === match
    ? ok([{ job_id: 7001, job_status: 'inwork', job_sample_id: 1102, job_submission_id: 5102 }])
    : ok([]));
  fake.route('GET', '/rest/job/sample/:id', jobsOf(1102));
  fake.route('GET', '/rest/job/submission/:id', jobsOf(5102));

  fake.route('GET', '/rest/reputation_lookup/submission/:id', req => (lastSeg(req) === 5101
    ? ok([{ reputation_lookup_id: 1, reputation_lookup_verdict: 'malicious', reputation_lookup_severity: 'malicious', reputation_lookup_source: 'feed-a', reputation_lookup_user_email: 'person@example.test' }])
    : REPLIES.notFoundEnvelope()));
  fake.route('GET', '/rest/reputation_lookup/sample/:id', () => ({ status: 404, headers: { 'Content-Type': 'text/html' }, body: '<h1>404</h1>' }));

  // A sample with many VTIs / IOCs / techniques for paging and budget tests
  fake.route('GET', `/rest/sample/${BIG_SAMPLE}/vtis`, () => ok(Array.from({ length: 150 }, (_, i) => ({ id: i + 1, category: `Category ${i}`, operation: `Operation ${i} ${'x'.repeat(250)}`, score: (i % 5) + 1, analysis_ids: [9101] }))));
  fake.route('GET', `/rest/sample/${BIG_SAMPLE}/iocs`, () => ok({
    domains: Array.from({ length: 60 }, (_, i) => ({ id: i, ioc: `d${i}.example.test`, verdict: i < 5 ? 'malicious' : i < 10 ? 'suspicious' : i < 15 ? 'n/a' : 'clean', type: 'domain' })),
    urls: [{ id: 1, ioc: 'http://d0.example.test/x', verdict: 'malicious', type: 'url' }],
  }));
  fake.route('GET', `/rest/sample/${BIG_SAMPLE}/mitre_attack`, () => ok(Array.from({ length: 70 }, (_, i) => ({ technique_id: `T${1000 + i}`, technique_name: `Technique ${i}`, tactic_id: `TA000${i % 3}`, tactic_name: ['Execution', 'Persistence', 'Discovery'][i % 3] }))));
}
