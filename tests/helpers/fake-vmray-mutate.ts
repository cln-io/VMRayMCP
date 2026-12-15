/**
 * Fake-VMRay routes for the submit / tags / delete groups, plugged into FakeVmray under the name 'mutate'
 * (fake.plug: survives fake.reset(); call installMutateRoutes(fake) once after starting a harness).
 *
 *  - analysis 9101 (sample 1101, tags ['existing']); others 404
 *  - submissions: 5201 finished + marker tag, 5202 unfinished + marker, 5203 finished without marker,
 *    5204 finished without a tags field; others fall through to the default fake (5101 / 404)
 *  - POST/DELETE …/tag/{tag} → { result: 'ok' } (no data, as VMRay's tag endpoints answer)
 *  - DELETE /rest/submission/{id} → ok({})
 *  - sha256 lookup: KNOWN_FILE_SHA256 → sample 1401 (finished submission via the default listing)
 *  - POST /rest/sample/submit → sample 1301, submission 5301 and one job 7001
 */
import { createHash } from 'node:crypto';
import { type FakeReply, type FakeVmray, ok, REPLIES, sampleRecord, submissionRecord } from './fake-vmray.js';

export const MARKER_TAG = 'vmray-mcp';
export const KNOWN_FILE = Buffer.from('a file VMRay already knows\n');
export const KNOWN_FILE_SHA256 = createHash('sha256').update(KNOWN_FILE).digest('hex');
export const NEW_FILE = Buffer.from('MZ\u0090\u0000 a brand new file\n', 'latin1');
export const EML = Buffer.from([
  'Received: from mx.example.test by mail.example.test; Mon, 1 Dec 2026 10:00:00 +0000',
  'From: Sender <sender@example.test>',
  'To: victim@example.test',
  'Subject: Invoice',
  '\tcontinued subject',
  'Message-ID: <1@example.test>',
  'MIME-Version: 1.0',
  'Content-Type: text/plain',
  '',
  'Please open the attachment.',
  '',
].join('\r\n'));

export function submitAccepted(extra: Record<string, unknown> = {}): FakeReply {
  return ok({
    samples: [{ sample_id: 1301, sample_sha256hash: 'f'.repeat(64), sample_filename: 'upload.bin' }],
    submissions: [{ submission_id: 5301 }],
    jobs: [{ job_id: 7001, job_sample_id: 1301, job_vm_name: 'win10_64', job_analyzer_name: 'vmray' }],
    errors: [],
    ...extra,
  });
}

export function installMutateRoutes(fake: FakeVmray): void {
  fake.plug('mutate', r => {
    r.route('GET', '/rest/analysis/:id', req => {
      const id = Number(req.path.split('/').pop());
      return id === 9101
        ? ok({ analysis_id: 9101, analysis_sample_id: 1101, analysis_tags: ['existing'], analysis_job_status: 'finished', analysis_user_email: 'person@example.test' })
        : REPLIES.notFoundEnvelope();
    });
    const subs: Record<number, Record<string, unknown>> = {
      5201: submissionRecord(5201, 1101, true, { submission_tags: [MARKER_TAG, 'other'] }),
      5202: submissionRecord(5202, 1102, false, { submission_tags: [MARKER_TAG] }),
      5203: submissionRecord(5203, 1101, true, { submission_tags: ['someone-else'] }),
      5204: submissionRecord(5204, 1101, true),
    };
    r.route('GET', '/rest/submission/:id', req => {
      const id = Number(req.path.split('/').pop());
      if (subs[id]) return ok(subs[id]);
      if (id === 5101) return ok(submissionRecord(5101, 1101, true));
      return REPLIES.notFoundEnvelope();
    });
    r.route('POST', '/rest/:target/:id/tag/:tag', () => ({ body: { result: 'ok' } }));
    r.route('DELETE', '/rest/:target/:id/tag/:tag', () => ({ body: { result: 'ok' } }));
    r.route('DELETE', '/rest/submission/:id', () => ok({}));
    r.route('GET', '/rest/sample/sha256/:hash', req => {
      const hash = req.path.split('/').pop();
      return hash === KNOWN_FILE_SHA256 ? ok([sampleRecord(1401, { sample_sha256hash: KNOWN_FILE_SHA256 })]) : ok([]);
    });
    r.route('POST', '/rest/sample/submit', () => submitAccepted());
  });
}
