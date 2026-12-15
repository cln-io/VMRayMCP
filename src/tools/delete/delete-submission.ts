/**
 * delete_submission: DELETE /rest/submission/{id}. IRREVERSIBLE. Group `delete` (off by default, destructive,
 * audited, confirm: true).
 *
 * Confidence: third-party code only (a vendor-integration plugin calls it to retract its own submissions); VMRay's
 * own reference is not public. What else VMRay removes with a submission (analyses, reports, the sample when it
 * has no other submission) is UNDOCUMENTED, and this tool was NOT verified against a live instance.
 *
 * Guards, all before the DELETE:
 *  - the submission is read first (free): it must exist; its identity (submission id, sample id, sample sha256,
 *    creation time — never a filename or URL) goes into the reply and therefore the audit row, also on failure;
 *  - it must carry one of this server's marker tags (VMRAY_MCP_DEFAULT_TAGS), i.e. it was submitted through this
 *    server (add_tag refuses to add a marker by hand); no marker configured = the tool refuses everything;
 *  - an unfinished submission is refused (deleting running work is not verified);
 *  - the DELETE is sent once, never retried; a 405 or an envelope-less 404 means the endpoint is absent: unsupported.
 */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { fromVmrayError, ToolError } from '../../mcp/errors.js';
import { defineTool, type ToolContext } from '../../mcp/registry.js';
import { vmrayTimeIso } from '../../vmray/classify.js';
import { VmrayError } from '../../vmray/errors.js';
import { deleteSubmission as deleteSubmissionCall } from '../../vmray/api/manage.js';
import { getSample } from '../../vmray/api/samples.js';
import { getSubmission } from '../../vmray/api/submissions.js';
import { bool, int, str, submissionWebUrl } from '../../vmray/types.js';

const SHA256_RE = /^[0-9a-f]{64}$/;

function tagsOf(record: Record<string, unknown>): string[] | null {
  const v = record.submission_tags;
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string');
  if (typeof v === 'string') return v.split(',').map(s => s.trim()).filter(Boolean);
  return null;
}

/** The sample's sha256 (best effort, free): null when unreadable. Never the filename or URL. */
async function sampleSha256(ctx: ToolContext, record: Record<string, unknown>, sampleId: number | null): Promise<string | null> {
  const own = str(record.submission_sample_sha256hash) ?? str(record.submission_sha256hash);
  if (own && SHA256_RE.test(own.toLowerCase())) return own.toLowerCase();
  if (sampleId === null) return null;
  try {
    const sha = str((await getSample(ctx.vmray, sampleId)).data.sample_sha256hash)?.toLowerCase() ?? null;
    return sha && SHA256_RE.test(sha) ? sha : null;
  } catch (e) {
    if (e instanceof VmrayError && e.kind === 'aborted') throw e;
    return null;
  }
}

export const deleteSubmission = defineTool({
  name: 'delete_submission',
  title: 'Delete a submission (irreversible)',
  description: 'IRREVERSIBLY delete one VMRay submission (DELETE /rest/submission/{id}). WARNING: what else VMRay removes with '
    + 'it (its analyses, reports, possibly the sample) is undocumented, and this tool was not verified against a live VMRay '
    + 'instance. Only submissions made through this server (carrying its marker tag) can be deleted; unfinished submissions '
    + 'are refused. Reads the submission first and records its identity in the audit trail. Never retried. Needs confirm: '
    + 'true: say plainly to the user that this cannot be undone before calling.',
  input: z.strictObject({
    submission_id: z.number().int().positive().describe('The submission to delete.'),
  }),
  group: 'delete',
  kind: 'manage',
  destructive: true,
  idempotent: false,
  handler: async (ctx, args) => {
    const id = args.submission_id;
    const markers = ctx.config.features.defaultTags.map(t => t.toLowerCase());
    if (!markers.length) {
      throw new ToolError('unsupported', 'delete_submission is refused on this server: no marker tag is configured (VMRAY_MCP_DEFAULT_TAGS), so it cannot tell which submissions it made', false, { submission_id: id });
    }

    // 1. Read (free): existence + identity
    let record: Record<string, unknown>;
    try {
      record = (await getSubmission(ctx.vmray, id)).data;
    } catch (e) {
      if (e instanceof VmrayError) throw fromVmrayError(e, `submission ${id}`);
      throw e;
    }
    const sampleId = int(record.submission_sample_id);
    const identity: Record<string, unknown> = {
      submission_id: id,
      ...(sampleId !== null ? { sample_id: sampleId } : {}),
    };
    const created = vmrayTimeIso(record.submission_created);
    if (created) identity.submission_created = created;
    const sha = await sampleSha256(ctx, record, sampleId);
    if (sha) identity.sample_sha256 = sha;

    // 2. Guards
    const tags = tagsOf(record);
    if (tags === null) {
      throw new ToolError('invalid_argument', `submission ${id} shows no tags in VMRay's reply, so it cannot be proven to come from this server; not deleted`, false, identity);
    }
    if (!tags.some(t => markers.includes(t.toLowerCase()))) {
      throw new ToolError('invalid_argument', `submission ${id} does not carry this server's marker tag (it was not submitted through this server); not deleted`, false, identity);
    }
    if (bool(record.submission_finished) !== true) {
      throw new ToolError('invalid_argument', `submission ${id} is not finished; deleting running work is not supported here. Poll get_submission and try again when it is finished`, false, identity);
    }

    // 3. The DELETE: once, never retried; the identity rides along on failure too (audit row)
    try {
      await deleteSubmissionCall(ctx.vmray, id);
    } catch (e) {
      if (e instanceof VmrayError) {
        if (e.status === 405 || (e.kind === 'http' && e.status === 404)) {
          throw new ToolError('unsupported', 'this VMRay does not offer DELETE /rest/submission/{id} (HTTP 405 / 404 without VMRay\'s envelope); nothing was deleted', false, { ...identity, upstream: e.endpoint, status: e.status });
        }
        const t = fromVmrayError(e, `submission ${id}`);
        const lost = e.kind === 'timeout' || e.kind === 'aborted' || e.kind === 'network' || e.kind === 'http' || e.kind === 'not_envelope';
        throw new ToolError(t.code,
          lost ? `${t.message}. The delete MAY have happened: check with get_submission { submission_id: ${id} } before trying again` : t.message,
          t.retryable, { ...t.detail, ...identity, outcome_unknown: lost }, t.retryAfterSec);
      }
      throw e;
    }
    ctx.cache.invalidateKey(cacheKey.submission(id));
    if (sampleId !== null) ctx.cache.invalidateSample(sampleId);
    ctx.history.record({ action: 'manage', objectType: 'submission', objectId: id, sampleId, sha256: sha, source: 'live', summary: { op: 'delete_submission' } });
    ctx.log.info('submission deleted', { submission_id: id, sample_id: sampleId });
    return {
      deleted: true,
      ...identity,
      former_web_url: submissionWebUrl(ctx.vmray.baseUrl, id),
      caveat: 'VMRay does not document what else is removed with a submission (analyses, reports, possibly the sample); this tool was not verified against a live instance. get_sample / get_submission show what is left.',
      follow_up: [...(sampleId !== null ? [`get_sample { sample_id: ${sampleId}, fresh: true }`] : []), `get_submission { submission_id: ${id} }`],
    };
  },
});
