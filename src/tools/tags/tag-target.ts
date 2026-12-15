/**
 * Shared body of add_tag / remove_tag (group `tags`): read the target (free; confirms it exists), skip the write
 * when the record already shows the wanted state, act once (never retried), invalidate the cache, return the ids.
 *
 * add_tag refuses the server's own marker tags (VMRAY_MCP_DEFAULT_TAGS): delete_submission deletes only
 * submissions that carry one, so adding a marker to someone else's submission would make it deletable.
 */
import { z } from 'zod';
import { cacheKey } from '../../cache/index.js';
import { fromVmrayError, ToolError } from '../../mcp/errors.js';
import type { ToolContext } from '../../mcp/registry.js';
import { VmrayError } from '../../vmray/errors.js';
import { addTag, getAnalysisRecord, removeTag, type TagTarget } from '../../vmray/api/manage.js';
import { getSubmission } from '../../vmray/api/submissions.js';
import { analysisWebUrl, int, submissionWebUrl } from '../../vmray/types.js';
import { TAG_RE } from '../submit/shared.js';

export const tagInput = z.strictObject({
  analysis_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('The analysis to tag (give exactly one of analysis_id / submission_id).'),
  submission_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('The submission to tag (give exactly one of analysis_id / submission_id).'),
  tag: z.string().min(1).max(64).describe('The tag: letters, digits and _ . : - (1-64 characters).'),
});

export type TagArgs = z.infer<typeof tagInput>;

/** The record's tag list when VMRay sent one (`<target>_tags`), else null (unknown). */
function tagsOf(record: Record<string, unknown>, target: TagTarget): string[] | null {
  const v = record[`${target}_tags`];
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string');
  if (typeof v === 'string') return v.split(',').map(s => s.trim()).filter(Boolean);
  return null;
}

export function isMarkerTag(ctx: ToolContext, tag: string): boolean {
  return ctx.config.features.defaultTags.some(t => t.toLowerCase() === tag.toLowerCase());
}

export async function changeTag(ctx: ToolContext, args: TagArgs, op: 'add' | 'remove'): Promise<Record<string, unknown>> {
  if ((args.analysis_id === undefined) === (args.submission_id === undefined)) {
    throw new ToolError('invalid_argument', 'give exactly one of analysis_id or submission_id');
  }
  const target: TagTarget = args.analysis_id !== undefined ? 'analysis' : 'submission';
  const id = (args.analysis_id ?? args.submission_id)!;
  const tag = args.tag.trim();
  if (!TAG_RE.test(tag)) throw new ToolError('invalid_argument', 'tag may contain only letters, digits and _ . : - (1-64 characters)');
  if (op === 'add' && isMarkerTag(ctx, tag)) {
    throw new ToolError('invalid_argument', 'that tag is this server\'s own submission marker (it decides what delete_submission may delete); it cannot be added by hand');
  }
  const idKey = target === 'analysis' ? 'analysis_id' : 'submission_id';
  const what = `${target} ${id}`;

  // 1. Read the target (free): it must exist
  let record: Record<string, unknown>;
  try {
    record = (target === 'analysis' ? await getAnalysisRecord(ctx.vmray, id) : await getSubmission(ctx.vmray, id)).data;
  } catch (e) {
    if (e instanceof VmrayError) throw fromVmrayError(e, what);
    throw e;
  }
  const sampleId = int(record[`${target}_sample_id`]);
  const before = tagsOf(record, target);
  const ids = { [idKey]: id, ...(sampleId !== null ? { sample_id: sampleId } : {}) };
  const web = target === 'analysis' ? analysisWebUrl(ctx.vmray.baseUrl, id) : submissionWebUrl(ctx.vmray.baseUrl, id);

  // 2. Nothing to do when the record already shows the wanted state
  const present = before?.includes(tag) ?? null;
  if ((op === 'add' && present === true) || (op === 'remove' && present === false)) {
    return { ...ids, target, changed: false, message: op === 'add' ? 'the tag is already set; nothing was sent' : 'the tag is not set; nothing was sent', web_url: web };
  }

  // 3. Act once (never retried)
  try {
    if (op === 'add') await addTag(ctx.vmray, target, id, tag);
    else await removeTag(ctx.vmray, target, id, tag);
  } catch (e) {
    if (e instanceof VmrayError) {
      const t = fromVmrayError(e, `${what} or its tag`);
      throw new ToolError(t.code, t.message, t.retryable, { ...t.detail, ...ids }, t.retryAfterSec);
    }
    throw e;
  }
  if (target === 'submission') ctx.cache.invalidateKey(cacheKey.submission(id));
  if (sampleId !== null) ctx.cache.invalidateSample(sampleId);
  ctx.history.record({ action: 'manage', objectType: target, objectId: id, sampleId, source: 'live', summary: { op: `${op}_tag` } });
  ctx.log.info(op === 'add' ? 'tag added' : 'tag removed', { target, [idKey]: id });
  return {
    ...ids,
    target,
    changed: true,
    previously_present: present,
    web_url: web,
    follow_up: [target === 'submission' ? `get_submission { submission_id: ${id} }` : `get_analysis { analysis_id: ${id} }`],
  };
}
