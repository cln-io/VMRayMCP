/**
 * get_analysis_screenshots: a few screenshots of one analysis as MCP image content.
 * Endpoint: GET /rest/analysis/{id}/archive?filenames=screenshots/* (ZIP). Not cached (binary reply).
 *
 * Bounds per call: at most VMRAY_MCP_MAX_IMAGES images; each ≤ VMRAY_MCP_MAX_IMAGE_BYTES (declared size checked
 * before inflating, real size after); all images together ≤ the image reply budget (imageReplyBudget); at most
 * 4 inflations per image asked for. Every image is a PNG/JPEG by its magic bytes, else it is skipped.
 * Only frames from the closed allow-list of src/tools/shared/screenshots.ts are ever read.
 */
import type { ContentBlock } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { Config } from '../../config.js';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { withContent } from '../../mcp/reply.js';
import { analysisWebUrl } from '../../vmray/types.js';
import { loadScreenshotArchive, readFrame, type ScreenshotArchive } from '../shared/screenshots.js';

/** All image bytes (before base64) of one reply: images × bytes per image, never above VMRAY_MCP_MAX_IMAGE_REPLY_BYTES. */
export function imageReplyBudget(f: Config['features']): number {
  return Math.min(f.maxImagesPerReply * f.maxImageBytes, f.maxImageReplyBytes);
}

interface Returned { index: number; name: string; mime_type: string; bytes: number; sha256: string; taken_at: string | null; content_position: number }
interface Skipped { index: number; reason: string }

export const getAnalysisScreenshots = defineTool({
  name: 'get_analysis_screenshots',
  title: 'Get analysis screenshots',
  description: 'Screenshots VMRay took during one analysis, returned as images (PNG/JPEG) after the JSON block; the JSON '
    + 'lists each image (index, sha256, taken_at, content_position = its place among the images) and frames skipped with '
    + 'why. A few per call (server cap, usually 5) and a byte budget: `truncated: true` + `next` give the exact next call. '
    + 'Pick frames by `indexes` (from list_analysis_screenshots), or walk them with offset/limit; distinct (default true) '
    + 'skips repeated identical frames. `available: false` = no screenshots (normal for static runs). Args: analysis_id, '
    + 'indexes?, offset?, limit?, distinct?.',
  input: z.object({
    analysis_id: z.number().int().positive().max(2 ** 53 - 1).describe('VMRay analysis id (from list_analyses / get_analysis).'),
    indexes: z.array(z.number().int().min(0).max(100_000)).min(1).max(20).optional().describe('Frame indexes from list_analysis_screenshots (overrides offset/limit).'),
    offset: z.number().int().min(0).max(100_000).optional().describe('First frame index to consider (default 0).'),
    limit: z.number().int().optional().describe('Images to return (1 to the server cap, default 3).'),
    distinct: z.boolean().optional().describe('Skip frames identical to one already returned (default true; offset/limit walk only).'),
  }),
  limit: { min: 1, max: 20, default: 3 },
  group: 'media',
  kind: 'read',
  handler: async (ctx, args) => {
    const f = ctx.config.features;
    const id = args.analysis_id;
    const maxImages = f.maxImagesPerReply;
    const webUrl = analysisWebUrl(ctx.vmray.baseUrl, id);
    if (maxImages === 0) {
      throw new ToolError('unsupported', 'this server is configured to return no images (VMRAY_MCP_MAX_IMAGES=0); use list_analysis_screenshots or open the analysis in the VMRay web UI', false);
    }
    const indexes = args.indexes ? [...new Set(args.indexes)] : null;
    if (indexes && indexes.length > maxImages) {
      throw new ToolError('invalid_argument', `indexes: at most ${maxImages} images per call on this server; split the list`, false);
    }
    const limit = Math.min(args.limit ?? 3, maxImages);
    const offset = args.offset ?? 0;
    const distinct = args.distinct !== false;

    const archive = await loadScreenshotArchive(ctx, id);
    if (!archive.available) {
      ctx.history.record({ action: 'fetch', objectType: 'analysis', objectId: id, source: 'live', summary: { images: 0 } });
      return {
        analysis_id: id, available: false, returned: 0, images: [],
        note: 'VMRay has no screenshots for this analysis (normal for static or reputation-only runs; an unknown analysis id answers the same: check get_analysis)',
        web_url: webUrl, source: 'live', fetched_at: new Date().toISOString(), follow_up: [`get_analysis { analysis_id: ${id} }`],
      };
    }

    const budget = imageReplyBudget(f);
    const out = indexes ? pickIndexes(archive, indexes, f.maxImageBytes, budget) : walk(archive, offset, limit, distinct, f.maxImageBytes, budget);
    const blocks: ContentBlock[] = out.images.map(i => ({ type: 'image', data: i.data, mimeType: i.mime_type }));
    const images: Returned[] = out.images.map(({ data: _data, ...rest }) => rest);
    ctx.history.record({ action: 'fetch', objectType: 'analysis', objectId: id, source: 'live', summary: { images: images.length, frames: archive.frames.length } });

    // `next` = the literal call that continues this reply (the walk's next offset, or the picked frames not returned)
    const next = out.nextOffset !== null
      ? `get_analysis_screenshots { analysis_id: ${id}, offset: ${out.nextOffset}, limit: ${limit}${distinct ? '' : ', distinct: false'} }`
      : out.notReturned.length ? `get_analysis_screenshots { analysis_id: ${id}, indexes: [${out.notReturned.join(', ')}] }` : null;
    const followUp = archive.frames.length > 0 ? [`list_analysis_screenshots { analysis_id: ${id} } (all ${archive.frames.length} frames)`] : [];
    return withContent({
      analysis_id: id,
      available: true,
      total_frames: archive.frames.length,
      returned: images.length,
      truncated: out.nextOffset !== null || out.notReturned.length > 0,
      ...(out.budgetHit ? { budget: { image_bytes_limit: budget, image_bytes: out.usedBytes, note: 'the image byte budget of one reply was reached; the next call continues' } } : {}),
      images,
      ...(out.skipped.length ? { skipped: out.skipped } : {}),
      ...(out.notReturned.length ? { not_returned: out.notReturned } : {}),
      next_offset: out.nextOffset,
      web_url: webUrl,
      source: 'live',
      fetched_at: archive.fetchedAt,
      next,
      follow_up: followUp,
    }, blocks);
  },
});

interface Pick {
  images: Array<Returned & { data: string }>;
  skipped: Skipped[];
  usedBytes: number;
  budgetHit: boolean;
  nextOffset: number | null;
  notReturned: number[];
}

function take(archive: ScreenshotArchive, index: number, maxImageBytes: number, acc: Pick): Returned & { data: string } | { reason: string } {
  const r = readFrame(archive, index, maxImageBytes);
  if (!r.ok) return { reason: r.reason };
  const frame = archive.frames[index];
  return { index, name: frame.name, mime_type: r.mime, bytes: r.bytes.length, sha256: r.sha256, taken_at: frame.taken_at, content_position: acc.images.length + 1, data: r.bytes.toString('base64') };
}

function walk(archive: ScreenshotArchive, offset: number, limit: number, distinct: boolean, maxImageBytes: number, budget: number): Pick {
  const acc: Pick = { images: [], skipped: [], usedBytes: 0, budgetHit: false, nextOffset: null, notReturned: [] };
  const frames = archive.frames;
  const maxInflations = limit * 4;
  const seen = new Set<string>();
  let inflations = 0;
  let i = offset;
  while (i < frames.length && acc.images.length < limit) {
    const fr = frames[i];
    if (distinct && fr.duplicate_of !== null) { i++; continue; }
    if (!fr.readable) { acc.skipped.push({ index: i, reason: fr.unreadable_reason ?? 'unreadable' }); i++; continue; }
    if (acc.usedBytes + fr.bytes > budget) {
      acc.budgetHit = true;
      if (acc.images.length > 0) break;
      acc.skipped.push({ index: i, reason: 'over_reply_budget' }); i++; continue;
    }
    if (inflations >= maxInflations) break;
    inflations++;
    const got = take(archive, i, maxImageBytes, acc);
    if ('reason' in got) { acc.skipped.push({ index: i, reason: got.reason }); i++; continue; }
    if (distinct && seen.has(got.sha256)) { i++; continue; }
    seen.add(got.sha256);
    acc.images.push(got);
    acc.usedBytes += got.bytes;
    i++;
  }
  // Only promise a next page when something is left to show
  const rest = frames.slice(i).some(fr => !distinct || fr.duplicate_of === null);
  acc.nextOffset = i < frames.length && rest ? i : null;
  return acc;
}

function pickIndexes(archive: ScreenshotArchive, indexes: number[], maxImageBytes: number, budget: number): Pick {
  const acc: Pick = { images: [], skipped: [], usedBytes: 0, budgetHit: false, nextOffset: null, notReturned: [] };
  for (const idx of indexes) {
    const fr = archive.frames[idx];
    if (!fr) { acc.skipped.push({ index: idx, reason: 'no_such_index' }); continue; }
    if (!fr.readable) { acc.skipped.push({ index: idx, reason: fr.unreadable_reason ?? 'unreadable' }); continue; }
    if (acc.usedBytes + fr.bytes > budget) {
      acc.budgetHit = true;
      if (acc.images.length > 0 || fr.bytes <= budget) acc.notReturned.push(idx);
      else acc.skipped.push({ index: idx, reason: 'over_reply_budget' });
      continue;
    }
    const got = take(archive, idx, maxImageBytes, acc);
    if ('reason' in got) { acc.skipped.push({ index: idx, reason: got.reason }); continue; }
    acc.images.push(got);
    acc.usedBytes += got.bytes;
  }
  return acc;
}
