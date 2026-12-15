/**
 * list_analysis_screenshots: what screenshots an analysis has (metadata only, no image bytes).
 * Endpoint: GET /rest/analysis/{id}/archive?filenames=screenshots/* (ZIP). Not cached (binary reply).
 */
import { z } from 'zod';
import { defineTool } from '../../mcp/registry.js';
import { paged } from '../../mcp/reply.js';
import { analysisWebUrl } from '../../vmray/types.js';
import { loadScreenshotArchive } from '../shared/screenshots.js';

export const listAnalysisScreenshots = defineTool({
  name: 'list_analysis_screenshots',
  title: 'List analysis screenshots',
  description: 'The screenshots VMRay took during one analysis, as metadata only (no image bytes): per frame its index '
    + '(what get_analysis_screenshots takes), name, size, taken_at, duplicate_of (an earlier frame with the same checksum '
    + 'and size: very likely the same picture; long runs show the same screen many times) and readable. Archive members '
    + 'that are not frames are never read; ignored_shapes shows their name patterns (digits as <n>). `available: false` = '
    + 'VMRay has no screenshots for it (normal for static / reputation-only analyses). Get analysis ids from list_analyses. '
    + 'Args: analysis_id, offset, limit (frames per page).',
  input: z.object({
    analysis_id: z.number().int().positive().max(2 ** 53 - 1).describe('VMRay analysis id (from list_analyses / get_analysis).'),
    offset: z.number().int().min(0).max(100_000).optional().describe('First frame to list (default 0).'),
    limit: z.number().int().optional().describe('Frames per page (1-100, default 50).'),
  }),
  limit: { min: 1, max: 100, default: 50 },
  group: 'media',
  kind: 'read',
  handler: async (ctx, args) => {
    const id = args.analysis_id;
    const limit = args.limit ?? 50;
    const offset = args.offset ?? 0;
    const webUrl = analysisWebUrl(ctx.vmray.baseUrl, id);
    const archive = await loadScreenshotArchive(ctx, id);
    if (!archive.available) {
      ctx.history.record({ action: 'fetch', objectType: 'analysis', objectId: id, source: 'live', summary: { screenshots: 0 } });
      return {
        analysis_id: id, available: false, total: 0,
        note: 'VMRay has no screenshots for this analysis (normal for static or reputation-only runs; an unknown analysis id answers the same: check get_analysis)',
        web_url: webUrl, source: 'live', fetched_at: new Date().toISOString(), follow_up: [`get_analysis { analysis_id: ${id} }`],
      };
    }
    const frames = archive.frames;
    const distinct = frames.filter(f => f.duplicate_of === null).length;
    const page = paged(frames, offset, limit);
    ctx.history.record({ action: 'fetch', objectType: 'analysis', objectId: id, source: 'live', summary: { screenshots: frames.length, distinct } });
    const firstDistinct = frames.filter(f => f.duplicate_of === null && f.readable).slice(0, 3).map(f => f.index);
    return {
      analysis_id: id,
      available: true,
      total: frames.length,
      distinct,
      readable: frames.filter(f => f.readable).length,
      ignored_entries: archive.ignoredEntries,
      ...(archive.ignoredEntries ? { ignored_shapes: archive.ignoredShapes } : {}),
      archive_bytes: archive.archiveBytes,
      ...(frames.length === 0 ? { note: 'the screenshot archive holds no frames (web analyses may lay their archive out differently): open web_url' } : {}),
      frames: page,
      web_url: webUrl,
      source: 'live',
      fetched_at: archive.fetchedAt,
      next: page.next_offset !== null ? `list_analysis_screenshots { analysis_id: ${id}, offset: ${page.next_offset}, limit: ${limit} }` : null,
      follow_up: firstDistinct.length ? [`get_analysis_screenshots { analysis_id: ${id}, indexes: [${firstDistinct.join(', ')}] }`] : [],
    };
  },
});
