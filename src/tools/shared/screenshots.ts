/**
 * The screenshots of one analysis, read from `GET /rest/analysis/{id}/archive?filenames=screenshots/*` (a ZIP of
 * `screenshots/index.log` + `screenshots/<n>.png`; research vmray-api-knowledge.md §1.14).
 *
 * Safety: only members whose names match the CLOSED allow-list below are ever looked at (frames, the index);
 * anything else in the ZIP is counted and ignored, never read (an archive member could be a dropped file = live
 * malware). Every ZIP cap of src/util/zip-reader.ts applies; the archive download is capped by
 * VMRAY_MCP_MAX_ARCHIVE_BYTES, the declared entry count by VMRAY_MCP_MAX_ARCHIVE_ENTRIES, each frame by
 * VMRAY_MCP_MAX_IMAGE_BYTES (declared size before inflating, real size after).
 *
 * Nothing here is cached: archive and image bytes are binaries, which the cache rule never stores
 * (src/cache/cache.ts rule 2). Screenshot reads are free in VMRay.
 */
import { createHash } from 'node:crypto';
import { ToolError } from '../../mcp/errors.js';
import type { ToolContext } from '../../mcp/registry.js';
import { getAnalysisArchive, looksLikeZip } from '../../vmray/api/archives.js';
import { vmrayTimeIso } from '../../vmray/classify.js';
import { isVmrayError } from '../../vmray/errors.js';
import { readZipDirectory, readZipEntry, ZipError, type ZipEntry } from '../../util/zip-reader.js';

/** The only archive members this module reads. */
export const FRAME_NAME_RE = /^screenshots\/(\d{1,6})\.(png|jpe?g)$/i;
export const INDEX_NAME = 'screenshots/index.log';
const INDEX_MAX_BYTES = 1024 * 1024;

export interface ScreenshotFrame {
  /** Position in this listing (0-based, ordered by frame number): what get_analysis_screenshots takes. */
  index: number;
  name: string;
  /** Declared (uncompressed) size from the ZIP directory. */
  bytes: number;
  /** When the frame was taken, from screenshots/index.log (null when absent or unparseable). */
  taken_at: string | null;
  /** Index of an earlier frame with the same CRC-32 and size (very likely the same picture), else null. */
  duplicate_of: number | null;
  readable: boolean;
  unreadable_reason?: 'encrypted' | 'unsupported_compression' | 'over_image_byte_cap';
}

export interface ScreenshotArchive {
  available: true;
  analysisId: number;
  fetchedAt: string;
  archiveBytes: number;
  frames: ScreenshotFrame[];
  /** Members outside the allow-list (never read). */
  ignoredEntries: number;
  buf: Buffer;
  entries: Map<number, ZipEntry>;
}

export interface NoScreenshots {
  available: false;
  analysisId: number;
}

function zipToToolError(e: ZipError, analysisId: number): ToolError {
  if (e.code === 'too_many_entries') {
    return new ToolError('upstream_too_large', `the screenshot archive of analysis ${analysisId} declares more entries than this server reads (VMRAY_MCP_MAX_ARCHIVE_ENTRIES); open it in the VMRay web UI`, false, { reason: e.code });
  }
  return new ToolError('upstream_unavailable', `the screenshot archive of analysis ${analysisId} could not be read (${e.code}); open it in the VMRay web UI`, false, { reason: e.code });
}

function parseIndexLog(text: string): Map<string, string | null> {
  const out = new Map<string, string | null>();
  for (const line of text.split(/\r?\n/).slice(0, 20_000)) {
    const parts = line.split('|');
    if (parts.length < 4) continue;
    const base = parts[parts.length - 1].trim().split('/').pop() ?? '';
    if (!/^\d{1,6}\.(png|jpe?g)$/i.test(base) || out.has(base.toLowerCase())) continue;
    const ts = parts[0].trim();
    out.set(base.toLowerCase(), vmrayTimeIso(ts) ?? (/^[0-9TZ:. +-]{1,40}$/.test(ts) ? ts : null));
  }
  return out;
}

/** Downloads and indexes the screenshot archive. `available: false` = VMRay has none (normal for static runs). */
export async function loadScreenshotArchive(ctx: ToolContext, analysisId: number): Promise<ScreenshotArchive | NoScreenshots> {
  const f = ctx.config.features;
  let reply;
  try {
    reply = await getAnalysisArchive(ctx.vmray, analysisId, { filenames: 'screenshots/*', maxBytes: f.maxArchiveBytes });
  } catch (e) {
    if (isVmrayError(e) && e.kind === 'not_found') return { available: false, analysisId };
    if (isVmrayError(e) && e.kind === 'too_large') {
      throw new ToolError('upstream_too_large', `the screenshot archive of analysis ${analysisId} is larger than VMRAY_MCP_MAX_ARCHIVE_BYTES; open it in the VMRay web UI`, false, { upstream: e.endpoint });
    }
    throw e;
  }
  if (!looksLikeZip(reply.bytes)) {
    throw new ToolError('upstream_unavailable', 'the reply is not a ZIP archive (something in front of VMRay answered); retry later', true);
  }
  let entries: ZipEntry[];
  try {
    entries = readZipDirectory(reply.bytes, { maxEntries: f.maxArchiveEntries });
  } catch (e) {
    if (e instanceof ZipError) throw zipToToolError(e, analysisId);
    throw e;
  }

  let ignored = 0;
  const candidates: Array<{ entry: ZipEntry; number: number }> = [];
  let indexEntry: ZipEntry | null = null;
  const seen = new Set<string>();
  for (const en of entries) {
    if (en.directory) continue;
    if (en.unsafe || seen.has(en.name)) { ignored++; continue; }
    seen.add(en.name);
    const m = FRAME_NAME_RE.exec(en.name);
    if (m) candidates.push({ entry: en, number: Number(m[1]) });
    else if (en.name === INDEX_NAME) indexEntry = en;
    else ignored++;
  }

  let taken = new Map<string, string | null>();
  if (indexEntry) {
    try {
      taken = parseIndexLog(readZipEntry(reply.bytes, indexEntry, { maxBytes: INDEX_MAX_BYTES }).toString('utf8'));
    } catch (e) {
      if (!(e instanceof ZipError)) throw e;
      ctx.log.info('screenshot index unreadable', { analysis_id: analysisId, reason: e.code });
    }
  }

  candidates.sort((a, b) => a.number - b.number || a.entry.name.localeCompare(b.entry.name));
  const firstOf = new Map<string, number>();
  const byIndex = new Map<number, ZipEntry>();
  const frames = candidates.map(({ entry }, index): ScreenshotFrame => {
    const key = `${entry.crc32}:${entry.size}`;
    const dup = firstOf.get(key);
    if (dup === undefined) firstOf.set(key, index);
    byIndex.set(index, entry);
    const reason = entry.encrypted ? 'encrypted' as const
      : entry.method !== 0 && entry.method !== 8 ? 'unsupported_compression' as const
        : entry.size > f.maxImageBytes ? 'over_image_byte_cap' as const : undefined;
    return {
      index, name: entry.name, bytes: entry.size,
      taken_at: taken.get((entry.name.split('/').pop() ?? '').toLowerCase()) ?? null,
      duplicate_of: dup ?? null,
      readable: reason === undefined,
      ...(reason ? { unreadable_reason: reason } : {}),
    };
  });
  return { available: true, analysisId, fetchedAt: reply.fetchedAt, archiveBytes: reply.bytes.length, frames, ignoredEntries: ignored, buf: reply.bytes, entries: byIndex };
}

export type ImageMime = 'image/png' | 'image/jpeg';

/** The image type from the bytes themselves (never from the member name). */
export function imageMimeOf(bytes: Buffer): ImageMime | null {
  if (bytes.length >= 8 && bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return 'image/jpeg';
  return null;
}

export type FrameReadFailure = 'encrypted' | 'unsupported_compression' | 'over_image_byte_cap' | 'corrupt' | 'not_an_image';

/** Inflates one frame and checks it is a PNG/JPEG. */
export function readFrame(archive: ScreenshotArchive, index: number, maxBytes: number): { ok: true; bytes: Buffer; mime: ImageMime; sha256: string } | { ok: false; reason: FrameReadFailure } {
  const entry = archive.entries.get(index);
  if (!entry) return { ok: false, reason: 'corrupt' };
  let bytes: Buffer;
  try {
    bytes = readZipEntry(archive.buf, entry, { maxBytes });
  } catch (e) {
    if (!(e instanceof ZipError)) throw e;
    const reason: FrameReadFailure = e.code === 'encrypted' ? 'encrypted' : e.code === 'unsupported_method' ? 'unsupported_compression' : e.code === 'too_large' ? 'over_image_byte_cap' : 'corrupt';
    return { ok: false, reason };
  }
  const mime = imageMimeOf(bytes);
  if (!mime) return { ok: false, reason: 'not_an_image' };
  return { ok: true, bytes, mime, sha256: createHash('sha256').update(bytes).digest('hex') };
}
