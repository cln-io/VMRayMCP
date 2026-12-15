/**
 * The screenshots of one analysis, read from `GET /rest/analysis/{id}/archive?filenames=screenshots/*` (a ZIP of
 * `screenshots/index.log` + `screenshots/<n>.png`; research vmray-api-knowledge.md §1.14).
 *
 * Safety: only members whose names match the allow-list below are ever looked at: a frame is an image-named member
 * (`.png` / `.jpg` / `.jpeg`, a plain basename) under `screenshots/`, the index is `index.log` under `screenshots/`;
 * a frame is returned only when its BYTES are a PNG / JPEG (imageMimeOf). Anything else in the ZIP is counted and
 * ignored, never read (an archive member could be a dropped file = live malware); its NAME SHAPE (digits and hex runs
 * replaced, any stem that is not id-like masked, never content) is reported (ignoredShapes) so a different layout is visible.
 * The research note's layout is `screenshots/<n>.png`; BaitBox's sandbox integration resolves frames through the
 * basenames index.log lists (any name, e.g. `screen_1.png` in its fixtures), and a web analysis on 2026.4.0 returned
 * 10 members of which `<n>.png` matched none: the frame rule is therefore any image basename under `screenshots/`. Every ZIP cap of src/util/zip-reader.ts applies; the archive download is capped by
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

/** The only archive members this module reads: image-named members and index.log, at most 3 folders below screenshots/. */
export const FRAME_NAME_RE = /^screenshots\/(?:[A-Za-z0-9._-]{1,64}\/){0,3}[A-Za-z0-9._-]{1,120}\.(?:png|jpe?g)$/i;
/** A frame's number: the last digit run of its basename (`screen_12.png` → 12); none = after every numbered frame. */
const frameNumber = (name: string): number => { const d = (name.split('/').pop() ?? '').match(/\d{1,9}/g); return d ? Number(d[d.length - 1]) : Number.MAX_SAFE_INTEGER; };
export const INDEX_NAME_RE = /^screenshots\/(?:[A-Za-z0-9._-]{1,64}\/){0,3}index\.log$/i;
const INDEX_MAX_BYTES = 1024 * 1024;
/** Distinct name shapes of ignored members reported, at most. */
const MAX_SHAPES = 12;

/**
 * The SHAPE of an archive member name, never the name: digit runs → `<n>`, hex runs of 8+ → `<hex>`. A folder is kept
 * when it is then a plain word (letters, `_`, `-`, at most 24); a file's stem only when it is `index` or id-like
 * (`<n>`, `<hex>`, `word_<n>`, `word-<hex>_<n>`, …): any other stem (a word that could be a dropped file's or a page's
 * name) becomes `<name>`. The extension is kept when it is 1-5 letters/digits; at most 5 segments (`/…` marks more).
 */
export function nameShape(name: string): string {
  const segs = name.split('/').filter(Boolean);
  const ids = (t: string): string => t.replace(/[0-9a-f]{8,}/gi, '\uF001').replace(/\d+/g, '\uF002');
  const show = (t: string): string => t.replaceAll('\uF001', '<hex>').replaceAll('\uF002', '<n>');
  const shaped = segs.slice(0, 5).map((seg, i) => {
    const isFile = i === segs.length - 1 && !name.endsWith('/');
    if (!isFile) { const t = ids(seg); return t.length <= 24 && /^[A-Za-z_\-\uF001\uF002]+$/.test(t) ? show(t) : '<name>'; }
    const dot = seg.lastIndexOf('.');
    const ext = dot > 0 && /^[A-Za-z0-9]{1,5}$/.test(seg.slice(dot + 1)) ? seg.slice(dot + 1).toLowerCase() : null;
    const stem = ids(ext ? seg.slice(0, dot) : seg);
    const idLike = stem.toLowerCase() === 'index' || (stem.length <= 40 && /^(?:[A-Za-z]{1,16}[_-]?)?[\uF001\uF002](?:[_-][\uF001\uF002])*$/.test(stem));
    const out = idLike ? show(stem) : '<name>';
    return ext ? `${out}.${ext}` : out;
  });
  return `${shaped.join('/')}${segs.length > 5 ? '/…' : ''}`;
}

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
  /** Their name shapes (nameShape) with counts, most frequent first; never names or content. */
  ignoredShapes: Array<{ shape: string; count: number }>;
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
    if (!/^[A-Za-z0-9._-]{1,200}\.(png|jpe?g)$/i.test(base) || out.has(base.toLowerCase())) continue;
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
  const shapes = new Map<string, number>();
  const ignore = (name: string): void => { ignored++; const k = nameShape(name); shapes.set(k, (shapes.get(k) ?? 0) + 1); };
  const candidates: Array<{ entry: ZipEntry; number: number }> = [];
  let indexEntry: ZipEntry | null = null;
  const seen = new Set<string>();
  for (const en of entries) {
    if (en.directory) continue;
    if (en.unsafe || seen.has(en.name)) { ignore(en.name); continue; }
    seen.add(en.name);
    if (FRAME_NAME_RE.test(en.name)) candidates.push({ entry: en, number: frameNumber(en.name) });
    else if (INDEX_NAME_RE.test(en.name) && !indexEntry) indexEntry = en;
    else ignore(en.name);
  }
  const ignoredShapes = [...shapes].map(([shape, count]) => ({ shape, count })).sort((a, b) => b.count - a.count || a.shape.localeCompare(b.shape)).slice(0, MAX_SHAPES);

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
  return { available: true, analysisId, fetchedAt: reply.fetchedAt, archiveBytes: reply.bytes.length, frames, ignoredEntries: ignored, ignoredShapes, buf: reply.bytes, entries: byIndex };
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
