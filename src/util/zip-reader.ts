/**
 * A tiny, defensive ZIP reader (pure JS over node:zlib; no native or npm dependency).
 *
 * Only what VMRay's analysis archives need, and nothing that widens the attack surface:
 *  - the END OF CENTRAL DIRECTORY record is located from the end; its declared entry count is checked against
 *    `maxEntries` BEFORE any central-directory header is parsed (a 37 MiB archive can declare 500k empty entries);
 *  - ZIP64, multi-disk archives, encrypted entries and every compression method other than stored (0) and deflate
 *    (8) are refused;
 *  - an entry is inflated only after its DECLARED uncompressed size passed `maxBytes`, and inflation itself runs
 *    with `maxOutputLength = maxBytes` (a lying header cannot make it allocate more); the result must have exactly
 *    the declared size and CRC-32;
 *  - names with `..` segments, absolute paths, backslashes, drive letters or control characters are flagged
 *    `unsafe` and can never be read (`readZipEntry` refuses them).
 * Callers decide WHICH entries to read from their own closed allow-list; this module never maps a caller-supplied
 * path onto an entry.
 */
import { crc32, inflateRawSync } from 'node:zlib';

export type ZipErrorCode =
  | 'not_zip' | 'too_many_entries' | 'zip64' | 'corrupt' | 'encrypted' | 'unsupported_method'
  | 'too_large' | 'unsafe_name' | 'crc_mismatch' | 'size_mismatch';

export class ZipError extends Error {
  constructor(readonly code: ZipErrorCode, message: string) {
    super(message);
    this.name = 'ZipError';
  }
}

export interface ZipEntry {
  name: string;
  /** Position in the central directory. */
  position: number;
  method: number;
  encrypted: boolean;
  /** True for a directory entry (name ends with `/`). */
  directory: boolean;
  /** Name refused by the path rules: never readable. */
  unsafe: boolean;
  crc32: number;
  compressedSize: number;
  /** DECLARED uncompressed size (checked again after inflation). */
  size: number;
  localHeaderOffset: number;
}

const EOCD_SIG = 0x06054b50;
const CDH_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const EOCD_MIN = 22;
const MAX_COMMENT = 0xffff;

export function isUnsafeZipName(name: string): boolean {
  if (name.length === 0 || name.length > 512) return true;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\\]/.test(name)) return true;
  if (name.startsWith('/') || /^[A-Za-z]:/.test(name)) return true;
  return name.split('/').some(s => s === '..' || s === '.');
}

function findEocd(buf: Buffer): number {
  if (buf.length < EOCD_MIN) return -1;
  const stop = Math.max(0, buf.length - EOCD_MIN - MAX_COMMENT);
  for (let i = buf.length - EOCD_MIN; i >= stop; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG && i + EOCD_MIN + buf.readUInt16LE(i + 20) === buf.length) return i;
  }
  return -1;
}

/** Lists the entries of a ZIP held in memory. Throws ZipError. */
export function readZipDirectory(buf: Buffer, opts: { maxEntries: number }): ZipEntry[] {
  if (buf.length < 4 || buf[0] !== 0x50 || buf[1] !== 0x4b) throw new ZipError('not_zip', 'not a ZIP archive');
  const eocd = findEocd(buf);
  if (eocd < 0) throw new ZipError('corrupt', 'end of central directory not found');
  if (eocd >= 20 && buf.readUInt32LE(eocd - 20) === ZIP64_LOCATOR_SIG) throw new ZipError('zip64', 'ZIP64 archives are not supported');
  const disk = buf.readUInt16LE(eocd + 4);
  const cdDisk = buf.readUInt16LE(eocd + 6);
  const onDisk = buf.readUInt16LE(eocd + 8);
  const count = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) throw new ZipError('zip64', 'ZIP64 archives are not supported');
  if (disk !== 0 || cdDisk !== 0 || onDisk !== count) throw new ZipError('corrupt', 'multi-disk archives are not supported');
  // The declared count is checked BEFORE parsing anything else
  if (count > opts.maxEntries) throw new ZipError('too_many_entries', `archive declares ${count} entries, over the ${opts.maxEntries} entry cap`);
  if (cdOffset + cdSize > eocd) throw new ZipError('corrupt', 'central directory lies outside the archive');

  const entries: ZipEntry[] = [];
  let p = cdOffset;
  for (let i = 0; i < count; i++) {
    if (p + 46 > cdOffset + cdSize) throw new ZipError('corrupt', 'central directory is truncated');
    if (buf.readUInt32LE(p) !== CDH_SIG) throw new ZipError('corrupt', 'bad central directory header');
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const crc = buf.readUInt32LE(p + 16);
    const compressedSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localHeaderOffset = buf.readUInt32LE(p + 42);
    const end = p + 46 + nameLen + extraLen + commentLen;
    if (end > cdOffset + cdSize) throw new ZipError('corrupt', 'central directory entry overruns the directory');
    if (compressedSize === 0xffffffff || size === 0xffffffff || localHeaderOffset === 0xffffffff) throw new ZipError('zip64', 'ZIP64 entries are not supported');
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString((flags & 0x0800) ? 'utf8' : 'latin1');
    entries.push({
      name, position: i, method, encrypted: (flags & 0x0001) !== 0, directory: name.endsWith('/'),
      unsafe: isUnsafeZipName(name), crc32: crc, compressedSize, size, localHeaderOffset,
    });
    p = end;
  }
  return entries;
}

/** Inflates ONE entry, at most `maxBytes` of output. Throws ZipError. */
export function readZipEntry(buf: Buffer, entry: ZipEntry, opts: { maxBytes: number }): Buffer {
  if (entry.unsafe) throw new ZipError('unsafe_name', 'entry name is not a safe relative path');
  if (entry.encrypted) throw new ZipError('encrypted', 'entry is encrypted');
  if (entry.method !== 0 && entry.method !== 8) throw new ZipError('unsupported_method', `compression method ${entry.method} is not supported`);
  // Declared size checked BEFORE inflating
  if (entry.size > opts.maxBytes) throw new ZipError('too_large', `entry declares ${entry.size} bytes, over the ${opts.maxBytes} byte cap`);
  const lh = entry.localHeaderOffset;
  if (lh + 30 > buf.length || buf.readUInt32LE(lh) !== LFH_SIG) throw new ZipError('corrupt', 'bad local file header');
  const start = lh + 30 + buf.readUInt16LE(lh + 26) + buf.readUInt16LE(lh + 28);
  const stop = start + entry.compressedSize;
  if (stop > buf.length) throw new ZipError('corrupt', 'entry data lies outside the archive');
  const raw = buf.subarray(start, stop);
  let out: Buffer;
  if (entry.method === 0) {
    if (entry.compressedSize !== entry.size) throw new ZipError('size_mismatch', 'stored entry sizes disagree');
    out = Buffer.from(raw);
  } else {
    try {
      out = inflateRawSync(raw, { maxOutputLength: Math.max(1, opts.maxBytes) });
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (code === 'ERR_BUFFER_TOO_LARGE' || e instanceof RangeError) throw new ZipError('too_large', `entry inflates past the ${opts.maxBytes} byte cap`);
      throw new ZipError('corrupt', 'entry data does not inflate');
    }
  }
  if (out.length !== entry.size) throw new ZipError('size_mismatch', 'entry size differs from its declared size');
  if ((crc32(out) >>> 0) !== (entry.crc32 >>> 0)) throw new ZipError('crc_mismatch', 'entry CRC-32 does not match');
  return out;
}
