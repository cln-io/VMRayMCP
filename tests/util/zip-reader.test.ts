import { describe, expect, it } from '@jest/globals';
import { deflateRawSync } from 'node:zlib';
import { isUnsafeZipName, readZipDirectory, readZipEntry, ZipError, type ZipErrorCode } from '../../src/util/zip-reader.js';
import { buildZip } from '../helpers/fake-vmray-media.js';

const code = (fn: () => unknown): ZipErrorCode | 'no error' => {
  try { fn(); return 'no error'; } catch (e) { if (e instanceof ZipError) return e.code; throw e; }
};

describe('zip reader', () => {
  it('lists and reads stored and deflated entries', () => {
    const a = Buffer.from('hello hello hello hello');
    const b = Buffer.from('stored bytes');
    const zip = buildZip([{ name: 'dir/a.txt', data: a }, { name: 'b.bin', data: b, method: 0 }, { name: 'dir/', data: Buffer.alloc(0), method: 0 }]);
    const entries = readZipDirectory(zip, { maxEntries: 10 });
    expect(entries.map(e => e.name)).toEqual(['dir/a.txt', 'b.bin', 'dir/']);
    expect(entries[2].directory).toBe(true);
    expect(readZipEntry(zip, entries[0], { maxBytes: 1000 }).equals(a)).toBe(true);
    expect(readZipEntry(zip, entries[1], { maxBytes: 1000 }).equals(b)).toBe(true);
  });

  it('refuses a body that is not a ZIP, or has no end record', () => {
    expect(code(() => readZipDirectory(Buffer.from('<html>sign in</html>'), { maxEntries: 10 }))).toBe('not_zip');
    expect(code(() => readZipDirectory(Buffer.from('PK\u0003\u0004 truncated'), { maxEntries: 10 }))).toBe('corrupt');
  });

  it('checks the DECLARED entry count before parsing the directory', () => {
    const zip = buildZip([{ name: 'a', data: Buffer.from('x') }], { declaredCount: 50_000 });
    expect(code(() => readZipDirectory(zip, { maxEntries: 2000 }))).toBe('too_many_entries');
    const many = buildZip(Array.from({ length: 12 }, (_, i) => ({ name: `f${i}`, data: Buffer.alloc(0), method: 0 })));
    expect(code(() => readZipDirectory(many, { maxEntries: 11 }))).toBe('too_many_entries');
    expect(readZipDirectory(many, { maxEntries: 12 })).toHaveLength(12);
  });

  it('refuses ZIP64', () => {
    expect(code(() => readZipDirectory(buildZip([{ name: 'a', data: Buffer.from('x') }], { zip64Locator: true }), { maxEntries: 10 }))).toBe('zip64');
  });

  it('refuses encrypted entries and unknown compression methods', () => {
    const zip = buildZip([{ name: 'e', data: Buffer.from('x'), encrypted: true }, { name: 'bz', data: Buffer.from('x'), method: 12 }]);
    const [e, bz] = readZipDirectory(zip, { maxEntries: 10 });
    expect(e.encrypted).toBe(true);
    expect(code(() => readZipEntry(zip, e, { maxBytes: 100 }))).toBe('encrypted');
    expect(code(() => readZipEntry(zip, bz, { maxBytes: 100 }))).toBe('unsupported_method');
  });

  it('refuses an entry whose declared size is over the cap before inflating it', () => {
    const zip = buildZip([{ name: 'big', data: Buffer.alloc(5000) }]);
    const [en] = readZipDirectory(zip, { maxEntries: 10 });
    expect(code(() => readZipEntry(zip, en, { maxBytes: 4999 }))).toBe('too_large');
  });

  it('stops a zip bomb that lies about its size while inflating', () => {
    // 64 MiB of zeros deflate to ~64 KiB; the directory claims 100 bytes
    const zip = buildZip([{ name: 'bomb', data: Buffer.alloc(64 * 1024 * 1024), declaredSize: 100 }]);
    expect(zip.length).toBeLessThan(200 * 1024);
    const [en] = readZipDirectory(zip, { maxEntries: 10 });
    expect(code(() => readZipEntry(zip, en, { maxBytes: 1024 * 1024 }))).toBe('too_large');
    // Under the cap but different from the declaration: still refused
    const small = buildZip([{ name: 'liar', data: Buffer.alloc(500), declaredSize: 100 }]);
    const [s] = readZipDirectory(small, { maxEntries: 10 });
    expect(code(() => readZipEntry(small, s, { maxBytes: 1000 }))).toBe('size_mismatch');
  });

  it('checks the CRC-32', () => {
    const zip = buildZip([{ name: 'c', data: Buffer.from('payload'), crc: 1234 }]);
    const [en] = readZipDirectory(zip, { maxEntries: 10 });
    expect(code(() => readZipEntry(zip, en, { maxBytes: 100 }))).toBe('crc_mismatch');
  });

  it('flags and never reads unsafe names', () => {
    for (const n of ['../evil', 'a/../../b', '/etc/passwd', 'C:\\x', 'a\\b', 'a/./b', 'nul\u0000byte', '']) expect(isUnsafeZipName(n)).toBe(true);
    for (const n of ['screenshots/0.png', 'logs/summary_v2.json']) expect(isUnsafeZipName(n)).toBe(false);
    const zip = buildZip([{ name: '../evil', data: Buffer.from('x') }]);
    const [en] = readZipDirectory(zip, { maxEntries: 10 });
    expect(en.unsafe).toBe(true);
    expect(code(() => readZipEntry(zip, en, { maxBytes: 100 }))).toBe('unsafe_name');
  });

  it('refuses entry data outside the archive and garbage deflate streams', () => {
    const zip = buildZip([{ name: 'g', data: Buffer.from('not deflate at all'), method: 0 }]);
    // Rewrite the method to deflate in both headers: the stored bytes are not a deflate stream
    const bad = Buffer.from(zip);
    bad.writeUInt16LE(8, 8);
    const cd = bad.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
    bad.writeUInt16LE(8, cd + 10);
    const [en] = readZipDirectory(bad, { maxEntries: 10 });
    expect(['corrupt', 'size_mismatch', 'crc_mismatch']).toContain(code(() => readZipEntry(bad, en, { maxBytes: 100 })));
    const short = buildZip([{ name: 's', data: deflateRawSync(Buffer.from('x')), method: 0 }]);
    const [s] = readZipDirectory(short, { maxEntries: 10 });
    expect(code(() => readZipEntry(short, { ...s, compressedSize: 10_000, size: 10_000 }, { maxBytes: 100_000 }))).toBe('corrupt');
  });
});
