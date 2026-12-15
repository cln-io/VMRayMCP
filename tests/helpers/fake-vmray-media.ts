/**
 * Media fixtures for the fake VMRay: a small ZIP WRITER (stored / deflate, with knobs to lie about sizes, counts,
 * flags and methods), synthetic PNG / JPEG / PDF bytes, and installMediaRoutes(fake) which plugs the media routes
 * into FakeVmray under the name 'media' (fake.plug: survives fake.reset(); call it once after starting a harness).
 */
import { createHash, randomBytes } from 'node:crypto';
import { crc32, deflateRawSync } from 'node:zlib';
import { REPLIES, vmrayError, type FakeReply, type FakeVmray } from './fake-vmray.js';

export interface ZipInput {
  name: string;
  data: Buffer;
  /** 0 stored, 8 deflate (default), anything else is written as given (data stored raw). */
  method?: number;
  encrypted?: boolean;
  /** Lie about the uncompressed size in the central directory. */
  declaredSize?: number;
  /** Lie about the CRC. */
  crc?: number;
}

export function buildZip(inputs: ZipInput[], opts: { declaredCount?: number; zip64Locator?: boolean } = {}): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const z of inputs) {
    const method = z.method ?? 8;
    const body = method === 8 ? deflateRawSync(z.data) : z.data;
    const name = Buffer.from(z.name, 'utf8');
    const crc = z.crc ?? (crc32(z.data) >>> 0);
    const size = z.declaredSize ?? z.data.length;
    const flags = 0x0800 | (z.encrypted ? 1 : 0);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(flags, 6); lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(body.length, 18); lh.writeUInt32LE(size, 22); lh.writeUInt16LE(name.length, 26);
    locals.push(lh, name, body);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(flags, 8); ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(body.length, 20); ch.writeUInt32LE(size, 24); ch.writeUInt16LE(name.length, 28);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, name);
    offset += 30 + name.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const count = opts.declaredCount ?? inputs.length;
  const parts: Buffer[] = [...locals, cd];
  if (opts.zip64Locator) {
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0);
    parts.push(loc);
  }
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(Math.min(count, 0xffff), 8); eocd.writeUInt16LE(Math.min(count, 0xffff), 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  parts.push(eocd);
  return Buffer.concat(parts);
}

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/** PNG-signed bytes (not a decodable picture; the server checks the signature only). `seed` makes frames differ. */
export function fakePng(seed: number, size = 256): Buffer {
  const b = Buffer.alloc(Math.max(size, 16), seed & 0xff);
  PNG_MAGIC.copy(b, 0);
  b.writeUInt32BE(seed, 8);
  return b;
}

/** PNG-signed random bytes (incompressible, for byte-budget tests). */
export function randomPng(size: number): Buffer {
  const b = randomBytes(size);
  PNG_MAGIC.copy(b, 0);
  return b;
}

export function fakeJpeg(seed: number, size = 200): Buffer {
  const b = Buffer.alloc(size, seed & 0xff);
  b[0] = 0xff; b[1] = 0xd8; b[2] = 0xff; b[3] = 0xe0;
  return b;
}

export const sha256Of = (b: Buffer): string => createHash('sha256').update(b).digest('hex');

export const ANALYSIS_WITH_SCREENSHOTS = 9101;
export const ANALYSIS_WITHOUT_SCREENSHOTS = 9102;
export const REPORT_SAMPLE = 1101;

export const FRAMES = [fakePng(1), fakePng(1), fakePng(2), fakeJpeg(3)];

/** The default screenshot archive: frame 1 repeats frame 0; one member outside the allow-list (never read). */
export function screenshotZip(): Buffer {
  return buildZip([
    { name: 'screenshots/index.log', data: Buffer.from([
      `2026-01-01T10:00:01|${FRAMES[0].length}|md5=x,sha1=y,sha256=z|0.png`,
      `2026-01-01T10:00:02|${FRAMES[1].length}|md5=x,sha1=y,sha256=z|1.png`,
      `2026-01-01T10:00:03|${FRAMES[2].length}|md5=x,sha1=y,sha256=z|screenshots/2.png`,
      `garbage line`,
    ].join('\n')) },
    { name: 'screenshots/2.png', data: FRAMES[2] },
    { name: 'screenshots/0.png', data: FRAMES[0] },
    { name: 'screenshots/1.png', data: FRAMES[1], method: 0 },
    { name: 'screenshots/3.jpg', data: FRAMES[3] },
    { name: 'files/dropped.exe', data: Buffer.from('MZ not really') },
  ]);
}

export const zipReply = (zip: Buffer): FakeReply => ({ headers: { 'Content-Type': 'application/zip' }, body: zip });

/** additional/yara_result.json of analysis 9101 (synthetic: an object with a nested array to page). */
export const YARA_RESULT = {
  _type: 'yara_result',
  analysis_metadata: { analysis_id: ANALYSIS_WITH_SCREENSHOTS, verdict: 'malicious' },
  yara: { matches: Array.from({ length: 30 }, (_, i) => ({ rule: `Rule_${i}`, ruleset: 'synthetic', score: i % 5 })) },
  version: 1,
};

export function stixXml(chars: number): string {
  const head = '<?xml version="1.0"?><stix:STIX_Package>';
  return head + 'x'.repeat(Math.max(0, chars - head.length - 20)) + '</stix:STIX_Package>';
}

export const PDF = Buffer.concat([Buffer.from('%PDF-1.7\n'), Buffer.alloc(4000, 0x20), Buffer.from('\n%%EOF\n')]);

/** Default media routes: screenshots of analysis 9101, archive files of 9101, the PDF report of sample 1101. */
export function installMediaRoutes(fake: FakeVmray): void {
  fake.plug('media', r => {
    r.route('GET', '/rest/analysis/:id/archive', req => {
      const id = Number(req.path.split('/')[3]);
      if (id === ANALYSIS_WITH_SCREENSHOTS && req.query.get('filenames') === 'screenshots/*') return zipReply(screenshotZip());
      return vmrayError(404, 'No such element');
    });
    r.route('GET', '/rest/analysis/:id/archive/:dir/:file', req => {
      const [, , , id, , dir, file] = req.path.split('/');
      if (Number(id) !== ANALYSIS_WITH_SCREENSHOTS) return REPLIES.notFoundEnvelope();
      const p = `${dir}/${file}`;
      if (p === 'additional/yara_result.json') return { headers: { 'Content-Type': 'application/octet-stream' }, body: JSON.stringify(YARA_RESULT) };
      if (p === 'additional/vti_result.json') return { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify([{ rule: 'a' }, { rule: 'b' }, { rule: 'c' }]) };
      if (p === 'logs/stix-report.xml') return { headers: { 'Content-Type': 'application/xml' }, body: stixXml(30_000) };
      return REPLIES.notFoundEnvelope();
    });
    r.route('GET', '/rest/sample/:id/report', req => {
      const id = Number(req.path.split('/')[3]);
      return id === REPORT_SAMPLE ? { headers: { 'Content-Type': 'application/pdf' }, body: PDF } : vmrayError(404, 'No such element');
    });
  });
}
