/**
 * Extra fake-VMRay routes for the samples and quota groups, plugged into FakeVmray under the name 'samples'
 * (fake.plug: survives fake.reset()). Call installSampleWorld(h.fake) once after starting a harness; a test that
 * needs a variant world plugs it and plugs the default back in a `finally`.
 *
 * The world (values synthetic, shapes from research/vmray-api-knowledge.md + vmray-manage-endpoints.md):
 *   1101 Email (EML) malicious ── Attachment ──▶ 1302 ZIP malicious ── Archive member ──▶ 1401 exe malicious
 *        └─ Embedded URL ──▶ 1305 URL clean                          1401 ── Dropped file ──▶ 1402 suspicious
 *                                                                    1402 ── Dropped file ──▶ 1302 (cycle back)
 *   1102 pending (default fake), 1201 URL sample (default fake)
 * Lists (GET /rest/sample, /rest/sample/type/{t}) honour _limit / _last_id / _order=asc and split pages larger
 * than `pageSize` into continuation chains (GET /rest/continuation/{id}).
 */
import { KNOWN_URL, SAMPLE_SHA256, ok, sampleRecord, vmrayError, type FakeVmray, type FakeReply } from './fake-vmray.js';

export const MD5_1101 = 'd'.repeat(32);
export const SHA1_1101 = 'e'.repeat(40);

export interface WorldOptions {
  /** Items per reply before VMRay splits into a continuation chain (default: no split). */
  pageSize?: number;
  /** Extra plain samples 3001..3000+n (for paging and budget tests). */
  extraSamples?: number;
  /** A root 2000 with this many children 2001..2000+n (long names), for tree budget tests. */
  wideTree?: number;
}

const rec = (id: number, over: Record<string, unknown>): Record<string, unknown> => sampleRecord(id, {
  sample_sha256hash: id.toString(16).padStart(64, '0'), sample_child_sample_ids: [], sample_child_relations: [],
  sample_threat_names: [], sample_classifications: [], sample_verdict_reason_description: null, ...over,
});

export function buildWorld(o: WorldOptions = {}): Map<number, Record<string, unknown>> {
  const w = new Map<number, Record<string, unknown>>();
  w.set(1101, sampleRecord(1101, { sample_parent_sample_ids: [] }));
  w.set(1102, rec(1102, { sample_sha256hash: 'b'.repeat(64), sample_verdict: 'unknown', sample_score: 0 }));
  w.set(1201, rec(1201, { sample_filename: 'sample.url', sample_type: 'URL', sample_url: KNOWN_URL, sample_sha256hash: '' }));
  w.set(1302, rec(1302, {
    sample_type: 'ZIP Archive', sample_filename: 'invoice.zip', sample_parent_sample_ids: [1101, 1402],
    sample_child_sample_ids: [1401], sample_child_relations: [{ relation_child_sample_id: 1401, relation_type: 'Archive member' }],
    sample_threat_names: ['Trojan.Agent'], sample_classifications: ['Dropper'],
  }));
  w.set(1305, rec(1305, { sample_type: 'URL', sample_filename: 'sample.url', sample_url: 'https://landing.example.test/x', sample_verdict: 'clean', sample_score: 0, sample_vti_score: 0, sample_parent_sample_ids: [1101] }));
  w.set(1401, rec(1401, {
    sample_type: 'Windows Exe (x86-32)', sample_filename: 'invoice.exe', sample_parent_sample_ids: [1302],
    sample_child_sample_ids: [1402], sample_child_relations: [{ relation_child_sample_id: 1402, relation_type: 'Dropped file' }],
    sample_threat_names: ['Trojan.Agent', 'Loader.X'], sample_classifications: ['Downloader'],
  }));
  w.set(1402, rec(1402, {
    sample_type: 'Windows DLL', sample_filename: 'payload.dll', sample_verdict: 'suspicious', sample_score: 60, sample_parent_sample_ids: [1401],
    sample_child_sample_ids: [1302], sample_child_relations: [{ relation_child_sample_id: 1302, relation_type: 'Dropped file' }],
  }));
  for (let i = 1; i <= (o.extraSamples ?? 0); i++) {
    w.set(3000 + i, rec(3000 + i, { sample_type: 'PDF Document', sample_filename: `document-${i}-${'n'.repeat(120)}.pdf`, sample_verdict: 'clean', sample_score: 0 }));
  }
  if (o.wideTree) {
    const kids = Array.from({ length: o.wideTree }, (_, i) => 2001 + i);
    w.set(2000, rec(2000, { sample_type: 'ZIP Archive', sample_child_sample_ids: kids, sample_child_relations: kids.map(k => ({ relation_child_sample_id: k, relation_type: 'Archive member with a long relation description' })) }));
    for (const k of kids) {
      w.set(k, rec(k, {
        sample_type: 'Windows Exe (x86-64)', sample_filename: `${'member-'.repeat(30)}${k}.exe`, sample_threat_names: ['Name.A', 'Name.B', 'Name.C', 'Name.D'],
        sample_classifications: ['Downloader', 'Spyware', 'Keylogger', 'Ransomware'],
      }));
    }
  }
  return w;
}

/** Plugs the routes under 'samples' (replacing an earlier sample world); returns the world so a test can change a record. */
export function installSampleWorld(fake: FakeVmray, o: WorldOptions = {}): Map<number, Record<string, unknown>> {
  const world = buildWorld(o);
  const chains = new Map<string, unknown[]>();
  let chainSeq = 0;

  const page = (items: unknown[], limit: number): FakeReply => {
    const size = o.pageSize ?? Infinity;
    const take = items.slice(0, limit);
    if (take.length <= size) return ok(take);
    const token = `c${++chainSeq}`;
    chains.set(token, take.slice(size));
    return ok(take.slice(0, size), { continuation_id: token });
  };
  const list = (filter: (r: Record<string, unknown>) => boolean, q: URLSearchParams): FakeReply => {
    const after = Number(q.get('_last_id') ?? 0);
    const limit = Number(q.get('_limit') ?? 1000);
    const rows = [...world.keys()].sort((a, b) => a - b).filter(id => id > after).map(id => world.get(id)!).filter(filter);
    return page(rows, limit);
  };

  fake.plug('samples', r => {
    r.route('GET', '/rest/sample/:type/:hash', req => {
      const [, , , type, hash] = req.path.split('/');
      if ((type === 'md5' && hash === MD5_1101) || (type === 'sha1' && hash === SHA1_1101) || (type === 'sha256' && hash === SAMPLE_SHA256)) return ok([world.get(1101)]);
      return ok([]);
    });
    r.route('GET', '/rest/sample', req => {
      if (req.query.has('sample_url')) return req.query.get('sample_url') === KNOWN_URL ? ok([world.get(1201)]) : ok([]);
      return list(() => true, req.query);
    });
    r.route('GET', '/rest/sample/type/:type', req => {
      const t = decodeURIComponent(req.path.split('/').pop() ?? '');
      return list(r => r.sample_type === t, req.query);
    });
    r.route('GET', '/rest/continuation/:id', req => {
      const token = req.path.split('/').pop() ?? '';
      const rest = chains.get(token);
      if (!rest) return vmrayError(404, 'No such continuation');
      chains.delete(token);
      return page(rest, rest.length);
    });
    r.route('GET', '/rest/sample/:id', req => {
      const r = world.get(Number(req.path.split('/').pop()));
      return r ? ok(r) : vmrayError(404, 'No such element');
    });
    r.route('GET', '/rest/sample/:id/threat_names', req => {
      const r = world.get(Number(req.path.split('/')[3]));
      if (!r) return vmrayError(404, 'No such element');
      const kids = (r.sample_child_sample_ids as number[]).flatMap(k => (world.get(k)?.sample_threat_names as string[] | undefined) ?? []);
      return ok({ sample_threat_names: r.sample_threat_names, children_threat_names: [...new Set(kids)] });
    });
    r.route('GET', '/rest/sample/:id/classifications', req => {
      const r = world.get(Number(req.path.split('/')[3]));
      if (!r) return vmrayError(404, 'No such element');
      const kids = (r.sample_child_sample_ids as number[]).flatMap(k => (world.get(k)?.sample_classifications as string[] | undefined) ?? []);
      return ok({ sample_classifications: r.sample_classifications, children_classifications: [...new Set(kids)] });
    });
    r.route('GET', '/rest/billing_info', () => ok({ verdict_quota: 5000, verdict_remaining: 4000, report_quota: 500, report_remaining: 120, end_date: '2027-01-31T00:00:00' }));
  });
  return world;
}
