/**
 * The analysis summary (summary_v2.json, fallback summary.json) → a BOUNDED digest of fixed sections.
 *
 * Shapes (research/vmray-manage-endpoints.md §1.4; the vendor's own v2 → v1 converter in one of its integrations):
 *   v2: reference-based. Top-level collections keyed by id (`files.file_0`, `domains.domain_0`, `processes.process_0`,
 *       `vti.matches.<id>`, `mitre_attack.v4.techniques.<id>`), cross-links as `{ _type: "reference", path: [...] }`
 *       in `ref_*` fields; `analysis_metadata` holds the run's facts; `remarks` errors / warnings.
 *   v1: lists under `artifacts.<kind>`, `vti.vti_rule_matches`, `mitre_attack.techniques`, `analysis_details`.
 * The parser is TOLERANT: a collection may be an object of records or an array, every field has fallbacks, an
 * unreadable record is skipped and counted (`skipped`), never invented. Every string is cut, every list capped at
 * STORE_MAX (with the real `total` kept), so the digest stays small enough to cache and to page from.
 */
import { foldVerdict, int, num, obj, str, strList, type Verdict } from '../../vmray/types.js';

export const SUMMARY_SECTIONS = ['overview', 'vtis', 'mitre', 'network', 'files', 'processes', 'remarks'] as const;
export type SummarySection = typeof SUMMARY_SECTIONS[number];
export type ListSection = Exclude<SummarySection, 'overview'>;
export const LIST_SECTIONS: readonly ListSection[] = ['vtis', 'mitre', 'network', 'files', 'processes', 'remarks'];

/** Items kept per section in the digest (and the cache). */
export const STORE_MAX = 300;
const STR = 300;
const DROP_KEY = /user|e_?mail|password|api_?key|token|secret/i;

type Rec = Record<string, unknown>;

const cut = (v: unknown, n = STR): string | null => {
  const s = str(v);
  return s && s.length > n ? `${s.slice(0, n - 1)}…` : s;
};

export interface DigestList<T> {
  /** Items found in the file (before STORE_MAX). */
  total: number;
  /** Records that could not be read. */
  skipped: number;
  items: T[];
}

export interface SummaryDigest {
  version: 'v2' | 'v1';
  bytes: number;
  overview: Record<string, unknown>;
  vtis: DigestList<Record<string, unknown>>;
  mitre: DigestList<Record<string, unknown>>;
  network: DigestList<Record<string, unknown>>;
  files: DigestList<Record<string, unknown>>;
  processes: DigestList<Record<string, unknown>>;
  remarks: DigestList<Record<string, unknown>>;
}

/** Follows a `{ _type: "reference", path: [...] }` through the document (bounded depth); anything else as is. */
function deref(doc: Rec, v: unknown): unknown {
  const r = obj(v);
  if (!r || r._type !== 'reference' || !Array.isArray(r.path)) return v;
  let cur: unknown = doc;
  for (const p of r.path.slice(0, 8)) {
    const o = obj(cur);
    if (Array.isArray(cur) && typeof p === 'number') cur = cur[p];
    else if (o && (typeof p === 'string' || typeof p === 'number')) cur = o[String(p)];
    else return undefined;
  }
  return cur;
}

/** The records of a collection that is an array or an object of records. */
function records(v: unknown): Rec[] {
  if (Array.isArray(v)) return v.map(obj).filter((x): x is Rec => !!x);
  const o = obj(v);
  if (!o) return [];
  return Object.entries(o).filter(([k]) => !k.startsWith('_')).map(([, x]) => obj(x)).filter((x): x is Rec => !!x);
}

/** First present collection among `paths` (each a key path from the root). */
function collection(doc: Rec, ...paths: string[][]): Rec[] {
  for (const p of paths) {
    let cur: unknown = doc;
    for (const k of p) cur = obj(cur)?.[k];
    const rs = records(cur);
    if (rs.length) return rs;
  }
  return [];
}

function list<T>(raw: Rec[], map: (r: Rec) => T | null, sort?: (a: T, b: T) => number): DigestList<T> {
  const mapped = raw.map(map);
  const items = mapped.filter((x): x is T => x !== null);
  if (sort) items.sort(sort);
  return { total: items.length, skipped: mapped.length - items.length, items: items.slice(0, STORE_MAX) };
}

const RANK: Record<Verdict, number> = { malicious: 0, suspicious: 1, unknown: 2, clean: 3 };
const byVerdict = (a: Record<string, unknown>, b: Record<string, unknown>): number => RANK[a.verdict as Verdict] - RANK[b.verdict as Verdict];

function refNames(doc: Rec, v: unknown, field: string): string[] {
  if (!Array.isArray(v)) return [];
  return v.slice(0, 20).map(x => obj(deref(doc, x))).map(o => (o ? cut(o[field], 200) : null)).filter((s): s is string => !!s);
}

function overview(doc: Rec): Record<string, unknown> {
  const meta = obj(doc.analysis_metadata) ?? obj(doc.analysis_details) ?? {};
  const out: Record<string, unknown> = {};
  let n = 0;
  for (const [k, v] of Object.entries(meta)) {
    if (n >= 30 || k.startsWith('_') || DROP_KEY.test(k)) continue;
    if (typeof v === 'string') { out[k] = cut(v, 200); n++; } else if (typeof v === 'number' || typeof v === 'boolean') { out[k] = v; n++; }
  }
  const verdictRaw = str(meta.verdict) ?? str(doc.verdict);
  const vti = obj(doc.vti);
  return {
    verdict: foldVerdict(verdictRaw),
    verdict_raw: verdictRaw,
    vti_summary_score: num(vti?.score) ?? num(vti?.vti_score),
    classifications: [...strList(doc.classifications), ...strList(meta.classifications)].slice(0, 20),
    threat_names: [...strList(doc.threat_names), ...strList(meta.threat_names)].slice(0, 20),
    metadata: out,
  };
}

export function digestSummary(doc: Rec, version: 'v2' | 'v1', bytes: number): SummaryDigest {
  const vtis = list(collection(doc, ['vti', 'matches'], ['vti', 'vti_rule_matches'], ['vti_rule_matches']), r => {
    const category = cut(r.category_desc) ?? cut(r.category);
    const operation = cut(r.operation_desc) ?? cut(r.operation);
    if (!category && !operation) return null;
    return {
      category, operation,
      score: num(r.analysis_score) ?? num(r.rule_score) ?? num(r.score) ?? num(r.vti_score),
      technique: cut(r.technique_desc, 200),
      classifications: strList(r.classifications).slice(0, 10),
      threat_names: strList(r.threat_names).slice(0, 10),
    };
  }, (a, b) => ((b.score as number | null) ?? 0) - ((a.score as number | null) ?? 0));

  const mitre = list(collection(doc, ['mitre_attack', 'v4', 'techniques'], ['mitre_attack', 'techniques']), r => {
    const id = str(r.technique_id) ?? str(r.id);
    if (!id) return null;
    const tactics = [...refNames(doc, r.ref_tactics, 'name'), ...strList(r.tactics)].slice(0, 10);
    return { technique_id: id, technique: cut(r.description, 200) ?? cut(r.technique, 200) ?? cut(r.name, 200), tactics };
  }, (a, b) => String(a.technique_id).localeCompare(String(b.technique_id)));

  const net = (kind: string, field: string, paths: string[][]): Rec[] => collection(doc, ...paths).map(r => ({ ...r, __kind: kind, __field: field }));
  const network = list([
    ...net('domain', 'domain', [['domains'], ['artifacts', 'domains']]),
    ...net('ip', 'ip_address', [['ip_addresses'], ['artifacts', 'ips'], ['artifacts', 'ip_addresses']]),
    ...net('url', 'url', [['urls'], ['artifacts', 'urls']]),
  ], r => {
    const value = cut(r[r.__field as string], 500) ?? cut(r.value, 500);
    if (!value) return null;
    return { kind: r.__kind, value, verdict: foldVerdict(r.verdict), verdict_raw: str(r.verdict), severity: str(r.severity), is_ioc: typeof r.is_ioc === 'boolean' ? r.is_ioc : null, countries: strList(r.countries).slice(0, 5) };
  }, byVerdict);

  const files = list(collection(doc, ['files'], ['artifacts', 'files']), r => {
    const hv = obj(r.hash_values) ?? {};
    const hashes = Array.isArray(r.hashes) ? r.hashes.map(obj).filter((x): x is Rec => !!x) : [];
    const sha256 = str(hv.sha256) ?? hashes.map(h => str(h.sha256_hash) ?? str(h.sha256)).find(Boolean) ?? null;
    const names = [...refNames(doc, r.ref_filenames, 'filename'), ...strList(r.filenames)].slice(0, 5);
    const filename = cut(r.norm_filename, 260) ?? cut(r.filename, 260) ?? names[0] ?? null;
    if (!sha256 && !filename) return null;
    return {
      filename, other_names: names.filter(n => n !== filename).slice(0, 4), sha256,
      verdict: foldVerdict(r.verdict), verdict_raw: str(r.verdict), is_ioc: typeof r.is_ioc === 'boolean' ? r.is_ioc : null,
      categories: strList(r.categories).slice(0, 10), size: int(r.size) ?? int(r.file_size), type: cut(r.file_type, 100) ?? cut(r.mime_type, 100),
      archive_path: cut(r.archive_path, 260),
    };
  }, byVerdict);

  const processes = list(collection(doc, ['processes'], ['artifacts', 'processes']), r => {
    const image = cut(r.image_name, 260) ?? cut(r.filename, 260) ?? cut(r.process_name, 260);
    const cmd = cut(r.cmd_line, 500) ?? cut(r.command_line, 500);
    if (!image && !cmd) return null;
    return { image, cmd_line: cmd, monitor_reason: str(r.monitor_reason), pid: int(r.os_pid) ?? int(r.pid) ?? int(r.process_id), verdict: foldVerdict(r.verdict) };
  });

  const remarksSrc = obj(doc.remarks) ?? obj(obj(doc.analysis_metadata)?.remarks) ?? null;
  const remarkRows: Rec[] = [];
  if (remarksSrc) {
    for (const level of ['errors', 'warnings', 'infos', 'info']) {
      const v = remarksSrc[level];
      for (const x of Array.isArray(v) ? v : []) remarkRows.push({ level: level.replace(/s$/, ''), raw: x });
    }
  } else if (Array.isArray(doc.remarks)) {
    for (const x of doc.remarks) remarkRows.push({ level: str(obj(x)?.severity) ?? 'info', raw: x });
  }
  const remarks = list(remarkRows, r => {
    const text = cut(r.raw, 400) ?? cut(obj(r.raw)?.message, 400) ?? cut(obj(r.raw)?.desc, 400) ?? cut(obj(r.raw)?.description, 400);
    return text ? { level: r.level, text } : null;
  });

  return { version, bytes, overview: overview(doc), vtis, mitre, network, files, processes, remarks };
}
