/**
 * The object cache: finished VMRay objects, so a repeat question costs no VMRay call.
 *
 * THE CACHEABILITY RULE (docs/CONTRACT.md §6):
 *  1. Only a `VmrayReply` can be stored: the client creates one only after the envelope check passed, so a reply
 *     that failed it (HTML page, proxy JSON, wrong shape) can never reach the cache. The one other source is a
 *     `ValidatedFile` (a raw archive file such as the analysis summary, branded only after its own shape check):
 *     putDerived() stores a value computed from it (e.g. the summary digest) with the file's fetched_at.
 *  2. Only FINAL objects are stored: the caller passes `final: true` only when VMRay says the object will not
 *     change any more. Per kind:
 *       sample, sample_iocs, sample_vtis, sample_mitre, sample_analyses, sample_tree
 *                    final ⇔ at least one submission of the sample is finished (finishState().finished === true)
 *       submission   final ⇔ submission_finished === true
 *       analysis, analysis_vtis, analysis_summary
 *                    final ⇔ judgeAnalysisFinal() in src/tools/shared/analysis-state.ts says finished: the
 *                    record's job status is a finished word, or (no status word at all) its parent submission is
 *                    finished AND the record carries a result; an unknown, in-progress or unproven state is never stored
 *       hash_lookup / url_lookup   final ⇔ the lookup found a sample (an empty list is NEVER cached: the sample may
 *                    be submitted a minute later); only the hash → sample_id mapping is stored
 *       anything else (quota, system_info, in-progress objects, binaries) is never cached.
 *  3. An entry is served for VMRAY_MCP_CACHE_TTL_SEC after it was fetched (a re-analysis can change a verdict);
 *     TTL 0 disables the cache. A caller may always bypass it (`fresh: true` tool argument).
 *  4. A manage tool that changes or deletes a sample calls invalidateSample(id) after VMRay accepted the change.
 * Replies built from the cache say `source: 'cache'` and the original `fetched_at`.
 */
import type { ValidatedFile, VmrayReply } from '../vmray/client.js';
import { log } from '../log.js';
import type { Db } from './db.js';

export const CACHE_KINDS = [
  'sample', 'sample_iocs', 'sample_vtis', 'sample_mitre', 'sample_analyses', 'sample_tree',
  'submission', 'hash_lookup', 'url_lookup',
  'analysis', 'analysis_vtis', 'analysis_summary',
] as const;
export type CacheKind = typeof CACHE_KINDS[number];

/** Largest JSON document stored per entry (bigger objects are simply not cached). */
export const MAX_ENTRY_BYTES = 2 * 1024 * 1024;

export interface CacheHit<T> {
  data: T;
  fetchedAt: string;
}

export interface PutOptions<T, P> {
  kind: CacheKind;
  sampleId: number | null;
  /** True only when VMRay says the object is finished (rule 2 above). */
  final: boolean;
  /** Store a projection of the data instead of the whole thing (e.g. the hash → sample_id mapping). */
  project?: (data: T) => P;
}

export interface CacheStats {
  entries: number;
  bytes: number;
  hits: number;
  by_kind: Record<string, { entries: number; bytes: number; hits: number }>;
  ttl_sec: number;
  enabled: boolean;
}

export class ObjectCache {
  constructor(private readonly db: Db, private readonly ttlSec: number, private readonly now: () => number = Date.now) {}

  get enabled(): boolean {
    return this.ttlSec > 0;
  }

  /** A live entry younger than the TTL, or null. Counts the hit. */
  get<T>(key: string): CacheHit<T> | null {
    if (!this.enabled) return null;
    const row = this.db.prepare('SELECT data, fetched_at FROM cache_objects WHERE key = ?').get(key) as { data: string; fetched_at: string } | undefined;
    if (!row) return null;
    const age = this.now() - Date.parse(row.fetched_at);
    if (!Number.isFinite(age) || age > this.ttlSec * 1000) {
      this.db.prepare('DELETE FROM cache_objects WHERE key = ?').run(key);
      return null;
    }
    try {
      const data = JSON.parse(row.data) as T;
      this.db.prepare('UPDATE cache_objects SET hits = hits + 1 WHERE key = ?').run(key);
      return { data, fetchedAt: row.fetched_at };
    } catch {
      this.db.prepare('DELETE FROM cache_objects WHERE key = ?').run(key);
      return null;
    }
  }

  /** Stores the reply when the rule allows it; returns whether it was stored. */
  put<T, P = T>(key: string, reply: VmrayReply<T>, opts: PutOptions<T, P>): boolean {
    if (!this.enabled || !opts.final) return false;
    if (opts.kind === 'hash_lookup' || opts.kind === 'url_lookup') {
      if (!Array.isArray(reply.data) || reply.data.length === 0) return false;
    }
    return this.write(key, opts.project ? opts.project(reply.data) : reply.data, reply.fetchedAt, opts);
  }

  /** Stores `value`, derived from a shape-checked raw file (rule 1), under the same finality rule. */
  putDerived<P>(key: string, from: ValidatedFile<unknown>, value: P, opts: Omit<PutOptions<never, P>, 'project'>): boolean {
    if (!this.enabled || !opts.final || opts.kind === 'hash_lookup' || opts.kind === 'url_lookup') return false;
    return this.write(key, value, from.fetchedAt, opts);
  }

  private write(key: string, value: unknown, fetchedAt: string, opts: { kind: CacheKind; sampleId: number | null }): boolean {
    const json = JSON.stringify(value);
    const bytes = Buffer.byteLength(json, 'utf8');
    if (bytes > MAX_ENTRY_BYTES) return false;
    try {
      this.db.prepare(`INSERT INTO cache_objects (key, kind, sample_id, data, bytes, fetched_at, hits) VALUES (?, ?, ?, ?, ?, ?, 0)
        ON CONFLICT(key) DO UPDATE SET kind = excluded.kind, sample_id = excluded.sample_id, data = excluded.data, bytes = excluded.bytes, fetched_at = excluded.fetched_at`)
        .run(key, opts.kind, opts.sampleId, json, bytes, fetchedAt);
      return true;
    } catch (e) {
      log.cache.warn('cache write failed', { kind: opts.kind, error: e instanceof Error ? e.name : 'unknown' });
      return false;
    }
  }

  /** Drops every entry of a sample (after a re-analysis or delete was accepted). */
  invalidateSample(sampleId: number): number {
    return Number(this.db.prepare('DELETE FROM cache_objects WHERE sample_id = ?').run(sampleId).changes);
  }

  invalidateKey(key: string): void {
    this.db.prepare('DELETE FROM cache_objects WHERE key = ?').run(key);
  }

  stats(): CacheStats {
    const rows = this.db.prepare('SELECT kind, COUNT(*) AS n, COALESCE(SUM(bytes), 0) AS b, COALESCE(SUM(hits), 0) AS h FROM cache_objects GROUP BY kind').all() as Array<{ kind: string; n: number; b: number; h: number }>;
    const by: CacheStats['by_kind'] = {};
    let entries = 0; let bytes = 0; let hits = 0;
    for (const r of rows) {
      by[r.kind] = { entries: Number(r.n), bytes: Number(r.b), hits: Number(r.h) };
      entries += Number(r.n); bytes += Number(r.b); hits += Number(r.h);
    }
    return { entries, bytes, hits, by_kind: by, ttl_sec: this.ttlSec, enabled: this.enabled };
  }
}

/** Cache keys: one spelling per object, used by every tool. */
export const cacheKey = {
  sample: (id: number) => `sample:${id}`,
  sampleIocs: (id: number) => `sample_iocs:${id}`,
  sampleVtis: (id: number) => `sample_vtis:${id}`,
  sampleMitre: (id: number) => `sample_mitre:${id}`,
  sampleAnalyses: (id: number) => `sample_analyses:${id}`,
  sampleTree: (id: number, depth: number, nodes: number) => `sample_tree:${id}:${depth}:${nodes}`,
  submission: (id: number) => `submission:${id}`,
  analysis: (id: number) => `analysis:${id}`,
  analysisVtis: (id: number) => `analysis_vtis:${id}`,
  analysisSummary: (id: number) => `analysis_summary:${id}`,
  hash: (type: string, hash: string) => `hash:${type}:${hash.toLowerCase()}`,
  url: (url: string) => `url:${url}`,
};
