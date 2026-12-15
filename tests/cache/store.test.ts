import { describe, expect, it } from '@jest/globals';
import { openStore } from '../../src/cache/index.js';
import { cacheKey } from '../../src/cache/cache.js';
import { validatedFile, type VmrayReply } from '../../src/vmray/client.js';
import { isVmrayError } from '../../src/vmray/errors.js';

const reply = <T>(data: T, fetchedAt = new Date().toISOString()): VmrayReply<T> => ({ data, fetchedAt, continuationId: null }) as unknown as VmrayReply<T>;

describe('object cache: the cacheability rule', () => {
  it('stores only final objects, never an empty lookup, and expires by TTL', () => {
    let t = Date.parse('2026-06-01T00:00:00Z');
    const s = openStore({ dbPath: ':memory:', ttlSec: 60, retentionDays: 30 }, () => t);
    try {
      expect(s.cache.put(cacheKey.sample(1), reply({ a: 1 }), { kind: 'sample', sampleId: 1, final: false })).toBe(false);
      expect(s.cache.get(cacheKey.sample(1))).toBeNull();
      expect(s.cache.put(cacheKey.hash('sha256', 'A'.repeat(64)), reply([]), { kind: 'hash_lookup', sampleId: null, final: true })).toBe(false);
      const at = new Date(t).toISOString();
      expect(s.cache.put(cacheKey.sample(1), reply({ a: 1 }, at), { kind: 'sample', sampleId: 1, final: true })).toBe(true);
      expect(s.cache.get(cacheKey.sample(1))).toEqual({ data: { a: 1 }, fetchedAt: at });
      expect(s.cache.stats()).toMatchObject({ entries: 1, hits: 1 });
      t += 61_000;
      expect(s.cache.get(cacheKey.sample(1))).toBeNull();
    } finally { s.close(); }
  });

  it('invalidateSample drops every entry of a sample', () => {
    const s = openStore({ dbPath: ':memory:', ttlSec: 3600, retentionDays: 30 });
    try {
      s.cache.put(cacheKey.sample(7), reply({}), { kind: 'sample', sampleId: 7, final: true });
      s.cache.put(cacheKey.sampleVtis(7), reply([]), { kind: 'sample_vtis', sampleId: 7, final: true });
      expect(s.cache.invalidateSample(7)).toBe(2);
    } finally { s.close(); }
  });

  it('stores a value derived from a shape-checked raw file (putDerived), with the file\'s fetched_at; a failed check brands nothing', () => {
    const s = openStore({ dbPath: ':memory:', ttlSec: 3600, retentionDays: 30 });
    const isDoc = (d: unknown): d is { kind: string } => !!d && typeof d === 'object' && (d as { kind?: unknown }).kind === 'doc';
    try {
      const at = new Date(Date.now() - 1000).toISOString();
      const file = validatedFile({ kind: 'doc' }, isDoc, { bytes: 15, fetchedAt: at, endpoint: 'GET x', what: 'a doc' });
      expect(s.cache.putDerived(cacheKey.analysisSummary(9), file, { digest: 1 }, { kind: 'analysis_summary', sampleId: 1, final: false })).toBe(false);
      expect(s.cache.putDerived(cacheKey.analysisSummary(9), file, { digest: 1 }, { kind: 'analysis_summary', sampleId: 1, final: true })).toBe(true);
      expect(s.cache.get(cacheKey.analysisSummary(9))).toEqual({ data: { digest: 1 }, fetchedAt: at });
      let err: unknown;
      try { validatedFile({ status: 'ok' }, isDoc, { bytes: 15, fetchedAt: at, endpoint: 'GET x', what: 'a doc' }); } catch (e) { err = e; }
      expect(isVmrayError(err) && err.kind).toBe('not_envelope');
    } finally { s.close(); }
  });

  it('TTL 0 disables the cache', () => {
    const s = openStore({ dbPath: ':memory:', ttlSec: 0, retentionDays: 30 });
    try {
      expect(s.cache.put(cacheKey.sample(1), reply({}), { kind: 'sample', sampleId: 1, final: true })).toBe(false);
    } finally { s.close(); }
  });
});

describe('history and audit', () => {
  it('records and searches history with keyset paging; LIKE wildcards are literal', () => {
    const s = openStore({ dbPath: ':memory:', ttlSec: 3600, retentionDays: 30 });
    try {
      for (let i = 1; i <= 5; i++) s.history.record('alice', 'get_sample', { action: 'fetch', objectType: 'sample', objectId: i, sampleId: i, verdict: 'clean', source: 'live' });
      const p1 = s.history.search({ limit: 2 });
      expect(p1.total).toBe(5);
      expect(p1.rows.map(r => r.sample_id)).toEqual([5, 4]);
      const p2 = s.history.search({ limit: 2, beforeId: p1.rows[1].id });
      expect(p2.rows.map(r => r.sample_id)).toEqual([3, 2]);
      expect(s.history.search({ limit: 10, text: '%' }).total).toBe(0);
    } finally { s.close(); }
  });

  it('writes audit rows', () => {
    const s = openStore({ dbPath: ':memory:', ttlSec: 3600, retentionDays: 30 });
    try {
      s.audit.write({ actor: 'alice', actorSub: 'u1', tool: 'submit_url', kind: 'submit', group: 'submit', argsDigest: '0123456789abcdef', outcome: 'ok', ms: 12, detail: { sample_id: 3 } });
      expect(s.audit.list({ limit: 5 }).rows[0]).toMatchObject({ tool: 'submit_url', tool_group: 'submit', detail: { sample_id: 3 } });
    } finally { s.close(); }
  });
});
