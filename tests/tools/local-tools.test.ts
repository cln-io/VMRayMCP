/** The `local` group: search_local_history, get_cache_stats, list_audit_log (own-rows rule, admin, paging, empty DB). */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';

const SHA = 'a'.repeat(63) + 'b';

function seedAudit(h: Harness, n: number, actor: string, sub: string, tool = 'submit_url', group: 'submit' | 'tags' = 'submit'): void {
  for (let i = 0; i < n; i++) {
    h.store.audit.write({ actor, actorSub: sub, tool, kind: group === 'submit' ? 'submit' : 'manage', group, argsDigest: `d${i}`.padEnd(16, '0'), outcome: i % 2 ? 'error' : 'ok', code: i % 2 ? 'quota_exceeded' : null, ms: 10, detail: { sample_id: 1000 + i } });
  }
}

describe('local tools on an empty DB', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness(); });
  afterAll(async () => { await h.close(); });

  it('answer empty pages and zero stats without calling VMRay', async () => {
    const t = await h.token();
    const hist = await h.callTool(t, 'search_local_history', {});
    expect(hist.isError).toBe(false);
    expect(hist.json).toMatchObject({ total: 0, returned: 0, truncated: false, next: null, items: [], source: 'local' });
    const audit = await h.callTool(t, 'list_audit_log', {});
    expect(audit.json).toMatchObject({ total: 0, items: [], scope: 'own', next: null });
    const stats = await h.callTool(t, 'get_cache_stats', {});
    expect(stats.json.cache).toMatchObject({ entries: 0, enabled: true, oldest_fetched_at: null, expired_entries: 0 });
    expect(stats.json.history.rows).toBe(0);
    expect(stats.json.audit.rows).toBe(0);
    expect(stats.json.retention_days).toBe(180);
    expect(h.fake.requests).toHaveLength(0);
  });

  it('are registered in the local group and read-only', async () => {
    const tools = await h.listTools(await h.token());
    for (const n of ['search_local_history', 'get_cache_stats', 'list_audit_log']) {
      expect(tools.find(x => x.name === n)?.annotations).toMatchObject({ readOnlyHint: true });
    }
  });

  it('are absent when the local group is off', async () => {
    const off = await startHarness({ VMRAY_MCP_ENABLE_LOCAL: 'false' });
    try {
      const names = (await off.listTools(await off.token())).map(x => x.name);
      expect(names).not.toContain('list_audit_log');
      expect(names).not.toContain('search_local_history');
    } finally { await off.close(); }
  });
});

describe('search_local_history', () => {
  let h: Harness;
  beforeAll(async () => {
    h = await startHarness();
    for (let i = 1; i <= 25; i++) {
      h.store.history.record(i % 2 ? 'alice' : 'bob', i % 5 ? 'get_sample' : 'submit_url', {
        action: i % 5 ? 'fetch' : 'submit', objectType: i % 5 ? 'sample' : 'submission', objectId: i % 5 ? 1000 + i : 5000 + i,
        sampleId: 1000 + i, sha256: i === 7 ? SHA : null, url: i === 9 ? 'https://phish.example.test/login' : null,
        verdict: i % 3 ? 'clean' : 'malicious', source: 'live',
      });
    }
  });
  afterAll(async () => { await h.close(); });

  it('pages newest first with a literal next call until the end', async () => {
    const t = await h.token();
    const seen: number[] = [];
    let r = await h.callTool(t, 'search_local_history', { limit: 10 });
    expect(r.json).toMatchObject({ total: 25, limit: 10, returned: 10, truncated: true });
    expect(r.json.next).toMatch(/^search_local_history \{ limit: 10, before_id: \d+ \}$/);
    seen.push(...r.json.items.map((x: { id: number }) => x.id));
    while (r.json.next) {
      const before = Number(/before_id: (\d+)/.exec(r.json.next)![1]);
      r = await h.callTool(t, 'search_local_history', { limit: 10, before_id: before });
      seen.push(...r.json.items.map((x: { id: number }) => x.id));
    }
    expect(seen).toHaveLength(25);
    expect([...seen].sort((a, b) => b - a)).toEqual(seen);
    expect(r.json.truncated).toBe(false);
    expect(r.json.next).toBeNull();
  });

  it('clamps limit to 100', async () => {
    const r = await h.callTool(await h.token(), 'search_local_history', { limit: 1000 });
    expect(r.json.limit).toBe(100);
  });

  it('filters by actor, verdict, action, sha256, sample_id, text and time window', async () => {
    const t = await h.token();
    expect((await h.callTool(t, 'search_local_history', { actor: 'bob', limit: 100 })).json.items.every((x: { actor: string }) => x.actor === 'bob')).toBe(true);
    const mal = await h.callTool(t, 'search_local_history', { verdict: 'malicious', limit: 100 });
    expect(mal.json.total).toBe(8);
    const sub = await h.callTool(t, 'search_local_history', { action: 'submit' });
    expect(sub.json.total).toBe(5);
    expect(sub.json.items[0].web_url).toMatch(/\/user\/submission\/view\?id=5025$/);
    const bySha = await h.callTool(t, 'search_local_history', { sha256: SHA.toUpperCase() });
    expect(bySha.json.items.map((x: { sample_id: number }) => x.sample_id)).toEqual([1007]);
    expect((await h.callTool(t, 'search_local_history', { sample_id: 1003 })).json.total).toBe(1);
    expect((await h.callTool(t, 'search_local_history', { text: 'phish.example' })).json.items[0].url).toContain('phish.example.test');
    expect((await h.callTool(t, 'search_local_history', { since: '2999-01-01' })).json.total).toBe(0);
    expect((await h.callTool(t, 'search_local_history', { until: '2000-01-01T00:00:00Z' })).json.total).toBe(0);
  });

  it('refuses bad arguments before reading anything', async () => {
    const t = await h.token();
    expect((await h.callTool(t, 'search_local_history', { sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' })).json.error).toBe('invalid_argument');
    expect((await h.callTool(t, 'search_local_history', { since: 'yesterday!!' })).json.error).toBe('invalid_argument');
    expect((await h.callTool(t, 'search_local_history', { since: '2026-02-01', until: '2026-01-01' })).json.error).toBe('invalid_argument');
    expect((await h.callTool(t, 'search_local_history', { text: 'ab' })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });
});

describe('list_audit_log access rule', () => {
  let h: Harness;
  beforeAll(async () => {
    h = await startHarness({ VMRAY_MCP_AUDIT_ADMIN_GROUP: 'vmray-auditors' });
    seedAudit(h, 15, 'alice', 'u-123');
    seedAudit(h, 4, 'bob', 'u-456', 'add_tag', 'tags');
    // Same display name, other subject: must never show up as alice's own rows
    seedAudit(h, 2, 'alice', 'u-impostor');
  });
  afterAll(async () => { await h.close(); });

  it('a caller sees only their own rows (by token sub), paged', async () => {
    const t = await h.token();
    const r = await h.callTool(t, 'list_audit_log', { limit: 10 });
    expect(r.json).toMatchObject({ scope: 'own', total: 15, returned: 10, truncated: true });
    expect(r.json.items.every((x: { actor: string; tool: string }) => x.actor === 'alice' && x.tool === 'submit_url')).toBe(true);
    expect(r.json.items[0]).toMatchObject({ tool_group: 'submit', kind: 'submit' });
    expect(r.json.items[0].args_digest).toHaveLength(16);
    const before = Number(/before_id: (\d+)/.exec(r.json.next)![1]);
    const r2 = await h.callTool(t, 'list_audit_log', { limit: 10, before_id: before });
    expect(r2.json).toMatchObject({ returned: 5, truncated: false, next: null });
  });

  it('a non-admin naming another actor is refused, naming themselves is fine', async () => {
    const t = await h.token();
    expect((await h.callTool(t, 'list_audit_log', { actor: 'bob' })).json.error).toBe('forbidden');
    expect((await h.callTool(t, 'list_audit_log', { actor: 'alice' })).json.total).toBe(15);
  });

  it('an audit admin sees every row and can filter by actor, group, outcome', async () => {
    const t = await h.token({ groups: ['analysts', 'vmray-auditors'] });
    const all = await h.callTool(t, 'list_audit_log', { limit: 100 });
    expect(all.json).toMatchObject({ scope: 'all', total: 21 });
    expect((await h.callTool(t, 'list_audit_log', { actor: 'bob' })).json.total).toBe(4);
    expect((await h.callTool(t, 'list_audit_log', { group: 'tags' })).json.total).toBe(4);
    expect((await h.callTool(t, 'list_audit_log', { outcome: 'error', actor: 'bob' })).json.total).toBe(2);
  });

  it('without an admin group configured nobody sees other rows', async () => {
    const plain = await startHarness();
    try {
      seedAudit(plain, 3, 'bob', 'u-456');
      const t = await plain.token({ groups: ['vmray-auditors'] });
      expect((await plain.callTool(t, 'list_audit_log', {})).json).toMatchObject({ scope: 'own', total: 0 });
    } finally { await plain.close(); }
  });
});

describe('get_cache_stats with data', () => {
  it('counts cache entries, history and audit rows', async () => {
    const h = await startHarness();
    try {
      const t = await h.token();
      await h.callTool(t, 'get_sample', { sample_id: 1101 });
      h.store.history.record('alice', 'x_tool', { action: 'fetch', objectType: 'other' });
      seedAudit(h, 2, 'alice', 'u-123');
      const r = await h.callTool(t, 'get_cache_stats', {});
      expect(r.json.history.rows).toBeGreaterThanOrEqual(2);
      expect(r.json.history.by_action.fetch).toBeGreaterThanOrEqual(2);
      expect(r.json.audit).toMatchObject({ rows: 2, by_outcome: { ok: 1, error: 1 } });
      expect(r.json.db_bytes).toBeGreaterThan(0);
      expect(typeof r.json.cache.ttl_sec).toBe('number');
    } finally { await h.close(); }
  });
});
