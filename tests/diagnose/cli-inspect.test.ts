/**
 * The inspection commands of the diagnose CLI (store, cache stats|list|show|probe, history, live-check, vmray get,
 * version), their refusals, the nearest-command hint, the 120-column promise, redaction, and the read-only promise:
 * a snapshot of every table (and the DB file's bytes) taken before and after running every local command must be
 * equal — a command that wrote (a migration, a prune, ObjectCache.get() counting a hit or deleting an expired entry)
 * fails it.
 */
import { afterAll, beforeAll, describe, expect, test } from '@jest/globals';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openDb } from '../../src/cache/db.js';
import { History } from '../../src/cache/history.js';
import { runCli, type CliIo } from '../../src/cli/commands.js';
import { checkGetPath, endpointTemplate } from '../../src/cli/live.js';
import { newOut, paint, terminalSafe } from '../../src/cli/output.js';
import { nearest } from '../../src/cli/inspect.js';
import { EventStore } from '../../src/diagnose/events.js';
import { setLogSink, type LogRecord } from '../../src/log.js';
import { installAnalysesRoutes } from '../helpers/fake-vmray-analyses.js';
import { installSampleWorld } from '../helpers/fake-vmray-samples.js';
import { API_KEY, FakeVmray, KNOWN_URL } from '../helpers/fake-vmray.js';
import { testEnv } from '../helpers/app.js';
import { startJwks, type Keys } from '../helpers/jwks.js';

const NOW = Date.parse('2026-12-15T12:00:00Z');
const iso = (agoMs: number): string => new Date(NOW - agoMs).toISOString();
const SHA = 'f'.repeat(64);
const PLANTED_URL = 'https://payload-host.example.test/dropper/stage2.bin';

let dir: string;
let dbPath: string;
let keys: Keys;
let fake: FakeVmray;
let env: NodeJS.ProcessEnv;
const logLines: LogRecord[] = [];

async function cli(argv: string[], extra: Partial<CliIo> = {}): Promise<{ code: number; out: string }> {
  let buf = '';
  const code = await runCli(argv, { env, write: t => { buf += t; }, readStdin: async () => '', color: false, now: () => NOW, ...extra });
  return { code, out: buf };
}

/** Every row of every table, plus the DB file's sha256: equal before and after = nothing was written. */
function snapshot(file = dbPath): string {
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    const tables = (db.prepare("SELECT name FROM sqlite_master WHERE type IN ('table', 'index') ORDER BY name").all() as Array<{ name: string }>).map(r => r.name);
    const rows = Object.fromEntries(tables.map(t => {
      try { return [t, db.prepare(`SELECT * FROM "${t}" ORDER BY rowid`).all()]; } catch { return [t, 'index']; }
    }));
    return JSON.stringify({ rows, file: crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex') });
  } finally { db.close(); }
}

beforeAll(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmray-inspect-'));
  dbPath = path.join(dir, 'store.db');
  keys = await startJwks();
  fake = new FakeVmray();
  await fake.start();
  installSampleWorld(fake);
  installAnalysesRoutes(fake);
  env = testEnv(keys, fake.url, { VMRAY_MCP_DB_PATH: dbPath, VMRAY_MCP_CACHE_TTL_SEC: '86400' });

  // a store as the server leaves it: cache rows (one past its TTL, a URL lookup), history (one URL sample row), events
  const db = openDb(dbPath);
  const put = db.prepare('INSERT INTO cache_objects (key, kind, sample_id, data, bytes, fetched_at, hits) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const doc = (d: unknown): [string, number] => { const s = JSON.stringify(d); return [s, Buffer.byteLength(s)]; };
  const rows: Array<[string, string, number | null, unknown, string, number]> = [
    ['sample:1101', 'sample', 1101, { sample_id: 1101, sample_filename: 'invoice-q4-planted.docm', sample_verdict: 'malicious' }, iso(3_600_000), 4],
    ['analysis:9101', 'analysis', 1101, { analysis_id: 9101, analysis_verdict: 'malicious', analysis_webif_url: 'https://vmray.example.test/user/analysis/view?id=9101', analysis_user_email: 'person@example.test' }, iso(600_000), 2],
    ['submission:5101', 'submission', 1101, { submission_id: 5101, submission_finished: true }, iso(2 * 86_400_000), 0],
    [`url:${PLANTED_URL}`, 'url_lookup', 1201, [{ sample_id: 1201 }], iso(60_000), 1],
    [`hash:sha256:${SHA}`, 'hash_lookup', 1101, [{ sample_id: 1101 }], iso(120_000), 0],
  ];
  for (const [k, kind, sid, d, at, hits] of rows) put.run(k, kind, sid, ...doc(d), at, hits);
  const h = new History(db, () => NOW - 30_000);
  h.record('alice', 'get_sample_by_url', { action: 'fetch', objectType: 'sample', objectId: 1201, sampleId: 1201, url: PLANTED_URL, verdict: 'malicious', source: 'live' });
  h.record('alice', 'get_analysis', { action: 'fetch', objectType: 'analysis', objectId: 9101, sampleId: 1101, verdict: 'malicious', source: 'cache' });
  h.record('bob', 'submit_url', { action: 'submit', objectType: 'submission', objectId: 5101, sampleId: 1101, source: 'live' });
  const ev = new EventStore(db, { maxRows: 1000, retentionDays: 14, now: () => NOW });
  for (const [src, ms, ago] of [['live', 400, 30 * 60_000], ['cache', 3, 20 * 60_000], ['cache', 5, 10 * 60_000], ['live', 600, 5 * 3_600_000]] as const) {
    ev.add({ type: 'tool_call', level: 'info', tool: 'get_analysis', tool_group: 'analyses', actor: 'alice', outcome: 'ok', ms, source: src, at: iso(ago) });
  }
  ev.add({ type: 'log', level: 'error', msg: 'cache write failed', detail: { ch: 'cache', error: 'SQLITE_FULL' }, at: iso(7_200_000) });
  db.close();
  setLogSink(rec => { logLines.push(rec); });
});

afterAll(async () => {
  setLogSink(null);
  await fake.stop();
  await keys.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

const LOCAL_RUNS: string[][] = [
  ['store'], ['store', '--json'], ['cache', 'stats'], ['cache', 'stats', '--json'], ['cache', 'list'], ['cache', 'list', '--type', 'analysis', '--json'],
  ['cache', 'list', '--since', '1h'], ['cache', 'show', 'analysis', '9101', '--body'], ['cache', 'show', 'submission', '5101', '--json'],
  ['cache', 'show', 'hash_lookup', SHA], ['history'], ['history', '--json'], ['history', '--action', 'submit'], ['version'], ['version', '--json'],
];

describe('read-only', () => {
  test('no local command writes the DB (rows, hits, the expired entry and the file bytes are unchanged)', async () => {
    const before = snapshot();
    for (const argv of LOCAL_RUNS) {
      const r = await cli(argv);
      expect([argv.join(' '), r.code]).toEqual([argv.join(' '), 0]);
    }
    for (const argv of [['cache', 'probe', 'get_analysis', '{"analysis_id":9101}'], ['vmray', 'get', '/rest/sample/1101'], ['live-check', '--only', 'L1']]) {
      await cli(argv);
    }
    expect(snapshot()).toBe(before);
  });

  test('the write check itself bites: a read-write open with ObjectCache-style hit counting changes the snapshot', () => {
    const copy = path.join(dir, 'copy.db');
    fs.copyFileSync(dbPath, copy);
    const before = snapshot(copy);
    const db = new DatabaseSync(copy);
    db.prepare("UPDATE cache_objects SET hits = hits + 1 WHERE key = 'sample:1101'").run();
    db.close();
    expect(snapshot(copy)).not.toBe(before);
  });
});

const PLANTED = ['person@example.test', 'vmray.example.test/user', PLANTED_URL, 'payload-host', 'invoice-q4-planted.docm', API_KEY, KNOWN_URL];
const leaks = (text: string): string[] => PLANTED.filter(p => text.includes(p));
const wide = (text: string): string[] => text.split('\n').filter(l => l.length > 120);

describe('store', () => {
  test('DB path, the three file sizes, journal mode, schema, indexes, rows per table, free disk, last write error', async () => {
    const r = await cli(['store']);
    expect(r.code).toBe(0);
    for (const label of ['db path', 'db file', 'wal file', 'shm file', 'journal     wal', 'schema      2 (this build 2)', 'indexes     17', 'free disk', 'write err']) expect(r.out).toContain(label);
    expect(r.out).toMatch(/rows +cache_objects +5/);
    expect(r.out).toMatch(/rows +history +3/);
    expect(r.out).toMatch(/write err +2026-12-15T10:00:00Z cache: cache write failed/);
    const j = JSON.parse((await cli(['store', '--json'])).out);
    expect(j).toMatchObject({ journal_mode: 'wal', schema: 2, build_schema: 2, indexes: 17, tables: { cache_objects: 5, history: 3, audit: 0 }, verdict: 'warn' });
    expect(j.files.db).toBeGreaterThan(0);
  });

  test('no DB file → exit 1 with the reason; --url is refused (local only)', async () => {
    const r = await cli(['store'], { env: { ...env, VMRAY_MCP_DB_PATH: path.join(dir, 'missing.db') } });
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/does not exist yet/);
    expect(fs.existsSync(path.join(dir, 'missing.db'))).toBe(false);
    expect((await cli(['store', '--url', 'http://127.0.0.1:1'])).code).toBe(2);
  });
});

describe('cache', () => {
  test('stats: objects per type, oldest / newest, past TTL, TTL, hit share 1 h / 24 h, cache vs live p50 per tool', async () => {
    const r = await cli(['cache', 'stats']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/cache +on · TTL 86400 s/);
    expect(r.out).toMatch(/objects +5 · .* · past TTL 1/);
    expect(r.out).toMatch(/hit share +1 h: 67 % \(2 cache \/ 1 live\)/);
    expect(r.out).toMatch(/hit share +24 h: 50 % \(2 cache \/ 2 live\)/);
    expect(r.out).toMatch(/get_analysis +2 +3 ms +2 +400 ms +133\.3x/);
    const j = JSON.parse((await cli(['cache', 'stats', '--json'])).out);
    expect(j.by_type.find((t: { type: string }) => t.type === 'sample')).toEqual({ type: 'sample', objects: 1, bytes: expect.any(Number), hits: 4 });
    expect(j.tools_24h[0]).toEqual({ tool: 'get_analysis', cache: 2, live: 2, cache_p50_ms: 3, live_p50_ms: 400, speedup: 133.3 });
  });

  test('list: newest first, a URL lookup as url#<tag>, hashes shortened, --type / --since / --limit', async () => {
    const r = await cli(['cache', 'list']);
    expect(r.out.split('\n')[1]).toMatch(/^url_lookup +url#[0-9a-f]{6} /);
    expect(r.out).toMatch(/hash_lookup +sha256:f{16}… /);
    expect(r.out).toMatch(/submission +5101 .* expired/);
    const typed = JSON.parse((await cli(['cache', 'list', '--type', 'analysis', '--json'])).out);
    expect(typed.map((x: { object_id: string }) => x.object_id)).toEqual(['9101']);
    expect(JSON.parse((await cli(['cache', 'list', '--since', '1h', '--json'])).out)).toHaveLength(4);
    expect(JSON.parse((await cli(['cache', 'list', '--limit', '2', '--json'])).out)).toHaveLength(2);
    expect((await cli(['cache', 'list', '--type', 'nonsense'])).code).toBe(2);
  });

  test('show: metadata and key names by default; --body prints the stored JSON redacted; hash by its short form', async () => {
    const meta = await cli(['cache', 'show', 'analysis', '9101']);
    expect(meta.code).toBe(0);
    expect(meta.out).toMatch(/hits +2/);
    expect(meta.out).toContain('analysis_webif_url');
    expect(meta.out).not.toContain('"analysis_verdict"');
    const body = await cli(['cache', 'show', 'analysis', '9101', '--body']);
    expect(body.out).toContain('"analysis_verdict": "malicious"');
    expect(body.out).toMatch(/"analysis_user_email": "<redacted 19 chars>"/);
    const hash = await cli(['cache', 'show', 'hash_lookup', `sha256:${'f'.repeat(16)}…`]);
    expect(hash.code).toBe(0);
    expect(hash.out).toMatch(/first row keys\n +sample_id/);
    const tag = JSON.parse((await cli(['cache', 'list', '--type', 'url_lookup', '--json'])).out)[0].object_id as string;
    expect((await cli(['cache', 'show', 'url_lookup', tag])).code).toBe(0);
    const missing = await cli(['cache', 'show', 'sample', '424242']);
    expect(missing.code).toBe(1);
    expect(missing.out).toMatch(/no cached sample 424242/);
    expect((await cli(['cache', 'show', 'analyses', '9101'])).out).toMatch(/did you mean `analysis`/);
  });

  test('probe: a finished analysis is live first, then from the cache, with both latencies and the speed-up', async () => {
    const r = await cli(['cache', 'probe', 'get_analysis', '{"analysis_id":9101}']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/call 1 +live +\d+ ms {2}verdict_final true \(by job_status\) {2}\(fresh: true = live read\)/);
    expect(r.out).toMatch(/call 2 +cache +\d+ ms/);
    expect(r.out).toMatch(/speed-up +[\d.]+x · -?\d+ ms saved per repeat/);
    const j = JSON.parse((await cli(['cache', 'probe', 'get_analysis', '{"analysis_id":9101}', '--json'])).out);
    expect(j).toMatchObject({ tool: 'get_analysis', store: 'in-memory', takes_fresh: true, cached: true, first: { source: 'live' }, second: { source: 'cache' } });
  });

  test('probe says plainly why an object is not cached', async () => {
    const running = await cli(['cache', 'probe', 'get_analysis', '{"analysis_id":9102}']);
    expect(running.code).toBe(0);
    expect(running.out).toMatch(/NOT CACHED +analysis not judged final: job_status_running \(rule job_status\)/);
    const off = await cli(['cache', 'probe', 'get_analysis', '{"analysis_id":9101}'], { env: { ...env, VMRAY_MCP_CACHE_TTL_SEC: '0' } });
    expect(off.out).toMatch(/NOT CACHED +the cache is off here/);
    const quota = await cli(['cache', 'probe', 'get_quota', '{}']);
    expect(quota.out).toMatch(/NOT CACHED +get_quota takes no `fresh` argument/);
  });

  test('probe refuses non-read tools, audited groups, local tools and unknown tools', async () => {
    const submit = await cli(['cache', 'probe', 'submit_url', '{"url":"https://x.example.test"}']);
    expect(submit.code).toBe(1);
    expect(submit.out).toMatch(/submit_url is a submit tool .* read tools only/);
    const del = await cli(['cache', 'probe', 'delete_submission', '{"submission_id":1}']);
    expect(del.out).toMatch(/is a manage tool/);
    const local = await cli(['cache', 'probe', 'get_cache_stats', '{}']);
    expect(local.out).toMatch(/never VMRay: nothing it returns is cached/);
    const unknown = await cli(['cache', 'probe', 'get_analyses', '{}']);
    expect(unknown.code).toBe(2);
    expect(unknown.out).toMatch(/did you mean `get_analysis`/);
    expect(fake.count('POST', /.*/)).toBe(0);
  });
});

describe('history', () => {
  test('rows newest first, users as user#<tag>, never the URL of a URL sample; --action / --type filters', async () => {
    const r = await cli(['history']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/get_sample_by_url +fetch +sample +1201/);
    expect(r.out).toMatch(/user#[0-9a-f]{6}/);
    expect(r.out).not.toMatch(/alice|bob/);
    const j = JSON.parse((await cli(['history', '--json'])).out);
    expect(j.rows.map((x: { id: number }) => x.id)).toEqual([3, 2, 1]);
    expect(j.rows[2]).toMatchObject({ has_url: true });
    expect(JSON.stringify(j)).not.toContain(PLANTED_URL);
    expect(JSON.parse((await cli(['history', '--action', 'submit', '--json'])).out).rows).toHaveLength(1);
    expect(JSON.parse((await cli(['history', '--type', 'analysis', '--json'])).out).rows).toHaveLength(1);
    expect((await cli(['history', '--action', 'delete'])).code).toBe(2);
  });
});

describe('vmray get', () => {
  test('status, envelope, shape and key names; values only with --values, redacted', async () => {
    const r = await cli(['vmray', 'get', '/rest/analysis/9101']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/endpoint +GET analysis\/\{id\}/);
    expect(r.out).toMatch(/status +200 · ok/);
    expect(r.out).toMatch(/shape +object, 15 key\(s\)/);
    expect(r.out).toContain('analysis_user_email');
    expect(r.out).not.toContain('malicious');
    const v = await cli(['vmray', 'get', '/rest/analysis/9101', '--values']);
    expect(v.out).toContain('"analysis_verdict": "malicious"');
    expect(v.out).toMatch(/"analysis_webif_url": "<redacted \d+ chars>"/);
    const list = await cli(['vmray', 'get', '/rest/sample', '--query', '_limit=2', '--query', '_order=asc']);
    expect(list.out).toMatch(/shape +array, 2 row\(s\)\nfirst row keys/);
    expect(fake.requests.some(q => q.path === '/rest/sample' && q.query.get('_limit') === '2' && q.query.get('_order') === 'asc')).toBe(true);
    const missing = await cli(['vmray', 'get', '/rest/analysis/999999']);
    expect(missing.code).toBe(1);
  });

  test('audited: one audit line with the endpoint TEMPLATE, never the id or the query value', async () => {
    logLines.length = 0;
    await cli(['vmray', 'get', '/rest/sample/1101', '--query', '_limit=7']);
    const a = logLines.filter(l => l.ch === 'audit' && l.msg === 'operator vmray get');
    expect(a).toHaveLength(1);
    expect(a[0]).toMatchObject({ endpoint: 'GET sample/{id}', query_keys: ['_limit'], status: 200, outcome: 'ok' });
    expect(JSON.stringify(a[0])).not.toMatch(/1101|"7"/);
  });

  test('GET only, paths under /rest/ only, nothing that looks like a download', async () => {
    const before = fake.requests.length;
    expect((await cli(['vmray', 'post', '/rest/sample/submit'])).out).toMatch(/GET only/);
    expect((await cli(['vmray', 'delete', '/rest/submission/1'])).code).toBe(2);
    expect((await cli(['vmray', 'get', '/rest/sample', '--method', 'POST'])).out).toMatch(/GET only/);
    for (const p of ['/system_info', '/api/sample', 'rest/sample', 'https://other.example.test/rest/sample']) {
      const r = await cli(['vmray', 'get', p]);
      expect([p, r.code, /under \/rest\/ only/.test(r.out)]).toEqual([p, 1, true]);
    }
    for (const p of ['/rest/analysis/9101/archive', '/rest/analysis/9101/archive/logs/summary.json', '/rest/sample/1101/report', '/rest/sample/1101/file', '/rest/sample/1101/download', '/rest/sample/1101/x.zip', '/rest/sample/submit']) {
      const r = await cli(['vmray', 'get', p]);
      expect([p, r.code, /download/.test(r.out)]).toEqual([p, 1, true]);
    }
    for (const p of ['/rest/../admin', '/rest/sample?x=1', '/rest/sample/%2e%2e/x', '/rest//sample']) expect((await cli(['vmray', 'get', p])).code).toBe(1);
    expect(fake.requests.length).toBe(before);
    expect(() => checkGetPath('/rest/sample/1101/iocs')).not.toThrow();
    expect(endpointTemplate(`/rest/sample/sha256/${SHA}`)).toBe('GET sample/sha256/{hash}');
  });
});

describe('live-check, version, help', () => {
  test('live-check: one line per item, --only filters, --full wraps the facts, --json the raw items', async () => {
    const r = await cli(['live-check', '--only', 'L1,L3']);
    const items = r.out.split('\n').filter(l => /^L\d+ /.test(l));
    expect(items.map(l => l.slice(0, 4).trim())).toEqual(['L1', 'L3']);
    expect(items[0]).toMatch(/^L1 +as_built +version=2026\.1\.0 api_items_per_request=100$/);
    expect(r.out).toMatch(/item\(s\) run, 2 shown/);
    expect([0, 1]).toContain(r.code);
    const full = await cli(['live-check', '--only', 'L8', '--full']);
    expect(full.out).toMatch(/^L8 +\w+\n {5}\w+=/m);
    const j = JSON.parse((await cli(['live-check', '--only', 'L2', '--json'])).out);
    expect(j.items).toHaveLength(1);
    expect(j.items[0].id).toBe('L2');
    expect((await cli(['live-check', '--only', 'three'])).code).toBe(2);
  });

  test('version: one fact per line', async () => {
    const r = await cli(['version'], { env: { ...env, VMRAY_MCP_VERSION: '1.2.3', VMRAY_MCP_GIT_SHA: 'abc1234', VMRAY_MCP_BUILD_DATE: '2026-12-15' } });
    expect(r.out).toMatch(/^version +1\.2\.3$/m);
    expect(r.out).toMatch(/^git sha +abc1234$/m);
    expect(r.out).toMatch(/^built +2026-12-15$/m);
    expect(r.out).toMatch(new RegExp(`^node +${process.version.replace(/\./g, '\\.')}$`, 'm'));
    expect(r.out).toMatch(/^groups on +samples, analyses/m);
    expect(JSON.parse((await cli(['version', '--json'])).out)).toMatchObject({ node: process.version, groups_enabled: expect.arrayContaining(['samples']) });
  });

  test('an unknown command names the nearest real one; help is grouped', async () => {
    const r = await cli(['stor']);
    expect(r.code).toBe(2);
    expect(r.out).toMatch(/unknown command: stor\ndid you mean: store/);
    expect((await cli(['cahce', 'stats'])).out).toMatch(/did you mean: cache stats/);
    expect((await cli(['frobnicate'])).out).not.toMatch(/did you mean/);
    expect((await cli(['cache', 'stat'])).out).toMatch(/did you mean `stats`/);
    expect(nearest('livecheck', ['live-check', 'logs'])).toBe('live-check');
    const help = await cli(['help']);
    for (const g of ['health', 'store & cache', 'activity', 'vmray', 'mcp']) expect(help.out).toMatch(new RegExp(`^${g}\\b`, 'm'));
    expect(help.out).not.toContain('<redacted>');
  });
});

describe('screen and redaction', () => {
  test('every command fits 120 columns and carries none of the planted values', async () => {
    const runs = [...LOCAL_RUNS.filter(a => !a.includes('--json')), ['cache', 'probe', 'get_analysis', '{"analysis_id":9101}'], ['vmray', 'get', '/rest/analysis/9101', '--values'],
      ['vmray', 'get', '/rest/sample', '--query', '_limit=3', '--values'], ['live-check'], ['live-check', '--full'], ['help']];
    for (const argv of runs) {
      const r = await cli(argv);
      expect([argv.join(' '), wide(r.out)]).toEqual([argv.join(' '), []]);
      expect([argv.join(' '), leaks(r.out)]).toEqual([argv.join(' '), []]);
    }
    for (const argv of [['cache', 'show', 'analysis', '9101', '--body', '--json'], ['vmray', 'get', '/rest/sample', '--values', '--json'], ['history', '--json'], ['cache', 'list', '--json']]) {
      expect([argv.join(' '), leaks((await cli(argv)).out)]).toEqual([argv.join(' '), []]);
    }
  });

  // ESC [2J (clear), OSC 0 (window title) ended by BEL, a carriage return, a lone C1 CSI (U+009B), DEL
  const EVIL = '\u001b[2J\u001b]0;pwned\u0007\rX\u009b31m\u007f';
  // eslint-disable-next-line no-control-regex -- looking for control characters is the point
  const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/;
  // eslint-disable-next-line no-control-regex -- stripping this CLI's own colour codes first
  const unsafe = (out: string, color = false): boolean => UNSAFE.test(color ? out.replace(/\u001b\[[0-9;]{1,8}m/g, '') : out);

  test('control characters planted in stored data and VMRay replies never reach the terminal (text, --json, colour)', async () => {
    const copy = path.join(dir, 'ctrl.db');
    fs.copyFileSync(dbPath, copy);
    const db = new DatabaseSync(copy);
    const doc = JSON.stringify({ [`k${EVIL}`]: 1, verdict: `malicious${EVIL}`, sample_filename: EVIL });
    db.prepare("INSERT INTO cache_objects (key, kind, sample_id, data, bytes, fetched_at, hits) VALUES (?, 'sample', 77, ?, 10, ?, 0)").run('sample:77', doc, iso(1000));
    db.prepare("INSERT INTO cache_objects (key, kind, sample_id, data, bytes, fetched_at, hits) VALUES (?, 'sample', 78, '{}', 2, ?, 0)").run(`sample:78${EVIL}`, iso(1000));
    db.prepare("INSERT INTO history (at, actor, tool, action, object_type, object_id, verdict) VALUES (?, ?, ?, 'fetch', 'sample', ?, ?)").run(iso(1000), EVIL, `get_sample${EVIL}`, `77${EVIL}`, EVIL);
    new EventStore(db, { maxRows: 1000, retentionDays: 14, now: () => NOW }).add({ type: 'log', level: 'error', msg: `cache write failed${EVIL}`, detail: { ch: 'cache' }, at: iso(500) });
    db.close();
    fake.route('GET', '/rest/sample/4242', () => ({ body: { result: 'ok', data: { sample_id: 4242, verdict: `clean${EVIL}`, [`odd${EVIL}`]: EVIL } } }));
    fake.route('GET', '/rest/system_info', () => ({ body: { result: 'ok', data: { version: `2026${EVIL}`, api_items_per_request: 100 } } }));
    const e2 = { ...env, VMRAY_MCP_DB_PATH: copy };
    const runs: string[][] = [
      ['store'], ['cache', 'stats'], ['cache', 'list'], ['cache', 'show', 'sample', '77', '--body'], ['cache', 'show', 'sample', `78${EVIL}`], ['history'],
      ['vmray', 'get', '/rest/sample/4242', '--values'], ['vmray', 'get', `/rest/sample/${EVIL}`], ['live-check', '--only', 'L1'], ['live-check', '--only', 'L1', '--full'],
      ['cache', 'probe', `get_sample${EVIL}`, '{}'], ['cache', 'probe', 'get_analysis', '{"analysis_id":9102}'], [`st${EVIL}ore`], ['cache', `st${EVIL}`], ['version'],
    ];
    try {
      for (const argv of runs) {
        for (const variant of [[], ['--json']]) {
          const r = await cli([...argv, ...variant], { env: e2 });
          expect([argv.join(' ').slice(0, 40), variant.join(''), unsafe(r.out)]).toEqual([argv.join(' ').slice(0, 40), variant.join(''), false]);
        }
        const c = await cli(argv, { env: e2, color: true });
        expect([argv.join(' ').slice(0, 40), 'color', unsafe(c.out, true)]).toEqual([argv.join(' ').slice(0, 40), 'color', false]);
      }
      // the planted text was really read (so "clean" means neutralised, not absent)
      expect((await cli(['cache', 'show', 'sample', '77', '--body'], { env: e2 })).out).toContain('"verdict": "malicious\\u001b[2J\\u001b]0;pwned\\u0007\\rX?31m?"');
      expect((await cli(['history'], { env: e2 })).out).toContain('get_sample?[2J');
    } finally { fake.reset(); }
  });

  test('the output choke point: every control character goes, then only paint()\'s own sentinels become colour', () => {
    const o = newOut(true);
    const red = paint(o, 'red', 'red');
    expect(red).not.toContain('\u001b');
    expect(terminalSafe(`a${red}${EVIL}\tb\n`, true)).toBe('a\u001b[31mred\u001b[0m?[2J?]0;pwned??X?31m?\tb\n');
    expect(terminalSafe(`a${red}`, false)).toBe('ared');
    // a real SGR sequence in the text never passes, colour on or off (content could recolour, hide or fake a line)
    expect(terminalSafe('a\u001b[31mred\u001b[0m', true)).toBe('a?[31mred?[0m');
    expect(terminalSafe('a\u001b[31mred\u001b[0m', false)).toBe('a?[31mred?[0m');
    // planted sentinel characters without the process nonce stay text; the marker itself becomes ?
    expect(terminalSafe('x\uE000\uE100\uE100\uE100\uE100\uE100\uE100\uE100\uE100\uE012y', true)).toBe('x?\uE100\uE100\uE100\uE100\uE100\uE100\uE100\uE100\uE012y');
  });

  // SGR content: hide (8), black on black (30;40), a fake OK line; plus a planted sentinel (marker, PUA run, code point)
  const SGR_EVIL = '\u001b[8m\u001b[30;40m\u001b[32mOK\u001b[0m\uE000\uE1AB\uE1AB\uE1AB\uE1AB\uE1AB\uE1AB\uE1AB\uE1AB\uE012\uE011';
  // eslint-disable-next-line no-control-regex -- this CLI's own colour codes, exactly
  const OWN_SGR = /\u001b\[(?:0|1|31|32|33|34|90)m/g;

  test('with colour on, SGR sequences and sentinel characters planted in DB values, VMRay replies and argv never become colour', async () => {
    const copy = path.join(dir, 'sgr.db');
    fs.copyFileSync(dbPath, copy);
    const db = new DatabaseSync(copy);
    db.prepare("INSERT INTO cache_objects (key, kind, sample_id, data, bytes, fetched_at, hits) VALUES (?, 'sample', 79, ?, 10, ?, 0)")
      .run(`sample:79${SGR_EVIL}`, JSON.stringify({ verdict: `malicious${SGR_EVIL}`, sample_filename: SGR_EVIL }), iso(1000));
    db.prepare("INSERT INTO history (at, actor, tool, action, object_type, object_id, verdict) VALUES (?, ?, ?, 'fetch', 'sample', ?, ?)").run(iso(1000), SGR_EVIL, `get_sample${SGR_EVIL}`, `79${SGR_EVIL}`, SGR_EVIL);
    new EventStore(db, { maxRows: 1000, retentionDays: 14, now: () => NOW }).add({ type: 'log', level: 'error', msg: `cache write failed${SGR_EVIL}`, detail: { ch: 'cache' }, at: iso(500) });
    db.close();
    fake.route('GET', '/rest/sample/4243', () => ({ body: { result: 'ok', data: { sample_id: 4243, verdict: `clean${SGR_EVIL}`, [`odd${SGR_EVIL}`]: SGR_EVIL } } }));
    fake.route('GET', '/rest/system_info', () => ({ body: { result: 'ok', data: { version: `2026${SGR_EVIL}`, api_items_per_request: 100 } } }));
    const e2 = { ...env, VMRAY_MCP_DB_PATH: copy };
    // deterministic commands: colour-on output minus this CLI's own codes is byte-equal to the colour-off output
    const same: string[][] = [['store'], ['cache', 'list'], ['cache', 'show', 'sample', `79${SGR_EVIL}`], ['history'], ['vmray', 'get', '/rest/sample/4243', '--values'],
      ['vmray', 'get', `/rest/sample/${SGR_EVIL}`], [`st${SGR_EVIL}ore`], ['cache', `st${SGR_EVIL}`]];
    const any: string[][] = [['cache', 'stats'], ['live-check', '--only', 'L1'], ['live-check', '--only', 'L1', '--full'], ['cache', 'probe', `get_sample${SGR_EVIL}`, '{}'], ['version']];
    try {
      for (const argv of [...same, ...any]) {
        const tag = argv.join(' ').slice(0, 40);
        const c = (await cli(argv, { env: e2, color: true })).out;
        const stripped = c.replace(OWN_SGR, '');
        expect([tag, unsafe(stripped), stripped.includes('\uE000')]).toEqual([tag, false, false]);
        expect([tag, c.includes('\u001b[8m'), c.includes('\u001b[30;40m'), c.includes('\u001b[32mOK')]).toEqual([tag, false, false, false]);
        if (same.includes(argv)) {
          const plainOut = (await cli(argv, { env: e2, color: false })).out;
          const noMs = (t: string): string => t.replace(/\b\d+ ms\b/g, 'N ms'); // latencies differ run to run
          expect([tag, noMs(stripped)]).toEqual([tag, noMs(plainOut)]);
        }
      }
      // the planted text was really read and printed, neutralised
      const h = (await cli(['history'], { env: e2, color: true })).out;
      expect(h).toContain('get_sample?[8m?[30;40m?[32mOK?[0m?');
      expect(h).toMatch(OWN_SGR); // and colour is on: the CLI's own labels are painted
    } finally { fake.reset(); }
  });
});
