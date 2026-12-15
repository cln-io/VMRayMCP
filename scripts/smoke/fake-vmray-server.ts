/**
 * The fake VMRay as a standalone process for the local container smoke (scripts/smoke/README in docs/LOCAL-SMOKE.md).
 *
 * It is the test suite's FakeVmray (tests/helpers/fake-vmray*.ts: recorded reply SHAPES, synthetic values) with
 * every group's route plug installed, plus a small "smoke" plug (installed last, so it wins on the same path) that
 * joins the groups' worlds into one and keeps tag / delete state between calls. FakeVmray listens on loopback; this
 * process puts two listeners in front of it:
 *
 *   TLS  :8443  what the server under test calls (https://<container name>:8443). Every request is logged, then
 *               answered according to the current MODE, or proxied to FakeVmray unchanged.
 *   HTTP :9000  control plane for the driver (published on the host's loopback only):
 *               GET  /requests[?since=<seq>]  the request log { seq, method, path } (never bodies or headers)
 *               POST /mode/<mode>             normal | html200 | oversized | quota
 *               POST /reset                   clear the request log (state of the world stays)
 *               GET  /healthz
 *
 * Modes: html200 = every /rest call answers an HTML sign-in page with 200 (a proxy / SSO page in front of VMRay);
 * oversized = every GET answers a valid envelope of 9 MiB (over the server's default 8 MiB cap); quota = POST
 * /rest/sample/submit answers VMRay's quota refusal (HTTP 400 "APIKey quota limit reached").
 *
 * Env: SMOKE_TLS_DIR (server.pem, server-key.pem), FAKE_TLS_PORT (8443), FAKE_CONTROL_PORT (9000).
 */
import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FakeVmray, ok, PENDING_SHA256, REPLIES, SAMPLE_SHA256, sampleRecord, submissionRecord, type FakeReply } from '../../tests/helpers/fake-vmray.js';
import { installSampleWorld } from '../../tests/helpers/fake-vmray-samples.js';
import { analysisRecord, installAnalysesRoutes } from '../../tests/helpers/fake-vmray-analyses.js';
import { installMediaRoutes } from '../../tests/helpers/fake-vmray-media.js';
import { installMutateRoutes, KNOWN_FILE_SHA256 } from '../../tests/helpers/fake-vmray-mutate.js';
import { MARKED_SUBMISSION, SMOKE_MARKER } from './world.js';


type Mode = 'normal' | 'html200' | 'oversized' | 'quota';
const MODES: readonly Mode[] = ['normal', 'html200', 'oversized', 'quota'];

const tlsDir = process.env.SMOKE_TLS_DIR ?? '/smoke-tls';
const tlsPort = Number(process.env.FAKE_TLS_PORT ?? 8443);
const controlPort = Number(process.env.FAKE_CONTROL_PORT ?? 9000);

const lastSeg = (path: string): number => Number(path.split('/').pop());

/** One world for the whole smoke: the groups' route files overlap on a few paths; this plug answers those. */
function installSmokeWorld(fake: FakeVmray): void {
  const subTags = new Map<number, string[]>([[5101, ['triage']], [5201, ['vmray-mcp', 'other']], [5203, ['someone-else']], [MARKED_SUBMISSION, [SMOKE_MARKER]]]);
  const anaTags = new Map<number, string[]>([[9101, ['existing']]]);
  const deleted = new Set<number>();
  const subs: Partial<Record<number, (tags: string[]) => Record<string, unknown>>> = {
    5101: tags => submissionRecord(5101, 1101, true, { submission_tags: tags }),
    5102: () => submissionRecord(5102, 1102, false),
    5201: tags => submissionRecord(5201, 1101, true, { submission_tags: tags }),
    5203: tags => submissionRecord(5203, 1101, true, { submission_tags: tags }),
    [MARKED_SUBMISSION]: tags => submissionRecord(MARKED_SUBMISSION, 1101, true, { submission_tags: tags }),
  };
  const analyses: Partial<Record<number, () => Record<string, unknown>>> = {
    9101: () => analysisRecord(9101, 1101, 'finished', { analysis_tags: anaTags.get(9101) ?? [] }),
    9102: () => analysisRecord(9102, 1102, 'inwork'),
    9104: () => analysisRecord(9104, 1101, 'finished'),
    9105: () => analysisRecord(9105, 1101, 'finished', { analysis_analyzer_name: 'vmray_static' }),
  };
  const tagStore = (target: string): Map<number, string[]> | null => (target === 'submission' ? subTags : target === 'analysis' ? anaTags : null);

  fake.plug('smoke', r => {
    r.route('GET', '/rest/sample/sha256/:hash', req => {
      const hash = req.path.split('/').pop();
      if (hash === SAMPLE_SHA256) return ok([sampleRecord(1101)]);
      if (hash === PENDING_SHA256) return ok([sampleRecord(1102, { sample_sha256hash: PENDING_SHA256, sample_verdict: 'unknown', sample_score: 0, sample_child_sample_ids: [], sample_child_relations: [] })]);
      if (hash === KNOWN_FILE_SHA256) return ok([sampleRecord(1401, { sample_sha256hash: KNOWN_FILE_SHA256 })]);
      return ok([]);
    });
    r.route('GET', '/rest/submission/:id', req => {
      const id = lastSeg(req.path);
      // 6001..6045: the submissions the analyses group's list route returns (6002 unfinished), readable one by one
      if (id >= 6001 && id <= 6045) return ok(submissionRecord(id, 1101, id !== 6002, { submission_tags: [], submission_user_email: 'person@example.test' }));
      const make = subs[id];
      return make && !deleted.has(id) ? ok(make(subTags.get(id) ?? [])) : REPLIES.notFoundEnvelope();
    });
    r.route('DELETE', '/rest/submission/:id', req => {
      const id = lastSeg(req.path);
      if (!subs[id] || deleted.has(id)) return REPLIES.notFoundEnvelope();
      deleted.add(id);
      return ok({});
    });
    r.route('GET', '/rest/analysis/:id', req => {
      const make = analyses[lastSeg(req.path)];
      return make ? ok(make()) : REPLIES.notFoundEnvelope();
    });
    const tag = (add: boolean) => (req: { path: string }): FakeReply => {
      const [, , target, id, , t] = req.path.split('/');
      const store = tagStore(target);
      if (!store) return REPLIES.notFoundEnvelope();
      const now = store.get(Number(id)) ?? [];
      const value = decodeURIComponent(t);
      store.set(Number(id), add ? [...new Set([...now, value])] : now.filter(x => x !== value));
      return { body: { result: 'ok' } };
    };
    r.route('POST', '/rest/:target/:id/tag/:tag', tag(true));
    r.route('DELETE', '/rest/:target/:id/tag/:tag', tag(false));
  });
}

interface Logged { seq: number; method: string; path: string }

async function main(): Promise<void> {
  const fake = new FakeVmray();
  await fake.start();
  installSampleWorld(fake);
  installAnalysesRoutes(fake);
  installMediaRoutes(fake);
  installMutateRoutes(fake);
  installSmokeWorld(fake);
  const target = new URL(fake.url);

  let mode: Mode = 'normal';
  let seq = 0;
  const log: Logged[] = [];

  const front = https.createServer({
    cert: readFileSync(join(tlsDir, 'server.pem')),
    key: readFileSync(join(tlsDir, 'server-key.pem')),
  }, (req, res) => {
    const u = new URL(req.url ?? '/', 'https://fake');
    log.push({ seq: ++seq, method: req.method ?? 'GET', path: u.pathname });
    if (log.length > 5000) log.splice(0, log.length - 5000);
    const send = (status: number, type: string, body: string): void => { res.writeHead(status, { 'Content-Type': type }); res.end(body); };
    if (mode === 'html200' && u.pathname.startsWith('/rest/')) return send(200, 'text/html', '<html><body>Please sign in</body></html>');
    if (mode === 'oversized' && req.method === 'GET') return send(200, 'application/json', JSON.stringify(REPLIES.oversized(9 * 1024 * 1024).body));
    if (mode === 'quota' && req.method === 'POST' && u.pathname === '/rest/sample/submit') {
      req.resume();
      return send(400, 'application/json', JSON.stringify({ result: 'error', error_msg: 'APIKey quota limit reached' }));
    }
    const up = http.request({ host: target.hostname, port: target.port, method: req.method, path: req.url, headers: req.headers }, upRes => {
      res.writeHead(upRes.statusCode ?? 502, upRes.headers);
      upRes.pipe(res);
    });
    up.on('error', () => { if (!res.headersSent) send(502, 'text/plain', 'fake upstream error'); else res.destroy(); });
    req.pipe(up);
  });

  const control = http.createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://control');
    const json = (status: number, body: unknown): void => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.method === 'GET' && u.pathname === '/healthz') return json(200, { ok: true, mode });
    if (req.method === 'GET' && u.pathname === '/requests') {
      const since = Number(u.searchParams.get('since') ?? 0);
      return json(200, { seq, mode, requests: log.filter(r => r.seq > since) });
    }
    if (req.method === 'POST' && u.pathname.startsWith('/mode/')) {
      const m = u.pathname.slice('/mode/'.length) as Mode;
      if (!MODES.includes(m)) return json(400, { error: `unknown mode; one of ${MODES.join(', ')}` });
      mode = m;
      return json(200, { mode });
    }
    if (req.method === 'POST' && u.pathname === '/reset') {
      log.length = 0;
      return json(200, { seq });
    }
    return json(404, { error: 'not_found' });
  });

  front.listen(tlsPort, '0.0.0.0');
  control.listen(controlPort, '0.0.0.0');
  process.stdout.write(`${JSON.stringify({ msg: 'fake vmray ready', tls_port: tlsPort, control_port: controlPort })}\n`);
  const stop = (): void => { front.close(); control.close(); void fake.stop().finally(() => process.exit(0)); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

void main();
