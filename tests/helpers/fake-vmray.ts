/**
 * A fake VMRay REST API on 127.0.0.1, serving replies in the recorded shapes of research/vmray-api-knowledge.md
 * (values synthetic). REPLIES has the bad cases: an HTML page with 200, proxy JSON without the envelope, quota
 * refusals in each form, 429, oversized and stalled bodies. Every request is recorded (method, path, query, headers,
 * parsed multipart form).
 *
 * Three layers of routes, searched in this order:
 *   1. test overrides   fake.route(method, path, handler)       cleared by fake.reset()
 *   2. plugs            fake.plug('<group>', r => r.route(...))  a group's route file; SURVIVES fake.reset();
 *                                                                plugging the same name again replaces it
 *   3. defaults         the constructor below
 * Within the matching routes the MOST SPECIFIC path wins first (compared segment by segment from the left: a literal
 * segment beats a `:param`), then the higher layer, then the most recent registration. So `/rest/sample/:id/iocs`
 * is reached even though `/rest/sample/:type/:hash` also matches `/rest/sample/1101/iocs`, whatever the order.
 *
 * The one pattern for a group's route file (tests/helpers/fake-vmray-<group>.ts):
 *   export function installXRoutes(fake: FakeVmray): void { fake.plug('x', r => { r.route('GET', ...); }); }
 * A test file calls it ONCE after starting its harness; a test that needs a variant plugs the variant under the
 * same name and plugs the default back in a `finally`.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';

export const API_KEY = 'test-api-key-0123456789';
export const SAMPLE_SHA256 = 'a'.repeat(64);
export const PENDING_SHA256 = 'b'.repeat(64);
export const UNKNOWN_SHA256 = 'c'.repeat(64);
export const KNOWN_URL = 'https://known.example.test/landing';

export interface FakeRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  form: Record<string, string> | null;
  files: Record<string, { name: string; size: number }>;
}

export interface FakeReply {
  status?: number;
  headers?: Record<string, string>;
  /** Object = JSON; string / Buffer = raw. */
  body?: unknown;
  /** Wait before sending headers. */
  delayMs?: number;
  /** Send headers, then stall this long before the body (headers-then-stall upstream). */
  stallBodyMs?: number;
}

export type Handler = (req: FakeRequest) => FakeReply | Promise<FakeReply>;

export const ok = (data: unknown, extra: Record<string, unknown> = {}): FakeReply => ({ body: { result: 'ok', data, ...extra } });
export const vmrayError = (status: number, msg: string): FakeReply => ({ status, body: { result: 'error', error_msg: msg } });

/**
 * An /iocs reply. `nested` (default) = the REAL shape (verified from stored production data):
 * `data: { iocs: { <category>: [rows] }, status }`; `flat` = the legacy/documented shape, categories at the top.
 */
export const iocsReply = (categories: Record<string, unknown[]>, shape: 'nested' | 'flat' = 'nested'): FakeReply =>
  ok(shape === 'nested' ? { iocs: categories, status: 'ok' } : categories);

/** A URL IOC row with every key VMRay 2026.4.0 sends (values synthetic; `ioc` is VMRay's boolean flag). */
export function urlIocRow(url: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    analysis_ids: [9101], categories: ['Contacted'], content_types: ['text/html'], countries: [], country_codes: [],
    id: 11, ioc: true, ioc_type: 'url', ip_addresses: ['192.0.2.10'], methods: ['GET'], numeric_severity: 4,
    original_urls: [url], parent_files: [], parent_processes: [], parent_processes_ids: [], parent_processes_names: [],
    referrers: ['https://ref.example.test/'], severity: 'malicious', sources: ['Web Engine', 'PCAP'], type: 'url_artifact',
    url, user_agents: ['Mozilla/5.0'], verdict: 'malicious', verdict_reason_code: null, verdict_reason_description: null,
    version: 1, ...over,
  };
}

export const REPLIES = {
  html200: (): FakeReply => ({ status: 200, headers: { 'Content-Type': 'text/html' }, body: '<html><body>Please sign in</body></html>' }),
  proxyJson: (): FakeReply => ({ body: { status: 'ok' } }),
  wrongShape: (): FakeReply => ok({ unexpected: true }),
  notFoundEnvelope: (): FakeReply => vmrayError(404, 'No such element'),
  notFoundBare: (): FakeReply => ({ status: 404, headers: { 'Content-Type': 'text/html' }, body: '<h1>404</h1>' }),
  quota402: (): FakeReply => vmrayError(402, 'Payment required'),
  quota400: (): FakeReply => vmrayError(400, 'APIKey quota limit reached'),
  quota429: (): FakeReply => ({ status: 429, headers: { 'Retry-After': '120' }, body: { result: 'error', error_msg: 'APIKey quota limit reached' } }),
  rateLimit429: (): FakeReply => ({ status: 429, headers: { 'Retry-After': '30' }, body: { result: 'error', error_msg: 'Too many requests' } }),
  inBodyQuota: (): FakeReply => ok({ samples: [], submissions: [], errors: [{ error_msg: 'Quota limit reached for license' }] }),
  inBodyRejected: (): FakeReply => ok({ samples: [], submissions: [], errors: [{ error_msg: 'Unsupported analyzer mode' }] }),
  unauthorized: (): FakeReply => vmrayError(401, 'Authentication failed'),
  serverError: (status = 503): FakeReply => ({ status, headers: { 'Content-Type': 'text/plain' }, body: 'Service Unavailable' }),
  /** A valid envelope larger than `bytes`. */
  oversized: (bytes: number): FakeReply => ok([{ blob: 'x'.repeat(bytes) }]),
};

export function sampleRecord(id: number, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    sample_id: id,
    sample_verdict: 'malicious',
    sample_score: 100,
    sample_vti_score: 60,
    sample_severity: 'malicious',
    sample_sha256hash: SAMPLE_SHA256,
    sample_md5hash: 'd'.repeat(32),
    sample_sha1hash: 'e'.repeat(40),
    sample_filename: `${SAMPLE_SHA256}.eml`,
    sample_type: 'Email (EML)',
    sample_url: null,
    sample_webif_url: `https://vmray.example.test/user/sample/view?id=${id}`,
    sample_created: '2026-01-01T00:00:00',
    sample_child_sample_ids: [1302, 1305],
    sample_child_relations: [{ relation_child_sample_id: 1302, relation_type: 'Attachment' }, { relation_child_sample_id: 1305, relation_type: 'Embedded URL' }],
    sample_threat_names: ['Phishing.Generic'],
    sample_classifications: ['Phishing'],
    sample_verdict_reason_description: 'Raised based on a child sample.',
    ...over,
  };
}

export function submissionRecord(id: number, sampleId: number, finished: boolean, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    submission_id: id, submission_finished: finished, submission_has_errors: false, submission_sample_id: sampleId,
    submission_verdict: finished ? 'malicious' : 'unknown', submission_score: finished ? 100 : 0, submission_severity: finished ? 'malicious' : 'unknown',
    submission_webif_url: `https://vmray.example.test/user/submission/view?id=${id}`, submission_created: '2026-01-01T00:00:00', ...over,
  };
}

interface Route { method: string; re: RegExp; handler: Handler; specificity: string; layer: number; seq: number }

/** Where a group's route file registers its routes. */
export interface RouteSink { route(method: string, path: string, handler: Handler): void }

function pattern(path: string): RegExp {
  return new RegExp(`^${path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/:(\w+)/g, '([^/]+)')}$`);
}

/** One digit per segment, '1' literal / '0' param. Every route matching one path has as many segments, so a plain
 * string comparison ranks them: the greater string is more specific (a literal earlier in the path wins). */
function specificity(path: string): string {
  return path.split('/').filter(Boolean).map(seg => (seg.startsWith(':') ? '0' : '1')).join('');
}

const LAYER_OVERRIDE = 0;
const LAYER_PLUG = 1;
const LAYER_DEFAULT = 2;

export class FakeVmray {
  readonly requests: FakeRequest[] = [];
  private overrides: Route[] = [];
  private readonly plugs = new Map<string, Route[]>();
  private readonly defaults: Route[] = [];
  private seq = 0;
  private server: http.Server | null = null;
  url = '';

  constructor() {
    const d = (method: string, path: string, handler: Handler): void => { this.defaults.push(this.make(method, path, handler, LAYER_DEFAULT)); };
    d('GET', '/rest/system_info', () => ok({ version: '2026.1.0', version_major: 2026, api_items_per_request: 100 }));
    d('GET', '/rest/quota_info', () => ok({ quota: 1000, remaining: 250, interval: 'monthly', next_reset: '2026-08-01 00:00 (UTC)', next_reset_date: '2026-08-01T00:00:00' }));
    d('GET', '/rest/api_key/quota', () => ok({ quota_limit: 100, used_quota: 37 }));
    d('GET', '/rest/sample/:type/:hash', req => {
      const hash = req.path.split('/').pop();
      if (hash === SAMPLE_SHA256) return ok([sampleRecord(1101)]);
      if (hash === PENDING_SHA256) return ok([sampleRecord(1102, { sample_sha256hash: PENDING_SHA256, sample_verdict: 'unknown', sample_score: 0 })]);
      return ok([]);
    });
    d('GET', '/rest/sample', req => (req.query.get('sample_url') === KNOWN_URL
      ? ok([sampleRecord(1201, { sample_filename: 'sample.url', sample_type: 'URL', sample_url: KNOWN_URL, sample_sha256hash: '', sample_child_sample_ids: [], sample_child_relations: [] })])
      : ok([])));
    d('GET', '/rest/sample/:id', req => {
      const id = Number(req.path.split('/').pop());
      if (id === 1101) return ok(sampleRecord(1101));
      if (id === 1102) return ok(sampleRecord(1102, { sample_sha256hash: PENDING_SHA256, sample_verdict: 'unknown', sample_score: 0, sample_child_sample_ids: [] }));
      if (id === 1201) return ok(sampleRecord(1201, { sample_filename: 'sample.url', sample_type: 'URL', sample_url: KNOWN_URL }));
      return REPLIES.notFoundEnvelope();
    });
    // The real nested shape; all_artifacts adds a plain artifact (`ioc: false`) — that behaviour is UNVERIFIED live
    d('GET', '/rest/sample/:id/iocs', req => iocsReply({
      domains: [{ id: 1, ioc: true, domain: 'c2.example.test', verdict: 'malicious', severity: 'malicious', type: 'domain_artifact', ioc_type: 'domain', analysis_ids: [9101] }],
      urls: [
        urlIocRow('https://c2.example.test/gate.php'),
        ...(req.query.get('all_artifacts') === 'true' ? [urlIocRow('https://cdn.example.test/lib.js', { id: 12, ioc: false, verdict: 'clean', severity: 'not_suspicious', categories: ['Extracted'], sources: ['Static Engine'] })] : []),
      ],
      emails: [{ id: 21, ioc: true, email: 'sender@example.test', verdict: 'suspicious', severity: 'suspicious', type: 'email_artifact', ioc_type: 'email', analysis_ids: [9101] }],
    }));
    d('GET', '/rest/sample/:id/vtis', () => ok([{ id: 1, category: 'Network Connection', operation: 'Connects to remote host', score: 4, classifications: ['Downloader'], analysis_ids: [9101] }]));
    d('GET', '/rest/sample/:id/mitre_attack', () => ok([{ technique_id: 'T1566.001', technique_name: 'Spearphishing Attachment', tactic_id: 'TA0001', tactic_name: 'Initial Access', analysis_ids: [9101] }]));
    d('GET', '/rest/analysis/sample/:id', req => ok([{
      analysis_id: 9101, analysis_sample_id: Number(req.path.split('/').pop()), analysis_analyzer_name: 'vmray', analysis_job_type: 'full dynamic analysis',
      analysis_job_status: 'finished', analysis_verdict: 'malicious', analysis_vti_score: 95, analysis_user_email: 'person@example.test',
    }]));
    d('GET', '/rest/submission/sample/:id', req => {
      const id = Number(req.path.split('/').pop());
      if (id === 1102) return ok([submissionRecord(5102, 1102, false)]);
      return ok([submissionRecord(5000 + (id % 1000), id, true)]);
    });
    d('GET', '/rest/submission/:id', req => {
      const id = Number(req.path.split('/').pop());
      return id === 5101 ? ok(submissionRecord(5101, 1101, true)) : REPLIES.notFoundEnvelope();
    });
    d('POST', '/rest/sample/submit', req => ok({
      samples: [{ sample_id: 1301, sample_sha256hash: req.form?.sample_url ? '' : 'f'.repeat(64), sample_filename: req.form?.sample_url ? 'sample.url' : 'upload.bin' }],
      submissions: [{ submission_id: 5301 }],
      errors: [],
    }));
  }

  /** A test override (cleared by reset()); path params as `:name`. See the header for how routes are ranked. */
  route(method: string, path: string, handler: Handler): void {
    this.overrides.push(this.make(method, path, handler, LAYER_OVERRIDE));
  }

  /** A named route set (a group's route file) that survives reset(); plugging the same name again replaces it. */
  plug(name: string, install: (r: RouteSink) => void): void {
    const routes: Route[] = [];
    install({ route: (method, path, handler) => { routes.push(this.make(method, path, handler, LAYER_PLUG)); } });
    this.plugs.set(name, routes);
  }

  unplug(name: string): void {
    this.plugs.delete(name);
  }

  /** Drops the test overrides and the recorded requests; plugs and defaults stay. */
  reset(): void {
    this.overrides = [];
    this.requests.length = 0;
  }

  private make(method: string, path: string, handler: Handler, layer: number): Route {
    return { method, re: pattern(path), handler, specificity: specificity(path), layer, seq: ++this.seq };
  }

  /** The route that answers: most specific path, then the higher layer, then the most recent registration. */
  private pick(method: string, path: string): Route | undefined {
    const all = [...this.overrides, ...[...this.plugs.values()].flat(), ...this.defaults];
    return all.filter(r => r.method === method && r.re.test(path)).sort((a, b) => (
      a.specificity !== b.specificity ? (a.specificity < b.specificity ? 1 : -1) : a.layer !== b.layer ? a.layer - b.layer : b.seq - a.seq
    ))[0];
  }

  /** The handler that answers this method + path right now (to wrap it in an override); a 404 handler if none. */
  routeFor(method: string, path: string): Handler {
    const r = this.pick(method, path);
    return r ? r.handler : () => ({ status: 404, headers: { 'Content-Type': 'text/plain' }, body: 'no route' });
  }

  /** Requests with this method whose path matches (string = exact path, RegExp = test). */
  count(method: string, path: string | RegExp): number {
    return this.requests.filter(r => r.method === method && (typeof path === 'string' ? r.path === path : path.test(r.path))).length;
  }

  async start(): Promise<void> {
    this.server = http.createServer((req, res) => { void this.handle(req, res); });
    await new Promise<void>(resolve => this.server!.listen(0, '127.0.0.1', () => resolve()));
    this.url = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    this.server.closeAllConnections();
    await new Promise<void>(resolve => this.server!.close(() => resolve()));
    this.server = null;
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const u = new URL(req.url ?? '/', 'http://fake');
    const fr: FakeRequest = { method: req.method ?? 'GET', path: u.pathname, query: u.searchParams, headers: req.headers, body, form: null, files: {} };
    const ct = String(req.headers['content-type'] ?? '');
    if (ct.startsWith('multipart/form-data')) {
      const fd = await new Response(body, { headers: { 'content-type': ct } }).formData();
      fr.form = {};
      for (const [k, v] of fd.entries()) {
        if (typeof v === 'string') fr.form[k] = v;
        else fr.files[k] = { name: (v as File).name, size: (v as File).size };
      }
    }
    this.requests.push(fr);
    let reply: FakeReply;
    if (req.headers.authorization !== `api_key ${API_KEY}`) {
      reply = REPLIES.unauthorized();
    } else {
      const route = this.pick(fr.method, fr.path);
      reply = route ? await route.handler(fr) : { status: 404, headers: { 'Content-Type': 'text/plain' }, body: 'no route' };
    }
    if (reply.delayMs) await new Promise(r => setTimeout(r, reply.delayMs).unref());
    if (res.destroyed) return;
    const isJson = reply.body !== undefined && typeof reply.body !== 'string' && !Buffer.isBuffer(reply.body);
    const payload = reply.body === undefined ? Buffer.alloc(0) : isJson ? Buffer.from(JSON.stringify(reply.body)) : Buffer.from(reply.body as string | Buffer);
    res.statusCode = reply.status ?? 200;
    if (isJson) res.setHeader('Content-Type', 'application/json');
    for (const [k, v] of Object.entries(reply.headers ?? {})) res.setHeader(k, v);
    if (reply.stallBodyMs) {
      res.flushHeaders();
      await new Promise(r => setTimeout(r, reply.stallBodyMs).unref());
      if (res.destroyed) return;
    }
    res.end(payload);
  }
}
