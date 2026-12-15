import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { readConfig } from '../../src/config.js';
import { VmrayClient, type Vmray } from '../../src/vmray/client.js';
import { isVmrayError, type VmrayError } from '../../src/vmray/errors.js';
import { submitSample } from '../../src/vmray/api/submit.js';
import { lookupSampleByHash, lookupSampleByUrl } from '../../src/vmray/api/samples.js';
import { listBounded } from '../../src/vmray/api/paging.js';
import { endsInCutEcho, quotaPhrase } from '../../src/vmray/classify.js';
import { API_KEY, FakeVmray, ok, REPLIES, SAMPLE_SHA256, vmrayError } from '../helpers/fake-vmray.js';

let fake: FakeVmray;
let client: VmrayClient;
let vm: Vmray;

async function failure(p: Promise<unknown>): Promise<VmrayError> {
  try { await p; } catch (e) { if (isVmrayError(e)) return e; throw e; }
  throw new Error('expected a VmrayError');
}

beforeAll(async () => {
  fake = new FakeVmray();
  await fake.start();
  const cfg = readConfig({ VMRAY_BASE_URL: fake.url, VMRAY_API_KEY: API_KEY, VMRAY_TIMEOUT_MS: '1500', VMRAY_MAX_RESPONSE_BYTES: String(256 * 1024), SECRETS_DIR: '/nonexistent' });
  client = new VmrayClient(cfg.vmray, { retryPauseMs: 0 });
  vm = client.bind(new AbortController().signal);
});
afterAll(async () => { await client.close(); await fake.stop(); });
beforeEach(() => fake.reset());

describe('envelope check', () => {
  it('accepts a correct envelope and sends the server API key', async () => {
    const r = await lookupSampleByHash(vm, { type: 'sha256', hash: SAMPLE_SHA256 });
    expect(r.data).toHaveLength(1);
    expect(fake.requests[0].headers.authorization).toBe(`api_key ${API_KEY}`);
  });
  it.each([
    ['an HTML page with 200', REPLIES.html200()],
    ['proxy JSON without the envelope', REPLIES.proxyJson()],
    ['the wrong data shape', REPLIES.wrongShape()],
  ])('refuses %s as not_envelope (transient)', async (_n, reply) => {
    fake.route('GET', '/rest/sample/:type/:hash', () => reply);
    const e = await failure(lookupSampleByHash(vm, { type: 'sha256', hash: SAMPLE_SHA256 }));
    expect(e.kind).toBe('not_envelope');
    expect(e.transient).toBe(true);
  });
  it('404 is not_found only with a VMRay envelope', async () => {
    fake.route('GET', '/rest/sample/:id', () => REPLIES.notFoundEnvelope());
    expect((await failure(vm.getJson('/rest/sample/1', 'object'))).kind).toBe('not_found');
    fake.route('GET', '/rest/sample/:id', () => REPLIES.notFoundBare());
    expect((await failure(vm.getJson('/rest/sample/1', 'object'))).kind).toBe('http');
  });
  it('a URL lookup 400 means unsupported, not a VMRay answer', async () => {
    fake.route('GET', '/rest/sample', () => vmrayError(400, 'Invalid parameter sample_url'));
    const e = await failure(lookupSampleByUrl(vm, 'https://x.example.test/'));
    expect(e.kind).toBe('rejected');
  });
});

describe('byte caps and timeouts', () => {
  it('refuses an oversized body as too_large', async () => {
    fake.route('GET', '/rest/sample/:id', () => REPLIES.oversized(400 * 1024));
    expect((await failure(vm.getJson('/rest/sample/1', 'array'))).kind).toBe('too_large');
  });
  it('times out a stalled body (headers sent, body never) and does NOT retry a timeout (the tool deadline would pass)', async () => {
    fake.route('GET', '/rest/sample/:id', () => ({ body: { result: 'ok', data: {} }, stallBodyMs: 5000 }));
    const e = await failure(vm.getJson('/rest/sample/1', 'object', { timeoutMs: 200 }));
    expect(e.kind).toBe('timeout');
    expect(fake.count('GET', '/rest/sample/1')).toBe(1);
  });
  it('an aborted outer signal stops the call', async () => {
    fake.route('GET', '/rest/sample/:id', () => ({ ...ok({}), delayMs: 2000 }));
    const ac = new AbortController();
    const p = client.bind(ac.signal).getJson('/rest/sample/1', 'object');
    setTimeout(() => ac.abort(), 50);
    expect((await failure(p)).kind).toBe('aborted');
  });
});

describe('retry: reads once, writes never', () => {
  it('retries a read once after 502, then succeeds', async () => {
    let n = 0;
    fake.route('GET', '/rest/sample/:id', () => (++n === 1 ? REPLIES.serverError(502) : ok({ sample_id: 1 })));
    await vm.getJson('/rest/sample/1', 'object');
    expect(n).toBe(2);
  });
  it('does not retry a read on a permanent refusal', async () => {
    fake.route('GET', '/rest/sample/:id', () => REPLIES.unauthorized());
    expect((await failure(vm.getJson('/rest/sample/1', 'object'))).kind).toBe('auth');
    expect(fake.count('GET', '/rest/sample/1')).toBe(1);
  });
  it('never retries a submit, even on 503', async () => {
    fake.route('POST', '/rest/sample/submit', () => REPLIES.serverError(503));
    const e = await failure(submitSample(vm, { kind: 'url', url: 'https://x.example.test/' }));
    expect(e.kind).toBe('http');
    expect(fake.count('POST', '/rest/sample/submit')).toBe(1);
  });
  it('sends max_recursive_samples "0" when 0', async () => {
    await submitSample(vm, { kind: 'url', url: 'https://x.example.test/' }, { maxRecursiveSamples: 0 });
    expect(fake.requests[0].form).toMatchObject({ sample_url: 'https://x.example.test/', max_recursive_samples: '0' });
  });
});

describe('quota and rate-limit classification', () => {
  const submit = () => submitSample(vm, { kind: 'url', url: 'https://x.example.test/' });
  it.each([
    ['402', REPLIES.quota402(), 'unknown'],
    ['400 with quota wording', REPLIES.quota400(), 'api_key'],
    ['429 with quota wording', REPLIES.quota429(), 'api_key'],
    ['in-body quota error', REPLIES.inBodyQuota(), 'license'],
  ])('%s → quota', async (_n, reply, pool) => {
    fake.route('POST', '/rest/sample/submit', () => reply);
    const e = await failure(submit());
    expect(e.kind).toBe('quota');
    expect(e.pool).toBe(pool);
  });
  it('429 without quota wording → rate_limited with retry_after', async () => {
    fake.route('POST', '/rest/sample/submit', () => REPLIES.rateLimit429());
    const e = await failure(submit());
    expect(e.kind).toBe('rate_limited');
    expect(e.retryAfterSec).toBe(30);
  });
  it('an in-body non-quota error → rejected', async () => {
    fake.route('POST', '/rest/sample/submit', () => REPLIES.inBodyRejected());
    expect((await failure(submit())).kind).toBe('rejected');
  });
  it('a quota word inside the echoed URL is not a quota refusal', async () => {
    const url = 'https://evil.example.test/quota limit reached/renew';
    fake.route('POST', '/rest/sample/submit', () => vmrayError(400, `Invalid sample_url: ${url}`));
    expect((await failure(submitSample(vm, { kind: 'url', url }))).kind).toBe('rejected');
  });
  it('a long hostile URL with the quota phrase past the 1000-char mark is not a quota refusal (classified untruncated)', async () => {
    const url = `https://evil.example.test/${'a'.repeat(1100)}/quota limit reached`;
    fake.route('POST', '/rest/sample/submit', () => ok({ samples: [], submissions: [], errors: [{ error_msg: `Could not fetch ${url}` }] }));
    const e = await failure(submitSample(vm, { kind: 'url', url }));
    expect(e.kind).toBe('rejected');
    expect((e.vmrayMessage ?? '').length).toBeLessThanOrEqual(1000);
    fake.route('POST', '/rest/sample/submit', () => vmrayError(400, `Could not fetch ${url}`));
    expect((await failure(submitSample(vm, { kind: 'url', url }))).kind).toBe('rejected');
  });
  it('an echo cut at the end of the text (by VMRay) fails closed: not quota', async () => {
    const url = 'https://evil.example.test/xxxxxxxxxxxxxxxx/quota limit reached/and-more-after-this';
    const cut = url.slice(0, url.indexOf('/and-more'));
    fake.route('POST', '/rest/sample/submit', () => vmrayError(400, `Invalid sample_url: ${cut}`));
    expect((await failure(submitSample(vm, { kind: 'url', url }))).kind).toBe('rejected');
  });
  it('a real quota phrase next to an echo still counts', async () => {
    const url = 'https://benign.example.test/page';
    fake.route('POST', '/rest/sample/submit', () => vmrayError(400, `APIKey quota limit reached (submitting ${url})`));
    expect((await failure(submitSample(vm, { kind: 'url', url }))).kind).toBe('quota');
  });
});

describe('classify unit rules', () => {
  it('quotaPhrase strips echoes and fails closed on a cut echo', () => {
    const echo = 'https://evil.example.test/aaaaaaaaaaaaaaaa/quota limit reached/zzz';
    expect(quotaPhrase(`bad url ${echo}`, [echo]).quota).toBe(false);
    expect(quotaPhrase(`bad url ${echo.slice(0, 50)}`, [echo]).quota).toBe(false);
    expect(endsInCutEcho(`bad url ${echo.slice(0, 50)}`, [echo])).toBe(true);
    expect(endsInCutEcho('bad url https://e', [echo])).toBe(false); // under 16 chars: not judged a cut echo
    expect(quotaPhrase('Quota limit reached for license', [echo])).toEqual({ quota: true, pool: 'license' });
    expect(quotaPhrase(`Quota limit reached for license (${echo})`, [echo]).quota).toBe(true);
  });
});

describe('bounded lists', () => {
  it('always sends _limit and follows continuation only up to the ceiling', async () => {
    fake.route('GET', '/rest/submission', () => ok([{ submission_id: 1 }, { submission_id: 2 }], { continuation_id: 77 }));
    fake.route('GET', '/rest/continuation/:id', () => ok([{ submission_id: 3 }], { continuation_id: 78 }));
    const r = await listBounded(vm, '/rest/submission', { limit: 10, maxRequests: 2 });
    expect(r.items).toHaveLength(3);
    expect(r.more).toBe(true);
    expect(r.requests).toBe(2);
    expect(fake.requests[0].query.get('_limit')).toBe('10');
    expect(fake.requests[0].query.get('_order')).toBe('asc');
  });
});
