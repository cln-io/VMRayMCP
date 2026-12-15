/** The client's manage door: POST without a form / DELETE, never retried, `{ result: 'ok' }` envelope. */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { readConfig } from '../../src/config.js';
import { VmrayClient, type Vmray } from '../../src/vmray/client.js';
import { isVmrayError, type VmrayError } from '../../src/vmray/errors.js';
import { API_KEY, FakeVmray, ok, REPLIES } from '../helpers/fake-vmray.js';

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
  const cfg = readConfig({ VMRAY_BASE_URL: fake.url, VMRAY_API_KEY: API_KEY, VMRAY_TIMEOUT_MS: '1500', SECRETS_DIR: '/nonexistent' });
  client = new VmrayClient(cfg.vmray, { retryPauseMs: 0 });
  vm = client.bind(new AbortController().signal);
});
afterAll(async () => { await client.close(); await fake.stop(); });
beforeEach(() => fake.reset());

describe('mutate', () => {
  it('accepts { result: ok } without data (null) and with data', async () => {
    fake.route('POST', '/rest/analysis/:id/tag/:tag', () => ({ body: { result: 'ok' } }));
    expect((await vm.mutate('POST', '/rest/analysis/1/tag/x')).data).toBeNull();
    fake.route('DELETE', '/rest/submission/:id', () => ok({ deleted: true }));
    expect((await vm.mutate('DELETE', '/rest/submission/1')).data).toEqual({ deleted: true });
    expect(fake.requests.map(r => r.method)).toEqual(['POST', 'DELETE']);
    expect(fake.requests[0].headers.authorization).toBe(`api_key ${API_KEY}`);
  });

  it.each([['HTML with 200', REPLIES.html200()], ['proxy JSON', REPLIES.proxyJson()]])('refuses %s as not_envelope', async (_n, reply) => {
    fake.route('DELETE', '/rest/submission/:id', () => reply);
    expect((await failure(vm.mutate('DELETE', '/rest/submission/1'))).kind).toBe('not_envelope');
  });

  it('never retries a DELETE or a POST on 503 or a network-shaped failure', async () => {
    fake.route('DELETE', '/rest/submission/:id', () => REPLIES.serverError(503));
    expect((await failure(vm.mutate('DELETE', '/rest/submission/1'))).kind).toBe('http');
    fake.route('POST', '/rest/submission/:id/tag/:tag', () => REPLIES.serverError(502));
    expect((await failure(vm.mutate('POST', '/rest/submission/1/tag/x'))).kind).toBe('http');
    expect(fake.requests).toHaveLength(2);
  });

  it('maps 404 with the envelope to not_found and 403 to forbidden', async () => {
    fake.route('DELETE', '/rest/submission/:id', () => REPLIES.notFoundEnvelope());
    expect((await failure(vm.mutate('DELETE', '/rest/submission/1'))).kind).toBe('not_found');
    fake.route('DELETE', '/rest/submission/:id', () => ({ status: 403, body: { result: 'error', error_msg: 'no delete permission' } }));
    expect((await failure(vm.mutate('DELETE', '/rest/submission/1'))).kind).toBe('forbidden');
  });
});
