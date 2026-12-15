/**
 * The test harness: a real app (createApp) wired to a local JWKS, a fake VMRay and an in-memory DB.
 *   const h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true' });
 *   const token = await h.token();                       // valid access token for alice
 *   const r = await h.callTool(token, 'get_sample', { sample_id: 1101 });  // { status, msg, json, isError }
 *   await h.close();
 * Raw JSON-RPC: post(h.url, body, token, headers), rpcBody(res), legacyInit(), modern(method, params).
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import type express from 'express';
import type { JWTPayload } from 'jose';
import { createApp } from '../../src/app.js';
import { openStore, type Store } from '../../src/cache/index.js';
import { readConfig, type Config } from '../../src/config.js';
import type { AnyTool, ServerDeps } from '../../src/mcp/registry.js';
import { VmrayClient } from '../../src/vmray/client.js';
import { SubmitHold } from '../../src/vmray/quota-hold.js';
import { API_KEY, FakeVmray } from './fake-vmray.js';
import { accessClaims, HOST, ISSUER, mint, RESOURCE, startJwks, type Keys } from './jwks.js';

export const LEGACY_VERSION = '2025-11-25';
export const MODERN_VERSION = '2026-07-28';

export interface Harness {
  app: express.Application;
  /** http://127.0.0.1:<port> of the listening app: pass to post() / supertest. */
  url: string;
  config: Config;
  deps: ServerDeps;
  store: Store;
  fake: FakeVmray;
  keys: Keys;
  token: (claims?: JWTPayload) => Promise<string>;
  callTool: (token: string, name: string, args?: Record<string, unknown>) => Promise<ToolCall>;
  listTools: (token: string) => Promise<Array<{ name: string; annotations?: Record<string, unknown>; inputSchema?: any }>>;
  close: () => Promise<void>;
}

export interface ToolCall {
  status: number;
  msg: any;
  /** Parsed JSON of the first text block. */
  json: any;
  isError: boolean;
  /** Every content block (images etc.). */
  content: any[];
}

export function testEnv(keys: Keys, fakeUrl: string, extra: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    MCP_RESOURCE_URL: RESOURCE,
    MCP_ISSUER: ISSUER,
    MCP_JWKS_URL: keys.jwksUrl,
    MCP_ALLOWED_HOSTS: 'vmray-mcp-internal',
    VMRAY_BASE_URL: fakeUrl,
    VMRAY_API_KEY: API_KEY,
    VMRAY_TIMEOUT_MS: '3000',
    VMRAY_MCP_DB_PATH: ':memory:',
    SECRETS_DIR: '/nonexistent-secrets-dir',
    ...extra,
  };
}

export async function startHarness(extraEnv: Record<string, string | undefined> = {}, opts: { tools?: readonly AnyTool[]; now?: () => number } = {}): Promise<Harness> {
  const keys = await startJwks();
  const fake = new FakeVmray();
  await fake.start();
  const config = readConfig(testEnv(keys, fake.url, extraEnv));
  const store = openStore(config.cache, opts.now);
  const client = new VmrayClient(config.vmray, { retryPauseMs: 0 });
  const submitHold = new SubmitHold({ baseMs: config.features.quotaHoldBaseMs, maxMs: config.features.quotaMaxHoldMs, rateLimitMs: config.features.rateLimitHoldMs, ...(opts.now ? { now: opts.now } : {}) });
  const deps: ServerDeps = { config, client, store, submitHold };
  let built: ReturnType<typeof createApp>;
  try {
    built = createApp(deps, { ...(opts.tools ? { tools: opts.tools } : {}), ...(opts.now ? { now: opts.now } : {}) });
  } catch (e) {
    await client.close(); store.close(); await fake.stop(); await keys.close();
    throw e;
  }
  const { app, mcp } = built;
  const server = http.createServer(app);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  let id = 1;
  const h: Harness = {
    app, url, config, deps, store, fake, keys,
    token: claims => mint(keys.rsa, accessClaims(claims)),
    callTool: async (token, name, args = {}) => {
      const m = modern('tools/call', { name, arguments: args }, id++);
      const res = await post(url, m.body, token, m.headers);
      const msg = rpcBody(res);
      const content = msg?.result?.content ?? [];
      let json: any;
      try { json = JSON.parse(content[0]?.text); } catch { json = content[0]?.text ?? null; }
      return { status: res.status, msg, json, isError: msg?.result?.isError === true, content };
    },
    listTools: async token => {
      const m = modern('tools/list', {}, id++);
      const res = await post(url, m.body, token, m.headers);
      return rpcBody(res)?.result?.tools ?? [];
    },
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>(resolve => server.close(() => resolve()));
      await mcp.close();
      await client.close();
      store.close();
      await fake.stop();
      await keys.close();
    },
  };
  return h;
}

/** POST /mcp; `target` is a harness url (preferred) or an app. */
export function post(target: string | express.Application, body: unknown, token: string | null, headers: Record<string, string> = {}): request.Test {
  let r = request(target).post('/mcp').set('Host', HOST).set('Accept', 'application/json, text/event-stream').set('Content-Type', 'application/json');
  if (token) r = r.set('Authorization', `Bearer ${token}`);
  for (const [k, v] of Object.entries(headers)) r = r.set(k, v);
  return r.send(JSON.stringify(body));
}

export function rpcBody(res: request.Response): any {
  const type = String(res.headers['content-type'] ?? '');
  if (type.includes('text/event-stream')) {
    const line = res.text.split('\n').find(l => l.startsWith('data:'));
    return line ? JSON.parse(line.slice(5)) : null;
  }
  return res.body;
}

export const legacyInit = (id = 1): Record<string, unknown> => ({
  jsonrpc: '2.0', id, method: 'initialize',
  params: { protocolVersion: LEGACY_VERSION, capabilities: {}, clientInfo: { name: 'test-client', version: '1.0.0' } },
});

export function modern(method: string, params: Record<string, unknown> = {}, id = 1): { body: unknown; headers: Record<string, string> } {
  return {
    body: {
      jsonrpc: '2.0', id, method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': MODERN_VERSION,
          'io.modelcontextprotocol/clientInfo': { name: 'test-client', version: '1.0.0' },
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    },
    headers: { 'MCP-Protocol-Version': MODERN_VERSION, 'Mcp-Method': method, ...(typeof params.name === 'string' ? { 'Mcp-Name': params.name } : typeof params.uri === 'string' ? { 'Mcp-Name': params.uri } : {}) },
  };
}
