/**
 * One MCP JSON-RPC call in the modern (stateless) envelope, for the CLI's `mcp` commands: in process (a fresh server
 * for the verified caller, as /selftest does) or over HTTP to a running server's /mcp with the caller's bearer token.
 * Sends Mcp-Method and, for tools/call and resources/read, Mcp-Name (the headers must agree with the body).
 */
import { createMcpHandler } from '@modelcontextprotocol/server';
import type { Caller } from '../mcp/auth.js';
import type { AnyTool, ServerDeps } from '../mcp/registry.js';
import { createMcpServer } from '../mcp/server.js';
import { MODERN_PROTOCOL } from '../selftest.js';

export class RpcError extends Error {}

export function rpcRequest(url: string, method: string, params: Record<string, unknown>, headers: Record<string, string> = {}): Request {
  const name = typeof params.name === 'string' ? params.name : typeof params.uri === 'string' ? params.uri : null;
  return new Request(url, {
    method: 'POST',
    headers: {
      ...headers,
      'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': MODERN_PROTOCOL, 'Mcp-Method': method,
      ...(name ? { 'Mcp-Name': name } : {}),
    },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 1, method,
      params: { ...params, _meta: { 'io.modelcontextprotocol/protocolVersion': MODERN_PROTOCOL, 'io.modelcontextprotocol/clientInfo': { name: 'vmray-mcp-diagnose', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} } },
    }),
  });
}

export async function rpcResult(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  if (res.status === 401 || res.status === 403) throw new RpcError(`/mcp refused the token (HTTP ${res.status}); run \`token explain -\` on it`);
  if (res.status === 503) throw new RpcError('/mcp answers 503: the server has a configuration error (run `doctor` there)');
  const body = res.headers.get('content-type')?.includes('text/event-stream') ? text.split('\n').find(l => l.startsWith('data:'))?.slice(5) ?? '' : text;
  let msg: { result?: Record<string, unknown>; error?: { code?: number } };
  try { msg = JSON.parse(body) as typeof msg; } catch { throw new RpcError(`/mcp answered HTTP ${res.status} without JSON-RPC`); }
  if (!msg.result) throw new RpcError(`JSON-RPC error ${msg.error?.code ?? '?'} (HTTP ${res.status})`);
  return msg.result;
}

export async function inProcessCall(caller: Caller, deps: ServerDeps, tools: readonly AnyTool[], method: string, params: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const handler = createMcpHandler(() => createMcpServer({ caller, deps, tools }), { legacy: 'reject' });
  try {
    return await rpcResult(await handler.fetch(rpcRequest('http://localhost/mcp', method, params)));
  } finally {
    await handler.close();
  }
}

export async function httpCall(fetcher: typeof fetch, base: string, bearer: string, method: string, params: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const url = `${base.replace(/\/+$/, '').replace(/\/mcp$/, '')}/mcp`;
  const req = rpcRequest(url, method, params, { Authorization: `Bearer ${bearer}` });
  return rpcResult(await fetcher(req, { signal: AbortSignal.timeout(120_000) }));
}
