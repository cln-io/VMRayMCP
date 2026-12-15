/**
 * GET /selftest: the operator's end-to-end check, off unless VMRAY_MCP_SELFTEST_TOKEN is set (then it needs
 * `Authorization: Bearer <that token>`, compared in constant time; anything else = 404, so the endpoint does not
 * advertise itself). Read-only and free: no submission, no quota spent.
 *
 * Checks: configuration · local DB (a query + cache stats) · MCP in process (tools/list as a caller with every
 * permission and as a read-only caller; annotations must match each tool's kind) · VMRay: system_info, the
 * license pool and the API-key pool (each its own check; a failure says the error kind + HTTP status only).
 * Answers 200 when every check passed, 503 otherwise; the body never contains a secret or a VMRay error text.
 */
import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import { createMcpHandler } from '@modelcontextprotocol/server';
import type { Caller } from './mcp/auth.js';
import type { AnyTool, ServerDeps } from './mcp/registry.js';
import { createMcpServer } from './mcp/server.js';
import { ALL_TOOLS } from './tools/index.js';
import { getSystemInfo, systemVersion } from './vmray/api/system.js';
import { getApiKeyQuota, getQuotaInfo, readKeyPool, readLicensePool } from './vmray/api/quota.js';
import { VmrayError } from './vmray/errors.js';
import { log } from './log.js';
import { GROUP_NAMES, TOOL_GROUPS } from './groups.js';
import type { FeatureConfig } from './config.js';
import { selftestDiagnosis } from './diagnose/selftest-hook.js';

/** Enabled / disabled tool groups (startup line, /healthz, self-test). */
export function groupReport(f: FeatureConfig): { groups_enabled: string[]; groups_disabled: string[] } {
  return { groups_enabled: GROUP_NAMES.filter(g => f.groups[g].enabled), groups_disabled: GROUP_NAMES.filter(g => !f.groups[g].enabled) };
}

export interface Check { name: string; ok: boolean; detail: Record<string, unknown> }

export const MODERN_PROTOCOL = '2026-07-28';

/** One JSON-RPC call against a fresh in-process server (modern envelope); returns the JSON-RPC result. */
export async function inProcessRpc(caller: Caller, deps: ServerDeps, method: string, params: Record<string, unknown> = {}, tools?: readonly AnyTool[]): Promise<Record<string, unknown>> {
  const handler = createMcpHandler(() => createMcpServer({ caller, deps, ...(tools ? { tools } : {}) }), { legacy: 'reject' });
  try {
    const res = await handler.fetch(new Request('http://localhost/mcp', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': MODERN_PROTOCOL, 'Mcp-Method': method,
        ...(typeof params.name === 'string' ? { 'Mcp-Name': params.name } : {}),
      },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method,
        params: {
          ...params,
          _meta: {
            'io.modelcontextprotocol/protocolVersion': MODERN_PROTOCOL,
            'io.modelcontextprotocol/clientInfo': { name: 'vmray-mcp-selftest', version: '1' },
            'io.modelcontextprotocol/clientCapabilities': {},
          },
        },
      }),
    }));
    const text = await res.text();
    const line = res.headers.get('content-type')?.includes('text/event-stream') ? text.split('\n').find(l => l.startsWith('data:'))?.slice(5) ?? '' : text;
    const msg = JSON.parse(line) as { result?: Record<string, unknown>; error?: { message?: string } };
    if (!msg.result) throw new Error(`no result (${msg.error?.message ?? 'unknown error'})`);
    return msg.result;
  } finally {
    await handler.close();
  }
}

export function fullCaller(deps: ServerDeps, username = 'selftest'): Caller {
  const f = deps.config.features;
  return {
    username, sub: username, clientId: 'selftest',
    groups: [deps.config.mcp.userGroup, ...Object.values(f.groups).map(g => g.userGroup)].filter(Boolean),
    scopes: [deps.config.mcp.requiredScope, ...Object.values(f.groups).map(g => g.scope)].filter(Boolean),
  };
}

function vmrayFailure(e: unknown): Record<string, unknown> {
  return e instanceof VmrayError ? { error: e.kind, status: e.status ?? null } : { error: 'unexpected' };
}

export async function runSelftest(deps: ServerDeps, tools: readonly AnyTool[] = ALL_TOOLS): Promise<{ ok: boolean; checks: Check[] }> {
  const checks: Check[] = [];
  const cfg = deps.config;
  checks.push({ name: 'config', ok: cfg.errors.length === 0, detail: { errors: cfg.errors, warnings: cfg.warnings, ...groupReport(cfg.features) } });

  try {
    deps.store.db.prepare('SELECT 1').get();
    checks.push({ name: 'local_db', ok: true, detail: { cache: deps.store.cache.stats() } });
  } catch (e) {
    checks.push({ name: 'local_db', ok: false, detail: { error: e instanceof Error ? e.name : 'unknown' } });
  }

  try {
    const full = await inProcessRpc(fullCaller(deps), deps, 'tools/list', {}, tools);
    const listed = (full.tools as Array<{ name: string; annotations?: { readOnlyHint?: boolean } }>) ?? [];
    const kinds = new Map(tools.map(t => [t.name, t.kind]));
    const mismatched = listed.filter(t => (kinds.get(t.name) === 'read') !== (t.annotations?.readOnlyHint === true)).map(t => t.name);
    const readOnlyCaller: Caller = { username: 'selftest-read', sub: 'selftest-read', clientId: 'selftest', groups: [], scopes: [cfg.mcp.requiredScope].filter(Boolean) };
    const readGroupsOnly = Object.fromEntries(GROUP_NAMES.map(g => [g, { ...cfg.features.groups[g], enabled: cfg.features.groups[g].enabled && TOOL_GROUPS[g].kind === 'read' }])) as typeof cfg.features.groups;
    const ro = await inProcessRpc(readOnlyCaller, { ...deps, config: { ...cfg, features: { ...cfg.features, groups: readGroupsOnly } } }, 'tools/list', {}, tools);
    const roTools = (ro.tools as Array<{ annotations?: { readOnlyHint?: boolean } }>) ?? [];
    const leaked = roTools.filter(t => t.annotations?.readOnlyHint !== true).length;
    checks.push({
      name: 'mcp_in_process', ok: mismatched.length === 0 && leaked === 0 && listed.length > 0,
      detail: { tools_full_caller: listed.length, tools_read_only_caller: roTools.length, annotation_mismatch: mismatched, non_read_tools_leaked_to_read_only_caller: leaked },
    });
  } catch (e) {
    checks.push({ name: 'mcp_in_process', ok: false, detail: { error: e instanceof Error ? e.name : 'unknown' } });
  }

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 20_000);
  const vm = deps.client.bind(ac.signal);
  try {
    try {
      const r = await getSystemInfo(vm);
      checks.push({ name: 'vmray_system_info', ok: true, detail: { ...systemVersion(r.data) } });
    } catch (e) {
      checks.push({ name: 'vmray_system_info', ok: false, detail: vmrayFailure(e) });
    }
    try {
      const pool = readLicensePool((await getQuotaInfo(vm)).data);
      checks.push({ name: 'vmray_license_quota', ok: pool !== null, detail: pool ? { ...pool } : { error: 'unreadable' } });
    } catch (e) {
      checks.push({ name: 'vmray_license_quota', ok: false, detail: vmrayFailure(e) });
    }
    try {
      const pool = readKeyPool((await getApiKeyQuota(vm)).data);
      checks.push({ name: 'vmray_api_key_quota', ok: pool !== null, detail: pool ? { ...pool } : { error: 'unreadable' } });
    } catch (e) {
      // Older servers / keys without the scope answer 404: unknown, reported but not a failure of the server
      const notOffered = e instanceof VmrayError && (e.kind === 'not_found' || (e.kind === 'http' && e.status === 404));
      checks.push({ name: 'vmray_api_key_quota', ok: notOffered, detail: { ...vmrayFailure(e), ...(notOffered ? { note: 'not offered by this VMRay (unknown, never headroom)' } : {}) } });
    }
  } finally {
    clearTimeout(timer);
  }
  return { ok: checks.every(c => c.ok), checks };
}

function tokenMatches(header: string | undefined, expected: string): boolean {
  const m = typeof header === 'string' ? /^Bearer[ ]+(\S+)\s*$/i.exec(header) : null;
  if (!m) return false;
  const a = crypto.createHash('sha256').update(m[1]).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

export function selftestHandler(deps: ServerDeps): (req: Request, res: Response) => Promise<void> {
  return async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (!deps.config.selftestToken || !tokenMatches(req.headers.authorization, deps.config.selftestToken)) {
      if (deps.config.selftestToken) log.mcp.warn('self-test refused: bad or missing token', { status: 404 });
      res.status(404).json({ error: 'not_found' });
      return;
    }
    const result = await runSelftest(deps);
    log.app.info('self-test run', { ok: result.ok, failed: result.checks.filter(c => !c.ok).map(c => c.name) });
    res.status(result.ok ? 200 : 503).json({ ...result, diagnosis: await selftestDiagnosis(deps) }); // local diagnosis areas (src/diagnose/)
  };
}
