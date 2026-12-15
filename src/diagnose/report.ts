/**
 * The paste-safe report: one plain-text bundle an operator can paste into a chat or a ticket to get help.
 *
 * Contents: build / uptime / verdict, every finding (severity, id, title, detail, fix), the environment table
 * (names and states only), refusals by code, per-tool and per-endpoint statistics, recent failures (time, tool,
 * code, request id) and the newest warn/error lines (channel, message, code, request id).
 * Redaction on top of the logging rules: configured secrets by value, bearer / api_key values, JWTs, every URL
 * (→ scheme + host class + fingerprint), user names (→ user#<fingerprint>), identity-provider group and scope
 * names (→ set / not set). Arguments, tokens and sample URLs are never in the sources to begin with.
 */
import type { Config } from '../config.js';
import { activityData } from './activity.js';
import { envTable } from './config-check.js';
import type { EventStore } from './events.js';
import { refusalCounts, REFUSAL_WINDOW_HOURS } from './oauth-check.js';
import { hostTag, scrubText } from './redact.js';
import type { DiagnosisResult } from './run.js';

const SEV = { ok: ' OK ', info: 'INFO', warn: 'WARN', error: 'ERR ' } as const;

export function userTag(name: string | null): string {
  return name ? `user#${hostTag(`user:${name}`)}` : '-';
}

export function reportSecrets(config: Config): string[] {
  return [config.vmray.apiKey, config.selftestToken, config.diagnose.token].filter(s => !!s);
}

export function buildReport(result: DiagnosisResult, config: Config, env: NodeJS.ProcessEnv, events: EventStore, now: number): string {
  const L: string[] = [];
  const pad = (s: string, n: number): string => (s.length >= n ? s : s + ' '.repeat(n - s.length));
  L.push('vmray-mcp diagnostic report (paste-safe: no secrets, tokens, URLs, user or group names)');
  L.push(`generated ${result.generated_at} · version ${result.build.version}${result.build.git_sha ? ` (${result.build.git_sha})` : ''}${result.build.build_date ? ` built ${result.build.build_date}` : ''} · node ${result.node}${result.uptime_sec !== null ? ` · uptime ${result.uptime_sec} s` : ''}`);
  L.push(`OVERALL: ${result.verdict.toUpperCase()}  (errors ${result.counts.error}, warnings ${result.counts.warn}, info ${result.counts.info}, ok ${result.counts.ok})`);
  L.push(`groups on: ${result.groups_enabled.join(', ') || '-'} · off: ${result.groups_disabled.join(', ') || '-'}`);
  for (const a of result.areas) {
    L.push('', `== ${a.area} (${a.verdict}) ==`);
    for (const f of a.findings) {
      if (f.id === 'config.groups') {
        const gs = (f.data?.groups as Array<{ group: string; enabled: boolean; scope: string | null; user_group: string | null }> | undefined) ?? [];
        L.push(`[${SEV[f.severity]}] ${f.id}: ${gs.map(g => `${g.group}=${g.enabled ? 'on' : 'off'}${g.scope ? '+scope' : ''}${g.user_group ? '+group' : ''}`).join(' ')}`);
        continue;
      }
      L.push(`[${SEV[f.severity]}] ${f.id}: ${f.title}`);
      if (f.detail) L.push(`         ${f.detail}`);
      if (f.fix && f.severity !== 'ok') L.push(`         fix: ${f.fix}`);
    }
  }
  L.push('', '== environment (names and states only) ==');
  for (const r of envTable(env)) if (r.state !== 'default') L.push(`${pad(r.name, 44)} ${pad(r.state, 10)} ${r.note}`);
  L.push('(every other variable: unset, default)');

  const since = new Date(now - REFUSAL_WINDOW_HOURS * 3_600_000).toISOString();
  const refusals = refusalCounts(events, since);
  L.push('', `== MCP refusals, last ${REFUSAL_WINDOW_HOURS} h, by reason code ==`);
  if (!refusals.length) L.push('none');
  for (const r of refusals) L.push(`${pad(r.code, 18)} ${pad(String(r.count), 6)} HTTP ${r.statuses.join('/')} · ${r.users} user(s) · last ${r.last_at}`);

  const a = activityData(events, now);
  L.push('', `== tools, last ${a.window_hours} h ==`);
  if (!a.tools.length) L.push('no tool calls');
  for (const t of a.tools) L.push(`${pad(t.tool, 30)} calls ${pad(String(t.calls), 5)} err ${pad(String(t.errors), 4)} refused ${pad(String(t.refused), 4)} p95 ${t.p95_ms ?? '-'} ms · cache ${t.cache} / live ${t.live}${Object.keys(t.codes).length ? ` · ${Object.entries(t.codes).map(([k, v]) => `${k}:${v}`).join(' ')}` : ''}`);
  L.push('', `== VMRay endpoints, last ${a.window_hours} h ==`);
  if (!a.endpoints.length) L.push('no VMRay calls');
  for (const e of a.endpoints) L.push(`${pad(e.endpoint, 40)} calls ${pad(String(e.calls), 5)} failed ${pad(String(e.failures), 4)} p95 ${e.p95_ms ?? '-'} ms · ${Object.entries(e.outcomes).map(([k, v]) => `${k}:${v}`).join(' ')}`);
  L.push('', '== recent failed tool calls ==');
  if (!a.recent_errors.length) L.push('none');
  for (const c of a.recent_errors) L.push(`${c.at} ${pad(c.tool ?? '?', 30)} ${pad(c.outcome ?? '?', 8)} ${pad(c.code ?? '-', 22)} ${c.ms ?? '-'} ms · ${userTag(c.actor)} · req ${c.request_id ?? '-'}`);
  L.push('', '== newest warn / error log lines ==');
  const lines = events.query({ type: 'log', limit: 40 });
  if (!lines.length) L.push('none');
  for (const l of lines.reverse()) {
    const ch = typeof l.detail?.ch === 'string' ? l.detail.ch : '?';
    const code = typeof l.detail?.code === 'string' ? ` code=${l.detail.code}` : '';
    L.push(`${l.at} ${pad(l.level, 5)} ${pad(ch, 8)} ${l.msg ?? ''}${code}${l.request_id ? ` req=${l.request_id}` : ''}`);
  }
  return `${scrubText(L.join('\n'), { secrets: reportSecrets(config), urls: true })}\n`;
}
