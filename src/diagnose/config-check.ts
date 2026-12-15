/**
 * Diagnosis area `config`: the state of every environment variable (NAME + unset / set / secret-set, never a value;
 * URLs as scheme + host class + host fingerprint), configuration errors and warnings, unknown VMRAY_MCP_* names,
 * the request-body limit against the submit file cap, and the tool groups with their gates.
 */
import fs from 'node:fs';
import { bodyBytesFor, fileBytesFor, type Config } from '../config.js';
import { ENV_VARS, unknownServerVars } from '../env-vars.js';
import { enableVar, GROUP_NAMES, scopeVar, TOOL_GROUPS, userGroupVar, type GroupSpec } from '../groups.js';
import { readSecret, SECRET_VARS, type SecretVar } from '../secrets.js';
import { describeUrl } from './redact.js';
import { finding, type Finding } from './types.js';

/** Variables whose value is a URL: shown as scheme + host class + fingerprint. */
export const URL_VARS = new Set(['MCP_RESOURCE_URL', 'MCP_ISSUER', 'MCP_JWKS_URL', 'MCP_AUDIENCE', 'VMRAY_BASE_URL', 'HTTPS_PROXY', 'HTTP_PROXY']);

export type EnvState = 'default' | 'set' | 'secret-set' | 'missing' | 'error';

export interface EnvRow {
  name: string;
  state: EnvState;
  /** default / same-as-default / differs / secret source (env, file, secrets_dir) / URL shape; never the value. */
  note: string;
  required: boolean;
  secret: boolean;
}

export function envTable(env: NodeJS.ProcessEnv): EnvRow[] {
  const rows: EnvRow[] = [];
  const secretNames = new Set<string>(SECRET_VARS);
  const plain = (name: string, def: string, required: boolean): EnvRow => {
    const raw = env[name];
    if (raw === undefined || raw.trim() === '') {
      return { name, state: required ? 'missing' : 'default', note: required ? 'required, not set' : def ? `default ${def}` : 'not set (off / none)', required, secret: false };
    }
    if (URL_VARS.has(name)) {
      const v = describeUrl(raw.trim());
      return { name, state: 'set', note: v ? v.text : 'set (not a URL)', required, secret: false };
    }
    return { name, state: 'set', note: def && raw.trim().toLowerCase() === def.toLowerCase() ? 'set, same as default' : def ? 'set, differs from default' : 'set', required, secret: false };
  };
  for (const v of ENV_VARS) {
    if (secretNames.has(v.name)) {
      const s = readSecret(env, v.name as SecretVar);
      rows.push({
        name: v.name, required: !!v.required, secret: true,
        state: s.error ? 'error' : s.value ? 'secret-set' : v.required ? 'missing' : 'default',
        note: s.error ? 'secret file cannot be read' : s.value ? `secret from ${s.source === 'env' ? 'the variable' : s.source === 'file' ? 'a file path' : 'SECRETS_DIR'} (${s.value.length} chars)` : v.required ? 'required, not set' : 'not set',
      });
    } else {
      rows.push(plain(v.name, v.default, !!v.required));
    }
  }
  for (const g of GROUP_NAMES) {
    const spec: GroupSpec = TOOL_GROUPS[g];
    rows.push(plain(enableVar(g), String(spec.default), false));
    rows.push(plain(scopeVar(g), '', false));
    rows.push(plain(userGroupVar(g), '', false));
  }
  return rows;
}

export function checkConfig(config: Config, env: NodeJS.ProcessEnv): Finding[] {
  const out: Finding[] = [];
  const unknown = unknownServerVars(env);
  const errors = config.errors.filter(e => !/is not a setting of this server/.test(e));
  if (errors.length === 0 && unknown.length === 0) {
    out.push(finding('config.valid', 'ok', 'Configuration has no errors', 'Every required setting is present and valid; /mcp is served.'));
  }
  errors.forEach((e, i) => out.push(finding(`config.error.${i + 1}`, 'error', 'Configuration error: /mcp answers 503', e, 'Fix the variable named in the detail, then restart the container.')));
  if (unknown.length) {
    out.push(finding('config.unknown_vars', 'error', `Unknown VMRAY_MCP_* variable${unknown.length > 1 ? 's' : ''}: /mcp answers 503`, `Set but not a setting of this server: ${unknown.join(', ')}`,
      'Remove or rename them (a retired name or a typo could silently drop an authorization setting, so the server refuses to run).', { names: unknown }));
  }
  config.warnings.forEach((w, i) => out.push(finding(`config.warning.${i + 1}`, 'warn', 'Configuration warning', w, '')));

  const missing = envTable(env).filter(r => r.state === 'missing').map(r => r.name);
  if (missing.length) out.push(finding('config.required_missing', 'error', 'Required variables are not set', missing.join(', '), 'Set them (see .env.example); /mcp answers 503 until then.'));

  // Body limit vs. the largest submittable file
  const f = config.features;
  if (f.groups.submit.enabled) {
    const carried = fileBytesFor(config.mcp.bodyLimitBytes);
    const fits = carried >= f.maxSubmitFileBytes;
    out.push(finding('config.body_limit', fits ? 'ok' : 'warn', fits ? 'Request body limit carries the largest submittable file' : 'Request body limit is too small for the submit file cap',
      `MCP_BODY_LIMIT = ${config.mcp.bodyLimit.startsWith('auto') ? config.mcp.bodyLimit : `${config.mcp.bodyLimit} (${config.mcp.bodyLimitBytes} bytes)`} carries a file of up to ${carried} bytes as base64; VMRAY_MCP_MAX_SUBMIT_FILE_BYTES = ${f.maxSubmitFileBytes}.`,
      fits ? '' : `Raise MCP_BODY_LIMIT to at least ${bodyBytesFor(f.maxSubmitFileBytes)} bytes (or leave it unset = auto), or lower VMRAY_MCP_MAX_SUBMIT_FILE_BYTES. Larger files are refused with 413 (body_too_large).`,
      { body_limit_bytes: config.mcp.bodyLimitBytes, carried_file_bytes: carried, file_cap_bytes: f.maxSubmitFileBytes }));
  }

  // Tool groups and their gates
  const groups = GROUP_NAMES.map(g => ({ group: g, enabled: f.groups[g].enabled, kind: (TOOL_GROUPS[g] as GroupSpec).kind, scope: f.groups[g].scope || null, user_group: f.groups[g].userGroup || null }));
  out.push(finding('config.groups', 'info', `Tool groups: ${groups.filter(g => g.enabled).length} of ${groups.length} on`,
    groups.map(g => `${g.group}=${g.enabled ? 'on' : 'off'}${g.scope ? ` scope:${g.scope}` : ''}${g.user_group ? ` group:${g.user_group}` : ''}`).join(' · '),
    'A tool of a group that is off is absent from tools/list. Switch: VMRAY_MCP_ENABLE_<GROUP>.', { groups }));
  for (const g of groups) {
    if (!g.enabled || g.kind === 'read' && g.group !== 'downloads') continue;
    if (!g.scope && !g.user_group && !config.mcp.userGroup) {
      out.push(finding(`config.group_open.${g.group}`, 'warn', `Group ${g.group} is on for every authenticated caller`,
        `No VMRAY_MCP_SCOPE_${g.group.toUpperCase()}, no VMRAY_MCP_USER_GROUP_${g.group.toUpperCase()} and no MCP_USER_GROUP: anyone with a token of the provider application can use it.`,
        `Set VMRAY_MCP_USER_GROUP_${g.group.toUpperCase()} (an identity-provider group) to limit who can ${g.kind === 'submit' ? 'spend quota' : g.group === 'downloads' ? 'download live malware' : 'change VMRay state'}.`));
    }
  }
  if (!config.mcp.userGroup) out.push(finding('config.no_user_group', 'info', 'No MCP_USER_GROUP', 'Every user the provider issues a token to (for this application) can use the read tools.', 'Set MCP_USER_GROUP to limit access to one identity-provider group.'));

  if (config.vmray.caFile && !fs.existsSync(config.vmray.caFile)) {
    out.push(finding('config.ca_file', 'error', 'VMRAY_CA_FILE does not exist', 'The extra CA bundle cannot be read: the VMRay client fails to start.', 'Mount the PEM file at that path, or unset VMRAY_CA_FILE.'));
  }
  if (config.cache.retentionDays === 0) out.push(finding('config.retention_forever', 'info', 'History and audit rows are kept forever', 'VMRAY_MCP_RETENTION_DAYS=0', 'Set a retention if the DB grows too large.'));

  const d = config.diagnose;
  out.push(finding('config.diagnose', 'info', `Diagnose page ${d.enabled ? 'on' : 'off'}`,
    `${d.enabled ? `access by ${[d.token ? 'the diagnose token' : '', d.userGroup ? 'MCP tokens of the diagnose user group' : ''].filter(Boolean).join(' or ')}` : 'every /diagnose path answers 404'}; events ${d.eventsMaxRows > 0 ? `persisted (max ${d.eventsMaxRows} rows, ${d.eventsRetentionDays} days)` : 'in memory only'}.`, ''));
  return out;
}
