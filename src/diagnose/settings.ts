/**
 * Settings of the troubleshooting surface (read by readConfig in src/config.ts; problems go to its `errors`, so a
 * wrong diagnose setting fails closed like every other one).
 *
 *   VMRAY_MCP_DIAGNOSE_ENABLED      the /diagnose page and API (default off: every /diagnose path answers 404)
 *   VMRAY_MCP_DIAGNOSE_TOKEN        the dedicated diagnose token (secret, docker-secret capable, >= 32 characters)
 *   VMRAY_MCP_DIAGNOSE_USER_GROUP   identity-provider group whose MCP access tokens also open the page and API
 *   VMRAY_MCP_EVENTS_MAX_ROWS       persisted diagnostics events kept (0 = none persisted, ring buffer only)
 *   VMRAY_MCP_EVENTS_RETENTION_DAYS persisted diagnostics events older than this are pruned
 *
 * Enabled without a token AND without a user group is a configuration error: an open diagnose page would show
 * every caller, every refusal reason and the whole configuration state to anyone.
 */
import { parseBool } from '../config.js';
import { readSecret } from '../secrets.js';

export const DIAGNOSE_TOKEN_MIN = 32;

export interface DiagnoseConfig {
  enabled: boolean;
  /** The dedicated token ('' = none). */
  token: string;
  tokenSource: string;
  /** IdP group whose verified MCP access tokens are accepted ('' = none). */
  userGroup: string;
  eventsMaxRows: number;
  eventsRetentionDays: number;
}

function int(env: NodeJS.ProcessEnv, name: string, def: number, min: number, max: number, errors: string[]): number {
  const raw = (env[name] ?? '').trim();
  if (!raw) return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    errors.push(`${name}="${raw}" is not an integer between ${min} and ${max}`);
    return def;
  }
  return n;
}

export function readDiagnoseConfig(env: NodeJS.ProcessEnv, errors: string[]): DiagnoseConfig {
  const rawEnabled = env.VMRAY_MCP_DIAGNOSE_ENABLED;
  const b = parseBool(rawEnabled);
  if (b === null && (rawEnabled ?? '').trim()) errors.push(`VMRAY_MCP_DIAGNOSE_ENABLED="${(rawEnabled ?? '').trim()}" is not a boolean (true/false)`);
  const enabled = b ?? false;
  const token = readSecret(env, 'VMRAY_MCP_DIAGNOSE_TOKEN');
  if (token.error) errors.push(token.error);
  if (token.value && token.value.length < DIAGNOSE_TOKEN_MIN) errors.push(`VMRAY_MCP_DIAGNOSE_TOKEN must be at least ${DIAGNOSE_TOKEN_MIN} characters (e.g. openssl rand -hex 32)`);
  const userGroup = (env.VMRAY_MCP_DIAGNOSE_USER_GROUP ?? '').trim();
  if (enabled && !token.value && !userGroup) {
    errors.push('VMRAY_MCP_DIAGNOSE_ENABLED=true needs VMRAY_MCP_DIAGNOSE_TOKEN or VMRAY_MCP_DIAGNOSE_USER_GROUP (the page would otherwise be open)');
  }
  return {
    enabled,
    token: token.value.length >= DIAGNOSE_TOKEN_MIN ? token.value : '',
    tokenSource: token.source,
    userGroup,
    eventsMaxRows: int(env, 'VMRAY_MCP_EVENTS_MAX_ROWS', 20_000, 0, 1_000_000, errors),
    eventsRetentionDays: int(env, 'VMRAY_MCP_EVENTS_RETENTION_DAYS', 14, 1, 3650, errors),
  };
}
