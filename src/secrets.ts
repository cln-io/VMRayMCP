/**
 * Secrets from the environment, with Docker / Swarm secret support, for the variables listed in SECRET_VARS only.
 *
 * For a secret variable NAME:
 *  - a value starting with `/` is a file path: the file's contents (trailing newline trimmed) are the secret;
 *  - unset or empty, and a file named NAME exists in SECRETS_DIR (default /run/secrets): that file is the secret;
 *  - otherwise the plain value is the secret.
 * Only these names are ever read as files (a general "any value that looks like a path" rule would turn
 * NODE_EXTRA_CA_CERTS and friends into file contents). The secret itself is never logged.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export const SECRET_VARS = ['VMRAY_API_KEY', 'VMRAY_MCP_SELFTEST_TOKEN', 'VMRAY_MCP_DIAGNOSE_TOKEN'] as const;
export type SecretVar = typeof SECRET_VARS[number];

export interface SecretResult {
  value: string;
  /** Where the value came from (for the startup line and the self-test; never the value). */
  source: 'env' | 'file' | 'secrets_dir' | 'unset';
  error?: string;
}

export function readSecret(env: NodeJS.ProcessEnv, name: SecretVar): SecretResult {
  const raw = (env[name] ?? '').trim();
  if (raw.startsWith('/')) {
    if (raw.includes('..')) return { value: '', source: 'file', error: `${name} names a file path with ".." (refused)` };
    try {
      const value = readFileSync(raw, 'utf8').replace(/\r?\n+$/, '');
      if (!value) return { value: '', source: 'file', error: `${name} points at an empty file` };
      return { value, source: 'file' };
    } catch (e) {
      const code = (e as { code?: string }).code ?? 'read error';
      return { value: '', source: 'file', error: `${name} points at a file that cannot be read (${code})` };
    }
  }
  if (raw) return { value: raw, source: 'env' };
  const dir = (env.SECRETS_DIR ?? '').trim() || '/run/secrets';
  const file = join(dir, name);
  if (existsSync(file)) {
    try {
      const value = readFileSync(file, 'utf8').replace(/\r?\n+$/, '');
      if (value) return { value, source: 'secrets_dir' };
    } catch (e) {
      const code = (e as { code?: string }).code ?? 'read error';
      return { value: '', source: 'secrets_dir', error: `secret file for ${name} in SECRETS_DIR cannot be read (${code})` };
    }
  }
  return { value: '', source: 'unset' };
}
