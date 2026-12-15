import { describe, expect, it } from '@jest/globals';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readConfig } from '../src/config.js';
import { readSecret } from '../src/secrets.js';

const base = {
  MCP_RESOURCE_URL: 'https://vmray-mcp.example.test/mcp', MCP_ISSUER: 'https://auth.example.test/app/', MCP_JWKS_URL: 'https://auth.example.test/jwks/',
  VMRAY_BASE_URL: 'https://vmray.example.test', VMRAY_API_KEY: 'k', SECRETS_DIR: '/nonexistent',
};

describe('config', () => {
  it('reads a minimal valid configuration with safe defaults', () => {
    const c = readConfig(base);
    expect(c.errors).toEqual([]);
    expect(c.features.groups.submit.enabled).toBe(false);
    expect(c.features.groups.delete.enabled).toBe(false);
    expect(c.features.groups.samples.enabled).toBe(true);
    expect(c.features.defaultMaxRecursiveSamples).toBe(1);
    expect(c.cache.dbPath).toBe('/data/vmraymcp.db');
  });

  it('collects errors instead of throwing', () => {
    const c = readConfig({ ...base, VMRAY_BASE_URL: '', VMRAY_API_KEY: '', MCP_JWKS_URL: 'http://auth.example.test/jwks' });
    expect(c.errors.length).toBeGreaterThanOrEqual(3);
  });

  it('refuses a default max_recursive_samples above the cap', () => {
    expect(readConfig({ ...base, VMRAY_MCP_DEFAULT_MAX_RECURSIVE_SAMPLES: '9' }).errors.join(' ')).toMatch(/above/);
  });

  it('reads a secret from a file when the value starts with /', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmraymcp-'));
    const f = path.join(dir, 'key');
    fs.writeFileSync(f, 'from-file\n');
    expect(readSecret({ VMRAY_API_KEY: f }, 'VMRAY_API_KEY')).toMatchObject({ value: 'from-file', source: 'file' });
    expect(readSecret({ VMRAY_API_KEY: `${dir}/../x` }, 'VMRAY_API_KEY').error).toBeDefined();
    fs.rmSync(dir, { recursive: true });
  });
});
