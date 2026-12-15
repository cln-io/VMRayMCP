/**
 * MCP_BODY_LIMIT vs. VMRAY_MCP_MAX_SUBMIT_FILE_BYTES: with the defaults and the submit group on, a 4 MiB file is
 * submittable (the automatic limit is just big enough for its base64); a set limit too small for the file cap is a
 * startup warning naming both variables and the effective cap; and the body is read only AFTER the token check, so
 * an unauthenticated caller is answered 401 before the server waits for (or buffers) a large body.
 */
import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { bodyBytesFor, fileBytesFor, readConfig, SMALL_BODY_LIMIT_BYTES } from '../../src/config.js';
import { startHarness, type Harness } from '../helpers/app.js';
import { HOST } from '../helpers/jwks.js';

const MiB = 1024 * 1024;
const base = {
  MCP_RESOURCE_URL: 'https://vmray-mcp.example.test/mcp', MCP_ISSUER: 'https://auth.example.test/app/', MCP_JWKS_URL: 'https://auth.example.test/jwks/',
  VMRAY_BASE_URL: 'https://vmray.example.test', VMRAY_API_KEY: 'k', SECRETS_DIR: '/nonexistent',
};

describe('body limit configuration', () => {
  it('auto: 512kb with submit off; with submit on just enough for the file cap as base64 + overhead', () => {
    expect(readConfig(base).mcp.bodyLimitBytes).toBe(SMALL_BODY_LIMIT_BYTES);
    const on = readConfig({ ...base, VMRAY_MCP_ENABLE_SUBMIT: 'true' });
    expect(on.mcp.bodyLimitBytes).toBe(bodyBytesFor(4 * MiB));
    expect(on.mcp.bodyLimitBytes).toBeLessThan(5.5 * MiB);
    expect(fileBytesFor(on.mcp.bodyLimitBytes)).toBeGreaterThanOrEqual(4 * MiB);
    expect(on.warnings).toEqual([]);
    expect(readConfig({ ...base, VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_MAX_SUBMIT_FILE_BYTES: '1000' }).mcp.bodyLimitBytes).toBe(SMALL_BODY_LIMIT_BYTES);
  });

  it('warns once, naming both variables and the effective cap, when a set limit cannot carry the file cap', () => {
    const c = readConfig({ ...base, VMRAY_MCP_ENABLE_SUBMIT: 'true', MCP_BODY_LIMIT: '512kb' });
    expect(c.errors).toEqual([]);
    const w = c.warnings.filter(x => x.includes('MCP_BODY_LIMIT'));
    expect(w).toHaveLength(1);
    expect(w[0]).toContain('VMRAY_MCP_MAX_SUBMIT_FILE_BYTES');
    expect(w[0]).toContain(`effective submit file cap is ${fileBytesFor(512 * 1024)} bytes`);
    // submit off: nothing to carry, no warning; an auto limit that hits the 16mb ceiling warns too
    expect(readConfig({ ...base, MCP_BODY_LIMIT: '512kb' }).warnings).toEqual([]);
    expect(readConfig({ ...base, VMRAY_MCP_ENABLE_SUBMIT: 'true', VMRAY_MCP_MAX_SUBMIT_FILE_BYTES: String(32 * MiB) }).warnings.join(' ')).toContain('MCP_BODY_LIMIT');
    expect(readConfig({ ...base, MCP_BODY_LIMIT: 'lots' }).errors.join(' ')).toContain('MCP_BODY_LIMIT');
  });
});

describe('body limit on the wire', () => {
  let h: Harness;
  beforeAll(async () => { h = await startHarness({ VMRAY_MCP_ENABLE_SUBMIT: 'true' }); });
  afterAll(async () => { await h.close(); });

  it('accepts a 4 MiB file with the default settings', async () => {
    const content = Buffer.alloc(4 * MiB, 0x41);
    content.write('MZ', 0);
    const r = await h.callTool(await h.token(), 'submit_file', { content_base64: content.toString('base64'), filename: 'big.bin', confirm: true });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ submitted: true, size_bytes: 4 * MiB });
  });

  it('answers an unauthenticated caller 401 before the (large) body has arrived', async () => {
    const declared = 5 * MiB;
    const status = await new Promise<number>((resolve, reject) => {
      const req = http.request(`${h.url}/mcp`, {
        method: 'POST',
        headers: { Host: HOST, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'Content-Length': String(declared) },
      }, res => { res.resume(); resolve(res.statusCode ?? 0); req.destroy(); });
      req.on('error', e => { if ((e as NodeJS.ErrnoException).code !== 'ECONNRESET') reject(e); });
      // Only 1 KiB of the declared 5 MiB is ever sent: a server that read the body first would never answer
      req.write(Buffer.alloc(1024, 0x20));
    });
    expect(status).toBe(401);
  });
});
