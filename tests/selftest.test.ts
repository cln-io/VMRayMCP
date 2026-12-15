import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import request from 'supertest';
import { startHarness, type Harness } from './helpers/app.js';
import { REPLIES } from './helpers/fake-vmray.js';

const TOKEN = 'selftest-token-0123456789abcdef';
let h: Harness;
beforeAll(async () => { h = await startHarness({ VMRAY_MCP_SELFTEST_TOKEN: TOKEN }); });
afterAll(async () => { await h.close(); });

describe('GET /selftest', () => {
  it('is 404 without the right bearer token', async () => {
    expect((await request(h.url).get('/selftest')).status).toBe(404);
    expect((await request(h.url).get('/selftest').set('Authorization', 'Bearer wrong-token-0123456789abcdef')).status).toBe(404);
  });

  it('runs every check and reports the tool groups', async () => {
    const r = await request(h.url).get('/selftest').set('Authorization', `Bearer ${TOKEN}`);
    expect(r.status).toBe(200);
    expect(r.body.checks.map((c: { name: string }) => c.name)).toEqual(['config', 'local_db', 'mcp_in_process', 'vmray_system_info', 'vmray_license_quota', 'vmray_api_key_quota']);
    expect(r.body.checks[0].detail.groups_disabled).toContain('delete');
    expect(r.body.checks[2].detail.non_read_tools_leaked_to_read_only_caller).toBe(0);
  });

  it('answers 503 naming the failed VMRay check, without VMRay text', async () => {
    h.fake.route('GET', '/rest/system_info', () => REPLIES.html200());
    const r = await request(h.url).get('/selftest').set('Authorization', `Bearer ${TOKEN}`);
    expect(r.status).toBe(503);
    const failed = r.body.checks.find((c: { name: string }) => c.name === 'vmray_system_info');
    expect(failed).toMatchObject({ ok: false, detail: { error: 'not_envelope' } });
    expect(JSON.stringify(r.body)).not.toContain('sign in');
    h.fake.reset();
  });

  it('is 404 when no token is configured', async () => {
    const h2 = await startHarness();
    try { expect((await request(h2.url).get('/selftest').set('Authorization', `Bearer ${TOKEN}`)).status).toBe(404); } finally { await h2.close(); }
  });
});
