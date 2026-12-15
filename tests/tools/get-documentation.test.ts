import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { DOC_TOPICS } from '../../src/topics.js';
import { startHarness, type Harness } from '../helpers/app.js';

let h: Harness;
beforeAll(async () => { h = await startHarness(); });
afterAll(async () => { await h.close(); });

describe('get_documentation', () => {
  it('lists topics derived from docs/topics, overview first', () => {
    expect(DOC_TOPICS[0]).toBe('overview');
    expect(DOC_TOPICS).toEqual(expect.arrayContaining(['errors', 'quota_and_cost', 'submitting', 'verdicts_and_scores']));
  });

  it('returns the overview by default and every topic by name, without calling VMRay', async () => {
    const token = await h.token();
    const r = await h.callTool(token, 'get_documentation', {});
    expect(r.json).toMatchObject({ topic: 'overview' });
    expect(r.json.markdown).toContain('# ');
    expect(r.json.topics).toHaveLength(DOC_TOPICS.length);
    for (const topic of DOC_TOPICS) {
      const t = await h.callTool(token, 'get_documentation', { topic });
      expect(t.isError).toBe(false);
      expect(t.json.title.length).toBeGreaterThan(3);
    }
    expect((await h.callTool(token, 'get_documentation', { topic: 'nope' })).json.error).toBe('invalid_argument');
    expect(h.fake.requests).toHaveLength(0);
  });

  it('serves the topics as resources', async () => {
    const { modern, post, rpcBody } = await import('../helpers/app.js');
    const m = modern('resources/read', { uri: 'vmray://docs/errors' });
    const r = rpcBody(await post(h.url, m.body, await h.token(), m.headers));
    expect(r.result.contents[0].text).toContain('invalid_argument');
  });
});
