/** get_sample (the reference tool) by every hash type: md5 and sha1 next to the sha256 the reference test covers. */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { startHarness, type Harness } from '../helpers/app.js';
import { installSampleWorld, MD5_1101, SHA1_1101 } from '../helpers/fake-vmray-samples.js';

let h: Harness;
let token: string;

beforeAll(async () => { h = await startHarness(); token = await h.token(); });
afterAll(async () => { await h.close(); });
beforeEach(() => {
  h.fake.reset();
  installSampleWorld(h.fake);
  h.store.db.exec('DELETE FROM cache_objects; DELETE FROM history;');
});

describe('get_sample by hash type', () => {
  it.each([['md5', MD5_1101], ['sha1', SHA1_1101]])('looks a %s up on its own path and caches the mapping', async (type, hash) => {
    const r = await h.callTool(token, 'get_sample', { hash: hash.toUpperCase() });
    expect(r.json.sample.sample_id).toBe(1101);
    expect(h.fake.count('GET', `/rest/sample/${type}/${hash}`)).toBe(1);
    const again = await h.callTool(token, 'get_sample', { hash });
    expect(again.json.source).toBe('cache');
    expect(h.fake.count('GET', `/rest/sample/${type}/${hash}`)).toBe(1);
  });

  it('an unknown md5 is not_found', async () => {
    expect((await h.callTool(token, 'get_sample', { hash: '0123456789abcdef0123456789abcdef' })).json.error).toBe('not_found');
  });
});
