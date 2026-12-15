/**
 * Shared setup of the analyses-group tool tests: a normal harness and a small-budget one (MCP_REPLY_BUDGET_BYTES =
 * 4000, the minimum; VMRAY_MCP_MAX_REPORT_BYTES = 1 MiB), both with the analyses fake routes plugged once (fake.plug survives the reset before every test).
 *   const k = useAnalysesHarness();   // at module level of a test file
 *   await k.call('get_analysis', { analysis_id: 9101 });
 */
import { afterAll, beforeAll, beforeEach } from '@jest/globals';
import { startHarness, type Harness, type ToolCall } from './app.js';
import { installAnalysesRoutes } from './fake-vmray-analyses.js';
import { clearLogs } from './logs.js';

export const SMALL_BUDGET = 4000;
/** The small harness's VMRAY_MCP_MAX_REPORT_BYTES (the minimum, 1 MiB). */
export const SMALL_REPORT_CAP = 1024 * 1024;

export interface AnalysesKit {
  h: Harness;
  small: Harness;
  call: (name: string, args?: Record<string, unknown>) => Promise<ToolCall>;
  callSmall: (name: string, args?: Record<string, unknown>) => Promise<ToolCall>;
  cacheRows: () => number;
}

export function useAnalysesHarness(): AnalysesKit {
  const k = {} as AnalysesKit;
  let token = '';
  let smallToken = '';
  beforeAll(async () => {
    k.h = await startHarness();
    k.small = await startHarness({ MCP_REPLY_BUDGET_BYTES: String(SMALL_BUDGET), VMRAY_MCP_MAX_REPORT_BYTES: String(SMALL_REPORT_CAP) });
    installAnalysesRoutes(k.h.fake);
    installAnalysesRoutes(k.small.fake);
    token = await k.h.token();
    smallToken = await k.small.token();
    k.call = (name, args = {}) => k.h.callTool(token, name, args);
    k.callSmall = (name, args = {}) => k.small.callTool(smallToken, name, args);
    k.cacheRows = () => (k.h.store.db.prepare('SELECT COUNT(*) AS n FROM cache_objects').get() as { n: number }).n;
  });
  afterAll(async () => { await k.h.close(); await k.small.close(); });
  beforeEach(() => {
    for (const x of [k.h, k.small]) {
      x.fake.reset();
      x.store.db.exec('DELETE FROM cache_objects; DELETE FROM history;');
    }
    clearLogs();
  });
  return k;
}

export const replyBytes = (r: ToolCall): number => Buffer.byteLength(r.content[0]?.text ?? '', 'utf8');
