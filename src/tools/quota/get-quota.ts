/**
 * get_quota: every quota pool VMRay reports plus this server's local submission hold, in one free call.
 *   GET /rest/quota_info      license pool (whole account, with reset date)
 *   GET /rest/api_key/quota   this key's pool(s): `data` as an object, a one-element list or a list of typed pools
 *   GET /rest/billing_info    verdict + report pools (V; often absent: 404/403 = unknown)
 *   GET /rest/system_info     server version and page size (403 for a key without admin rights: tolerated)
 * Never cached (quota moves with every submission): `source: 'live'`. A pool that cannot be read is
 * `status: 'unknown'` with the reason, and is NEVER counted as headroom (fail closed): `submissions.estimate` is
 * `unknown` unless the license AND key pools were both read. Only when NOTHING could be read because VMRay is
 * unreachable (or a proxy answered) is the whole call an error.
 */
import { z } from 'zod';
import { fromVmrayError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import type { VmrayReply } from '../../vmray/client.js';
import { VmrayError } from '../../vmray/errors.js';
import { getBillingInfo, readBilling, readKeyPools } from '../../vmray/api/billing.js';
import { getApiKeyQuota, getQuotaInfo, readLicensePool } from '../../vmray/api/quota.js';
import { getSystemInfo, systemVersion } from '../../vmray/api/system.js';
import { int } from '../../vmray/types.js';

type Settled<T> = PromiseSettledResult<VmrayReply<T>>;

type Unknown = { status: 'unknown'; reason: string };

/** Why a read failed, in words the model can act on. Throws for failures that are not per-pool (key, time). */
function unknownOf(r: PromiseRejectedResult): Unknown & { outage: boolean } {
  const e: unknown = r.reason;
  if (!(e instanceof VmrayError) || e.kind === 'auth' || e.kind === 'aborted') throw e;
  if (e.kind === 'not_found' || (e.kind === 'http' && e.status === 404)) return { status: 'unknown', reason: 'this VMRay does not offer this read (404)', outage: false };
  if (e.kind === 'forbidden') return { status: 'unknown', reason: 'this server\'s API key may not read it (403; often needs admin rights)', outage: false };
  if (e.kind === 'rate_limited') return { status: 'unknown', reason: 'VMRay rate limit (429); retry shortly', outage: false };
  return { status: 'unknown', reason: `unreadable: ${fromVmrayError(e).code}`, outage: true };
}

const shapeUnknown = (): Unknown => ({ status: 'unknown', reason: 'VMRay answered, but not in a shape this server can read' });

export const getQuota = defineTool({
  name: 'get_quota',
  title: 'Get VMRay quota',
  description: 'How much VMRay quota is left (free; spends nothing). Pools: `license` (whole account, every key and user, '
    + 'with next_reset), `api_key` (this server\'s key; may list several typed pools), `billing` (verdict and report pools, '
    + 'end_date; absent on many servers), plus `local_hold` (this server is refusing submissions after a quota refusal or '
    + 'rate limit, until `until`) and `server` (VMRay version). `submissions.estimate`: open | blocked | unknown; a pool '
    + 'that could not be read is unknown, never headroom. Reads are always free; only submitting costs quota. No args.',
  input: z.object({}),
  group: 'quota',
  kind: 'read',
  handler: async ctx => {
    const [lic, key, bill, sys] = await Promise.allSettled([
      getQuotaInfo(ctx.vmray), getApiKeyQuota(ctx.vmray), getBillingInfo(ctx.vmray), getSystemInfo(ctx.vmray),
    ]);
    const all: Array<Settled<unknown>> = [lic, key, bill, sys];
    const failures = all.filter((r): r is PromiseRejectedResult => r.status === 'rejected').map(r => ({ r, u: unknownOf(r) }));
    if (failures.length === all.length && failures.every(f => f.u.outage)) throw fromVmrayError(failures[0].r.reason as VmrayError, 'the quota');
    const unk = (r: PromiseRejectedResult): Unknown => { const u = unknownOf(r); return { status: u.status, reason: u.reason }; };

    let license: Record<string, unknown>;
    let licenseDrained: boolean | null = null;
    if (lic.status === 'fulfilled') {
      const p = readLicensePool(lic.value.data);
      license = p ? { status: 'ok', ...p } : shapeUnknown();
      licenseDrained = p ? p.drained : null;
    } else license = unk(lic);

    let apiKey: Record<string, unknown>;
    let keyDrained: boolean | null = null;
    if (key.status === 'fulfilled') {
      const pools = readKeyPools(key.value.data);
      if (pools) {
        keyDrained = pools.some(p => p.drained);
        apiKey = pools.length === 1 ? { status: 'ok', ...pools[0] } : { status: 'ok', pools, drained: keyDrained };
      } else apiKey = shapeUnknown();
    } else apiKey = unk(key);

    let billing: Record<string, unknown>;
    let billingDrained: string[] = [];
    if (bill.status === 'fulfilled') {
      const b = readBilling(bill.value.data);
      billing = b ? { status: 'ok', ...b } : shapeUnknown();
      if (b) billingDrained = [...(b.verdicts?.drained ? ['verdicts'] : []), ...(b.reports?.drained ? ['reports'] : [])];
    } else billing = unk(bill);

    let server: Record<string, unknown>;
    if (sys.status === 'fulfilled') {
      server = { status: 'ok', ...systemVersion(sys.value.data), api_items_per_request: int(sys.value.data.api_items_per_request) };
    } else server = unk(sys);

    const hold = ctx.submitHold.state();
    const blocked: string[] = [
      ...(hold.held ? [`local hold after a ${hold.reason === 'quota' ? 'quota refusal' : 'rate limit'} until ${hold.until}`] : []),
      ...(licenseDrained ? ['license pool used up'] : []),
      ...(keyDrained ? ['api key pool used up'] : []),
      ...billingDrained.map(p => `billing ${p} pool used up`),
    ];
    const unknownPools = [...(licenseDrained === null ? ['license'] : []), ...(keyDrained === null ? ['api_key'] : [])];
    const estimate = blocked.length ? 'blocked' : unknownPools.length ? 'unknown' : 'open';
    const fetched = all.filter((r): r is PromiseFulfilledResult<VmrayReply<unknown>> => r.status === 'fulfilled').map(r => r.value.fetchedAt).sort();

    ctx.history.record({ action: 'fetch', objectType: 'quota', objectId: null, source: 'live', summary: { estimate, unknown: unknownPools } });
    ctx.log.info('quota read', { estimate, failed_reads: failures.length });
    return {
      submissions: {
        estimate,
        ...(blocked.length ? { blocked_by: blocked } : {}),
        ...(unknownPools.length ? { unknown_pools: unknownPools, note: 'a pool that could not be read is not headroom: a submission may be refused' } : {}),
      },
      license,
      api_key: apiKey,
      billing,
      local_hold: hold,
      server,
      source: 'live',
      fetched_at: fetched[fetched.length - 1] ?? new Date().toISOString(),
      ...(estimate === 'blocked' ? { blocked_note: 'wait for the reset (license.next_reset or local_hold.until); lookups and other reads stay free meanwhile' } : {}),
      follow_up: ['get_documentation { topic: "quota_and_cost" } for what costs quota'],
    };
  },
});
