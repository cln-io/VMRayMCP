/**
 * The diagnosis core: runs the areas (config, vmray, oauth, store, activity) and returns findings with an overall
 * verdict. Used by the /diagnose page, the CLI (`doctor`) and /selftest (local areas only). An area that throws is
 * reported as one error finding; it never stops the others.
 */
import { buildInfo, type BuildInfo } from '../build-info.js';
import type { Db } from '../cache/db.js';
import type { Config } from '../config.js';
import { GROUP_NAMES } from '../groups.js';
import type { VmrayClient } from '../vmray/client.js';
import type { SubmitHold } from '../vmray/quota-hold.js';
import { checkActivity } from './activity.js';
import type { Diagnostics } from './capture.js';
import { checkConfig } from './config-check.js';
import type { EventStore } from './events.js';
import { checkOAuth } from './oauth-check.js';
import { checkStore } from './store-check.js';
import { AREAS, finding, worst, type Area, type AreaResult, type Finding, type Severity } from './types.js';
import { checkVmray } from './vmray-check.js';

export interface DiagnoseSources {
  config: Config;
  env: NodeJS.ProcessEnv;
  db: Db | null;
  events: EventStore;
  client?: VmrayClient | null;
  submitHold?: SubmitHold;
  diag?: Diagnostics | null;
  now?: () => number;
}

export interface DiagnosisResult {
  verdict: Severity;
  generated_at: string;
  build: BuildInfo;
  node: string;
  uptime_sec: number | null;
  groups_enabled: string[];
  groups_disabled: string[];
  counts: Record<Severity, number>;
  areas: AreaResult[];
}

export interface RunOptions {
  areas?: readonly Area[];
  /** false: no network (VMRay skipped, OAuth without discovery / JWKS fetches). */
  network?: boolean;
}

async function runArea(area: Area, src: DiagnoseSources, network: boolean): Promise<Finding[]> {
  const now = src.now ?? Date.now;
  switch (area) {
    case 'config': return checkConfig(src.config, src.env);
    case 'vmray':
      if (!network) return [finding('vmray.skipped', 'info', 'VMRay checks skipped (no network)', '', 'Run without --quick / --no-network to reach VMRay.')];
      if (!src.client) return [finding('vmray.no_client', 'info', 'VMRay client not available', 'The configuration has errors that stop the client.', '')];
      return checkVmray({ config: src.config, client: src.client, env: src.env, now, ...(src.submitHold ? { submitHold: src.submitHold } : {}) });
    case 'oauth': return checkOAuth({ config: src.config, events: src.events, jwks: src.diag?.jwks ?? null, network, now });
    case 'store': return checkStore({ config: src.config, db: src.db, events: src.events, lastWriteError: src.diag?.lastWriteError ?? null, now });
    case 'activity': return checkActivity(src.config, src.events, now());
  }
}

export async function runDiagnosis(src: DiagnoseSources, opts: RunOptions = {}): Promise<DiagnosisResult> {
  const network = opts.network !== false;
  const areas = opts.areas ?? AREAS;
  const results = await Promise.all(areas.map(async (area): Promise<AreaResult> => {
    const t0 = performance.now();
    let findings: Finding[];
    try {
      findings = await runArea(area, src, network);
    } catch (e) {
      findings = [finding(`${area}.failed`, 'error', `The ${area} check failed`, e instanceof Error ? e.name : 'unknown', 'A bug in the diagnosis; the log has the details.')];
    }
    return { area, verdict: worst(findings), findings, ms: Math.round(performance.now() - t0) };
  }));
  const all = results.flatMap(r => r.findings);
  const counts: Record<Severity, number> = { ok: 0, info: 0, warn: 0, error: 0 };
  for (const f of all) counts[f.severity]++;
  const f = src.config.features;
  return {
    verdict: worst(all),
    generated_at: new Date((src.now ?? Date.now)()).toISOString(),
    build: buildInfo(),
    node: process.version,
    uptime_sec: src.diag ? Math.round(((src.now ?? Date.now)() - src.diag.startedAt) / 1000) : null,
    groups_enabled: GROUP_NAMES.filter(g => f.groups[g].enabled),
    groups_disabled: GROUP_NAMES.filter(g => !f.groups[g].enabled),
    counts,
    areas: results,
  };
}
