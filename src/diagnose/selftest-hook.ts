/**
 * The diagnosis summary /selftest adds to its answer (`diagnosis`): the LOCAL areas only (config, store), since the
 * self-test's own checks already call VMRay. Warnings and errors by id and title; the full detail is on /diagnose.
 */
import type { ServerDeps } from '../mcp/registry.js';
import { EventStore } from './events.js';
import { runDiagnosis } from './run.js';
import type { Severity } from './types.js';

export interface SelftestDiagnosis {
  verdict: Severity;
  counts: Record<Severity, number>;
  findings: Array<{ id: string; severity: Severity; title: string }>;
}

export async function selftestDiagnosis(deps: ServerDeps): Promise<SelftestDiagnosis> {
  const d = deps.config.diagnose;
  const events = new EventStore(deps.store.db, { maxRows: d.eventsMaxRows, retentionDays: d.eventsRetentionDays });
  const r = await runDiagnosis({ config: deps.config, env: process.env, db: deps.store.db, events }, { areas: ['config', 'store'], network: false });
  return {
    verdict: r.verdict,
    counts: r.counts,
    findings: r.areas.flatMap(a => a.findings).filter(f => f.severity === 'warn' || f.severity === 'error').map(f => ({ id: f.id, severity: f.severity, title: f.title })),
  };
}
