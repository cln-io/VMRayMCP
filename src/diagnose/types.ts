/** The one shape every diagnosis check returns (page, CLI, /selftest, report). */

export type Severity = 'ok' | 'info' | 'warn' | 'error';

export const SEVERITY_ORDER: Record<Severity, number> = { ok: 0, info: 1, warn: 2, error: 3 };

export interface Finding {
  /** Stable id, dot-namespaced by area (`config.unknown_var`, `vmray.key_refused`, ...). */
  id: string;
  severity: Severity;
  /** One line: what was found. */
  title: string;
  /** Facts behind it (never a secret, a token, a sample URL or a filename). */
  detail: string;
  /** What to do about it ('' when nothing). */
  fix: string;
  /** Structured facts for the page / --json (same rules as detail). */
  data?: Record<string, unknown>;
}

export type Area = 'config' | 'vmray' | 'oauth' | 'store' | 'activity';
export const AREAS: readonly Area[] = ['config', 'vmray', 'oauth', 'store', 'activity'];

export interface AreaResult {
  area: Area;
  verdict: Severity;
  findings: Finding[];
  ms: number;
}

export function worst(findings: readonly { severity: Severity }[]): Severity {
  let w: Severity = 'ok';
  for (const f of findings) if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[w]) w = f.severity;
  return w;
}

export function finding(id: string, severity: Severity, title: string, detail = '', fix = '', data?: Record<string, unknown>): Finding {
  return { id, severity, title, detail, fix, ...(data ? { data } : {}) };
}
