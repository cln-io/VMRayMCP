/** Plain aligned output for the diagnose CLI: tables, findings, colour only on a TTY (and never with NO_COLOR). */
import type { Finding, Severity } from '../diagnose/types.js';

export interface Out {
  color: boolean;
  lines: string[];
}

export function newOut(color: boolean): Out {
  return { color, lines: [] };
}

const CODES = { red: 31, green: 32, yellow: 33, blue: 34, gray: 90, bold: 1 } as const;

export function paint(o: Out, c: keyof typeof CODES, s: string): string {
  return o.color ? `\u001b[${CODES[c]}m${s}\u001b[0m` : s;
}

const SEV_COLOR: Record<Severity, keyof typeof CODES> = { ok: 'green', info: 'blue', warn: 'yellow', error: 'red' };
const SEV_LABEL: Record<Severity, string> = { ok: 'OK', info: 'INFO', warn: 'WARN', error: 'ERROR' };

export function sev(o: Out, s: Severity): string {
  return paint(o, SEV_COLOR[s], SEV_LABEL[s].padEnd(5));
}

export function line(o: Out, s = ''): void {
  o.lines.push(s);
}

/** Strips control characters (terminal escapes in log text must not reach the terminal). */
export function plain(v: unknown): string {
  if (v === null || v === undefined) return '';
  const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
  // eslint-disable-next-line no-control-regex -- stripping control characters is the point
  return s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '?');
}

export function table(o: Out, header: string[], rows: unknown[][]): void {
  const cells = rows.map(r => r.map(plain));
  const widths = header.map((h, i) => Math.min(60, Math.max(h.length, ...cells.map(r => (r[i] ?? '').length))));
  const fmt = (r: string[]): string => r.map((c, i) => (i === r.length - 1 ? c : (c.length > widths[i] ? `${c.slice(0, widths[i] - 1)}…` : c.padEnd(widths[i])))).join('  ').trimEnd();
  line(o, paint(o, 'bold', fmt(header)));
  for (const r of cells) line(o, fmt(r));
  if (!rows.length) line(o, paint(o, 'gray', '(none)'));
}

export function findings(o: Out, list: Finding[], opts: { hideOk?: boolean } = {}): void {
  for (const f of list) {
    if (opts.hideOk && f.severity === 'ok') continue;
    line(o, `${sev(o, f.severity)} ${plain(f.title)} ${paint(o, 'gray', `[${f.id}]`)}`);
    if (f.detail) line(o, `      ${plain(f.detail)}`);
    if (f.fix && f.severity !== 'ok') line(o, `      ${paint(o, 'bold', 'fix:')} ${plain(f.fix)}`);
  }
}
