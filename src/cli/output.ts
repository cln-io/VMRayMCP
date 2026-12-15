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

export function table(o: Out, header: string[], rows: unknown[][], opts: { max?: number } = {}): void {
  const cells = rows.map(r => r.map(plain));
  const widths = header.map((h, i) => Math.min(60, Math.max(h.length, ...cells.map(r => (r[i] ?? '').length))));
  const row = (r: string[]): string => r.map((c, i) => (i === r.length - 1 ? c : (c.length > widths[i] ? `${c.slice(0, widths[i] - 1)}…` : c.padEnd(widths[i])))).join('  ').trimEnd();
  const fmt = (r: string[]): string => (opts.max ? clip(row(r), opts.max) : row(r));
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

/** Screen width of the inspection commands: a screenshot of a remote console holds it. */
export const WIDTH = 120;

/** One line cut to `max` characters (… marks the cut). */
export function clip(s: string, max = WIDTH): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** `label` padded to a fixed column, then the value; control characters neutralised, cut to WIDTH. */
export function fact(o: Out, label: string, value: unknown): void {
  line(o, clip(`${label.padEnd(11)} ${plain(value)}`));
}

/** Words joined by `sep`, wrapped into lines of at most WIDTH characters, each prefixed with `indent`. */
export function wrap(words: readonly string[], indent: string, sep = ', '): string[] {
  const out: string[] = [];
  let cur = '';
  for (const w of words.map(plain)) {
    const next = cur ? `${cur}${sep}${w}` : w;
    if (cur && indent.length + next.length > WIDTH) { out.push(`${indent}${cur}${sep.trimEnd()}`); cur = w; } else cur = next;
  }
  if (cur) out.push(clip(`${indent}${cur}`));
  return out;
}

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '-';
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024; let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${units[i]}`;
}

/** A duration in seconds as `45s`, `12m`, `3h05m`, `2d04h`. */
export function dur(sec: number): string {
  const s = Math.max(0, Math.round(sec));
  if (s < 60) return `${s}s`;
  if (s < 3_600) return `${Math.floor(s / 60)}m`;
  if (s < 86_400) return `${Math.floor(s / 3_600)}h${String(Math.floor((s % 3_600) / 60)).padStart(2, '0')}m`;
  return `${Math.floor(s / 86_400)}d${String(Math.floor((s % 86_400) / 3_600)).padStart(2, '0')}h`;
}

/** An ISO time shortened to seconds (`2026-12-15T10:04:05Z`). */
export function isoShort(iso: string | null | undefined): string {
  if (!iso) return '-';
  const t = Date.parse(iso);
  return Number.isFinite(t) ? `${new Date(t).toISOString().slice(0, 19)}Z` : plain(iso);
}

/**
 * The last line of defence on EVERY byte the CLI writes (runCli wraps io.write with it): C0 controls except tab and
 * newline (so also CR, ESC, BEL), DEL and the C1 range (U+0080-U+009F: a lone U+009B is a CSI on many terminals;
 * JSON.stringify leaves C1 as is) become `?`. With colour on, this module's own SGR sequences (ESC [ digits m) pass —
 * nothing else does, so text from VMRay, the DB or the command line cannot move the cursor, retitle the window
 * (OSC) or clear the screen even where a command forgot plain().
 */
// eslint-disable-next-line no-control-regex -- neutralising control characters is the point
const TERMINAL_UNSAFE = /\u001b\[[0-9;]{1,8}m|[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
export function terminalSafe(text: string, allowColor: boolean): string {
  return text.replace(TERMINAL_UNSAFE, m => (m.length === 1 ? '?' : allowColor ? m : `?${m.slice(1)}`));
}
