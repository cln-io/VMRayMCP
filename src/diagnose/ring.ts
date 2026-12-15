/**
 * In-memory ring buffer of recent log lines, bounded by line count AND bytes (a few huge lines cannot evict the
 * rest by count alone, and many small ones cannot grow memory past the byte cap). Every line gets a sequence
 * number, so a follower asks "after N" and never misses or repeats a line that is still in the buffer.
 */
import type { LogLevel, LogRecord } from '../log.js';

export const RING_MAX_LINES = 5_000;
export const RING_MAX_BYTES = 4 * 1024 * 1024;
/** A single line larger than this is kept as its message only. */
export const RING_MAX_LINE_BYTES = 16 * 1024;

export interface RingEntry { seq: number; rec: LogRecord; bytes: number }

export interface LogFilter {
  /** Minimum level. */
  level?: LogLevel;
  /** Log channel (`app`, `mcp`, `tool`, `vmray`, `audit`, `cache`, `auth`, `diagnose`). */
  component?: string;
  tool?: string;
  /** actor / user name or token sub. */
  caller?: string;
  outcome?: string;
  /** request_id. */
  request?: string;
  /** ISO time, inclusive. */
  since?: string;
  /** ISO time, exclusive. */
  until?: string;
  /** Free text (case-insensitive) over the whole line. */
  q?: string;
  /** Only lines with seq > after. */
  after?: number;
  limit?: number;
}

const LEVELS: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export function isLevel(v: unknown): v is LogLevel {
  return typeof v === 'string' && Object.hasOwn(LEVELS, v);
}

function callerOf(r: LogRecord): string[] {
  return ['actor', 'user', 'claimed_user_unverified', 'actor_sub', 'sub'].map(k => r[k]).filter((v): v is string => typeof v === 'string');
}

export function matches(r: LogRecord, f: LogFilter, text?: string): boolean {
  if (f.level && LEVELS[r.level] < LEVELS[f.level]) return false;
  if (f.component && r.ch !== f.component) return false;
  if (f.tool && r.tool !== f.tool) return false;
  if (f.outcome && r.outcome !== f.outcome) return false;
  if (f.request && r.request_id !== f.request) return false;
  if (f.caller && !callerOf(r).includes(f.caller)) return false;
  if (f.since && r.t < f.since) return false;
  if (f.until && r.t >= f.until) return false;
  if (f.q && !(text ?? JSON.stringify(r)).toLowerCase().includes(f.q.toLowerCase())) return false;
  return true;
}

export class LogRing {
  private entries: RingEntry[] = [];
  private bytes = 0;
  private seq = 0;
  private dropped = 0;

  constructor(private readonly maxLines = RING_MAX_LINES, private readonly maxBytes = RING_MAX_BYTES) {}

  push(rec: LogRecord): number {
    let r = rec;
    let size = Buffer.byteLength(JSON.stringify(r), 'utf8');
    if (size > RING_MAX_LINE_BYTES) {
      r = { t: rec.t, level: rec.level, ch: rec.ch, msg: rec.msg, ...(rec.request_id ? { request_id: rec.request_id } : {}), line_cut: true };
      size = Buffer.byteLength(JSON.stringify(r), 'utf8');
    }
    const seq = ++this.seq;
    this.entries.push({ seq, rec: r, bytes: size });
    this.bytes += size;
    while (this.entries.length > this.maxLines || (this.bytes > this.maxBytes && this.entries.length > 1)) {
      const old = this.entries.shift()!;
      this.bytes -= old.bytes;
      this.dropped++;
    }
    return seq;
  }

  /** Matching lines, oldest first; with no `after`, the newest `limit` lines. */
  query(f: LogFilter = {}): { lines: Array<LogRecord & { seq: number }>; last_seq: number; truncated: boolean } {
    const limit = Math.min(Math.max(f.limit ?? 500, 1), 5_000);
    const out: RingEntry[] = [];
    for (const e of this.entries) {
      if (f.after !== undefined && e.seq <= f.after) continue;
      if (matches(e.rec, f)) out.push(e);
    }
    const truncated = out.length > limit;
    const picked = f.after !== undefined ? out.slice(0, limit) : out.slice(-limit);
    // follow mode resumes after the last line returned (a truncated page must not skip the rest)
    const last = f.after !== undefined && truncated ? picked[picked.length - 1].seq : this.seq;
    return { lines: picked.map(e => ({ ...e.rec, seq: e.seq })), last_seq: last, truncated };
  }

  stats(): { lines: number; bytes: number; max_lines: number; max_bytes: number; dropped: number; last_seq: number } {
    return { lines: this.entries.length, bytes: this.bytes, max_lines: this.maxLines, max_bytes: this.maxBytes, dropped: this.dropped, last_seq: this.seq };
  }
}
