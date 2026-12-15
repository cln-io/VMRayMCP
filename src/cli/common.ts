/**
 * What every diagnose CLI command shares: the io seam, argument parsing, the read-only store opener, the error kinds
 * and the one output switch (text lines or --json). Commands live in commands.ts (health, logs, mcp), inspect.ts
 * (store, cache, history, version) and live.ts (cache probe, live-check, vmray get).
 */
import { existsSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import type { JWTVerifyGetKey } from 'jose';
import type { Db } from '../cache/db.js';
import { readConfig, type Config } from '../config.js';
import { EventStore } from '../diagnose/events.js';
import type { AnyTool } from '../mcp/registry.js';
import type { Out } from './output.js';

export interface CliIo {
  env: NodeJS.ProcessEnv;
  write: (text: string) => void;
  readStdin: () => Promise<string>;
  color: boolean;
  fetch?: typeof fetch;
  /** Test seams. */
  keys?: JWTVerifyGetKey;
  tools?: readonly AnyTool[];
  now?: () => number;
  /** Stops `logs --follow`. */
  signal?: AbortSignal;
  followIntervalMs?: number;
}

export interface Args { cmd: string[]; flags: Map<string, string | true>; multi: Map<string, string[]> }

const VALUE_FLAGS = new Set(['level', 'component', 'tool', 'caller', 'outcome', 'request', 'since', 'until', 'q', 'limit', 'url', 'token-file', 'type', 'code', 'action', 'only']);
/** Flags that may repeat (`--query a=1 --query b=2`). */
const MULTI_FLAGS = new Set(['query']);

export class UsageError extends Error {}
export class RemoteError extends Error {}

export function parseArgs(argv: string[]): Args {
  const cmd: string[] = [];
  const flags = new Map<string, string | true>();
  const multi = new Map<string, string[]>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq > 0 ? a.slice(2, eq) : a.slice(2);
      let value: string | true = true;
      if (eq > 0) value = a.slice(eq + 1);
      else if (VALUE_FLAGS.has(name) || MULTI_FLAGS.has(name)) {
        const v = argv[i + 1];
        if (v === undefined) throw new UsageError(`--${name} needs a value`);
        value = v;
        i++;
      }
      if (MULTI_FLAGS.has(name)) {
        if (value === true) throw new UsageError(`--${name} needs a value`);
        multi.set(name, [...(multi.get(name) ?? []), value]);
      } else flags.set(name, value);
    } else cmd.push(a);
  }
  return { cmd, flags, multi };
}

export const flag = (a: Args, n: string): string | undefined => { const v = a.flags.get(n); return typeof v === 'string' ? v : undefined; };
export const has = (a: Args, n: string): boolean => a.flags.has(n);

export function since(v: string | undefined, now: number): string | undefined {
  if (!v) return undefined;
  const m = /^(\d{1,5})([smhd])$/.exec(v);
  if (m) return new Date(now - Number(m[1]) * { s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2] as 's' | 'm' | 'h' | 'd']).toISOString();
  if (Number.isFinite(Date.parse(v))) return new Date(Date.parse(v)).toISOString();
  throw new UsageError('--since takes 15m / 2h / 3d or an ISO time');
}

/** `--limit` as a whole number in 1..max (default `def`). */
export function limitFlag(a: Args, def: number, max = 5_000): number {
  const raw = flag(a, 'limit');
  if (raw === undefined) return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) throw new UsageError('--limit takes a positive whole number');
  return Math.min(n, max);
}

// ------------------------------------------------------------------ the store, read-only

export interface Local { config: Config; db: Db | null; dbNote: string | null; events: EventStore; close: () => void }

/** Opens the store file read-only (no migration, no prune); null with a reason when there is none to read. */
export function openReadOnly(path: string): { db: Db | null; note: string | null } {
  if (path === ':memory:') return { db: null, note: 'VMRAY_MCP_DB_PATH is :memory: (nothing persisted to read)' };
  if (!existsSync(path)) return { db: null, note: 'the database file does not exist yet (the server never started here?)' };
  try {
    const db = new DatabaseSync(path, { readOnly: true });
    db.exec('PRAGMA busy_timeout = 3000');
    return { db, note: null };
  } catch (e) {
    return { db: null, note: `the database file cannot be opened read-only (${(e as { code?: string }).code ?? (e instanceof Error ? e.name : 'error')})` };
  }
}

export function hasTable(db: Db | null, name: string): boolean {
  if (!db) return false;
  try { return !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name); } catch { return false; }
}

export function openLocal(io: CliIo): Local {
  const config = readConfig(io.env);
  const { db, note } = openReadOnly(config.cache.dbPath);
  const withEvents = hasTable(db, 'diag_events');
  const events = new EventStore(withEvents ? db : null, { maxRows: withEvents ? config.diagnose.eventsMaxRows : 0, retentionDays: config.diagnose.eventsRetentionDays, ...(io.now ? { now: io.now } : {}) });
  return { config, db, dbNote: note ?? (db && !withEvents ? 'the database has no events table yet (older schema; start the new server once)' : null), events, close: () => { if (db?.isOpen) db.close(); } };
}

// ------------------------------------------------------------------ output

export type Handler = (a: Args, io: CliIo, o: Out, json: boolean) => Promise<number>;

/** Prints the collected lines, or `data` as JSON with --json. */
export const emit = (io: CliIo, o: Out, json: boolean, data: unknown): void => {
  if (json) io.write(`${JSON.stringify(data, null, 2)}\n`);
  else if (o.lines.length) io.write(`${o.lines.join('\n')}\n`);
  o.lines = [];
};
