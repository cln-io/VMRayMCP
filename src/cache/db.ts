/**
 * The local SQLite database (Node's built-in node:sqlite: no native npm dependency).
 *
 * Three tables, one owner each:
 *   cache_objects  finished VMRay objects (src/cache/cache.ts: the cacheability rule lives there)
 *   history        what was fetched / submitted / changed through this server (src/cache/history.ts)
 *   audit          one row per call of a non-read / audited tool, written BEFORE the upstream call (src/cache/audit.ts)
 *   diag_events    diagnostics events: tool calls, VMRay calls, auth refusals, warnings (src/diagnose/events.ts;
 *                  bounded by VMRAY_MCP_EVENTS_MAX_ROWS / VMRAY_MCP_EVENTS_RETENTION_DAYS)
 *
 * Schema changes: bump SCHEMA_VERSION and add a NEW numbered step to MIGRATIONS.
 * Migration 1 was edited in place while nothing was released (the audit `tool_group` column; the history / audit
 * indexes the `local` read tools use). From the first
 * release on, a migration body is NEVER edited: deployed databases have already run it.
 */
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const SCHEMA_VERSION = 2;

const MIGRATIONS: Record<number, string> = {
  1: `
    CREATE TABLE IF NOT EXISTS cache_objects (
      key        TEXT PRIMARY KEY,
      kind       TEXT NOT NULL,
      sample_id  INTEGER,
      data       TEXT NOT NULL,
      bytes      INTEGER NOT NULL,
      fetched_at TEXT NOT NULL,
      hits       INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS cache_objects_sample ON cache_objects(sample_id);
    CREATE INDEX IF NOT EXISTS cache_objects_kind ON cache_objects(kind);

    CREATE TABLE IF NOT EXISTS history (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      at          TEXT NOT NULL,
      actor       TEXT NOT NULL,
      tool        TEXT NOT NULL,
      action      TEXT NOT NULL,
      object_type TEXT NOT NULL,
      object_id   TEXT,
      sample_id   INTEGER,
      sha256      TEXT,
      url         TEXT,
      verdict     TEXT,
      source      TEXT,
      summary     TEXT
    );
    CREATE INDEX IF NOT EXISTS history_at ON history(at);
    CREATE INDEX IF NOT EXISTS history_sample ON history(sample_id);
    CREATE INDEX IF NOT EXISTS history_sha256 ON history(sha256);
    CREATE INDEX IF NOT EXISTS history_actor ON history(actor, id);
    CREATE INDEX IF NOT EXISTS history_verdict ON history(verdict, id);
    CREATE INDEX IF NOT EXISTS history_tool ON history(tool, id);

    CREATE TABLE IF NOT EXISTS audit (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      at          TEXT NOT NULL,
      actor       TEXT NOT NULL,
      actor_sub   TEXT NOT NULL,
      tool        TEXT NOT NULL,
      kind        TEXT NOT NULL,
      tool_group  TEXT NOT NULL,
      args_digest TEXT NOT NULL,
      outcome     TEXT NOT NULL,
      code        TEXT,
      ms          INTEGER NOT NULL,
      detail      TEXT
    );
    CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
    CREATE INDEX IF NOT EXISTS audit_actor ON audit(actor, id);
    CREATE INDEX IF NOT EXISTS audit_actor_sub ON audit(actor_sub, id);
    CREATE INDEX IF NOT EXISTS audit_tool ON audit(tool, id);
  `,
  2: `
    CREATE TABLE IF NOT EXISTS diag_events (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      at          TEXT NOT NULL,
      type        TEXT NOT NULL,
      level       TEXT NOT NULL,
      request_id  TEXT,
      tool        TEXT,
      tool_group  TEXT,
      actor       TEXT,
      actor_sub   TEXT,
      outcome     TEXT,
      code        TEXT,
      status      INTEGER,
      ms          INTEGER,
      bytes       INTEGER,
      endpoint    TEXT,
      source      TEXT,
      msg         TEXT,
      detail      TEXT
    );
    CREATE INDEX IF NOT EXISTS diag_events_at ON diag_events(at);
    CREATE INDEX IF NOT EXISTS diag_events_type ON diag_events(type, id);
    CREATE INDEX IF NOT EXISTS diag_events_request ON diag_events(request_id);
    CREATE INDEX IF NOT EXISTS diag_events_tool ON diag_events(tool, id);
  `,
};

export type Db = DatabaseSync;

export function openDb(path: string): Db {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
  db.exec('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)');
  const row = db.prepare('SELECT version FROM schema_version LIMIT 1').get() as { version: number } | undefined;
  let current = row?.version ?? 0;
  if (current > SCHEMA_VERSION) throw new Error(`database schema ${current} is newer than this build (${SCHEMA_VERSION})`);
  while (current < SCHEMA_VERSION) {
    const next = current + 1;
    db.exec('BEGIN');
    try {
      db.exec(MIGRATIONS[next]);
      if (row || current > 0) db.prepare('UPDATE schema_version SET version = ?').run(next);
      else db.prepare('INSERT INTO schema_version (version) VALUES (?)').run(next);
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
    current = next;
  }
  return db;
}

/** Deletes history and audit rows older than `days` (0 = keep forever). Returns the rows removed. */
export function pruneOld(db: Db, days: number, now: number = Date.now()): number {
  if (days <= 0) return 0;
  const cutoff = new Date(now - days * 86_400_000).toISOString();
  const a = db.prepare('DELETE FROM history WHERE at < ?').run(cutoff).changes;
  const b = db.prepare('DELETE FROM audit WHERE at < ?').run(cutoff).changes;
  return Number(a) + Number(b);
}
