/** The local store: one DB, the object cache, history, audit. Opened once at startup (`:memory:` in tests). */
import type { CacheConfig } from '../config.js';
import { AuditTable } from './audit.js';
import { ObjectCache } from './cache.js';
import { openDb, pruneOld, type Db } from './db.js';
import { History } from './history.js';

export interface Store {
  db: Db;
  cache: ObjectCache;
  history: History;
  audit: AuditTable;
  close: () => void;
}

export function openStore(cfg: CacheConfig, now: () => number = Date.now): Store {
  const db = openDb(cfg.dbPath);
  pruneOld(db, cfg.retentionDays, now());
  return {
    db,
    cache: new ObjectCache(db, cfg.ttlSec, now),
    history: new History(db, now),
    audit: new AuditTable(db, now),
    close: () => db.close(),
  };
}

export { cacheKey, type CacheKind } from './cache.js';
