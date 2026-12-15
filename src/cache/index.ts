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
  const store: Store = {
    db,
    cache: new ObjectCache(db, cfg.ttlSec, now),
    history: new History(db, now),
    audit: new AuditTable(db, now),
    close: () => db.close(),
  };
  STORES.set(store.cache, store);
  return store;
}

/**
 * The store a tool's `ctx.cache` belongs to: how the `local` read tools reach the history and audit tables
 * (ToolContext exposes only `history.record` and the cache). Keyed weakly, so a closed store is not kept alive.
 */
const STORES = new WeakMap<ObjectCache, Store>();

export function storeOf(cache: ObjectCache): Store {
  const s = STORES.get(cache);
  if (!s) throw new Error('cache does not belong to an open store');
  return s;
}

export { cacheKey, type CacheKind } from './cache.js';
