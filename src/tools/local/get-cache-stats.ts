/**
 * get_cache_stats: the state of this server's local database (no VMRay call): object-cache entries by kind with
 * hits and bytes, TTL, the age span and entries past their TTL, history and audit row counts with their time span,
 * retention, DB size. Answers "why did that reply say source: cache" and "how far back does the history go".
 */
import { z } from 'zod';
import { storeOf } from '../../cache/index.js';
import { localDbStats } from '../../cache/stats.js';
import { defineTool } from '../../mcp/registry.js';

export const getCacheStats = defineTool({
  name: 'get_cache_stats',
  title: 'Local cache statistics',
  description: 'State of this server\'s local store (no VMRay call, free): cache entries per kind (hits, bytes), the TTL '
    + '(how long a finished object is served from the cache before a live re-read; 0 = cache off), oldest/newest cached '
    + 'entry, entries past their TTL, history and audit row counts and time span, retention in days. No arguments.',
  input: z.object({}),
  group: 'local',
  kind: 'read',
  handler: async ctx => {
    const store = storeOf(ctx.cache);
    const cache = ctx.cache.stats();
    const local = localDbStats(store.db, cache.ttl_sec);
    return {
      source: 'local',
      cache: { ...cache, ...local.cache },
      history: local.history,
      audit: local.audit,
      retention_days: ctx.config.cache.retentionDays,
      db_bytes: local.db_bytes,
      next: ['search_local_history { } for the recent calls through this server', 'Any read tool with fresh: true bypasses the cache'],
    };
  },
});
