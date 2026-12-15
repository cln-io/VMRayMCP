/**
 * Entry point: read the configuration once, open the local store, build the VMRay client and the app, listen.
 * A configuration with errors does not stop the process: /healthz answers, /mcp answers 503, and one startup line
 * names every problem.
 */
import { createApp } from './app.js';
import { buildInfo } from './build-info.js';
import { openStore } from './cache/index.js';
import { readConfig } from './config.js';
import { log } from './log.js';
import { VmrayClient } from './vmray/client.js';
import { SubmitHold } from './vmray/quota-hold.js';
import { groupReport } from './selftest.js';
import { validateTools } from './mcp/registry.js';
import { ALL_TOOLS } from './tools/index.js';

// A tool with an unknown group, a wrong kind or a bad name stops the process here (fail closed)
validateTools(ALL_TOOLS);

const config = readConfig(process.env);
for (const w of config.warnings) log.app.warn(w);
log.app.info('tool groups', groupReport(config.features));
const store = openStore(config.cache);
const client = new VmrayClient(config.vmray);
const submitHold = new SubmitHold({ baseMs: config.features.quotaHoldBaseMs, maxMs: config.features.quotaMaxHoldMs, rateLimitMs: config.features.rateLimitHoldMs });
const { app, mcp } = createApp({ config, client, store, submitHold });

const server = app.listen(config.port, () => {
  log.app.info('vmray-mcp listening', {
    port: config.port, ...buildInfo(), mcp_active: mcp.active,
    vmray_api_key: config.vmray.apiKeySource, ...groupReport(config.features),
    db: config.cache.dbPath === ':memory:' ? 'memory' : 'file', cache_ttl_sec: config.cache.ttlSec, selftest: !!config.selftestToken,
  });
});

let stopping = false;
function shutdown(signal: string): void {
  if (stopping) return;
  stopping = true;
  log.app.info('shutting down', { signal });
  server.close(() => {
    void mcp.close().finally(() => {
      void client.close().finally(() => {
        store.close();
        process.exit(0);
      });
    });
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
