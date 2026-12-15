/**
 * Starts the e2e world (e2e/world.ts) with some activity and keeps it running, for a manual look at /diagnose:
 *   npm run build && npx tsx e2e/serve.ts      → prints the page URL and the diagnose token; Ctrl+C stops it.
 */
import { generateActivity, startWorld } from './world.js';

const w = await startWorld();
try {
  await generateActivity(w);
} catch (e) {
  await w.close();
  throw e;
}
process.stdout.write(`${JSON.stringify({ page: `${w.base}/diagnose`, diagnose_token: w.diagnoseToken })}\n`);
const stop = (): void => { void w.close().finally(() => process.exit(0)); };
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
