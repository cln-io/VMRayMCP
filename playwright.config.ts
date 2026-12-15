/**
 * Browser test of the /diagnose page: `npm run build && npm run test:e2e` (docs/DIAGNOSE.md "Browser test").
 * Not part of `npm test` or CI: it needs a Chromium (`npx playwright install chromium`) and the built server.
 * One worker: the spec starts its own servers on 127.0.0.1:39310-39311 (e2e/world.ts).
 */
import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  testMatch: '*.spec.ts',
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 60_000,
  reporter: [['list']],
  outputDir: process.env.VMRAY_MCP_E2E_OUT ?? 'node_modules/.cache/vmraymcp-e2e',
  use: { ...devices['Desktop Chrome'], viewport: { width: 1400, height: 900 }, trace: 'off' },
});
