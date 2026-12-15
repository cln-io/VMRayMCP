/**
 * The /diagnose page in a real browser (Chromium), against the BUILT server, a fake VMRay and a local JWKS
 * (e2e/world.ts). Run: `npm run build && npm run test:e2e`. Screenshots go to $VMRAY_MCP_E2E_SHOTS when set.
 *
 * Covers: sign-in form → page (cookie flags); every overview card with findings and fixes; the log view (filter,
 * follow, pause, a request id → that request's lines); the tables; the token explainer (and the pasted token never
 * shows up again in any API reply or server log line); copy / download the report; light, dark and a narrow window
 * (no horizontal scroll); zero console errors and CSP violations; hostile text renders inert; a wrong token is
 * refused and rate-limited; sign-out; with the feature off every /diagnose path is 404.
 */
import { expect, test, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { API_KEY } from '../tests/helpers/fake-vmray.js';
import { E2E_PORT, generateActivity, rawRequest, startWorld, type World } from './world.js';

test.describe.configure({ mode: 'serial' });

const SHOTS = process.env.VMRAY_MCP_E2E_SHOTS;
if (SHOTS) mkdirSync(SHOTS, { recursive: true });
async function shot(page: Page, name: string, fullPage = true): Promise<void> {
  if (SHOTS) await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage });
}

let w: World;
let okRequestId = '';
let session: Awaited<ReturnType<BrowserContext['storageState']>>;

/** Console errors, page errors, CSP violations and dialogs (an alert() = executed markup) of one page. */
function watch(page: Page): { problems: string[] } {
  const problems: string[] = [];
  page.on('console', m => { if (m.type() === 'error') problems.push(`console: ${m.text()}`); });
  page.on('pageerror', e => problems.push(`pageerror: ${e.message}`));
  page.on('dialog', d => { problems.push(`dialog: ${d.message()}`); void d.dismiss(); });
  return { problems };
}

async function signedInPage(browser: Browser, opts: { colorScheme?: 'light' | 'dark'; width?: number } = {}): Promise<{ ctx: BrowserContext; page: Page; problems: string[] }> {
  const ctx = await browser.newContext({ storageState: session, colorScheme: opts.colorScheme ?? 'light', viewport: { width: opts.width ?? 1400, height: 900 } });
  // CSP violations are events, not always console lines: record them from the start
  await ctx.addInitScript(() => {
    (window as unknown as { __csp: string[] }).__csp = [];
    document.addEventListener('securitypolicyviolation', e => (window as unknown as { __csp: string[] }).__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  const page = await ctx.newPage();
  const { problems } = watch(page);
  return { ctx, page, problems };
}

async function overviewReady(page: Page): Promise<void> {
  await page.goto(`${w.base}/diagnose`);
  await expect(page.locator('#overview-note')).toContainText('Live checks done', { timeout: 20_000 });
}

/** Submits the log filter form and waits for the reload it causes. */
async function applyLogFilter(page: Page): Promise<void> {
  await Promise.all([page.waitForResponse(r => r.url().includes('/diagnose/api/logs?') && !r.url().includes('after=')), page.click('#log-filters button[type=submit]')]);
  await page.waitForTimeout(100);
}

async function noHorizontalScroll(page: Page): Promise<void> {
  const [sw, iw] = await page.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
  expect(sw, 'page wider than the window').toBeLessThanOrEqual(iw);
}

async function cspViolations(page: Page): Promise<string[]> {
  return page.evaluate(() => (window as unknown as { __csp: string[] }).__csp);
}

test.beforeAll(async () => {
  w = await startWorld();
  ({ okRequestId } = await generateActivity(w));
});

test.afterAll(async () => {
  await w?.close();
});

test('sign-in form → the page; the session cookie is HttpOnly, SameSite=Strict, Secure, __Host-', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const { problems } = watch(page);
  await page.goto(`${w.base}/diagnose`);
  await expect(page.locator('h1')).toContainText('diagnose');
  await shot(page, 'login', false);
  await page.fill('#token', w.diagnoseToken);
  await page.click('button[type=submit]');
  await expect(page.locator('#overview-note')).toContainText('Live checks done', { timeout: 20_000 });
  const cookies = await ctx.cookies();
  expect(cookies).toHaveLength(1);
  expect(cookies[0]).toMatchObject({ name: '__Host-vmray_diag', httpOnly: true, secure: true, sameSite: 'Strict', path: '/' });
  expect(cookies[0].value).not.toContain(w.diagnoseToken);
  session = await ctx.storageState();
  expect(problems).toEqual([]);
  await ctx.close();
});

test('overview: every area card renders findings, non-ok findings carry a fix', async ({ browser }) => {
  const { ctx, page, problems } = await signedInPage(browser);
  await overviewReady(page);
  const cards = page.locator('#cards .card');
  await expect(cards).toHaveCount(5);
  await expect(cards.locator('header h3')).toContainText(['Configuration', 'VMRay', 'Sign-in (OAuth)', 'Local store', 'Activity (24 h)']);
  for (let i = 0; i < 5; i++) expect(await cards.nth(i).locator('.finding').count()).toBeGreaterThan(0);
  // the generated traffic shows up as findings
  await expect(page.locator('.finding', { hasText: 'answered by something else' })).toBeVisible();
  await expect(page.locator('.finding', { hasText: 'Submissions are on hold' })).toBeVisible();
  await expect(page.locator('.finding', { hasText: 'refusal(s): no_token' })).toBeVisible();
  // every warn / error finding has a fix line
  const bad = page.locator('.finding:has(.badge.sev-warn), .finding:has(.badge.sev-error)');
  expect(await bad.count()).toBeGreaterThan(2);
  for (let i = 0; i < await bad.count(); i++) await expect(bad.nth(i).locator('.fix')).not.toBeEmpty();
  await expect(page.locator('#verdict')).toContainText(/error/);
  await noHorizontalScroll(page);
  await shot(page, 'overview-light');
  expect(await cspViolations(page)).toEqual([]);
  expect(problems).toEqual([]);
  await ctx.close();
});

test('dark mode and a narrow window: readable, no horizontal scroll', async ({ browser }) => {
  const dark = await signedInPage(browser, { colorScheme: 'dark' });
  await overviewReady(dark.page);
  const bg = await dark.page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  expect(bg).not.toBe('rgb(246, 247, 249)');
  await shot(dark.page, 'overview-dark');
  await dark.page.goto(`${w.base}/diagnose#logs`);
  await expect(dark.page.locator('#log-list .line').first()).toBeVisible();
  await shot(dark.page, 'logs-dark', false);
  expect(dark.problems).toEqual([]);
  await dark.ctx.close();

  const narrow = await signedInPage(browser, { width: 400 });
  await overviewReady(narrow.page);
  for (const tab of ['overview', 'logs', 'calls', 'upstream', 'auth', 'token', 'env']) {
    await narrow.page.goto(`${w.base}/diagnose#${tab}`);
    await narrow.page.waitForTimeout(300);
    await noHorizontalScroll(narrow.page);
  }
  await narrow.page.goto(`${w.base}/diagnose#overview`);
  await shot(narrow.page, 'overview-narrow');
  expect(narrow.problems).toEqual([]);
  await narrow.ctx.close();
});

test('log view: filter, follow, pause, a request id → that request\'s lines', async ({ browser }) => {
  const { ctx, page, problems } = await signedInPage(browser);
  await page.goto(`${w.base}/diagnose#logs`);
  const lines = page.locator('#log-list .line');
  await expect(lines.first()).toBeVisible();
  await expect(page.locator('#log-status')).toContainText('following');

  // filter: warnings only
  await page.selectOption('select[name=level]', 'warn');
  await applyLogFilter(page);
  await expect(lines.first()).toBeVisible();
  for (const lvl of await lines.locator('.badge').allTextContents()) expect(['warn', 'error']).toContain(lvl);
  await page.click('#log-clear');
  await expect(page.locator('select[name=level]')).toHaveValue('');

  // follow: a new tool call appears without a reload
  const token = await w.token();
  const fresh = await w.callTool(token, 'get_quota', {});
  await expect(page.locator('#log-list .chip', { hasText: fresh.requestId.slice(0, 8) }).first()).toBeVisible({ timeout: 10_000 });

  // pause: nothing new arrives; resume: it does
  await page.click('#log-pause');
  await expect(page.locator('#log-pause')).toHaveText('Resume');
  const paused = await w.callTool(token, 'get_quota', {});
  await page.waitForTimeout(4500);
  await expect(page.locator('#log-list .chip', { hasText: paused.requestId.slice(0, 8) })).toHaveCount(0);
  await page.click('#log-pause');
  await expect(page.locator('#log-list .chip', { hasText: paused.requestId.slice(0, 8) }).first()).toBeVisible({ timeout: 10_000 });

  // a request id chip filters to that request
  await Promise.all([
    page.waitForResponse(r => r.url().includes(`request=${okRequestId}`)),
    page.locator('#log-list .chip', { hasText: okRequestId.slice(0, 8) }).first().click(),
  ]);
  // a follow poll answered after the switch must not add other requests' lines
  await page.waitForTimeout(3000);
  await expect(page.locator('input[name=request]')).toHaveValue(okRequestId);
  await expect(lines.first()).toBeVisible();
  const chips = await page.locator('#log-list .chip').allTextContents();
  expect(chips.length).toBeGreaterThan(1);
  for (const c of chips) expect(c).toBe(okRequestId.slice(0, 8));

  // a click on a line opens all its fields
  await lines.first().click();
  await expect(lines.first().locator('pre')).toContainText(`"request_id": "${okRequestId}"`);
  await shot(page, 'logs-request', false);

  // hostile text in log lines stays text
  await page.click('#log-clear');
  await page.fill('input[name=q]', 'alert(');
  await applyLogFilter(page);
  await expect(page.locator('#log-list')).toContainText('<script>alert(1)</script>');
  await expect(page.locator('#log-list')).toContainText('<img src=x onerror=alert(2)>');
  expect(await page.locator('#log-list script, #log-list img').count()).toBe(0);
  await shot(page, 'logs-hostile-text', false);
  expect(await cspViolations(page)).toEqual([]);
  expect(problems).toEqual([]);
  await ctx.close();
});

test('tables: tool calls, VMRay calls, auth refusals, environment', async ({ browser }) => {
  const { ctx, page, problems } = await signedInPage(browser);
  await page.goto(`${w.base}/diagnose#calls`);
  await expect(page.locator('#tool-stats tbody tr', { hasText: 'get_sample' })).toBeVisible();
  await expect(page.locator('#calls-table tbody tr', { hasText: 'quota_exceeded' }).first()).toBeVisible();
  await expect(page.locator('#audit-table tbody tr', { hasText: 'submit_url' }).first()).toBeVisible();
  await shot(page, 'calls');
  await page.goto(`${w.base}/diagnose#upstream`);
  await expect(page.locator('#endpoint-stats tbody tr', { hasText: 'not_envelope' })).toBeVisible();
  await expect(page.locator('#upstream-table tbody tr', { hasText: 'quota' }).first()).toBeVisible();
  await shot(page, 'upstream');
  await page.goto(`${w.base}/diagnose#auth`);
  for (const code of ['no_token', 'expired', 'audience', 'user_group']) await expect(page.locator('#refusal-codes tbody tr', { hasText: code })).toBeVisible();
  await expect(page.locator('#refusal-table')).toContainText('<script>alert(1)</script>');
  expect(await page.locator('#refusal-table script, #refusal-table img').count()).toBe(0);
  await shot(page, 'auth');
  await page.goto(`${w.base}/diagnose#env`);
  await expect(page.locator('#env-table tbody tr', { hasText: 'VMRAY_API_KEY' })).toContainText('secret-set');
  await expect(page.locator('#env-table tbody tr', { hasText: 'LOG_LEVEL' })).toHaveCount(0);
  await page.check('#env-defaults');
  await expect(page.locator('#env-table tbody tr', { hasText: 'LOG_LEVEL' })).toHaveCount(1);
  await expect(page.locator('#env-table')).not.toContainText(API_KEY);
  await expect(page.locator('#env-table')).not.toContainText(w.diagnoseToken);
  expect(problems).toEqual([]);
  await ctx.close();
});

test('token explainer: explains a pasted token; the token never appears in a later API reply or log line', async ({ browser }) => {
  const { ctx, page, problems } = await signedInPage(browser);
  const pasted = await w.token({ preferred_username: 'carol', groups: ['interns'] });
  await page.goto(`${w.base}/diagnose#token`);
  await page.fill('#token-input', `Bearer ${pasted}`);
  await page.click('#token-form button[type=submit]');
  await expect(page.locator('#token-result h2').first()).toContainText('Verdict');
  await expect(page.locator('#token-result')).toContainText('carol');
  await expect(page.locator('#token-result .finding', { hasText: /group/i }).first()).toBeVisible();
  // carol is not in MCP_USER_GROUP: /mcp would answer 403, so the explainer must say so and offer no tool group
  await expect(page.locator('#token-result .finding', { hasText: 'refuses it: user_group' })).toBeVisible();
  await expect(page.locator('#token-groups tbody')).not.toContainText('yes');
  await shot(page, 'token-explainer');
  const sig = pasted.split('.')[2];
  for (const p of ['/diagnose/api/summary?network=0', '/diagnose/api/logs?limit=5000', '/diagnose/api/events?limit=5000', '/diagnose/api/activity', '/diagnose/api/refusals', '/diagnose/api/report?network=0', '/diagnose/api/env']) {
    const r = await page.request.get(`${w.base}${p}`);
    expect(r.status(), p).toBe(200);
    const text = await r.text();
    expect(text.includes(pasted) || text.includes(sig), `${p} carries the pasted token`).toBe(false);
  }
  const out = w.output();
  expect(out.includes(pasted) || out.includes(sig), 'server log carries the pasted token').toBe(false);
  expect(out.includes(w.diagnoseToken), 'server log carries the diagnose token').toBe(false);
  expect(out.includes(API_KEY), 'server log carries the API key').toBe(false);
  await page.click('#token-clear');
  await expect(page.locator('#token-input')).toHaveValue('');
  expect(problems).toEqual([]);
  await ctx.close();
});

test('copy and download the paste-safe report', async ({ browser }) => {
  const { ctx, page, problems } = await signedInPage(browser);
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: w.base });
  await overviewReady(page);
  await page.click('#copy-report');
  await expect(page.locator('#toast')).toContainText('Report copied');
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toContain('vmray-mcp diagnostic report');
  expect(copied).toContain('OVERALL');
  for (const s of [API_KEY, w.diagnoseToken, ...w.minted]) expect(copied.includes(s)).toBe(false);
  const [download] = await Promise.all([page.waitForEvent('download'), page.click('#download-report')]);
  expect(download.suggestedFilename()).toBe('vmray-mcp-report.txt');
  expect(problems).toEqual([]);
  await ctx.close();
});

test('sign-out ends the session', async ({ browser }) => {
  const { ctx, page } = await signedInPage(browser);
  await overviewReady(page);
  await page.click('form[action="/diagnose/logout"] button');
  await expect(page.locator('#token')).toBeVisible();
  const r = await page.request.get(`${w.base}/diagnose/api/summary?network=0`);
  expect(r.status()).toBe(401);
  // the old cookie is dead on the server too
  const old = await browser.newContext({ storageState: session });
  expect((await old.request.get(`${w.base}/diagnose/api/summary?network=0`)).status()).toBe(401);
  await old.close();
  await ctx.close();
});

test('a wrong token is refused, then rate-limited', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${w.base}/diagnose`);
  await page.fill('#token', 'w'.repeat(40));
  await page.click('button[type=submit]');
  await expect(page.locator('.login-msg')).toContainText('not accepted');
  expect(await ctx.cookies()).toEqual([]);
  let limited = false;
  for (let i = 0; i < 8 && !limited; i++) {
    await page.fill('#token', 'w'.repeat(40));
    const [resp] = await Promise.all([page.waitForResponse(r => r.url().endsWith('/diagnose/login')), page.click('button[type=submit]')]);
    limited = resp.status() === 429;
  }
  expect(limited).toBe(true);
  await expect(page.locator('.login-msg')).toContainText('Too many attempts');
  await shot(page, 'login-rate-limited', false);
  await ctx.close();
});

test('feature off: every /diagnose path is 404', async () => {
  const off = await startWorld({ diagnose: false, port: E2E_PORT + 1 });
  try {
    for (const [method, path] of [['GET', '/diagnose'], ['GET', '/diagnose/'], ['GET', '/diagnose/api/summary'], ['GET', '/diagnose/assets/diagnose.js'], ['POST', '/diagnose/login'], ['POST', '/diagnose/api/token/explain']]) {
      const r = await rawRequest(E2E_PORT + 1, method, path, { Authorization: `Bearer ${off.diagnoseToken}` }, method === 'POST' ? '' : undefined);
      expect([method, path, r.status]).toEqual([method, path, 404]);
    }
  } finally { await off.close(); }
});
