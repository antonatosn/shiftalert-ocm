import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { chromium, expect, test, type BrowserContext, type Page } from '@playwright/test';
import {
  createMockOcmServer,
  DEFAULT_MOCK_OCM_PASSWORD,
  DEFAULT_MOCK_OCM_USERNAME,
  type MockOcmServer,
} from '../../dev-harness/mock-ocm-server.js';
import {
  createMockProxyServer,
  type MockProxyServer,
} from '../../dev-harness/mock-proxy-server.js';
import type { z } from 'zod';
import { ExtensionResponseSchema } from '../../src/shared/schemas.js';
import type { ExtensionRequest, ExtensionRuntimeState } from '../../src/shared/types.js';

const CONVERSATION_BRAIN_DIR = path.join(
  os.homedir(),
  '.gemini',
  'antigravity',
  'brain',
  '5c5c3924-9381-4071-9f55-35e048dc4d23',
);

function resolveScreenshotDir(): string {
  const fromEnv = process.env['E2E_SCREENSHOT_DIR'];
  if (fromEnv !== undefined && fromEnv.trim().length > 0) {
    fs.mkdirSync(fromEnv, { recursive: true });
    return fromEnv;
  }
  if (fs.existsSync(CONVERSATION_BRAIN_DIR)) {
    return CONVERSATION_BRAIN_DIR;
  }
  const fallbackDir = path.join(os.tmpdir(), 'ibm-oncall-e2e-screenshots');
  fs.mkdirSync(fallbackDir, { recursive: true });
  return fallbackDir;
}

type ExtensionOkResponse = Extract<z.infer<typeof ExtensionResponseSchema>, { ok: true }>;

async function sendMessageFromExtensionPage(
  page: Page,
  request: ExtensionRequest,
): Promise<ExtensionOkResponse> {
  const rawResponse: unknown = await page.evaluate(async (req): Promise<unknown> => {
    const response: unknown = await chrome.runtime.sendMessage(req);
    return response;
  }, request);

  const parsed = ExtensionResponseSchema.parse(rawResponse);
  if (!parsed.ok) {
    throw new Error(`Extension request ${request.type} failed: ${parsed.error}`);
  }
  return parsed;
}

test.describe.serial('ShiftAlert for IBM On-Call Manager MV3 Extension E2E', () => {
  let context: BrowserContext;
  let ocmServer: MockOcmServer;
  let proxyServer: MockProxyServer;
  let userDataDir: string;
  let extensionId: string;
  let screenshotDir: string;
  let injectedP1Id: string;
  const pageErrors: string[] = [];

  test.beforeAll(async () => {
    const distDir = path.resolve(process.cwd(), 'dist');
    const manifestPath = path.join(distDir, 'manifest.json');
    if (!fs.existsSync(manifestPath)) {
      throw new Error(`Built extension missing at ${manifestPath}. Run "npm run build" first.`);
    }

    screenshotDir = resolveScreenshotDir();
    ocmServer = await createMockOcmServer({ port: 0, seedDefaultData: true });
    proxyServer = await createMockProxyServer({
      port: 0,
      username: 'proxy-user',
      password: 'proxy-secret',
    });

    userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ibm-oncall-pw-'));
    context = await chromium.launchPersistentContext(userDataDir, {
      channel: 'chromium',
      headless: true,
      args: [
        `--disable-extensions-except=${distDir}`,
        `--load-extension=${distDir}`,
        '--no-first-run',
        '--no-default-browser-check',
      ],
      viewport: { width: 1280, height: 860 },
    });

    let [serviceWorker] = context.serviceWorkers();
    serviceWorker ??= await context.waitForEvent('serviceworker', { timeout: 15_000 });
    extensionId = new URL(serviceWorker.url()).host;
  });

  test.afterAll(async () => {
    await context.close();
    await ocmServer.close();
    await proxyServer.close();
    fs.rmSync(userDataDir, { recursive: true, force: true });
    expect(pageErrors).toEqual([]);
  });

  test('registers MV3 service worker and exposes extension ID', async () => {
    expect(extensionId).toMatch(/^[a-p]{32}$/);
    const workers = context.serviceWorkers();
    expect(workers.length).toBeGreaterThan(0);
    const worker = workers[0];
    expect(worker).toBeDefined();
    if (worker !== undefined) {
      const runtimeId = await worker.evaluate(() => chrome.runtime.id);
      expect(runtimeId).toBe(extensionId);
    }
  });

  test('configures Options Studio: Connection, Mix-and-Match Filters, Proxy PAC, and OS DND Readiness', async () => {
    test.setTimeout(60_000);
    const optionsPage = await context.newPage();
    optionsPage.on('pageerror', (err) => {
      pageErrors.push(`options: ${err.message}`);
    });
    await optionsPage.setViewportSize({ width: 1280, height: 860 });
    await optionsPage.goto(`chrome-extension://${extensionId}/src/ui/options/options.html`);

    await expect(
      optionsPage.getByRole('heading', { name: 'ShiftAlert · Options Studio' }),
    ).toBeVisible();
    await expect(optionsPage.getByTestId('unofficial-disclaimer')).toContainText(
      'Not affiliated with, endorsed by, or sponsored by IBM.',
    );

    // Lock Dark theme for deterministic dark-mode inspection & screenshots
    await optionsPage.getByRole('button', { name: 'Dark', exact: true }).click();
    await expect(optionsPage.locator('html')).toHaveAttribute('data-theme', 'dark');

    // 1) Connection & Shift tab: verify conservative 30s default & opt-in 5s fast-poll
    await optionsPage.getByRole('button', { name: /Connection & Shift/i }).click();
    const pollIntervalSelect = optionsPage.locator('#conn-poll-interval');
    await expect(pollIntervalSelect).toHaveValue('30');
    await expect(pollIntervalSelect.locator('option[value="30"]')).toHaveText(
      '30s (Default · chrome.alarms minimum)',
    );
    await expect(pollIntervalSelect.locator('option[value="5"]')).toHaveText('5s (Fast Poll)');
    const fastPollNote = optionsPage.getByTestId('fast-poll-note');
    await expect(fastPollNote).not.toBeVisible();
    await pollIntervalSelect.selectOption('5');
    await expect(fastPollNote).toBeVisible();
    await expect(fastPollNote).toContainText(
      'Fast poll (5s): offscreen timer + 30s MV3 alarm watchdog · session cache & 304 ETag · auto-backs off on 429.',
    );
    await pollIntervalSelect.selectOption('60');
    await expect(fastPollNote).not.toBeVisible();
    await pollIntervalSelect.selectOption('5');
    await expect(fastPollNote).toBeVisible();
    await optionsPage.locator('#conn-api-base-url').fill(`${ocmServer.url}/api`);
    await optionsPage.locator('#conn-api-key-name').fill(DEFAULT_MOCK_OCM_USERNAME);
    await optionsPage.locator('#conn-api-key-password').fill(DEFAULT_MOCK_OCM_PASSWORD);
    await optionsPage.locator('#conn-shift-label').fill('Primary until Tue 09:00 UTC');

    const onDutyCheckbox = optionsPage.locator('#conn-on-duty');
    if (!(await onDutyCheckbox.isChecked())) {
      await onDutyCheckbox.check();
    }

    await optionsPage.getByRole('button', { name: 'Save Changes' }).click();
    await expect(optionsPage.getByText('Configuration saved locally.')).toBeVisible();

    await optionsPage.getByRole('button', { name: 'Test Connection & Sync Attributes' }).click();
    const connResult = optionsPage.getByTestId('connection-test-result');
    await expect(connResult).toContainText('200 OK');
    await expect(connResult).toContainText('attributes synced');

    // 2) Mix-and-Match Alert Filters tab + Live Match Preview + Team Alias
    await optionsPage.getByRole('button', { name: /Alert Filters/i }).click();
    await expect(
      optionsPage.getByRole('heading', { name: 'Alert Filters (Mix & Match)' }),
    ).toBeVisible();

    await optionsPage.getByRole('button', { name: '+ Add Rule' }).click();
    await expect(optionsPage.getByTestId('alert-rule-0')).toBeVisible();

    await optionsPage.getByLabel('Rule name (1)').fill('Checkout Critical Page');
    await optionsPage
      .getByLabel('Rule action (Checkout Critical Page)')
      .selectOption('p1_siren_window');

    await optionsPage.getByRole('button', { name: '+ Nested Group' }).click();
    await optionsPage.getByLabel('Nested group combinator (rule-0-1)').selectOption('ANY');
    await optionsPage.getByLabel('Condition field (rule-0-1-0)').selectOption('service');
    await optionsPage.getByLabel('Condition operator (rule-0-1-0)').selectOption('contains');
    await optionsPage.getByLabel('Condition value (rule-0-1-0)').fill('checkout');

    await optionsPage
      .getByTestId('alert-rule-0')
      .getByRole('button', { name: '+ Condition' })
      .nth(1)
      .click();
    await optionsPage.getByLabel('Condition field (rule-0-1-1)').selectOption('user');
    await optionsPage.getByLabel('Condition operator (rule-0-1-1)').selectOption('is');
    await optionsPage.getByLabel('Condition value (rule-0-1-1)').fill('anton.k');

    await optionsPage.getByLabel('New team group ID').fill('payments-sre');
    await expect(optionsPage.getByLabel('New team friendly alias')).toHaveValue('payments-sre');
    await optionsPage.getByLabel('New team friendly alias').fill('Payments SRE');
    await optionsPage.getByRole('button', { name: '+ Add Alias' }).click();

    // Verify Stage 1 syntax linter flags parentheses, clears once restored, and Test Filter on IBM succeeds
    const serverFilterInput = optionsPage.locator('#server-incident-filter');
    await serverFilterInput.fill("(state != 'closed')");
    await expect(optionsPage.getByTestId('incident-filter-validation')).toContainText('Invalid:');
    await serverFilterInput.fill("state != 'closed' and state != 'resolved'");
    await expect(optionsPage.getByTestId('incident-filter-validation')).toContainText(
      'Valid IBM Swagger 2.0 incident_filter',
    );
    await optionsPage.getByRole('button', { name: 'Test Filter on IBM' }).click();
    await expect(optionsPage.getByTestId('ibm-filter-test-result')).toContainText(
      'IBM 200 OK · 3 matched',
    );

    const previewSummary = optionsPage.getByTestId('rule-preview-summary');
    await expect(previewSummary).toContainText('2/4 matched');

    await optionsPage.getByRole('button', { name: 'Save Changes' }).click();
    await expect(optionsPage.getByText('Configuration saved locally.')).toBeVisible();

    await optionsPage.evaluate(() => {
      window.scrollTo(0, 0);
    });
    await optionsPage.screenshot({
      path: path.join(screenshotDir, 'options-filters-dark.png'),
      fullPage: true,
    });

    // 3) Proxy Manager tab: test modes & PAC script preview, then leave System Default active
    await optionsPage.getByRole('button', { name: /Proxy Manager/i }).click();
    await expect(optionsPage.getByRole('heading', { name: 'Proxy Manager' })).toBeVisible();

    await optionsPage.getByRole('radio', { name: /Scoped PAC/i }).click();
    await optionsPage.locator('#proxy-scheme').selectOption('HTTP');
    await optionsPage.locator('#proxy-host').fill('127.0.0.1');
    await optionsPage.locator('#proxy-port').fill(String(proxyServer.port));
    await optionsPage.locator('#proxy-username').fill('proxy-user');
    await optionsPage.locator('#proxy-password').fill('proxy-secret');

    const pacPreview = optionsPage.getByTestId('pac-script-preview');
    await expect(pacPreview).toBeVisible();
    await expect(pacPreview).toContainText(`PROXY 127.0.0.1:${String(proxyServer.port)}`);
    await expect(pacPreview).toContainText('return "DIRECT"');

    await optionsPage.getByRole('button', { name: 'Test Proxy Route' }).click();
    await expect(optionsPage.getByTestId('proxy-test-result')).toContainText('200 OK');

    await optionsPage.getByRole('radio', { name: /Reverse Proxy/i }).click();
    await expect(optionsPage.locator('#reverse-base-url')).toBeVisible();

    await optionsPage.getByRole('radio', { name: /System Default/i }).click();
    await optionsPage.getByRole('button', { name: 'Save Changes' }).click();
    await expect(optionsPage.getByText('Configuration saved locally.')).toBeVisible();

    // 4) Alerts & Desktop Notification Readiness tab: switch Windows/macOS/ChromeOS guides & verify delivery
    await optionsPage.getByRole('button', { name: /Alerts & Audio/i }).click();
    await expect(optionsPage.getByTestId('notification-health-panel')).toBeVisible();

    await optionsPage.getByRole('button', { name: 'macOS', exact: true }).click();
    await expect(optionsPage.getByTestId('os-guide-mac')).toBeVisible();
    await expect(optionsPage.getByTestId('os-guide-mac')).toContainText('Focus');

    await optionsPage.getByRole('button', { name: 'ChromeOS', exact: true }).click();
    await expect(optionsPage.getByTestId('os-guide-cros')).toBeVisible();
    await expect(optionsPage.getByTestId('os-guide-cros')).toContainText('Do Not Disturb');

    await optionsPage.getByRole('button', { name: 'Windows', exact: true }).click();
    await expect(optionsPage.getByTestId('os-guide-win')).toBeVisible();
    await expect(optionsPage.getByTestId('os-guide-win')).toContainText(
      'ms-settings:notifications',
    );

    await optionsPage.getByRole('button', { name: 'Test Desktop Delivery' }).click();
    await expect(optionsPage.getByTestId('delivery-confirm-prompt')).toBeVisible();
    await optionsPage.getByRole('button', { name: 'Yes, I saw it' }).click();
    await expect(optionsPage.getByTestId('delivery-status-message')).toContainText(
      'Desktop notification delivery verified.',
    );

    await optionsPage.evaluate(() => {
      window.scrollTo(0, 0);
    });
    await optionsPage.screenshot({
      path: path.join(screenshotDir, 'options-dnd-dark.png'),
      fullPage: true,
    });

    await optionsPage.close();
  });

  test('ingests injected P1 incident, triages in 380x520 Popup (fuzzy search + J/K/A), and captures Dark/Light screenshots', async () => {
    test.setTimeout(60_000);
    const nowIso = new Date().toISOString();
    const injected = ocmServer.injectIncident({
      displayId: 'INC-99001',
      summary:
        'Redis cluster failover stalled in checkout-cache-eu causing elevated 503 checkout errors',
      priority: 1,
      state: 'unassigned',
      team: 'payments-sre',
      owner: '-',
      eventSources: ['Prometheus', 'Envoy'],
      createdTime: nowIso,
      lastChanged: nowIso,
      events: [
        {
          summary: 'redis_cluster_slots_fail > 0 on checkout-cache-eu-01',
          severity: 100,
          eventState: 'open',
          flapping: true,
          resource: {
            name: 'checkout-cache-eu-01',
            displayName: 'checkout-cache-eu',
            type: 'redis',
            application: 'checkout',
          },
          runbook: [
            {
              name: 'Checkout Redis Failover Runbook',
              url: 'https://runbooks.internal/checkout-redis-failover',
            },
          ],
          firstOccurrence: nowIso,
          lastOccurrence: nowIso,
        },
      ],
      timeline: [
        {
          timestamp: nowIso,
          type: 'created',
          comment: 'Incident created by Prometheus checkout-cache rule',
        },
      ],
    });
    injectedP1Id = injected.id;

    const popupPage = await context.newPage();
    popupPage.on('pageerror', (err) => {
      pageErrors.push(`popup: ${err.message}`);
    });
    await popupPage.setViewportSize({ width: 380, height: 520 });
    await popupPage.goto(`chrome-extension://${extensionId}/src/ui/popup/popup.html`);

    // Trigger live poll against mock OCM server
    const pollRes = await sendMessageFromExtensionPage(popupPage, { type: 'POLL_NOW' });
    const polledState: ExtensionRuntimeState | undefined = pollRes.state;
    expect(polledState).toBeDefined();
    expect(polledState?.incidentsById[injectedP1Id]?.triageBucket).toBe('triggered');

    await expect(popupPage.getByText('TRIGGERED (3)')).toBeVisible();
    await expect(popupPage.getByText('ACKNOWLEDGED (1)')).toBeVisible();
    await expect(popupPage.getByText('INC-99001')).toBeVisible();
    await expect(popupPage.getByText('INC-94821')).toBeVisible();

    // Ensure zero horizontal overflow inside 380x520 popup viewport
    const overflowWidth = await popupPage.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(overflowWidth.scrollWidth).toBeLessThanOrEqual(overflowWidth.clientWidth);

    // Screenshot 1: 380x520 Dark active triage
    await expect(popupPage.locator('html')).toHaveAttribute('data-theme', 'dark');
    await popupPage.screenshot({
      path: path.join(screenshotDir, 'popup-dark.png'),
      animations: 'disabled',
    });

    // Fuzzy search with inline <mark> highlights
    await popupPage.keyboard.press('/');
    const searchInput = popupPage.getByLabel('Fuzzy search incidents');
    await expect(searchInput).toBeFocused();
    await searchInput.fill('chk red');
    await expect(popupPage.getByText('INC-99001')).toBeVisible();
    await expect(popupPage.locator('mark.fuzzy-hl').first()).toBeVisible();

    // Clear search with Escape and test keyboard triage (J / K / A)
    await popupPage.keyboard.press('Escape');
    await expect(searchInput).toHaveValue('');
    await expect(popupPage.getByText('TRIGGERED (3)')).toBeVisible();

    const rows = popupPage.locator('ul[aria-label="Triggered incidents"] > li');
    await expect(rows.nth(0)).toHaveAttribute('data-focused', 'true');

    await popupPage.keyboard.press('j');
    await expect(rows.nth(1)).toHaveAttribute('data-focused', 'true');

    await popupPage.keyboard.press('k');
    await expect(rows.nth(0)).toHaveAttribute('data-focused', 'true');

    // Acknowledge focused triggered incident via keyboard 'a'
    await popupPage.keyboard.press('a');
    await expect(popupPage.getByText('TRIGGERED (2)')).toBeVisible();
    await expect(popupPage.getByText('ACKNOWLEDGED (2)')).toBeVisible();

    // Switch to Light theme to capture 380x520 Light active triage screenshot, then restore Dark
    if (polledState === undefined) {
      throw new Error('Expected polled runtime state');
    }
    await sendMessageFromExtensionPage(popupPage, {
      type: 'UPDATE_CONFIG',
      config: { ...polledState.config, theme: 'light' },
    });
    await expect(popupPage.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(rows.nth(0)).toHaveCSS('background-color', 'rgb(238, 242, 247)');
    await popupPage.screenshot({
      path: path.join(screenshotDir, 'popup-light.png'),
      animations: 'disabled',
    });

    await sendMessageFromExtensionPage(popupPage, {
      type: 'UPDATE_CONFIG',
      config: { ...polledState.config, theme: 'dark' },
    });
    await expect(popupPage.locator('html')).toHaveAttribute('data-theme', 'dark');

    await popupPage.close();
  });

  test('loads Side Panel workspace, timeline, and persists local timestamped notes', async () => {
    const sidePanelPage = await context.newPage();
    sidePanelPage.on('pageerror', (err) => {
      pageErrors.push(`sidepanel: ${err.message}`);
    });
    await sidePanelPage.setViewportSize({ width: 420, height: 820 });
    await sidePanelPage.goto(`chrome-extension://${extensionId}/src/ui/sidepanel/sidepanel.html`);

    await expect(sidePanelPage.getByText('Incident Workspace')).toBeVisible();
    await expect(sidePanelPage.locator('html')).toHaveAttribute('data-theme', 'dark');

    // Select INC-94821 (still TRIGGERED P1) and verify lazy /events & /timeline hydration
    const p1Selector = sidePanelPage
      .locator('ul[aria-label="Active incidents"] button')
      .filter({ hasText: 'INC-94821' });
    await expect(p1Selector).toBeVisible();
    await p1Selector.click();

    await expect(sidePanelPage.getByText('EVENTS (1)')).toBeVisible();
    await expect(sidePanelPage.getByText('TIMELINE · INC-94821')).toBeVisible();
    await expect(sidePanelPage.getByText('Checkout DB Pool Saturation Runbook')).toBeVisible();

    // Add a local timestamped note
    const noteText = 'Verified pgbouncer saturation on checkout-db-eu-01; scaling connection pool.';
    await sidePanelPage.getByLabel('Add incident note').fill(noteText);
    await sidePanelPage.getByRole('button', { name: 'Add', exact: true }).click();
    await expect(sidePanelPage.getByText(noteText)).toBeVisible();

    await sidePanelPage.screenshot({
      path: path.join(screenshotDir, 'sidepanel-dark.png'),
    });

    await sidePanelPage.close();
  });

  test('renders Critical Alert Window cleanly for active unacknowledged P1/P2 pages', async () => {
    const alertPage = await context.newPage();
    alertPage.on('pageerror', (err) => {
      pageErrors.push(`alert: ${err.message}`);
    });
    await alertPage.setViewportSize({ width: 520, height: 420 });
    await alertPage.goto(`chrome-extension://${extensionId}/src/ui/alert/alert.html`);

    await expect(alertPage.getByText('CRITICAL PAGE')).toBeVisible();
    await expect(alertPage.getByText('INC-94821')).toBeVisible();
    await expect(alertPage.getByText('Checkout DB Pool Saturation Runbook ↗')).toBeVisible();
    await expect(alertPage.getByRole('button', { name: 'Acknowledge INC-94821' })).toBeVisible();

    // Verify Acknowledge from Alert window updates state cleanly
    await alertPage.getByRole('button', { name: 'Acknowledge INC-94821' }).click();
    await expect(alertPage.getByText('INC-94821')).not.toBeVisible();

    await alertPage.close();
  });

  test('verifies ETag / 304 Not Modified steady-state caching and ETag invalidation in Diagnostics', async () => {
    test.setTimeout(30_000);
    const diagPage = await context.newPage();
    diagPage.on('pageerror', (err) => {
      pageErrors.push(`diagnostics: ${err.message}`);
    });
    await diagPage.setViewportSize({ width: 1280, height: 860 });
    await diagPage.goto(
      `chrome-extension://${extensionId}/src/ui/options/options.html#diagnostics`,
    );

    await expect(
      diagPage.getByRole('heading', { name: 'Poll Telemetry & Diagnostics' }),
    ).toBeVisible();

    const pollNowBtn = diagPage.getByRole('button', { name: 'Poll Now' });
    const latestRow = diagPage
      .getByRole('table', { name: 'Poll telemetry logs' })
      .locator('tbody tr')
      .first();
    const latestStatusCell = latestRow.locator('td').nth(3);
    const latestMatchedCell = latestRow.locator('td').nth(5);

    // Prime current 5-min bucket ETag (if needed), then run immediate consecutive poll -> 304 Cached
    await pollNowBtn.click();
    await expect(pollNowBtn).toBeEnabled();
    await expect(diagPage.getByText('Manual poll completed.')).toBeVisible();

    const reqsBefore304 = ocmServer.getRequests().length;
    await pollNowBtn.click();
    await expect(pollNowBtn).toBeEnabled();
    await expect(diagPage.getByText('Manual poll completed.')).toBeVisible();
    await expect(latestStatusCell).toHaveText('304 Cached');
    expect(
      ocmServer
        .getRequests()
        .slice(reqsBefore304)
        .some((req) => req.path === '/api/incidentquery/v2' && req.statusCode === 304),
    ).toBe(true);

    // Mutate mock OCM dataset to invalidate ETag, then poll -> 200 OK
    const reqsBefore200 = ocmServer.getRequests().length;
    const nowIso = new Date().toISOString();
    ocmServer.injectIncident({
      displayId: 'INC-99002',
      summary: 'Edge TLS handshake latency spiked on checkout ingress',
      priority: 2,
      state: 'assignedToTeam',
      team: 'payments-sre',
      owner: '-',
      eventSources: ['Prometheus'],
      createdTime: nowIso,
      lastChanged: nowIso,
    });

    await pollNowBtn.click();
    await expect(pollNowBtn).toBeEnabled();
    await expect(diagPage.getByText('Manual poll completed.')).toBeVisible();
    await expect(latestStatusCell).toHaveText('200 OK');
    await expect(latestMatchedCell).toHaveText('5');
    expect(
      ocmServer
        .getRequests()
        .slice(reqsBefore200)
        .some((req) => req.path === '/api/incidentquery/v2' && req.statusCode === 200),
    ).toBe(true);

    await diagPage.close();
  });

  test('parses live IBM-style string fields (timeToAcknowledge: "-", timeToResolve: "12345") without schema failure', async () => {
    test.setTimeout(30_000);
    const wireQuirkIncidentId = 'd9f12e40-771b-11ef-9c21-0242ac120099';
    const corsHeaders: Readonly<Record<string, string>> = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type, If-None-Match',
    };

    const stubServer = http.createServer((req, res) => {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, corsHeaders);
        res.end();
        return;
      }

      const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (parsedUrl.pathname === '/api/incidentquery/v2') {
        res.writeHead(200, { ...corsHeaders, 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            incidents: [
              {
                id: wireQuirkIncidentId,
                displayId: 'INC-99003',
                summary: 'Live IBM wire quirk payload (string timeToAcknowledge/timeToResolve)',
                priority: '2',
                state: 'assignedToTeam',
                owner: null,
                team: 'payments-sre',
                createdTime: '2026-11-29T18:55:00.000Z',
                lastChanged: '2026-11-29T18:55:00.000Z',
                timeToAcknowledge: '-',
                timeToResolve: '12345',
                totalEvents: '2',
                eventSources: null,
              },
            ],
            hasMore: false,
          }),
        );
        return;
      }

      if (parsedUrl.pathname === `/api/incidentquery/v1/${wireQuirkIncidentId}/events`) {
        res.writeHead(200, { ...corsHeaders, 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify([
            {
              instanceUuid: 'evt-wire-1',
              summary: null,
              severity: '100',
              flapping: 'true',
              acknowledged: 'false',
              occurrenceCount: '3',
              priority: '-',
              resource: { name: 'checkout-wire', service: 'checkout' },
            },
          ]),
        );
        return;
      }

      res.writeHead(404, { ...corsHeaders, 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'Not found' }));
    });

    await new Promise<void>((resolve, reject) => {
      stubServer.once('error', reject);
      stubServer.listen(0, '127.0.0.1', () => {
        resolve();
      });
    });

    const address = stubServer.address();
    if (address === null || typeof address === 'string') {
      throw new Error('Expected TCP address from wire-quirk stub server');
    }
    const stubApiBaseUrl = `http://127.0.0.1:${String(address.port)}/api`;

    const popupPage = await context.newPage();
    popupPage.on('pageerror', (err) => {
      pageErrors.push(`wire-quirk-popup: ${err.message}`);
    });
    await popupPage.setViewportSize({ width: 380, height: 520 });
    await popupPage.goto(`chrome-extension://${extensionId}/src/ui/popup/popup.html`);

    const initialStateRes = await sendMessageFromExtensionPage(popupPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config');
    }

    try {
      await sendMessageFromExtensionPage(popupPage, {
        type: 'UPDATE_CONFIG',
        config: { ...originalConfig, apiBaseUrl: stubApiBaseUrl },
      });

      const pollRes = await sendMessageFromExtensionPage(popupPage, { type: 'POLL_NOW' });
      expect(pollRes.state?.watchdog.status).toBe('healthy');
      expect(pollRes.state?.watchdog.lastErrorCategory).toBeNull();

      const parsedRecord = pollRes.state?.incidentsById[wireQuirkIncidentId];
      expect(parsedRecord).toBeDefined();
      expect(parsedRecord?.incident.displayId).toBe('INC-99003');
      expect(parsedRecord?.incident.timeToAcknowledge).toBeUndefined();
      expect(parsedRecord?.incident.timeToResolve).toBe(12345);
      expect(parsedRecord?.incident.totalEvents).toBe(2);
      expect(parsedRecord?.incident.owner).toBe('-');
      expect(parsedRecord?.incident.eventSources).toEqual([]);

      await expect(popupPage.getByText('INC-99003')).toBeVisible();
    } finally {
      await sendMessageFromExtensionPage(popupPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await popupPage.close();
      await new Promise<void>((resolve, reject) => {
        stubServer.close((err) => {
          if (err !== undefined) {
            reject(err);
            return;
          }
          resolve();
        });
      });
    }
  });
});
