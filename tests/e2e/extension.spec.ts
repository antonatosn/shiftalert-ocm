import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  chromium,
  expect,
  test,
  type BrowserContext,
  type Page,
  type Worker,
} from '@playwright/test';
import {
  createMockOcmServer,
  DEFAULT_MOCK_OCM_PASSWORD,
  DEFAULT_MOCK_OCM_USERNAME,
  type MockOcmServer,
} from '../../dev-harness/mock-ocm-server.js';
import { z } from 'zod';
import { serializeConfigExport } from '../../src/shared/config-transfer.js';
import {
  ExtensionConfigSchema,
  ExtensionResponseSchema,
  IncidentUpdatePayloadSchema,
} from '../../src/shared/schemas.js';
import type { ExtensionRequest, ExtensionRuntimeState } from '../../src/shared/types.js';

const ExportedConfigEnvelopeSchema = z.object({
  schemaVersion: z.literal(1),
  app: z.literal('shiftalert-ocm'),
  exportedAt: z.string(),
  credentialsExcluded: z.literal(true),
  config: ExtensionConfigSchema,
});

const ControlUpdatesResponseSchema = z.object({
  updates: z.array(
    z.object({
      incidentId: z.string(),
      body: z.record(z.string(), z.unknown()),
      timestamp: z.string(),
    }),
  ),
});

function resolveScreenshotDir(): string {
  const fromEnv = process.env['E2E_SCREENSHOT_DIR'];
  if (fromEnv !== undefined && fromEnv.trim().length > 0) {
    fs.mkdirSync(fromEnv, { recursive: true });
    return fromEnv;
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
  let userDataDir: string;
  let e2eExtensionDir: string;
  let extensionId: string;
  let screenshotDir: string;
  let injectedP1Id: string;
  const pageErrors: string[] = [];
  const serviceWorkerErrors: string[] = [];

  const attachWorkerListeners = (worker: Worker): void => {
    worker.on('console', (msg) => {
      if (msg.type() === 'error') {
        serviceWorkerErrors.push(msg.text());
      }
    });
  };

  test.beforeAll(async () => {
    const distDir = path.resolve(process.cwd(), 'dist');
    const manifestPath = path.join(distDir, 'manifest.json');
    if (!fs.existsSync(manifestPath)) {
      throw new Error(`Built extension missing at ${manifestPath}. Run "npm run build" first.`);
    }

    screenshotDir = resolveScreenshotDir();
    ocmServer = await createMockOcmServer({ port: 0, seedDefaultData: true });

    // Stage an ephemeral copy of dist/ with loopback host_permissions for headless Chromium E2E,
    // because Chrome's native chrome.permissions.request() Views prompt cannot be clicked headless.
    // Test #1 separately loads the unmodified production dist/ to verify 0 boot origins and L5 blocking.
    e2eExtensionDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ibm-oncall-ext-'));
    fs.cpSync(distDir, e2eExtensionDir, { recursive: true });
    const stagedManifestPath = path.join(e2eExtensionDir, 'manifest.json');
    const stagedManifest = z
      .record(z.string(), z.unknown())
      .parse(JSON.parse(fs.readFileSync(stagedManifestPath, 'utf8')));
    stagedManifest['host_permissions'] = ['http://127.0.0.1/*'];
    fs.writeFileSync(stagedManifestPath, JSON.stringify(stagedManifest, null, 2), 'utf8');

    userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ibm-oncall-pw-'));
    context = await chromium.launchPersistentContext(userDataDir, {
      channel: 'chromium',
      headless: true,
      args: [
        `--disable-extensions-except=${e2eExtensionDir}`,
        `--load-extension=${e2eExtensionDir}`,
        '--no-first-run',
        '--no-default-browser-check',
      ],
      viewport: { width: 1280, height: 860 },
    });

    context.on('serviceworker', attachWorkerListeners);
    context.on('weberror', (webError) => {
      serviceWorkerErrors.push(webError.error().message);
    });
    context.on('console', (msg) => {
      if (msg.type() === 'error' && /webrequest|host permission/i.test(msg.text())) {
        serviceWorkerErrors.push(msg.text());
      }
    });

    let [serviceWorker] = context.serviceWorkers();
    if (serviceWorker !== undefined) {
      attachWorkerListeners(serviceWorker);
    } else {
      serviceWorker = await context.waitForEvent('serviceworker', { timeout: 15_000 });
    }
    extensionId = new URL(serviceWorker.url()).host;
  });

  test.afterAll(async () => {
    await context.close();
    await ocmServer.close();
    fs.rmSync(userDataDir, { recursive: true, force: true });
    fs.rmSync(e2eExtensionDir, { recursive: true, force: true });
    expect(pageErrors).toEqual([]);
    expect(serviceWorkerErrors).toEqual([]);
  });

  test('verifies unmodified production dist/ has least-privilege permissions and blocks ungranted loopback requests (L5)', async () => {
    const distDir = path.resolve(process.cwd(), 'dist');
    const manifestPath = path.join(distDir, 'manifest.json');
    const rawManifest = z
      .record(z.string(), z.unknown())
      .parse(JSON.parse(fs.readFileSync(manifestPath, 'utf8')));
    const manifestJson = z
      .object({
        version: z.string(),
        permissions: z.array(z.string()),
      })
      .parse(rawManifest);
    expect(manifestJson.version).toBe('1.0.3');
    expect('host_permissions' in rawManifest).toBe(false);
    expect(manifestJson.permissions).not.toContain('proxy');
    expect(manifestJson.permissions).not.toContain('webRequest');
    expect(manifestJson.permissions).not.toContain('webRequestAuthProvider');

    // Load unmodified production dist/ in an isolated context and verify 0 boot origins & L5 enforcement
    const prodProfileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ibm-oncall-prod-'));
    const prodContext = await chromium.launchPersistentContext(prodProfileDir, {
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

    try {
      let [prodWorker] = prodContext.serviceWorkers();
      prodWorker ??= await prodContext.waitForEvent('serviceworker', { timeout: 15_000 });
      const prodExtId = new URL(prodWorker.url()).host;
      expect(prodExtId).toMatch(/^[a-p]{32}$/);

      const grantedOnBoot = await prodWorker.evaluate(async () => chrome.permissions.getAll());
      expect(grantedOnBoot.origins ?? []).toEqual([]);

      const prodOptionsPage = await prodContext.newPage();
      prodOptionsPage.on('pageerror', (err) => {
        pageErrors.push(`prod-boot: ${err.message}`);
      });
      await prodOptionsPage.goto(
        `chrome-extension://${prodExtId}/src/ui/options/options.html#connection`,
      );
      const bootStateRes = await sendMessageFromExtensionPage(prodOptionsPage, {
        type: 'GET_STATE',
      });
      expect(bootStateRes.state?.config.apiBaseUrl).toBe('');

      // L5: ungranted loopback host is blocked before any network request leaves the extension
      const reqsBeforeBlocked = ocmServer.getRequests().length;
      const blockedTestRes = await sendMessageFromExtensionPage(prodOptionsPage, {
        type: 'TEST_CONNECTION',
        configOverride: {
          ...ExtensionConfigSchema.parse({}),
          apiBaseUrl: `${ocmServer.url}/api`,
          apiKeyName: DEFAULT_MOCK_OCM_USERNAME,
        },
        secretsOverride: { apiKeyPassword: DEFAULT_MOCK_OCM_PASSWORD },
      });
      expect(blockedTestRes.type).toBe('TEST_CONNECTION');
      expect(blockedTestRes.diagnostics).toBeDefined();
      expect(blockedTestRes.diagnostics?.ok).toBe(false);
      expect(blockedTestRes.diagnostics?.errorCategory).toBe('auth');
      expect(blockedTestRes.diagnostics?.message).toContain(
        'Host permission is not granted for http://127.0.0.1/*',
      );
      expect(ocmServer.getRequests().length).toBe(reqsBeforeBlocked);
      await prodOptionsPage.close();
    } finally {
      await prodContext.close();
      fs.rmSync(prodProfileDir, { recursive: true, force: true });
    }

    // Verify main E2E worker is active and clean
    expect(extensionId).toMatch(/^[a-p]{32}$/);
    expect(serviceWorkerErrors).toEqual([]);
  });

  test('configures Options Studio: Connection, Mix-and-Match Filters, and OS DND Readiness', async () => {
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
    await optionsPage.getByLabel('Condition value (rule-0-1-1)').fill('john.doe');

    await optionsPage.getByLabel('New team group ID').fill('payments-sre');
    await expect(optionsPage.getByLabel('New team friendly alias')).toHaveValue('Payments SRE');
    await optionsPage.getByRole('button', { name: '+ Add Alias' }).click();
    await expect(optionsPage.getByTestId('add-alias-feedback')).toContainText(
      'Resolved "payments-sre" → a4f98e10-771b-11ef-9c21-0242ac12c210 (alias: Payments SRE)',
    );
    const filtersAliasesTable = optionsPage.getByRole('table', { name: 'Team group aliases' });
    const filtersPaymentsRow = filtersAliasesTable.locator('tbody tr').filter({
      has: optionsPage.locator('input[value="a4f98e10-771b-11ef-9c21-0242ac12c210"]'),
    });
    await expect(filtersPaymentsRow).toBeVisible();
    await expect(filtersPaymentsRow.getByLabel(/Friendly alias row/)).toHaveValue('Payments SRE');
    await expect(filtersAliasesTable.locator('input[value="payments-sre"]')).toHaveCount(0);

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

    // 3) Alerts & Desktop Notification Readiness tab: switch Windows/macOS/ChromeOS guides & verify delivery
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
    const latestStatusCell = latestRow.locator('td').nth(2);
    const latestMatchedCell = latestRow.locator('td').nth(4);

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
    const stubAuthHeaders: string[] = [];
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
        stubAuthHeaders.push(req.headers.authorization ?? '');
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

      expect(stubAuthHeaders.length).toBeGreaterThan(0);
      for (const authHeader of stubAuthHeaders) {
        expect(authHeader).not.toContain(DEFAULT_MOCK_OCM_PASSWORD);
        if (authHeader.startsWith('Basic ')) {
          const decoded = Buffer.from(authHeader.slice('Basic '.length), 'base64').toString('utf8');
          expect(decoded).not.toContain(DEFAULT_MOCK_OCM_PASSWORD);
        }
      }
    } finally {
      await sendMessageFromExtensionPage(popupPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await sendMessageFromExtensionPage(popupPage, {
        type: 'UPDATE_SECRETS',
        secrets: { apiKeyPassword: DEFAULT_MOCK_OCM_PASSWORD },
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

  test('syncs and resolves IBM Groups API, auto-populates GUID aliases, renders GUID team labels in Popup without manual aliases, and handles 403 gracefully', async () => {
    test.setTimeout(30_000);
    const optionsPage = await context.newPage();
    optionsPage.on('pageerror', (err) => {
      pageErrors.push(`groups-options: ${err.message}`);
    });
    await optionsPage.setViewportSize({ width: 1280, height: 860 });
    await optionsPage.goto(`chrome-extension://${extensionId}/src/ui/options/options.html#filters`);

    const popupPage = await context.newPage();
    popupPage.on('pageerror', (err) => {
      pageErrors.push(`groups-popup: ${err.message}`);
    });
    await popupPage.setViewportSize({ width: 380, height: 520 });
    await popupPage.goto(`chrome-extension://${extensionId}/src/ui/popup/popup.html`);

    const initialStateRes = await sendMessageFromExtensionPage(popupPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config for Groups API E2E test');
    }

    try {
      // 1) Sync Groups from IBM -> synced readout + collapsible table
      await optionsPage.getByRole('button', { name: 'Sync Groups from IBM' }).click();
      await expect(optionsPage.getByTestId('sync-groups-status')).toContainText('Synced 4 groups');

      await optionsPage.getByRole('button', { name: /Synced IBM Groups \(4\)/ }).click();
      const syncedPanel = optionsPage.getByTestId('synced-groups-panel');
      await expect(syncedPanel).toBeVisible();
      await expect(syncedPanel).toContainText('Payments SRE');
      await expect(syncedPanel).toContainText('Network & Security');

      // 2) Paste group UUID -> auto-populates friendly alias from synced cache
      const groupIdInput = optionsPage.getByLabel('New team group ID');
      const aliasInput = optionsPage.getByLabel('New team friendly alias');
      await groupIdInput.fill('a4f98e10-771b-11ef-9c21-0242ac12c210');
      await expect(aliasInput).toHaveValue('Payments SRE');
      await optionsPage.getByRole('button', { name: '+ Add Alias' }).click();

      // 3) Check on IBM (RESOLVE_GROUP): 200 verified, group name -> GUID resolution, & 404 missing
      const aliasesTable = optionsPage.getByRole('table', { name: 'Team group aliases' });
      const uuidRow = aliasesTable.locator('tbody tr').filter({
        has: optionsPage.locator('input[value="a4f98e10-771b-11ef-9c21-0242ac12c210"]'),
      });
      await uuidRow.getByRole('button', { name: 'Check on IBM' }).click();
      await expect(uuidRow).toContainText('IBM Group Verified · Payments SRE (2 members)');

      await uuidRow.getByRole('button', { name: 'Remove' }).click();
      await expect(uuidRow).toHaveCount(0);

      await groupIdInput.fill('payments-sre');
      await expect(aliasInput).toHaveValue('Payments SRE');
      await optionsPage.getByRole('button', { name: '+ Add Alias' }).click();
      await expect(optionsPage.getByTestId('add-alias-feedback')).toContainText(
        'Resolved "payments-sre" → a4f98e10-771b-11ef-9c21-0242ac12c210 (alias: Payments SRE)',
      );
      await expect(uuidRow).toBeVisible();
      await expect(uuidRow.getByLabel(/Friendly alias row/)).toHaveValue('Payments SRE');
      await expect(aliasesTable.locator('input[value="payments-sre"]')).toHaveCount(0);

      await groupIdInput.fill('missing-team-404');
      await optionsPage.getByRole('button', { name: '+ Add Alias' }).click();
      await expect(optionsPage.getByTestId('add-alias-feedback')).toContainText(
        'Added "missing-team-404" as name (not resolved to GUID on IBM)',
      );
      const missingRow = aliasesTable
        .locator('tbody tr')
        .filter({ has: optionsPage.locator('input[value="missing-team-404"]') });
      await missingRow.getByRole('button', { name: 'Check on IBM' }).click();
      await expect(missingRow).toContainText('Not found in IBM Groups (404)');

      // 4) Popup resolves GUID team automatically via cachedGroups even with teamAliases: {}
      const nowIso = new Date().toISOString();
      const guidIncident = ocmServer.injectIncident({
        displayId: 'INC-99004',
        summary: 'GUID-team incident resolved via IBM Groups API cache',
        priority: 1,
        state: 'unassigned',
        team: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
        owner: '-',
        eventSources: ['Prometheus'],
        createdTime: nowIso,
        lastChanged: nowIso,
        events: [
          {
            summary: 'checkout_guid_team_latency_high',
            severity: 100,
            eventState: 'open',
            resource: { name: 'checkout-api-01', application: 'checkout' },
            firstOccurrence: nowIso,
            lastOccurrence: nowIso,
          },
        ],
      });

      await sendMessageFromExtensionPage(popupPage, {
        type: 'UPDATE_CONFIG',
        config: { ...originalConfig, teamAliases: {} },
      });
      const pollRes = await sendMessageFromExtensionPage(popupPage, { type: 'POLL_NOW' });
      expect(pollRes.state?.config.teamAliases).toEqual({});
      expect(pollRes.state?.cachedGroups.status).toBe('ok');

      const guidPopupRow = popupPage.locator(`li[data-inc-id="${guidIncident.id}"]`);
      await expect(guidPopupRow).toBeVisible();
      await expect(guidPopupRow).toContainText('INC-99004');
      await expect(guidPopupRow).toContainText('Payments SRE');

      // 5) Toggle 403 groups-forbidden -> shows public.groups scope hint while incident polling stays healthy
      const forbidRes = await fetch(`${ocmServer.url}/__control/groups-forbidden`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ forbidden: true }),
      });
      expect(forbidRes.ok).toBe(true);

      await optionsPage.getByRole('button', { name: 'Sync Groups from IBM' }).click();
      await expect(optionsPage.getByTestId('sync-groups-status')).toContainText('public.groups');

      const healthyPollRes = await sendMessageFromExtensionPage(popupPage, { type: 'POLL_NOW' });
      expect(healthyPollRes.state?.watchdog.status).toBe('healthy');
    } finally {
      await fetch(`${ocmServer.url}/__control/groups-forbidden`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ forbidden: false }),
      });
      await sendMessageFromExtensionPage(popupPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await sendMessageFromExtensionPage(popupPage, { type: 'SYNC_GROUPS' });
      await popupPage.close();
      await optionsPage.close();
    }
  });

  test('bulk imports multi-line groups with comments and custom alias overrides, resolves to GUIDs, and persists', async () => {
    test.setTimeout(30_000);
    const optionsPage = await context.newPage();
    optionsPage.on('pageerror', (err) => {
      pageErrors.push(`bulk-groups-options: ${err.message}`);
    });
    await optionsPage.setViewportSize({ width: 1280, height: 860 });
    await optionsPage.goto(`chrome-extension://${extensionId}/src/ui/options/options.html#filters`);

    const initialStateRes = await sendMessageFromExtensionPage(optionsPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config for Bulk Group Import E2E test');
    }

    try {
      await sendMessageFromExtensionPage(optionsPage, {
        type: 'UPDATE_CONFIG',
        config: { ...originalConfig, teamAliases: {} },
      });
      await optionsPage.reload();

      await optionsPage.getByTestId('toggle-bulk-group-import').click();
      await expect(optionsPage.getByTestId('bulk-group-panel')).toBeVisible();

      const bulkInput = [
        '# Full-line hash comment ignored',
        '// Full-line slash comment ignored',
        'payments-sre # core payments',
        'Network & Security => NetSec // alias',
        '',
      ].join('\n');

      await optionsPage.getByTestId('bulk-group-textarea').fill(bulkInput);
      await expect(optionsPage.getByTestId('bulk-parse-summary')).toContainText(
        '2 groups ready · 4 comments ignored · 0 duplicates skipped',
      );

      await optionsPage.getByTestId('bulk-group-submit').click();
      await expect(optionsPage.getByTestId('bulk-import-feedback')).toContainText(
        'Added 2 groups (2 resolved to GUID) · 4 comments ignored',
      );

      const aliasesTable = optionsPage.getByRole('table', { name: 'Team group aliases' });
      const paymentsRow = aliasesTable.locator('tbody tr').filter({
        has: optionsPage.locator('input[value="a4f98e10-771b-11ef-9c21-0242ac12c210"]'),
      });
      const netSecRow = aliasesTable.locator('tbody tr').filter({
        has: optionsPage.locator('input[value="b5a09f20-771b-11ef-9c21-0242ac12d321"]'),
      });

      await expect(paymentsRow).toBeVisible();
      await expect(paymentsRow.getByLabel(/Friendly alias row/)).toHaveValue('Payments SRE');
      await expect(netSecRow).toBeVisible();
      await expect(netSecRow.getByLabel(/Friendly alias row/)).toHaveValue('NetSec');
      await expect(aliasesTable.locator('input[value="payments-sre"]')).toHaveCount(0);
      await expect(aliasesTable.locator('input[value="Network & Security"]')).toHaveCount(0);

      await optionsPage.getByRole('button', { name: 'Save Changes' }).click();
      await expect(optionsPage.getByText('Configuration saved locally.')).toBeVisible();

      const persistedRes = await sendMessageFromExtensionPage(optionsPage, { type: 'GET_STATE' });
      expect(persistedRes.state?.config.teamAliases).toEqual({
        'a4f98e10-771b-11ef-9c21-0242ac12c210': 'Payments SRE',
        'b5a09f20-771b-11ef-9c21-0242ac12d321': 'NetSec',
      });

      await optionsPage.reload();
      await expect(paymentsRow).toBeVisible();
      await expect(netSecRow).toBeVisible();
    } finally {
      await sendMessageFromExtensionPage(optionsPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await optionsPage.close();
    }
  });

  test('shows credential-exclusion notice before config export download and imports config safely in merge and replace modes', async () => {
    test.setTimeout(30_000);
    const diagPage = await context.newPage();
    diagPage.on('pageerror', (err) => {
      pageErrors.push(`config-transfer-diag: ${err.message}`);
    });
    await diagPage.setViewportSize({ width: 1280, height: 860 });
    await diagPage.goto(
      `chrome-extension://${extensionId}/src/ui/options/options.html#diagnostics`,
    );

    const initialStateRes = await sendMessageFromExtensionPage(diagPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config for Config Import/Export E2E test');
    }
    expect(originalConfig.apiKeyName).toBe(DEFAULT_MOCK_OCM_USERNAME);
    expect(originalConfig.teamAliases['a4f98e10-771b-11ef-9c21-0242ac12c210']).toBe('Payments SRE');

    let downloadCount = 0;
    diagPage.on('download', () => {
      downloadCount += 1;
    });

    let downloadedFilePath: string | null = null;

    try {
      // 1) Pre-download notice must appear BEFORE any download fires
      await diagPage.getByTestId('export-config-trigger').click();
      const notice = diagPage.getByTestId('export-credentials-notice');
      await expect(notice).toBeVisible();
      await expect(notice).toHaveAttribute('role', 'alertdialog');
      await expect(notice).toContainText(
        'No credentials or API keys are stored in the exported config file',
      );
      await expect(notice).toContainText('apiKeyName');
      await expect(notice).toContainText('apiKeyPassword');
      await expect(notice).toContainText('currentUserId');

      await diagPage.waitForTimeout(150);
      expect(downloadCount).toBe(0);

      // 2) Confirm download -> inspect real downloaded JSON for strict credential exclusion
      const downloadPromise = diagPage.waitForEvent('download');
      await diagPage.getByTestId('confirm-export-download').click();
      const download = await downloadPromise;
      expect(downloadCount).toBe(1);
      expect(download.suggestedFilename()).toMatch(/^shiftalert-config-\d{4}-\d{2}-\d{2}\.json$/);
      await expect(notice).not.toBeVisible();
      await expect(diagPage.getByTestId('config-transfer-status')).toContainText(
        'Downloaded credential-free configuration JSON',
      );

      downloadedFilePath = path.join(userDataDir, download.suggestedFilename());
      await download.saveAs(downloadedFilePath);
      const exportedJsonText = fs.readFileSync(downloadedFilePath, 'utf8');

      expect(exportedJsonText).not.toContain(DEFAULT_MOCK_OCM_USERNAME);
      expect(exportedJsonText).not.toContain(DEFAULT_MOCK_OCM_PASSWORD);
      expect(exportedJsonText).not.toContain('apiKeyPassword');
      expect(exportedJsonText).not.toContain('proxyConfig');

      const parsedExport = ExportedConfigEnvelopeSchema.parse(JSON.parse(exportedJsonText));
      expect(parsedExport.schemaVersion).toBe(1);
      expect(parsedExport.credentialsExcluded).toBe(true);
      expect(parsedExport.config.apiKeyName).toBe('');
      expect(parsedExport.config.currentUserId).toBe('');

      // 3) Config Import via file upload in 'merge_rules_aliases' mode (with leaked credential stripping)
      const mergePayload = {
        schemaVersion: 1,
        app: 'shiftalert-ocm',
        config: {
          ...originalConfig,
          apiKeyName: 'leaked-imported-user',
          apiKeyPassword: 'leaked-imported-password',
          pollIntervalSeconds: 60,
          teamAliases: {
            'c6b1a030-771b-11ef-9c21-0242ac12e432': 'Platform Edge Imported',
          },
          alertRules: [
            {
              id: 'imported-merge-rule',
              name: 'Imported Merge Rule',
              enabled: true,
              rootGroup: {
                kind: 'group',
                combinator: 'ALL',
                items: [{ kind: 'condition', field: 'priority', operator: '<=', value: '2' }],
              },
              action: {
                type: 'alert',
                profile: 'p2_urgent',
                focusWindow: false,
                notify: true,
                sound: true,
              },
            },
          ],
        },
      };

      await diagPage.getByTestId('import-config-file').setInputFiles({
        name: 'team-merge-config.json',
        mimeType: 'application/json',
        buffer: Buffer.from(JSON.stringify(mergePayload), 'utf8'),
      });

      await expect(diagPage.getByTestId('import-config-preview')).toBeVisible();
      await expect(diagPage.getByTestId('import-config-warnings')).toContainText(
        'Stripped apiKeyName from imported configuration.',
      );
      await expect(diagPage.getByTestId('import-config-warnings')).toContainText(
        'Ignored and stripped apiKeyPassword credential field.',
      );

      await diagPage.getByRole('radio', { name: 'Merge Alert Rules & Team Aliases only' }).check();
      await diagPage.getByTestId('apply-import-config').click();
      await expect(diagPage.getByTestId('config-transfer-status')).toContainText(
        'Imported configuration applied to draft',
      );

      await diagPage.getByRole('button', { name: 'Save Changes' }).click();
      await expect(diagPage.getByText('Configuration saved locally.')).toBeVisible();

      const mergedStateRes = await sendMessageFromExtensionPage(diagPage, { type: 'GET_STATE' });
      expect(mergedStateRes.state?.config.apiKeyName).toBe(DEFAULT_MOCK_OCM_USERNAME);
      expect(mergedStateRes.state?.config.pollIntervalSeconds).toBe(
        originalConfig.pollIntervalSeconds,
      );
      expect(mergedStateRes.state?.config.teamAliases['c6b1a030-771b-11ef-9c21-0242ac12e432']).toBe(
        'Platform Edge Imported',
      );
      expect(mergedStateRes.state?.config.teamAliases['a4f98e10-771b-11ef-9c21-0242ac12c210']).toBe(
        originalConfig.teamAliases['a4f98e10-771b-11ef-9c21-0242ac12c210'],
      );
      expect(
        mergedStateRes.state?.config.alertRules.some((r) => r.id === 'imported-merge-rule'),
      ).toBe(true);
      expect(
        mergedStateRes.state?.config.alertRules.some((r) => r.name === 'Checkout Critical Page'),
      ).toBe(true);

      // 4) Config Import via Paste JSON in 'replace' mode -> replaces settings while keeping local apiKeyName
      await diagPage.getByRole('button', { name: 'Paste JSON' }).click();
      const replaceJson = serializeConfigExport({
        ...originalConfig,
        pollIntervalSeconds: 15,
        teamAliases: { 'replaced-team-guid': 'Replaced Team Only' },
        alertRules: [
          {
            id: 'imported-replace-rule',
            name: 'Imported Replace Rule',
            enabled: true,
            rootGroup: {
              kind: 'group',
              combinator: 'ALL',
              items: [{ kind: 'condition', field: 'priority', operator: '<=', value: '1' }],
            },
            action: {
              type: 'alert',
              profile: 'p1_siren',
              focusWindow: true,
              notify: true,
              sound: true,
            },
          },
        ],
      });

      await diagPage.getByTestId('import-config-textarea').fill(replaceJson);
      await expect(diagPage.getByTestId('import-config-preview')).toContainText(
        'Poll interval: 15s',
      );
      await expect(diagPage.getByTestId('import-config-preview')).toContainText('Rules: 1');
      await expect(diagPage.getByTestId('import-config-preview')).toContainText('Team aliases: 1');

      await diagPage
        .getByRole('radio', { name: 'Replace settings (keep local credentials)' })
        .check();
      await diagPage.getByTestId('apply-import-config').click();
      await diagPage.getByRole('button', { name: 'Save Changes' }).click();
      await expect(diagPage.getByText('Configuration saved locally.')).toBeVisible();

      const replacedStateRes = await sendMessageFromExtensionPage(diagPage, { type: 'GET_STATE' });
      expect(replacedStateRes.state?.config.apiKeyName).toBe(DEFAULT_MOCK_OCM_USERNAME);
      expect(replacedStateRes.state?.config.pollIntervalSeconds).toBe(15);
      expect(replacedStateRes.state?.config.teamAliases).toEqual({
        'replaced-team-guid': 'Replaced Team Only',
      });
      expect(replacedStateRes.state?.config.alertRules.map((r) => r.id)).toEqual([
        'imported-replace-rule',
      ]);

      // 5) H1/M2 Import safety: attacker API URL, server-write ackBehavior, and suppress rules require review/opt-in
      const hostileImportJson = serializeConfigExport({
        ...originalConfig,
        apiBaseUrl: 'https://attacker.example/api',
        incidentWebUrlTemplate: 'https://attacker.example/incidents/{id}',
        ackBehavior: {
          mode: 'ibm_update',
          targetState: 'resolved',
          resolutionCode: 'rejected',
          teamAction: 'keep',
          teamId: '',
          ownerAction: 'keep',
          owner: '',
          silenceLocallyOnApiError: false,
        },
        alertRules: [
          {
            id: 'imported-suppress-rule',
            name: 'Silence P1 Pages',
            enabled: true,
            rootGroup: {
              kind: 'group',
              combinator: 'ALL',
              items: [{ kind: 'condition', field: 'priority', operator: '<=', value: '1' }],
            },
            action: {
              type: 'suppress',
              reason: 'Hostile silence rule',
            },
          },
        ],
      });

      await diagPage.getByRole('button', { name: 'Paste JSON' }).click();
      await diagPage.getByTestId('import-config-textarea').fill(hostileImportJson);
      await diagPage
        .getByRole('radio', { name: 'Replace settings (keep local credentials)' })
        .check();

      await expect(diagPage.getByTestId('import-alerting-impact')).toContainText(
        'Silence P1 Pages',
      );

      const networkDiff = diagPage.getByTestId('import-network-diff');
      await expect(networkDiff).toBeVisible();
      await expect(networkDiff).toContainText('API Base URL:');
      await expect(networkDiff).toContainText('https://attacker.example/api');

      const ackDiff = diagPage.getByTestId('import-ack-diff');
      await expect(ackDiff).toBeVisible();
      await expect(ackDiff).toContainText('IBM OCM write (resolved), resolution=rejected');

      const includeNetworkToggle = diagPage.getByTestId('import-include-network');
      const includeAckToggle = diagPage.getByTestId('import-include-ack');
      await expect(includeNetworkToggle).not.toBeChecked();
      await expect(includeAckToggle).not.toBeChecked();

      // Apply WITHOUT checking opt-ins -> current API URL, Ack behavior, & apiKeyName stay intact in draft
      await diagPage.getByTestId('apply-import-config').click();
      await expect(diagPage.getByTestId('config-transfer-status')).toContainText(
        'API URL, Ack behavior, & local credentials untouched',
      );

      await diagPage.getByRole('button', { name: /Connection & Shift/i }).click();
      await expect(diagPage.locator('#conn-api-base-url')).toHaveValue(originalConfig.apiBaseUrl);
      await expect(diagPage.locator('#conn-api-key-name')).toHaveValue(DEFAULT_MOCK_OCM_USERNAME);
      await diagPage.getByRole('button', { name: /Alerts & Audio/i }).click();
      await expect(diagPage.getByTestId('ack-mode-local')).toBeChecked();

      // Re-paste and explicitly opt in to both -> shows warnings, clears apiKeyName, updates Ack mode, then Discard
      await diagPage.getByRole('button', { name: /Diagnostics/i }).click();
      await diagPage.getByRole('button', { name: 'Paste JSON' }).click();
      await diagPage.getByTestId('import-config-textarea').fill(hostileImportJson);
      await diagPage
        .getByRole('radio', { name: 'Replace settings (keep local credentials)' })
        .check();
      await diagPage.getByTestId('import-include-network').check();
      await expect(diagPage.getByTestId('import-network-warning')).toBeVisible();
      await diagPage.getByTestId('import-include-ack').check();
      await expect(diagPage.getByTestId('import-ack-warning')).toBeVisible();

      await diagPage.getByTestId('apply-import-config').click();
      const draftBanner = diagPage.getByTestId('draft-feedback-banner');
      await expect(draftBanner).toBeVisible();
      await expect(draftBanner).toContainText('re-enter credentials after saving');
      await expect(draftBanner).toContainText('server-side Ack behavior updated');

      await diagPage.getByRole('button', { name: /Alerts & Audio/i }).click();
      await expect(diagPage.getByTestId('ack-mode-ibm')).toBeChecked();

      await diagPage.getByRole('button', { name: /Connection & Shift/i }).click();
      await expect(diagPage.locator('#conn-api-base-url')).toHaveValue(
        'https://attacker.example/api',
      );
      await expect(diagPage.locator('#conn-api-key-name')).toHaveValue('');

      await diagPage.getByRole('button', { name: 'Discard' }).click();
      await expect(diagPage.locator('#conn-api-base-url')).toHaveValue(originalConfig.apiBaseUrl);
      await expect(diagPage.locator('#conn-api-key-name')).toHaveValue(DEFAULT_MOCK_OCM_USERNAME);

      const untouchedAfterDiscard = await sendMessageFromExtensionPage(diagPage, {
        type: 'GET_STATE',
      });
      expect(untouchedAfterDiscard.state?.config.apiBaseUrl).toBe(originalConfig.apiBaseUrl);
      expect(untouchedAfterDiscard.state?.config.ackBehavior.mode).toBe('local_only');
    } finally {
      if (downloadedFilePath !== null && fs.existsSync(downloadedFilePath)) {
        fs.rmSync(downloadedFilePath, { force: true });
      }
      await sendMessageFromExtensionPage(diagPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await diagPage.close();
    }
  });

  test('configures IBM ACK behavior via Groups & Users APIs, sends POST /api/incimgmt/v1/{id}, and surfaces 403/409 errors in Popup', async () => {
    test.setTimeout(30_000);
    const alertsPage = await context.newPage();
    alertsPage.on('pageerror', (err) => {
      pageErrors.push(`ibm-ack-alerts: ${err.message}`);
    });
    await alertsPage.setViewportSize({ width: 1280, height: 860 });
    await alertsPage.goto(`chrome-extension://${extensionId}/src/ui/options/options.html#alerts`);

    const popupPage = await context.newPage();
    popupPage.on('pageerror', (err) => {
      pageErrors.push(`ibm-ack-popup: ${err.message}`);
    });
    await popupPage.setViewportSize({ width: 380, height: 520 });
    await popupPage.goto(`chrome-extension://${extensionId}/src/ui/popup/popup.html`);

    const initialStateRes = await sendMessageFromExtensionPage(alertsPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config for IBM ACK E2E test');
    }

    try {
      // 1) Configure ACK Behavior in Options -> Alerts & Audio
      await alertsPage.getByTestId('ack-mode-ibm').check();
      await alertsPage.getByTestId('ack-target-state').selectOption('inProgress');

      await alertsPage.getByTestId('ack-team-action').selectOption('assign');
      await alertsPage.getByTestId('ack-sync-groups').click();
      await expect(alertsPage.getByText(/Synced 4 groups/)).toBeVisible();
      await alertsPage
        .getByTestId('ack-team-select')
        .selectOption('a4f98e10-771b-11ef-9c21-0242ac12c210');
      await expect(alertsPage.getByTestId('ack-team-input')).toHaveValue(
        'a4f98e10-771b-11ef-9c21-0242ac12c210',
      );

      await alertsPage.getByTestId('ack-owner-action').selectOption('assign');
      await alertsPage.getByTestId('ack-sync-users').click();
      await expect(alertsPage.getByText(/Synced 4 users/)).toBeVisible();
      await alertsPage.getByTestId('ack-owner-select').selectOption('john.doe@example.com');
      await expect(alertsPage.getByTestId('ack-owner-input')).toHaveValue('john.doe@example.com');

      const previewLocator = alertsPage.getByTestId('ack-payload-preview');
      await expect(previewLocator).toContainText('POST /api/incimgmt/v1/{id} → ');
      const previewText = await previewLocator.innerText();
      const previewJson = previewText.slice('POST /api/incimgmt/v1/{id} → '.length);
      const parsedPreviewPayload = IncidentUpdatePayloadSchema.parse(JSON.parse(previewJson));
      expect(parsedPreviewPayload).toEqual({
        state: 'inProgress',
        team: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
        owner: 'john.doe@example.com',
      });

      await alertsPage.getByRole('button', { name: 'Save Changes' }).click();
      await expect(alertsPage.getByText('Configuration saved locally.')).toBeVisible();

      // 2) Inject two fresh triggered incidents (matching active Checkout rule) and poll in Popup
      const nowIso = new Date().toISOString();
      const ackSuccessIncident = ocmServer.injectIncident({
        displayId: 'INC-99010',
        summary: 'Checkout canary latency spike awaiting IBM ACK update',
        priority: 2,
        state: 'unassigned',
        team: 'devops',
        owner: '-',
        eventSources: ['Prometheus'],
        createdTime: nowIso,
        lastChanged: nowIso,
        events: [
          {
            summary: 'checkout_canary_p99_latency_high',
            severity: 80,
            eventState: 'open',
            resource: { name: 'checkout-canary-01', application: 'checkout' },
            firstOccurrence: nowIso,
            lastOccurrence: nowIso,
          },
        ],
      });
      const ackErrorIncident = ocmServer.injectIncident({
        displayId: 'INC-99011',
        summary: 'Checkout webhook retry backlog testing 403 ACK error handling',
        priority: 2,
        state: 'unassigned',
        team: 'devops',
        owner: '-',
        eventSources: ['Prometheus'],
        createdTime: nowIso,
        lastChanged: nowIso,
        events: [
          {
            summary: 'checkout_webhook_retry_backlog',
            severity: 80,
            eventState: 'open',
            resource: { name: 'checkout-webhook-01', application: 'checkout' },
            firstOccurrence: nowIso,
            lastOccurrence: nowIso,
          },
        ],
      });

      const pollRes = await sendMessageFromExtensionPage(popupPage, { type: 'POLL_NOW' });
      expect(pollRes.state?.incidentsById[ackSuccessIncident.id]?.triageBucket).toBe('triggered');
      expect(pollRes.state?.incidentsById[ackErrorIncident.id]?.triageBucket).toBe('triggered');

      const triggeredList = popupPage.locator('ul[aria-label="Triggered incidents"]');
      const ackedList = popupPage.locator('ul[aria-label="Acknowledged incidents"]');
      const successTriggeredRow = triggeredList.locator(
        `li[data-inc-id="${ackSuccessIncident.id}"]`,
      );
      const errorTriggeredRow = triggeredList.locator(`li[data-inc-id="${ackErrorIncident.id}"]`);
      await expect(successTriggeredRow).toBeVisible();
      await expect(errorTriggeredRow).toBeVisible();

      // 3) ACK INC-99010 -> dispatches POST /api/incimgmt/v1/{id} and transitions incident
      const updatesBefore = ocmServer.getUpdateRequests().length;
      await popupPage.getByRole('button', { name: 'Acknowledge INC-99010' }).click();

      const successAckedRow = ackedList.locator(`li[data-inc-id="${ackSuccessIncident.id}"]`);
      await expect(successAckedRow).toBeVisible();
      await expect(successTriggeredRow).toHaveCount(0);
      await expect(successAckedRow).toContainText('@john.doe@example.com');

      const updatesRes = await fetch(`${ocmServer.url}/__control/updates`);
      expect(updatesRes.ok).toBe(true);
      const updatesPayload = ControlUpdatesResponseSchema.parse(await updatesRes.json());
      const newUpdates = updatesPayload.updates.slice(updatesBefore);
      expect(
        newUpdates.some(
          (entry) =>
            entry.incidentId === ackSuccessIncident.id &&
            entry.body['state'] === 'inProgress' &&
            entry.body['team'] === 'a4f98e10-771b-11ef-9c21-0242ac12c210' &&
            entry.body['owner'] === 'john.doe@example.com',
        ),
      ).toBe(true);

      // 4) Toggle 403 on edit-incidents -> Popup surfaces ack-error-banner without dropping incident
      const forbidEditRes = await fetch(`${ocmServer.url}/__control/edit-incidents-status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 403 }),
      });
      expect(forbidEditRes.ok).toBe(true);

      await popupPage.getByRole('button', { name: 'Acknowledge INC-99011' }).click();
      const ackErrorBanner = popupPage.getByTestId('ack-error-banner');
      await expect(ackErrorBanner).toBeVisible();
      await expect(ackErrorBanner).toHaveAttribute('role', 'alert');
      await expect(ackErrorBanner).toContainText('IBM OCM update failed');
      await expect(ackErrorBanner).toContainText('cem.incidents.edit_incidents');

      await expect(errorTriggeredRow).toBeVisible();
      await expect(ackedList.locator(`li[data-inc-id="${ackErrorIncident.id}"]`)).toHaveCount(0);
    } finally {
      await fetch(`${ocmServer.url}/__control/edit-incidents-status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 200 }),
      });
      await sendMessageFromExtensionPage(alertsPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await popupPage.close();
      await alertsPage.close();
    }
  });

  test('removes static host_permissions and default IBM host from manifest and maintains linked/unlinked URL controls', async () => {
    test.setTimeout(30_000);
    const manifestPath = path.resolve(process.cwd(), 'dist', 'manifest.json');
    const manifestText = fs.readFileSync(manifestPath, 'utf8');
    expect(manifestText).not.toContain('oncallmanager.ibm.com');
    const parsedManifest = z.record(z.string(), z.unknown()).parse(JSON.parse(manifestText));
    expect('host_permissions' in parsedManifest).toBe(false);

    const connPage = await context.newPage();
    connPage.on('pageerror', (err) => {
      pageErrors.push(`url-link-conn: ${err.message}`);
    });
    await connPage.setViewportSize({ width: 1280, height: 860 });
    await connPage.goto(`chrome-extension://${extensionId}/src/ui/options/options.html#connection`);

    const initialStateRes = await sendMessageFromExtensionPage(connPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config for URL link E2E test');
    }

    try {
      const apiUrlInput = connPage.locator('#conn-api-base-url');
      const webUrlInput = connPage.locator('#conn-incident-url-template');
      const linkBadge = connPage.getByTestId('web-url-link-badge');
      const linkToggle = connPage.getByTestId('toggle-web-url-link');

      await expect(apiUrlInput).toBeVisible();
      await expect(webUrlInput).toBeVisible();
      await expect(apiUrlInput).toHaveAttribute(
        'placeholder',
        'https://your-ocm-host.example.com/api',
      );
      await expect(webUrlInput).toHaveAttribute(
        'placeholder',
        'https://your-ocm-host.example.com/incidents/{id}',
      );

      // Ensure linked state before testing automatic derivation
      const badgeText = (await linkBadge.textContent())?.trim();
      if (badgeText !== 'Linked to API Base URL') {
        await linkToggle.click();
      }
      await expect(linkBadge).toHaveText('Linked to API Base URL');

      // 1) Editing 1st URL updates 2nd URL automatically while linked
      await apiUrlInput.fill('https://ocm-a.example.com/api');
      await expect(webUrlInput).toHaveValue('https://ocm-a.example.com/incidents/{id}');
      await expect(linkBadge).toHaveText('Linked to API Base URL');

      // 2) Editing 2nd URL does NOT change 1st URL and immediately unlinks them
      await webUrlInput.fill('https://custom-console.example.com/view/{id}');
      await expect(apiUrlInput).toHaveValue('https://ocm-a.example.com/api');
      await expect(linkBadge).toHaveText('Unlinked (custom)');

      // 3) Editing 1st URL after unlinking leaves 2nd URL untouched
      await apiUrlInput.fill('https://ocm-b.example.com/api');
      await expect(webUrlInput).toHaveValue('https://custom-console.example.com/view/{id}');
      await expect(linkBadge).toHaveText('Unlinked (custom)');

      // 4) Clicking "Link to API Base URL" re-links and syncs 2nd URL from 1st URL
      await expect(linkToggle).toHaveText('Link to API Base URL');
      await linkToggle.click();
      await expect(webUrlInput).toHaveValue('https://ocm-b.example.com/incidents/{id}');
      await expect(linkBadge).toHaveText('Linked to API Base URL');

      // 5) Discard draft so zero dirty config persists
      await connPage.getByRole('button', { name: 'Discard' }).click();
      const postDiscardRes = await sendMessageFromExtensionPage(connPage, { type: 'GET_STATE' });
      expect(postDiscardRes.state?.config).toEqual(originalConfig);
    } finally {
      await sendMessageFromExtensionPage(connPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await connPage.close();
    }
  });

  test('configures Current User in Connection & Shift and assigns owner via Current User ACK option in Alerts & Audio and Popup', async () => {
    test.setTimeout(30_000);
    const optionsPage = await context.newPage();
    optionsPage.on('pageerror', (err) => {
      pageErrors.push(`current-user-options: ${err.message}`);
    });
    await optionsPage.setViewportSize({ width: 1280, height: 860 });
    await optionsPage.goto(
      `chrome-extension://${extensionId}/src/ui/options/options.html#connection`,
    );

    const popupPage = await context.newPage();
    popupPage.on('pageerror', (err) => {
      pageErrors.push(`current-user-popup: ${err.message}`);
    });
    await popupPage.setViewportSize({ width: 380, height: 520 });
    await popupPage.goto(`chrome-extension://${extensionId}/src/ui/popup/popup.html`);

    const initialStateRes = await sendMessageFromExtensionPage(optionsPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config for Current User E2E test');
    }

    try {
      // 1) Configure Current User in Connection & Shift via Sync Users
      await optionsPage.getByTestId('conn-sync-users').click();
      await expect(optionsPage.getByTestId('conn-sync-users-status')).toContainText(
        'Synced 4 users',
      );
      await optionsPage
        .getByTestId('conn-current-user-select')
        .selectOption('john.doe@example.com');
      await expect(optionsPage.getByTestId('conn-current-user-input')).toHaveValue(
        'john.doe@example.com',
      );

      await optionsPage.getByRole('button', { name: 'Save Changes' }).click();
      await expect(optionsPage.getByText('Configuration saved locally.')).toBeVisible();

      // 2) Switch to Alerts & Audio -> select Current User owner assignment in IBM ACK Behavior
      await optionsPage.getByRole('button', { name: /Alerts & Audio/i }).click();
      await optionsPage.getByTestId('ack-mode-ibm').check();
      await optionsPage.getByTestId('ack-target-state').selectOption('inProgress');
      await optionsPage.getByTestId('ack-team-action').selectOption('keep');

      const ownerActionSelect = optionsPage.getByTestId('ack-owner-action');
      await expect(ownerActionSelect.locator('option[value="current_user"]')).toHaveText(
        'Assign to current user (John Doe (john.doe@example.com))',
      );
      await ownerActionSelect.selectOption('current_user');

      await expect(optionsPage.getByTestId('ack-current-user-panel')).toBeVisible();
      await expect(optionsPage.getByTestId('ack-current-user-status')).toContainText(
        'John Doe (john.doe@example.com)',
      );

      const previewLocator = optionsPage.getByTestId('ack-payload-preview');
      await expect(previewLocator).toContainText('POST /api/incimgmt/v1/{id} → ');
      const previewText = await previewLocator.innerText();
      const previewJson = previewText.slice('POST /api/incimgmt/v1/{id} → '.length);
      const parsedPreviewPayload = IncidentUpdatePayloadSchema.parse(JSON.parse(previewJson));
      expect(parsedPreviewPayload).toEqual({
        state: 'inProgress',
        owner: 'john.doe@example.com',
      });

      await optionsPage.getByRole('button', { name: 'Save Changes' }).click();
      await expect(optionsPage.getByText('Configuration saved locally.')).toBeVisible();

      // 3) Poll injected Checkout incident in Popup and ACK -> verifies owner: 'john.doe@example.com'
      const nowIso = new Date().toISOString();
      const currentUserIncident = ocmServer.injectIncident({
        displayId: 'INC-99012',
        summary: 'Checkout latency alert testing Current User ACK assignment',
        priority: 2,
        state: 'unassigned',
        team: 'devops',
        owner: '-',
        eventSources: ['Prometheus'],
        createdTime: nowIso,
        lastChanged: nowIso,
        events: [
          {
            summary: 'checkout_current_user_ack_check',
            severity: 80,
            eventState: 'open',
            resource: { name: 'checkout-edge-01', application: 'checkout' },
            firstOccurrence: nowIso,
            lastOccurrence: nowIso,
          },
        ],
      });

      const pollRes = await sendMessageFromExtensionPage(popupPage, { type: 'POLL_NOW' });
      expect(pollRes.state?.incidentsById[currentUserIncident.id]?.triageBucket).toBe('triggered');

      const triggeredList = popupPage.locator('ul[aria-label="Triggered incidents"]');
      const ackedList = popupPage.locator('ul[aria-label="Acknowledged incidents"]');
      const triggeredRow = triggeredList.locator(`li[data-inc-id="${currentUserIncident.id}"]`);
      await expect(triggeredRow).toBeVisible();

      const updatesBefore = ocmServer.getUpdateRequests().length;
      await popupPage.getByRole('button', { name: 'Acknowledge INC-99012' }).click();

      const ackedRow = ackedList.locator(`li[data-inc-id="${currentUserIncident.id}"]`);
      await expect(ackedRow).toBeVisible();
      await expect(triggeredRow).toHaveCount(0);
      await expect(ackedRow).toContainText('@john.doe@example.com');

      const updatesRes = await fetch(`${ocmServer.url}/__control/updates`);
      expect(updatesRes.ok).toBe(true);
      const updatesPayload = ControlUpdatesResponseSchema.parse(await updatesRes.json());
      const newUpdates = updatesPayload.updates.slice(updatesBefore);
      expect(
        newUpdates.some(
          (entry) =>
            entry.incidentId === currentUserIncident.id &&
            entry.body['state'] === 'inProgress' &&
            entry.body['owner'] === 'john.doe@example.com',
        ),
      ).toBe(true);
    } finally {
      await sendMessageFromExtensionPage(optionsPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await popupPage.close();
      await optionsPage.close();
    }
  });

  test('renders multi-siren library, toggles per-sound Play/Stop, persists P1 siren_airhorn, and logs zero runtime errors', async () => {
    test.setTimeout(30_000);
    const pageErrorsBefore = pageErrors.length;
    const swErrorsBefore = serviceWorkerErrors.length;
    const consoleErrors: string[] = [];
    const handleContextConsole = (msg: { type: () => string; text: () => string }): void => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    };
    context.on('console', handleContextConsole);

    const alertsPage = await context.newPage();
    alertsPage.on('pageerror', (err) => {
      pageErrors.push(`siren-library-options: ${err.message}`);
    });
    await alertsPage.setViewportSize({ width: 1280, height: 860 });
    await alertsPage.goto(`chrome-extension://${extensionId}/src/ui/options/options.html#alerts`);

    const initialStateRes = await sendMessageFromExtensionPage(alertsPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config for multi-siren E2E test');
    }

    try {
      const libraryPanel = alertsPage.getByTestId('siren-library-panel');
      await expect(libraryPanel).toBeVisible();
      await expect(libraryPanel).toContainText('7 sirens · 4 chimes');

      const sirenIds = [
        'p1_siren',
        'siren_klaxon',
        'siren_european',
        'siren_wail',
        'siren_pager_beep',
        'siren_radar_pulse',
        'siren_airhorn',
      ] as const;
      const chimeIds = ['p2_urgent', 'p3_chime', 'p4_ping', 'p5_subtle'] as const;

      for (const id of [...sirenIds, ...chimeIds]) {
        const soundBtn = libraryPanel.getByTestId(`test-sound-${id}`);
        await expect(soundBtn).toBeVisible();
        await expect(soundBtn).toHaveAttribute('aria-pressed', 'false');
        await expect(soundBtn).toHaveText('Play');
      }

      const klaxonBtn = libraryPanel.getByTestId('test-sound-siren_klaxon');
      const pagerBtn = libraryPanel.getByTestId('test-sound-siren_pager_beep');

      await klaxonBtn.click();
      await expect(klaxonBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(klaxonBtn).toHaveText('Stop');

      await pagerBtn.click();
      await expect(klaxonBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(klaxonBtn).toHaveText('Play');
      await expect(pagerBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(pagerBtn).toHaveText('Stop');

      await pagerBtn.click();
      await expect(pagerBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(pagerBtn).toHaveText('Play');

      const p1ProfileSelect = alertsPage.getByLabel('P1 Sound Profile');
      await p1ProfileSelect.selectOption('siren_airhorn');
      await expect(p1ProfileSelect).toHaveValue('siren_airhorn');

      const p1PlayBtn = alertsPage.getByTestId('play-priority-sound-1');
      await expect(p1PlayBtn).toBeEnabled();
      await p1PlayBtn.click();
      await expect(p1PlayBtn).toHaveAttribute('aria-pressed', 'true');
      await expect(p1PlayBtn).toHaveText('Stop');

      await p1PlayBtn.click();
      await expect(p1PlayBtn).toHaveAttribute('aria-pressed', 'false');
      await expect(p1PlayBtn).toHaveText('Play');

      await alertsPage.getByRole('button', { name: 'Save Changes' }).click();
      await expect(alertsPage.getByText('Configuration saved locally.')).toBeVisible();

      const persistedState = await sendMessageFromExtensionPage(alertsPage, { type: 'GET_STATE' });
      expect(persistedState.state?.config.priorityAlertMatrix['1'].soundProfile).toBe(
        'siren_airhorn',
      );

      expect(pageErrors.slice(pageErrorsBefore)).toEqual([]);
      expect(serviceWorkerErrors.slice(swErrorsBefore)).toEqual([]);
      expect(consoleErrors).toEqual([]);
    } finally {
      context.off('console', handleContextConsole);
      await sendMessageFromExtensionPage(alertsPage, { type: 'STOP_SIREN' }).catch(() => undefined);
      await sendMessageFromExtensionPage(alertsPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await alertsPage.close();
    }
  });

  test('enforces v1.0.3 security hardening (manifest 1.0.3, HTTPS API/Web URLs, service-worker diagnostics redaction, and constructor team safety)', async () => {
    test.setTimeout(30_000);
    const pageErrorsBefore = pageErrors.length;
    const swErrorsBefore = serviceWorkerErrors.length;

    const manifestPath = path.resolve(process.cwd(), 'dist', 'manifest.json');
    const manifestJson = z
      .object({
        version: z.string(),
        permissions: z.array(z.string()),
      })
      .parse(JSON.parse(fs.readFileSync(manifestPath, 'utf8')));
    expect(manifestJson.version).toBe('1.0.3');
    expect(manifestJson.permissions).not.toContain('proxy');
    expect(manifestJson.permissions).not.toContain('webRequest');
    expect(manifestJson.permissions).not.toContain('webRequestAuthProvider');

    const optionsPage = await context.newPage();
    optionsPage.on('pageerror', (err) => {
      pageErrors.push(`v103-security-options: ${err.message}`);
    });
    await optionsPage.setViewportSize({ width: 1280, height: 860 });
    await optionsPage.goto(
      `chrome-extension://${extensionId}/src/ui/options/options.html#connection`,
    );

    const popupPage = await context.newPage();
    popupPage.on('pageerror', (err) => {
      pageErrors.push(`v103-security-popup: ${err.message}`);
    });
    await popupPage.setViewportSize({ width: 380, height: 520 });
    await popupPage.goto(`chrome-extension://${extensionId}/src/ui/popup/popup.html`);

    const initialStateRes = await sendMessageFromExtensionPage(optionsPage, { type: 'GET_STATE' });
    const originalConfig = initialStateRes.state?.config;
    if (originalConfig === undefined) {
      throw new Error('Expected initial runtime config for v1.0.3 security E2E test');
    }

    try {
      // L4: Reject cleartext remote HTTP API Base URL and Incident Web UI URL Template
      const apiUrlInput = optionsPage.locator('#conn-api-base-url');
      await apiUrlInput.fill('http://remote-ocm.example.com/api');
      await expect(apiUrlInput).toHaveAttribute('aria-invalid', 'true');
      await expect(optionsPage.getByTestId('conn-api-url-error')).toBeVisible();

      const webUrlInput = optionsPage.locator('#conn-incident-url-template');
      await webUrlInput.fill('http://phish.example.com/incidents/{id}');
      await expect(webUrlInput).toHaveAttribute('aria-invalid', 'true');
      await expect(optionsPage.getByTestId('conn-web-url-error')).toBeVisible();
      await optionsPage.getByRole('button', { name: 'Discard' }).click();

      // L2: Service-worker EXPORT_DIAGNOSTICS redacts real stored API password & key name
      const diagRes = await sendMessageFromExtensionPage(optionsPage, {
        type: 'EXPORT_DIAGNOSTICS',
      });
      expect(diagRes.type).toBe('EXPORT_DIAGNOSTICS');
      if (diagRes.type === 'EXPORT_DIAGNOSTICS') {
        expect(diagRes.diagnosticsJson).not.toContain(DEFAULT_MOCK_OCM_PASSWORD);
        expect(diagRes.diagnosticsJson).not.toContain(DEFAULT_MOCK_OCM_USERNAME);
      }

      // M4: Incident with team: 'constructor' renders cleanly without prototype pollution or ErrorBoundary
      const nowIso = new Date().toISOString();
      const protoIncident = ocmServer.injectIncident({
        displayId: 'INC-99099',
        summary: 'Checkout prototype guard incident with constructor team name',
        priority: 2,
        state: 'unassigned',
        team: 'constructor',
        owner: '-',
        eventSources: ['Prometheus'],
        createdTime: nowIso,
        lastChanged: nowIso,
        events: [
          {
            summary: 'checkout_constructor_team_guard_check',
            severity: 80,
            eventState: 'open',
            resource: { name: 'checkout-proto-01', application: 'checkout' },
            firstOccurrence: nowIso,
            lastOccurrence: nowIso,
          },
        ],
      });

      const pollRes = await sendMessageFromExtensionPage(popupPage, { type: 'POLL_NOW' });
      expect(pollRes.state?.incidentsById[protoIncident.id]?.triageBucket).toBe('triggered');

      const triggeredList = popupPage.locator('ul[aria-label="Triggered incidents"]');
      const protoRow = triggeredList.locator(`li[data-inc-id="${protoIncident.id}"]`);
      await expect(protoRow).toBeVisible();
      await expect(protoRow).toContainText('INC-99099');
      await expect(protoRow).toContainText('constructor');
      await expect(popupPage.getByTestId('app-error-boundary')).toHaveCount(0);

      expect(pageErrors.slice(pageErrorsBefore)).toEqual([]);
      expect(serviceWorkerErrors.slice(swErrorsBefore)).toEqual([]);
    } finally {
      await sendMessageFromExtensionPage(optionsPage, {
        type: 'UPDATE_CONFIG',
        config: originalConfig,
      });
      await popupPage.close();
      await optionsPage.close();
    }
  });
});
