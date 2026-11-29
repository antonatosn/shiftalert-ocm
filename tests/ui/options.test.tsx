import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import {
  createDefaultConfig,
  createDefaultNotificationHealth,
  createDefaultWatchdogState,
} from '../../src/shared/schemas.js';
import type {
  DiagnosticsResult,
  ExtensionConfig,
  ExtensionRequest,
  ExtensionRuntimeState,
  LocalIncidentRecord,
  NotificationHealth,
  PollLogEntry,
  ProxyControlLevel,
} from '../../src/shared/types.js';
import { OptionsApp } from '../../src/ui/options/OptionsApp.js';

function createSampleLocalIncidents(): Record<string, LocalIncidentRecord> {
  return {
    '11111111-1111-1111-1111-111111111111': {
      incident: {
        id: '11111111-1111-1111-1111-111111111111',
        displayId: 'INC-94821',
        summary: 'Checkout PostgreSQL pool exhausted in eu-de',
        priority: 1,
        state: 'assignedToTeam',
        owner: '-',
        team: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
        createdTime: '2026-11-29T16:00:00Z',
        eventSources: ['Prometheus', 'Envoy'],
        resource: { name: 'prod-checkout-db-01', service: 'checkout-db' },
      },
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: '2026-11-29T16:00:05Z',
      lastAlertedAt: '2026-11-29T16:00:05Z',
      cachedEvents: [
        {
          summary: 'pgbouncer_pool_waiting_clients > 250',
          severity: 100,
          flapping: true,
          resource: { name: 'prod-checkout-db-01', service: 'checkout-db' },
        },
      ],
      notes: [],
    },
    '22222222-2222-1122-2222-222222222222': {
      incident: {
        id: '22222222-2222-1122-2222-222222222222',
        displayId: 'INC-94819',
        summary: 'Staging redis cache key evictions',
        priority: 4,
        state: 'assignedToIndividual',
        owner: 'maria.s',
        team: 'devops',
        createdTime: '2026-11-29T15:50:00Z',
        eventSources: ['Datadog'],
        resource: { name: 'staging-cache-01', service: 'staging-redis' },
      },
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: '2026-11-29T15:50:10Z',
      lastAlertedAt: null,
      cachedEvents: [
        {
          summary: 'evicted_keys > 1200',
          severity: 40,
          flapping: false,
          resource: { name: 'staging-cache-01', service: 'staging-redis' },
        },
      ],
      notes: [],
    },
  };
}

function createSamplePollLogs(): PollLogEntry[] {
  return [
    {
      id: 'log-1',
      timestamp: '2026-11-29T16:34:30.000Z',
      endpoint: '/api/incidentquery/v2',
      proxyMode: 'scoped',
      httpStatus: 200,
      latencyMs: 138,
      incidentCount: 2,
      ok: true,
    },
    {
      id: 'log-304',
      timestamp: '2026-11-29T16:34:25.000Z',
      endpoint: '/api/incidentquery/v2',
      proxyMode: 'scoped',
      httpStatus: 304,
      latencyMs: 19,
      incidentCount: 0,
      ok: true,
      notModified: true,
    },
    {
      id: 'log-2',
      timestamp: '2026-11-29T16:34:00.000Z',
      endpoint: '/api/incidentquery/v2',
      proxyMode: 'scoped',
      httpStatus: 407,
      latencyMs: 392,
      incidentCount: 0,
      ok: false,
      errorCategory: 'proxy_auth',
      errorMessage: 'Proxy auth failed for Basic dXNlcjpzZWNyZXQ=',
    },
  ];
}

function createSampleState(overrides?: Partial<ExtensionRuntimeState>): ExtensionRuntimeState {
  const baseConfig = createDefaultConfig();
  const config: ExtensionConfig = {
    ...baseConfig,
    apiKeyName: 'sre-watcher-prod',
    teamAliases: {
      'a4f98e10-771b-11ef-9c21-0242ac12c210': 'Payments SRE',
      devops: 'Core Platform',
    },
    alertRules: [
      {
        id: 'rule-1',
        name: 'Critical Production Services',
        enabled: true,
        rootGroup: {
          kind: 'group',
          id: 'grp-root-1',
          combinator: 'ALL',
          items: [
            {
              kind: 'condition',
              id: 'cond-1',
              field: 'priority',
              operator: '<=',
              value: '2',
            },
            {
              kind: 'group',
              id: 'grp-sub-1',
              combinator: 'ANY',
              items: [
                {
                  kind: 'condition',
                  id: 'cond-2',
                  field: 'service',
                  operator: 'contains',
                  value: 'checkout',
                },
                {
                  kind: 'condition',
                  id: 'cond-3',
                  field: 'team',
                  operator: 'is',
                  value: 'Payments SRE',
                },
              ],
            },
          ],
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
  };

  return {
    config,
    hasSecrets: {
      apiKeyPassword: true,
      proxyPassword: false,
    },
    incidentsById: createSampleLocalIncidents(),
    watchdog: createDefaultWatchdogState(),
    notificationHealth: {
      ...createDefaultNotificationHealth(),
      platform: 'win',
      checkedAt: '2026-11-29T16:30:00.000Z',
    },
    pollLogs: createSamplePollLogs(),
    cachedIncidentAttributes: [
      {
        name: 'state',
        attribute: 'state',
        type: 'string',
        operators: ['==', '!=', 'in', 'not in'],
      },
      {
        name: 'priority',
        attribute: 'priority',
        type: 'number',
        operators: ['==', '!=', '<=', '>='],
      },
    ],
    cachedEventAttributes: [
      {
        name: 'severity',
        attribute: 'severity',
        type: 'number',
        operators: ['>=', '<=', '=='],
      },
    ],
    ...overrides,
  };
}

interface ChromeMockHarness {
  readonly requests: ExtensionRequest[];
  readonly setProxyConflict: (level: ProxyControlLevel | undefined) => void;
  readonly setNotificationHealth: (health: NotificationHealth) => void;
  readonly setState: (next: ExtensionRuntimeState) => void;
  readonly triggerStorageChange: (areaName?: 'local' | 'session') => void;
  readonly permissionsContains: ReturnType<typeof vi.fn>;
  readonly permissionsRequest: ReturnType<typeof vi.fn>;
  readonly sendMessage: ReturnType<typeof vi.fn>;
}

function installChromeMock(initialState: ExtensionRuntimeState): ChromeMockHarness {
  let state = initialState;
  let proxyConflict: ProxyControlLevel | undefined;
  let health = initialState.notificationHealth;
  const requests: ExtensionRequest[] = [];
  const storageListeners = new Set<
    (changes: Record<string, chrome.storage.StorageChange>, areaName: string) => void
  >();

  const permissionsContains = vi.fn().mockResolvedValue(false);
  const permissionsRequest = vi.fn().mockResolvedValue(true);

  const sendMessage = vi.fn((rawReq: unknown): Promise<unknown> => {
    const req = rawReq as ExtensionRequest;
    requests.push(req);

    switch (req.type) {
      case 'GET_STATE':
        return Promise.resolve({ ok: true, type: 'GET_STATE', state });
      case 'POLL_NOW':
        return Promise.resolve({ ok: true, type: 'POLL_NOW', state });
      case 'UPDATE_CONFIG':
        state = { ...state, config: req.config };
        return Promise.resolve({
          ok: true,
          type: 'UPDATE_CONFIG',
          config: req.config,
          ...(proxyConflict !== undefined ? { proxyConflict } : {}),
        });
      case 'UPDATE_SECRETS':
        state = {
          ...state,
          hasSecrets: {
            apiKeyPassword:
              req.secrets.apiKeyPassword !== undefined
                ? req.secrets.apiKeyPassword.length > 0
                : state.hasSecrets.apiKeyPassword,
            proxyPassword:
              req.secrets.proxyPassword !== undefined
                ? req.secrets.proxyPassword.length > 0
                : state.hasSecrets.proxyPassword,
          },
        };
        return Promise.resolve({ ok: true, type: 'UPDATE_SECRETS' });
      case 'TEST_PROXY': {
        const mode = req.proxyConfigOverride?.mode ?? state.config.proxyConfig.mode;
        const diagnostics: DiagnosticsResult = {
          ok: true,
          latencyMs: 156,
          httpStatus: 200,
          endpoint: '/api/incidentquery/v1/incidentattributes',
          proxyMode: mode,
          message: 'Proxy route healthy',
          ...(proxyConflict !== undefined ? { proxyControlStatus: proxyConflict } : {}),
        };
        return Promise.resolve({ ok: true, type: 'TEST_PROXY', diagnostics });
      }
      case 'TEST_CONNECTION': {
        const diagnostics: DiagnosticsResult = {
          ok: true,
          latencyMs: 138,
          httpStatus: 200,
          endpoint: '/api/incidentquery/v1/incidentattributes',
          proxyMode: req.configOverride?.proxyConfig.mode ?? state.config.proxyConfig.mode,
          message: 'Connection OK',
          attributeCount: 24,
        };
        return Promise.resolve({ ok: true, type: 'TEST_CONNECTION', diagnostics });
      }
      case 'CHECK_NOTIFICATION_HEALTH':
        return Promise.resolve({
          ok: true,
          type: 'CHECK_NOTIFICATION_HEALTH',
          notificationHealth: health,
        });
      case 'RUN_DELIVERY_TEST':
        return Promise.resolve({
          ok: true,
          type: 'RUN_DELIVERY_TEST',
          notificationId: 'delivery-test-1',
          notificationHealth: health,
        });
      case 'RECORD_DELIVERY_RESULT':
        health = {
          ...health,
          desktopDeliveryStatus: req.seen ? 'verified' : 'blocked_suspected',
          lastVerifiedAt: req.seen ? '2026-11-29T16:45:00.000Z' : health.lastVerifiedAt,
          issues: req.seen
            ? []
            : ['Desktop notification banner may be suppressed by OS Do Not Disturb'],
        };
        state = { ...state, notificationHealth: health };
        return Promise.resolve({
          ok: true,
          type: 'RECORD_DELIVERY_RESULT',
          notificationHealth: health,
        });
      case 'OPEN_CHROME_NOTIFICATION_SETTINGS':
        return Promise.resolve({ ok: true, type: 'OPEN_CHROME_NOTIFICATION_SETTINGS' });
      case 'PLAY_SIREN':
        return Promise.resolve({ ok: true, type: 'PLAY_SIREN' });
      case 'STOP_SIREN':
        return Promise.resolve({ ok: true, type: 'STOP_SIREN' });
      case 'SIMULATE_ALERT':
        return Promise.resolve({
          ok: true,
          type: 'SIMULATE_ALERT',
          incidentId: 'sim-p1-001',
        });
      case 'VALIDATE_FILTER':
        return Promise.resolve({
          ok: true,
          type: 'VALIDATE_FILTER',
          valid: true,
          matchedCount: 3,
          latencyMs: 142,
          httpStatus: 200,
          message: 'IBM filter validated',
        });
      default:
        return Promise.resolve({ ok: false, error: 'Unsupported in test mock' });
    }
  });

  vi.stubGlobal('chrome', {
    runtime: {
      sendMessage,
    },
    storage: {
      onChanged: {
        addListener: (
          fn: (changes: Record<string, chrome.storage.StorageChange>, areaName: string) => void,
        ) => {
          storageListeners.add(fn);
        },
        removeListener: (
          fn: (changes: Record<string, chrome.storage.StorageChange>, areaName: string) => void,
        ) => {
          storageListeners.delete(fn);
        },
      },
    },
    permissions: {
      contains: permissionsContains,
      request: permissionsRequest,
    },
  });

  return {
    requests,
    setProxyConflict: (level) => {
      proxyConflict = level;
    },
    setNotificationHealth: (nextHealth) => {
      health = nextHealth;
      state = { ...state, notificationHealth: nextHealth };
    },
    setState: (next) => {
      state = next;
      health = next.notificationHealth;
    },
    triggerStorageChange: (areaName = 'local') => {
      for (const listener of storageListeners) {
        listener({}, areaName);
      }
    },
    permissionsContains,
    permissionsRequest,
    sendMessage,
  };
}

describe('Options Studio UI & Accessibility', () => {
  let harness: ChromeMockHarness;

  beforeEach(() => {
    window.location.hash = '';
    document.documentElement.dataset['theme'] = '';
    harness = installChromeMock(createSampleState());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('loads via GET_STATE, deep-links via URL hash, switches theme, discards/saves, and preserves dirty drafts on background updates', async () => {
    window.location.hash = '#proxy';
    const user = userEvent.setup();

    const { container } = render(<OptionsApp />);
    expect(await screen.findByRole('heading', { name: 'Proxy Manager' })).toBeInTheDocument();

    // Switch theme to Light -> Discard -> Dark
    await user.click(screen.getByRole('button', { name: 'Light' }));
    expect(document.documentElement.dataset['theme']).toBe('light');
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Discard' }));
    expect(screen.getByText('Saved')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Dark' }));
    expect(document.documentElement.dataset['theme']).toBe('dark');

    // Hashchange deep-linking to #alerts
    act(() => {
      window.location.hash = '#alerts';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
    expect(
      await screen.findByRole('heading', {
        name: 'Alerts, Desktop Notification Readiness & Audio',
      }),
    ).toBeInTheDocument();

    // Background storage update preserves unsaved theme draft
    const updatedState = createSampleState({
      pollLogs: [
        {
          id: 'log-new',
          timestamp: '2026-11-29T16:40:00.000Z',
          endpoint: '/api/incidentquery/v2',
          proxyMode: 'system',
          httpStatus: 200,
          latencyMs: 95,
          incidentCount: 1,
          ok: true,
        },
      ],
    });
    harness.setState(updatedState);
    act(() => {
      harness.triggerStorageChange('local');
    });

    await waitFor(() => {
      expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
    });

    // Save changes sends UPDATE_CONFIG
    await user.click(screen.getByRole('button', { name: 'Save Changes' }));
    expect(await screen.findByText('Configuration saved locally.')).toBeInTheDocument();
    expect(harness.requests.some((r) => r.type === 'UPDATE_CONFIG')).toBe(true);

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('shows retry state when GET_STATE fails and recovers on retry', async () => {
    harness.sendMessage.mockResolvedValueOnce({ ok: false, error: 'Worker sleeping' });
    const user = userEvent.setup();
    render(<OptionsApp />);

    expect(await screen.findByText('Unable to load Options Studio')).toBeInTheDocument();
    expect(screen.getByText('Worker sleeping')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(
      await screen.findByRole('heading', { name: 'Alert Filters (Mix & Match)' }),
    ).toBeInTheDocument();
  });

  it('builds mix-and-match rules, evaluates live match preview, lints Stage 1 filters, and edits team aliases', async () => {
    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Alert Filters (Mix & Match)' }),
    ).toBeInTheDocument();

    // Initial rule matches INC-94821 (P1 + checkout/Payments SRE), does not match INC-94819 (P4 staging)
    expect(screen.getByTestId('rule-preview-summary')).toHaveTextContent('1/2 matched');

    // Switch preview to built-in sample incidents (4 items) and back
    await user.click(screen.getByRole('button', { name: 'Use Sample Incidents' }));
    expect(screen.getByTestId('rule-preview-summary')).toHaveTextContent('1/4 matched');
    await user.click(screen.getByRole('button', { name: 'Use Loaded Incidents' }));
    expect(screen.getByTestId('rule-preview-summary')).toHaveTextContent('1/2 matched');

    // Add a second rule and configure it to match staging-redis suppress
    await user.click(screen.getByRole('button', { name: '+ Add Rule' }));
    const rule1 = screen.getByTestId('alert-rule-1');
    await user.selectOptions(within(rule1).getByLabelText('Condition field (rule-1-0)'), 'service');
    await user.selectOptions(
      within(rule1).getByLabelText('Condition operator (rule-1-0)'),
      'contains',
    );
    const condVal = within(rule1).getByLabelText('Condition value (rule-1-0)');
    await user.clear(condVal);
    await user.click(condVal);
    await user.paste('staging');

    await user.selectOptions(
      within(rule1).getByLabelText('Rule action (Custom Rule #2)'),
      'suppress',
    );

    expect(screen.getByTestId('rule-preview-summary')).toHaveTextContent('2/2 matched');
    expect(screen.getByText(/Suppress \/ Mute \(Custom Rule #2\)/)).toBeInTheDocument();

    // Add condition, add nested group & switch combinator, toggle NOT, then remove group
    await user.click(within(rule1).getByRole('button', { name: '+ Condition' }));
    await user.click(within(rule1).getByRole('button', { name: /Remove condition 2/ }));
    await user.click(within(rule1).getByRole('button', { name: '+ Nested Group' }));
    const nestedComb = within(rule1).getByLabelText(/Nested group combinator/);
    await user.selectOptions(nestedComb, 'ALL');
    await user.click(within(rule1).getByLabelText(/Invert group \(rule-1\)/));
    await user.click(within(rule1).getByRole('button', { name: 'Remove Group' }));

    // Move rule up, disable, then delete it
    await user.click(within(rule1).getByRole('button', { name: /Move rule Custom Rule #2 up/ }));
    await user.click(screen.getByLabelText('Enable rule Custom Rule #2'));
    await user.click(
      within(screen.getByTestId('alert-rule-0')).getByRole('button', {
        name: /Delete rule Custom Rule #2/,
      }),
    );
    expect(screen.getByTestId('rule-preview-summary')).toHaveTextContent('1/2 matched');

    // Stage 1 IBM Swagger incident_filter live linting
    const filterInput = screen.getByLabelText(/Stage 1 Server/i);
    await user.clear(filterInput);
    await user.click(filterInput);
    await user.paste("(state == 'unassigned') and priority == 1");
    expect(screen.getByTestId('incident-filter-validation')).toHaveTextContent(/Invalid:/);
    expect(screen.getByTestId('incident-filter-validation')).toHaveTextContent(/parentheses/i);

    await user.clear(filterInput);
    await user.click(filterInput);
    await user.paste("state == 'unassigned' or priority == 1 and team == 'devops'");
    expect(screen.getByTestId('incident-filter-validation')).toHaveTextContent(
      /cannot mix "or" and "and"/i,
    );

    await user.clear(filterInput);
    await user.click(filterInput);
    await user.paste("state=='unassigned'");
    expect(screen.getByTestId('incident-filter-validation')).toHaveTextContent(/space/i);

    await user.clear(filterInput);
    await user.click(filterInput);
    await user.paste("state != 'closed' and priority <= 2");
    expect(screen.getByTestId('incident-filter-validation')).toHaveTextContent(
      /Valid IBM Swagger 2\.0 incident_filter/,
    );

    // Stage 1 Presets, Attributes Reference, and Test Filter on IBM
    await user.click(screen.getByRole('button', { name: 'P1 & P2' }));
    expect(filterInput).toHaveValue('priority == 1 or priority == 2');

    await user.click(screen.getByRole('button', { name: 'Attributes Reference' }));
    const attrPanel = screen.getByTestId('attributes-reference-panel');
    await user.click(within(attrPanel).getByRole('button', { name: 'state' }));
    expect(filterInput).toHaveValue("priority == 1 or priority == 2 or state == ''");

    await user.click(screen.getByRole('button', { name: 'Test Filter on IBM' }));
    expect(await screen.findByTestId('ibm-filter-test-result')).toHaveTextContent(
      'IBM 200 OK · 3 matched · 142ms',
    );

    // Event filters 1..5
    await user.selectOptions(screen.getByLabelText('Event filter combiner'), 'or');
    await user.click(screen.getByRole('button', { name: '+ Add Event Filter' }));
    const evInput = screen.getByLabelText('event_filter_1');
    await user.click(evInput);
    await user.paste('severity >= 80');
    expect(screen.getByTestId('event-filter-validation')).toHaveTextContent(/Valid event filters/);
    await user.click(screen.getByRole('button', { name: 'Remove event_filter_1' }));

    // Team Alias editor: auto-populate for group name, blank for UUID, invalid hint, and Check on IBM
    const newGroupInput = screen.getByLabelText('New team group ID');
    const newAliasInput = screen.getByLabelText('New team friendly alias');

    fireEvent.change(newGroupInput, { target: { value: "bad'quote" } });
    expect(screen.getByTestId('new-group-invalid-hint')).toBeInTheDocument();

    fireEvent.change(newGroupInput, {
      target: { value: 'bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb' },
    });
    expect(newAliasInput).toHaveValue('');

    fireEvent.change(newGroupInput, { target: { value: 'team-edge-1' } });
    expect(newAliasInput).toHaveValue('team-edge-1');

    await user.clear(newAliasInput);
    await user.click(newAliasInput);
    await user.paste('Edge Gateway SRE');
    await user.click(screen.getByRole('button', { name: '+ Add Alias' }));
    expect(screen.getByDisplayValue('Edge Gateway SRE')).toBeInTheDocument();

    // Verify kind/verification tags and Check on IBM button inside the Team group aliases table
    const aliasTable = screen.getByRole('table', { name: 'Team group aliases' });
    expect(within(aliasTable).getByText('UUID')).toBeInTheDocument();
    expect(within(aliasTable).getAllByText(/Verified · 1 in queue/).length).toBeGreaterThan(0);
    const checkButtons = within(aliasTable).getAllByRole('button', { name: 'Check on IBM' });
    expect(checkButtons.length).toBeGreaterThan(0);
    if (checkButtons[0] !== undefined) {
      await user.click(checkButtons[0]);
      expect(await within(aliasTable).findByText('IBM OK · 3 matched (30d)')).toBeInTheDocument();
    }

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('surfaces unmapped observed IBM teams quick-add strip and handles 0 matched Check on IBM', async () => {
    const base = createSampleState();
    const stateWithObserved = createSampleState({
      config: {
        ...base.config,
        teamAliases: {},
      },
    });
    harness.setState(stateWithObserved);

    const user = userEvent.setup();
    const { container } = render(<OptionsApp initialState={stateWithObserved} />);

    const strip = screen.getByTestId('observed-teams-strip');
    expect(strip).toHaveTextContent('Observed in IBM Queue:');

    // Clicking non-UUID observed team chip adds it directly with alias = name
    await user.click(within(strip).getByRole('button', { name: /devops \(1\)/ }));
    expect(screen.getByLabelText('Team group ID row 1')).toHaveValue('devops');
    expect(screen.getByLabelText('Friendly alias row 1')).toHaveValue('devops');

    // Clicking UUID observed team chip pre-fills group ID input with blank alias
    await user.click(
      within(screen.getByTestId('observed-teams-strip')).getByRole('button', {
        name: /a4f98e10-771b-11ef-9c21-0242ac12c210/,
      }),
    );
    expect(screen.getByLabelText('New team group ID')).toHaveValue(
      'a4f98e10-771b-11ef-9c21-0242ac12c210',
    );
    expect(screen.getByLabelText('New team friendly alias')).toHaveValue('');

    // Check on IBM returning 0 matched
    harness.sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'VALIDATE_FILTER',
      valid: true,
      matchedCount: 0,
      latencyMs: 88,
      httpStatus: 200,
      message: 'No matches',
    });
    await user.click(screen.getByRole('button', { name: 'Check on IBM' }));
    expect(await screen.findByText('IBM 0 matched (30d)')).toBeInTheDocument();

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('supports all 4 proxy modes, PAC preview + validation, reverse proxy permissions/headers, conflict banner, and Test Proxy Route', async () => {
    window.location.hash = '#proxy';
    harness.setProxyConflict('controlled_by_other_extensions');
    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(await screen.findByRole('heading', { name: 'Proxy Manager' })).toBeInTheDocument();

    // Switch to Scoped PAC -> verify live PAC preview
    await user.click(screen.getByRole('radio', { name: /Scoped PAC/ }));
    expect(screen.getByTestId('pac-script-preview')).toHaveTextContent(
      'SOCKS5 proxy.corp.internal:1080',
    );
    expect(screen.getByTestId('pac-script-preview')).toHaveTextContent('oncallmanager.ibm.com');

    await user.selectOptions(screen.getByLabelText('Proxy Scheme'), 'HTTP');
    const hostInput = screen.getByLabelText('Proxy Host');
    await user.clear(hostInput);
    await user.click(hostInput);
    await user.paste('swg.internal');
    expect(screen.getByTestId('pac-script-preview')).toHaveTextContent('PROXY swg.internal:1080');

    // Invalid host shows inline PAC validation error
    await user.clear(hostInput);
    await user.click(hostInput);
    await user.paste('bad;host');
    expect(screen.getByTestId('pac-validation-error')).toBeInTheDocument();

    await user.clear(hostInput);
    await user.click(hostInput);
    await user.paste('swg.internal');

    const bypassInput = screen.getByLabelText(/Bypass List/);
    await user.click(bypassInput);
    await user.paste('localhost, 127.0.0.1');
    expect(screen.getByTestId('pac-script-preview')).toHaveTextContent('localhost');

    await user.click(screen.getByLabelText('407 Proxy Username (optional)'));
    await user.paste('corp\\anton');
    const proxyPw = screen.getByLabelText('407 Proxy Password (optional)');
    await user.click(proxyPw);
    await user.paste('proxy-pass-1');
    await user.click(screen.getByRole('button', { name: 'Show proxy password' }));
    expect(proxyPw).toHaveAttribute('type', 'text');

    // Test Proxy Route triggers conflict banner when controlled_by_other_extensions is returned
    await user.click(screen.getByRole('button', { name: 'Test Proxy Route' }));
    expect(await screen.findByTestId('proxy-conflict-banner')).toBeInTheDocument();
    expect(screen.getByTestId('proxy-test-result')).toHaveTextContent('200 OK · 156ms');

    // Switch to PAC URL
    await user.click(screen.getByRole('radio', { name: /PAC URL/ }));
    expect(screen.getByLabelText('Corporate PAC File URL')).toHaveValue(
      'https://pac.corp.internal/proxy.pac',
    );

    // Switch to Reverse Proxy -> test custom headers + dynamic host permission request
    await user.click(screen.getByRole('radio', { name: /Reverse Proxy/ }));
    const relayUrl = screen.getByLabelText('Reverse Proxy / Gateway API Base URL');
    await user.clear(relayUrl);
    await user.click(relayUrl);
    await user.paste('https://ocm-relay.corp.internal/api');

    await user.click(screen.getByRole('button', { name: 'Request Host Permission' }));
    await waitFor(() => {
      expect(harness.permissionsRequest).toHaveBeenCalledWith({
        origins: ['https://ocm-relay.corp.internal/*'],
      });
    });

    await user.click(screen.getByLabelText('New custom header name'));
    await user.paste('X-Relay-Secret');
    await user.click(screen.getByLabelText('New custom header value'));
    await user.paste('secret-header-val');
    await user.click(screen.getByRole('button', { name: '+ Add Header' }));
    expect(screen.getByDisplayValue('X-Relay-Secret')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Reveal Values' }));
    expect(screen.getByLabelText('Custom header value 1')).toHaveAttribute('type', 'text');

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('manages connection credentials, session-only toggle, validation, and Test Connection & Sync Attributes', async () => {
    window.location.hash = '#connection';
    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Connection, Auth & Shift Metadata' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'ShiftAlert · Options Studio' }),
    ).toBeInTheDocument();
    expect(screen.getByTestId('unofficial-disclaimer')).toHaveTextContent(
      'Not affiliated with, endorsed by, or sponsored by IBM.',
    );

    const pwInput = screen.getByLabelText('API Key Password');
    expect(pwInput).toHaveAttribute('type', 'password');
    await user.click(pwInput);
    await user.paste('my-ibm-secret-key');
    await user.click(screen.getByRole('button', { name: 'Show API key password' }));
    expect(pwInput).toHaveAttribute('type', 'text');

    await user.click(screen.getByLabelText(/Session-Only Secrets/));
    const pollSelect = screen.getByLabelText('Poll Interval');
    expect(pollSelect).toHaveValue('30');
    expect(screen.queryByTestId('fast-poll-note')).not.toBeInTheDocument();

    await user.selectOptions(pollSelect, '5');
    expect(screen.getByTestId('fast-poll-note')).toHaveTextContent(
      'Fast poll (5s): offscreen timer + 30s MV3 alarm watchdog · session cache & 304 ETag · auto-backs off on 429.',
    );

    await user.selectOptions(pollSelect, '15');
    expect(screen.getByTestId('fast-poll-note')).toHaveTextContent('Fast poll (15s):');

    await user.selectOptions(pollSelect, '60');
    expect(screen.queryByTestId('fast-poll-note')).not.toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText(/Lookback Window/), '336');
    await user.click(screen.getByLabelText(/On-Call Status/));

    await user.click(screen.getByRole('button', { name: 'Test Connection & Sync Attributes' }));
    expect(await screen.findByTestId('connection-test-result')).toHaveTextContent(
      '200 OK · 138ms · 24 attributes synced',
    );

    await user.click(screen.getByRole('button', { name: 'Save Changes' }));
    expect(await screen.findByText('Configuration saved locally.')).toBeInTheDocument();

    const updateSecretsReq = harness.requests.find((r) => r.type === 'UPDATE_SECRETS');
    expect(updateSecretsReq).toBeDefined();
    if (updateSecretsReq?.type === 'UPDATE_SECRETS') {
      expect(updateSecretsReq.secrets.apiKeyPassword).toBe('my-ibm-secret-key');
    }

    // Invalid URL triggers validation error on save
    const urlInput = screen.getByLabelText('API Base URL');
    await user.clear(urlInput);
    await user.click(urlInput);
    await user.paste('not-a-valid-url');
    await user.click(screen.getByRole('button', { name: 'Save Changes' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Validation error/);

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('renders Desktop Notification & DND readiness, interactive delivery confirmation, OS guide switching (Windows/macOS/ChromeOS), priority matrix, and P1 simulation', async () => {
    window.location.hash = '#alerts';
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', {
        name: 'Alerts, Desktop Notification Readiness & Audio',
      }),
    ).toBeInTheDocument();

    // Defaults to detected OS ('win')
    expect(screen.getByTestId('os-guide-win')).toBeInTheDocument();
    expect(screen.getByText('ms-settings:notifications')).toBeInTheDocument();
    expect(screen.getByText('ms-settings:quiethours')).toBeInTheDocument();

    // Copy Windows ms-settings command
    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    const firstCopy = copyButtons[0];
    expect(firstCopy).toBeDefined();
    if (firstCopy !== undefined) {
      await user.click(firstCopy);
      await waitFor(() => {
        expect(writeText).toHaveBeenCalledWith('ms-settings:notifications');
      });
    }

    // Switch OS guides: macOS and ChromeOS
    await user.click(screen.getByRole('button', { name: 'macOS' }));
    expect(screen.getByTestId('os-guide-mac')).toBeInTheDocument();
    expect(screen.getByTestId('os-guide-mac')).toHaveTextContent(/Persistent Alerts/);

    await user.click(screen.getByRole('button', { name: 'ChromeOS' }));
    const crosGuide = screen.getByTestId('os-guide-cros');
    expect(crosGuide).toBeInTheDocument();
    expect(crosGuide).toHaveTextContent(/Quick Settings/);

    // Open Chrome Notification Settings + Refresh Health
    await user.click(screen.getByRole('button', { name: 'Open Chrome Notification Settings' }));
    expect(harness.requests.some((r) => r.type === 'OPEN_CHROME_NOTIFICATION_SETTINGS')).toBe(true);
    await user.click(screen.getByRole('button', { name: 'Refresh Health' }));

    // Interactive Desktop Delivery test: No -> blocked_suspected; Yes -> verified
    await user.click(screen.getByRole('button', { name: 'Test Desktop Delivery' }));
    expect(await screen.findByTestId('delivery-confirm-prompt')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: "No, I didn't see it" }));
    expect(await screen.findByTestId('delivery-status-message')).toHaveTextContent(
      /OS Focus Assist \/ DND suppression suspected/,
    );
    expect(screen.getByTestId('notification-health-panel')).toHaveTextContent(
      /Blocked \/ DND Suspected/,
    );

    await user.click(screen.getByRole('button', { name: 'Test Desktop Delivery' }));
    await user.click(await screen.findByRole('button', { name: 'Yes, I saw it' }));
    expect(await screen.findByTestId('delivery-status-message')).toHaveTextContent(
      'Desktop notification delivery verified.',
    );

    // Priority matrix & Simulate P1 Alert & Preview Siren
    const p3Focus = screen.getByLabelText('P3 Focus Window');
    await user.click(p3Focus);
    expect(p3Focus).toBeChecked();

    await user.click(screen.getByRole('button', { name: 'Preview Siren (3s)' }));
    expect(await screen.findByRole('button', { name: 'Stop Siren' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Stop Siren' }));

    await user.click(screen.getByRole('button', { name: 'Simulate P1 Alert' }));
    expect(await screen.findByTestId('simulate-alert-status')).toHaveTextContent('sim-p1-001');

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('renders poll telemetry table, runs Poll Now, and redacts all secrets in Preview & Download Redacted JSON', async () => {
    const origCreateDescriptor = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
    const origRevokeDescriptor = Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL');
    const createObjectUrl = vi.fn().mockReturnValue('blob:mock-diag');
    const revokeObjectUrl = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', {
      configurable: true,
      writable: true,
      value: createObjectUrl,
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      configurable: true,
      writable: true,
      value: revokeObjectUrl,
    });

    try {
      const user = userEvent.setup();
      const { container } = render(<OptionsApp />);

      // Wait for GET_STATE render before navigating
      const connNav = await screen.findByRole('button', { name: 'Connection & Shift' });
      await user.click(connNav);
      const apiPw = screen.getByLabelText('API Key Password');
      await user.click(apiPw);
      await user.paste('super-top-secret-password');

      // Navigate to Diagnostics
      await user.click(screen.getByRole('button', { name: 'Diagnostics' }));
      expect(
        await screen.findByRole('heading', { name: 'Poll Telemetry & Diagnostics' }),
      ).toBeInTheDocument();

      expect(screen.getByText('16:34:30 UTC')).toBeInTheDocument();
      expect(screen.getByText('304 Cached')).toBeInTheDocument();
      expect(screen.getByText('407 proxy_auth')).toBeInTheDocument();

      await user.click(screen.getByRole('button', { name: 'Poll Now' }));
      expect(await screen.findByText('Manual poll completed.')).toBeInTheDocument();

      // Preview Redacted JSON
      await user.click(screen.getByRole('button', { name: 'Preview Redacted JSON' }));
      const preview = screen.getByTestId('redacted-json-preview');
      expect(preview).toHaveTextContent('[REDACTED]');
      expect(preview).not.toHaveTextContent('super-top-secret-password');
      expect(preview).not.toHaveTextContent('dXNlcjpzZWNyZXQ=');

      // Download Redacted JSON
      const anchorClickSpy = vi
        .spyOn(HTMLAnchorElement.prototype, 'click')
        .mockImplementation(() => undefined);
      await user.click(screen.getByRole('button', { name: 'Download Redacted JSON' }));
      expect(createObjectUrl).toHaveBeenCalledTimes(1);
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectUrl).toHaveBeenCalledWith('blob:mock-diag');

      expect(await axe(container)).toHaveNoViolations();
    } finally {
      if (origCreateDescriptor !== undefined) {
        Object.defineProperty(URL, 'createObjectURL', origCreateDescriptor);
      } else {
        Reflect.deleteProperty(URL, 'createObjectURL');
      }
      if (origRevokeDescriptor !== undefined) {
        Object.defineProperty(URL, 'revokeObjectURL', origRevokeDescriptor);
      } else {
        Reflect.deleteProperty(URL, 'revokeObjectURL');
      }
    }
  }, 15000);

  it('covers empty states, rule reordering/legacy groups/team alias editing, and save error handling', async () => {
    const emptyState = createSampleState({
      watchdog: {
        ...createDefaultWatchdogState(),
        status: 'degraded',
        lastSuccessAt: '2026-11-29T16:15:00.000Z',
      },
      incidentsById: {},
      pollLogs: [],
      hasSecrets: { apiKeyPassword: false, proxyPassword: false },
      config: {
        ...createDefaultConfig(),
        sessionOnlySecrets: true,
        pollIntervalSeconds: 45,
        lookbackHours: 48,
        serverIncidentFilter: '',
        teamAliases: {},
        alertRules: [],
        proxyConfig: {
          mode: 'reverse',
          customBaseUrl: 'https://relay.internal/api',
          customHeaderNames: ['X-Token'],
        },
      },
    });
    harness.setState(emptyState);
    const user = userEvent.setup();
    render(<OptionsApp initialState={emptyState} />);

    expect(screen.getByText('Secrets: storage.session only')).toBeInTheDocument();
    expect(screen.getByText('No mix-and-match alert rules configured.')).toBeInTheDocument();
    expect(screen.getByText('No team aliases configured yet.')).toBeInTheDocument();
    expect(screen.getByTestId('incident-filter-validation')).toHaveTextContent(/Empty/);

    // Add 2 rules, test legacy/nested fields, move down, change action presets
    await user.click(screen.getByRole('button', { name: '+ Add Rule' }));
    await user.click(screen.getByRole('button', { name: '+ Add Rule' }));
    const rule0 = screen.getByTestId('alert-rule-0');
    fireEvent.change(within(rule0).getByLabelText('Rule name (1)'), {
      target: { value: 'Renamed First Rule' },
    });
    await user.selectOptions(
      within(rule0).getByLabelText('Rule action (Renamed First Rule)'),
      'p1_siren_window',
    );
    await user.selectOptions(
      within(rule0).getByLabelText('Rule action (Renamed First Rule)'),
      'toast_only',
    );
    await user.click(
      within(rule0).getByRole('button', { name: /Move rule Renamed First Rule down/ }),
    );

    // Add & edit & remove team alias
    fireEvent.change(screen.getByLabelText('New team group ID'), { target: { value: 'g1' } });
    fireEvent.change(screen.getByLabelText('New team friendly alias'), {
      target: { value: 'SRE One' },
    });
    await user.click(screen.getByRole('button', { name: '+ Add Alias' }));
    fireEvent.change(screen.getByLabelText('Team group ID row 1'), {
      target: { value: 'g1-edited' },
    });
    fireEvent.change(screen.getByLabelText('Friendly alias row 1'), {
      target: { value: 'SRE Updated' },
    });
    expect(screen.getByDisplayValue('SRE Updated')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Remove' }));
    expect(screen.getByText('No team aliases configured yet.')).toBeInTheDocument();

    // Navigate to Diagnostics empty state & fail POLL_NOW
    window.location.hash = '#diagnostics';
    act(() => {
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
    expect(await screen.findByText(/No poll telemetry recorded yet/)).toBeInTheDocument();
    expect(screen.getByText(/Last success: 16:15:00 UTC/)).toBeInTheDocument();

    harness.sendMessage.mockResolvedValueOnce({ ok: false, error: 'Poll failed offline' });
    await user.click(screen.getByRole('button', { name: 'Poll Now' }));
    expect(await screen.findByText('Poll failed: Poll failed offline')).toBeInTheDocument();

    // Navigate to Connection via hash, test custom intervals, error TEST_CONNECTION, and save failure
    window.location.hash = '#connection';
    act(() => {
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
    expect(await screen.findByText('45s (custom)')).toBeInTheDocument();
    expect(screen.getByText('48h (custom)')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Incident Web UI URL Template/), {
      target: { value: 'https://ocm.internal/i/{id}' },
    });
    fireEvent.change(screen.getByLabelText('Shift Label'), {
      target: { value: 'Backup until Fri 09:00 UTC' },
    });

    harness.sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'TEST_CONNECTION',
      diagnostics: {
        ok: false,
        latencyMs: 42,
        httpStatus: 401,
        endpoint: '/api/incidentquery/v1/incidentattributes',
        proxyMode: 'reverse',
        errorCategory: 'auth',
        message: 'Unauthorized API key',
      },
    });
    await user.click(screen.getByRole('button', { name: 'Test Connection & Sync Attributes' }));
    expect(await screen.findByTestId('connection-test-result')).toHaveTextContent(
      '[auth] HTTP 401',
    );

    harness.sendMessage.mockResolvedValueOnce({ ok: false, error: 'Save transport failure' });
    await user.click(screen.getByRole('button', { name: 'Save Changes' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Save transport failure');
  }, 15000);

  it('covers Proxy error states, Reverse header removal, System mode, and Alerts error/denied/matrix controls', async () => {
    const customState = createSampleState({
      watchdog: { ...createDefaultWatchdogState(), status: 'offline' },
      hasSecrets: { apiKeyPassword: true, proxyPassword: true },
      notificationHealth: {
        ...createDefaultNotificationHealth(),
        platform: 'mac',
        chromePermissionLevel: 'denied',
        hasNotificationsPermission: false,
        hasHostPermission: false,
        desktopDeliveryStatus: 'verified',
        lastVerifiedAt: '2026-11-29T16:00:00.000Z',
        issues: ['Chrome notification permission is denied'],
      },
      pollLogs: [
        {
          id: 'err-null-status',
          timestamp: 'not-a-date',
          endpoint: '/api/incidentquery/v2',
          proxyMode: 'system',
          httpStatus: null,
          latencyMs: 500,
          incidentCount: 0,
          ok: false,
          errorCategory: 'network',
          errorMessage: 'DNS error',
        },
      ],
      config: {
        ...createDefaultConfig(),
        proxyConfig: {
          mode: 'reverse',
          customBaseUrl: 'https://relay.example.com/api',
          customHeaderNames: ['X-Auth'],
        },
        alertRules: [
          {
            id: 'legacy-rule',
            name: 'Legacy Group Rule',
            enabled: true,
            group: {
              combinator: 'AND',
              conditions: [{ field: 'flapping', operator: 'is', value: true }],
              groups: [
                {
                  combinator: 'OR',
                  conditions: [{ field: 'priority', operator: 'in', value: [1, 2] }],
                },
              ],
            },
            action: { type: 'alert', profile: 'p2_urgent', notify: true, sound: true },
          },
        ],
      },
    });
    harness.setState(customState);
    harness.permissionsContains.mockResolvedValue(true);
    harness.permissionsRequest.mockResolvedValue(false);

    const user = userEvent.setup();
    render(<OptionsApp initialState={customState} />);

    // Verify Filters renders legacy rule shape cleanly
    expect(screen.getByDisplayValue('Legacy Group Rule')).toBeInTheDocument();

    // Switch to Connection and clear saved API key password
    await user.click(screen.getByRole('button', { name: 'Connection & Shift' }));
    await user.click(screen.getByRole('button', { name: 'Clear saved password' }));

    // Switch to Proxy (Reverse mode already active) -> edit & remove header, test permission denied, test proxy error
    await user.click(screen.getByRole('button', { name: /Proxy Manager/ }));
    await waitFor(() => {
      expect(screen.getByText(/Granted/)).toBeInTheDocument();
    });
    await user.click(screen.getByRole('button', { name: 'Request Host Permission' }));
    await waitFor(() => {
      expect(screen.getByText(/Permission denied/)).toBeInTheDocument();
    });
    fireEvent.change(screen.getByLabelText('Custom header name 1'), {
      target: { value: 'X-Auth-2' },
    });
    fireEvent.change(screen.getByLabelText('Custom header value 1'), {
      target: { value: 'val-2' },
    });
    await user.click(screen.getByRole('button', { name: 'Remove' }));

    harness.sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'TEST_PROXY',
      diagnostics: {
        ok: false,
        latencyMs: 88,
        httpStatus: 407,
        endpoint: '/api/incidentquery/v1/incidentattributes',
        proxyMode: 'reverse',
        errorCategory: 'proxy_auth',
        message: '407 auth rejected',
      },
    });
    await user.click(screen.getByRole('button', { name: 'Test Proxy Route' }));
    expect(await screen.findByTestId('proxy-test-result')).toHaveTextContent('[proxy_auth]');

    await user.click(screen.getByRole('radio', { name: /System Default/ }));
    expect(screen.getByText(/Inherits OS \/ Chrome active proxy settings/)).toBeInTheDocument();

    // Switch to Alerts -> macOS default, denied issues, matrix inputs, volume, watchdog, failed requests
    await user.click(screen.getByRole('button', { name: 'Alerts & Audio' }));
    expect(await screen.findByTestId('os-guide-mac')).toBeInTheDocument();
    expect(screen.getByText(/Chrome notification permission is denied/)).toBeInTheDocument();
    expect(screen.getByText(/Last verified 2026-11-29T16:00:00\.000Z/)).toBeInTheDocument();

    await user.click(screen.getByLabelText('P1 Notification'));
    await user.click(screen.getByLabelText('P1 Audio Siren'));
    await user.selectOptions(screen.getByLabelText('P1 Sound Profile'), 'p3_chime');
    fireEvent.change(screen.getByLabelText('P1 Re-Nag minutes'), { target: { value: '10' } });
    fireEvent.change(screen.getByLabelText('Master Volume'), { target: { value: '50' } });
    fireEvent.change(screen.getByLabelText(/Watchdog Offline Threshold/), {
      target: { value: '5' },
    });
    expect(screen.getByText('50%')).toBeInTheDocument();

    harness.sendMessage.mockResolvedValueOnce({ ok: false, error: 'Blocked by browser' });
    await user.click(screen.getByRole('button', { name: 'Test Desktop Delivery' }));
    expect(await screen.findByTestId('delivery-status-message')).toHaveTextContent(
      'Blocked by browser',
    );

    harness.sendMessage.mockResolvedValueOnce({ ok: false, error: 'Offscreen error' });
    await user.click(screen.getByRole('button', { name: 'Simulate P1 Alert' }));
    expect(await screen.findByTestId('simulate-alert-status')).toHaveTextContent(
      'Failed: Offscreen error',
    );

    // Diagnostics invalid date + ERR status
    await user.click(screen.getByRole('button', { name: 'Diagnostics' }));
    expect(screen.getByText('not-a-date')).toBeInTheDocument();
    expect(screen.getByText('ERR network')).toBeInTheDocument();
  }, 15000);
});
