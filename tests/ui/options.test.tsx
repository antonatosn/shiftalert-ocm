import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, type Mock, vi } from 'vitest';
import { axe } from 'vitest-axe';
import {
  createDefaultCachedGroups,
  createDefaultCachedUsers,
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
        owner: 'oncall-primary',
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
    apiBaseUrl: 'https://ocm.example.com/api',
    incidentWebUrlTemplate: 'https://ocm.example.com/incidents/{id}',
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
    cachedGroups: createDefaultCachedGroups(),
    cachedUsers: createDefaultCachedUsers(),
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
  readonly sendMessage: Mock<(rawReq: unknown) => Promise<unknown>>;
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
      case 'SYNC_GROUPS': {
        const nextCachedGroups = {
          groups: [
            {
              id: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
              name: 'payments-sre',
              label: 'Payments SRE',
              notifyUnassignedShifts: true,
              users: ['john.doe', 'jane.doe'],
            },
            {
              id: 'devops',
              name: 'devops',
              label: 'Core Platform',
              notifyUnassignedShifts: false,
              users: ['john.doe'],
            },
          ],
          syncedAt: '2026-12-03T11:45:00.000Z',
          status: 'ok' as const,
          errorMessage: null,
        };
        state = { ...state, cachedGroups: nextCachedGroups };
        return Promise.resolve({
          ok: true,
          type: 'SYNC_GROUPS',
          cachedGroups: nextCachedGroups,
          latencyMs: 74,
        });
      }
      case 'RESOLVE_GROUP': {
        const knownGroups = [
          {
            id: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
            name: 'payments-sre',
            label: 'Payments SRE',
            notifyUnassignedShifts: true,
            users: ['john.doe', 'jane.doe'],
          },
          {
            id: 'b5e89f20-771b-11ef-9c21-0242ac12c220',
            name: 'network-security',
            label: 'Network & Security',
            notifyUnassignedShifts: false,
            users: ['oncall-primary'],
          },
          {
            id: 'devops',
            name: 'devops',
            label: 'Core Platform',
            notifyUnassignedShifts: false,
            users: ['john.doe'],
          },
        ];
        const q = req.query.trim().toLowerCase();
        const foundGroup = knownGroups.find(
          (g) =>
            g.id.toLowerCase() === q || g.name.toLowerCase() === q || g.label.toLowerCase() === q,
        );
        if (foundGroup === undefined) {
          return Promise.resolve({
            ok: true,
            type: 'RESOLVE_GROUP',
            found: false,
            latencyMs: 35,
            httpStatus: 404,
            message: 'Group not found in IBM On-Call Manager (404).',
          });
        }
        return Promise.resolve({
          ok: true,
          type: 'RESOLVE_GROUP',
          found: true,
          group: foundGroup,
          latencyMs: 65,
          httpStatus: 200,
          message: 'Group resolved',
        });
      }
      case 'SYNC_USERS': {
        const nextCachedUsers = {
          users: [
            {
              id: 'john.doe@example.com',
              fullName: 'John Doe',
              emailAddress: 'john.doe@example.com',
              altEmailAddress: 'john.doe@pager.example.com',
              groups: ['a4f98e10-771b-11ef-9c21-0242ac12c210', 'devops'],
              roles: ['User'],
            },
            {
              id: 'jane.doe@example.com',
              fullName: 'Jane Doe',
              emailAddress: 'jane.doe@example.com',
              groups: ['a4f98e10-771b-11ef-9c21-0242ac12c210'],
              roles: ['User'],
            },
            {
              id: 'oncall-primary@example.com',
              fullName: 'On-Call Primary',
              emailAddress: 'oncall-primary@example.com',
              groups: ['b5e89f20-771b-11ef-9c21-0242ac12c220'],
              roles: ['User'],
            },
          ],
          syncedAt: '2026-12-03T15:10:00.000Z',
          status: 'ok' as const,
          errorMessage: null,
        };
        state = { ...state, cachedUsers: nextCachedUsers };
        return Promise.resolve({
          ok: true,
          type: 'SYNC_USERS',
          cachedUsers: nextCachedUsers,
          latencyMs: 52,
        });
      }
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
    expect(await screen.findByDisplayValue('Edge Gateway SRE')).toBeInTheDocument();

    // Verify kind/verification tags and Check on IBM button inside the Team group aliases table
    const aliasTable = screen.getByRole('table', { name: 'Team group aliases' });
    expect(within(aliasTable).getByText('UUID')).toBeInTheDocument();
    expect(within(aliasTable).getAllByText(/Verified · 1 in queue/).length).toBeGreaterThan(0);
    const checkButtons = within(aliasTable).getAllByRole('button', { name: 'Check on IBM' });
    expect(checkButtons.length).toBeGreaterThan(0);
    if (checkButtons[0] !== undefined) {
      await user.click(checkButtons[0]);
      expect(
        await within(aliasTable).findByText('IBM Group Verified · Payments SRE (2 members)'),
      ).toBeInTheDocument();
    }

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('surfaces unmapped observed IBM teams quick-add strip and handles Check on IBM 403 fallback', async () => {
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

    // Check on IBM: 403 on RESOLVE_GROUP falls back to VALIDATE_FILTER (0 matched)
    harness.sendMessage
      .mockResolvedValueOnce({
        ok: true,
        type: 'RESOLVE_GROUP',
        found: false,
        latencyMs: 32,
        httpStatus: 403,
        message: 'Forbidden',
      })
      .mockResolvedValueOnce({
        ok: true,
        type: 'VALIDATE_FILTER',
        valid: true,
        matchedCount: 0,
        latencyMs: 88,
        httpStatus: 200,
        message: 'No matches',
      });
    await user.click(screen.getByRole('button', { name: 'Check on IBM' }));
    expect(
      await screen.findByText('IBM 0 matched (30d) (Groups API 403 — checked via incidents)'),
    ).toBeInTheDocument();

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('syncs IBM groups, renders collapsible Synced IBM Groups table, auto-populates UUID aliases, and handles RESOLVE_GROUP 200/404', async () => {
    const base = createSampleState();
    const initial = createSampleState({
      config: {
        ...base.config,
        teamAliases: {},
        alertRules: [
          {
            id: 'rule-team-only',
            name: 'Payments SRE Team Rule',
            enabled: true,
            rootGroup: {
              kind: 'group',
              id: 'grp-team-only',
              combinator: 'ALL',
              items: [
                {
                  kind: 'condition',
                  id: 'cond-team-only',
                  field: 'team',
                  operator: 'is',
                  value: 'Payments SRE',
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
      },
    });
    harness.setState(initial);

    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Alert Filters (Mix & Match)' }),
    ).toBeInTheDocument();

    // Initially rule-1 does not match INC-94821 without synced groups or manual aliases
    expect(screen.getByTestId('rule-preview-summary')).toHaveTextContent('0/2 matched');

    // Sync Groups from IBM (200 OK) -> Live Match Preview immediately matches INC-94821 via cachedGroups!
    await user.click(screen.getByRole('button', { name: 'Sync Groups from IBM' }));
    expect(await screen.findByTestId('sync-groups-status')).toHaveTextContent(
      'Synced 2 groups (74ms)',
    );
    expect(screen.getByTestId('rule-preview-summary')).toHaveTextContent('1/2 matched');

    // Observed UUID chip now displays resolved label and pre-fills alias on click
    const strip = screen.getByTestId('observed-teams-strip');
    const uuidChip = within(strip).getByRole('button', {
      name: /a4f98e10-771b-11ef-9c21-0242ac12c210 · Payments SRE/,
    });
    await user.click(uuidChip);
    expect(screen.getByLabelText('New team group ID')).toHaveValue(
      'a4f98e10-771b-11ef-9c21-0242ac12c210',
    );
    expect(screen.getByLabelText('New team friendly alias')).toHaveValue('Payments SRE');

    // Pasting an unmatched UUID clears alias; pasting cached UUID auto-populates resolved label
    fireEvent.change(screen.getByLabelText('New team group ID'), {
      target: { value: 'cccccccc-cccc-4ccc-cccc-cccccccccccc' },
    });
    expect(screen.getByLabelText('New team friendly alias')).toHaveValue('');
    fireEvent.change(screen.getByLabelText('New team group ID'), {
      target: { value: 'a4f98e10-771b-11ef-9c21-0242ac12c210' },
    });
    expect(screen.getByLabelText('New team friendly alias')).toHaveValue('Payments SRE');

    // Open collapsible Synced IBM Groups table and click Override Alias
    await user.click(screen.getByRole('button', { name: /Synced IBM Groups \(2\)/ }));
    const syncedTable = screen.getByRole('table', { name: 'Synced IBM groups' });
    expect(within(syncedTable).getByText('Core Platform')).toBeInTheDocument();
    const overrideButtons = within(syncedTable).getAllByRole('button', { name: 'Override Alias' });
    expect(overrideButtons.length).toBe(2);
    if (overrideButtons[0] !== undefined) {
      await user.click(overrideButtons[0]);
    }
    expect(screen.getByLabelText('Team group ID row 1')).toHaveValue(
      'a4f98e10-771b-11ef-9c21-0242ac12c210',
    );

    // Check on IBM returning 404 Not Found
    harness.sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'RESOLVE_GROUP',
      found: false,
      latencyMs: 41,
      httpStatus: 404,
      message: 'Group not found in IBM On-Call Manager (404).',
    });
    await user.click(screen.getByRole('button', { name: 'Check on IBM' }));
    expect(await screen.findByText('Not found in IBM Groups (404)')).toBeInTheDocument();

    // Check on IBM auto-filling when alias is identical to UUID
    fireEvent.change(screen.getByLabelText('Friendly alias row 1'), {
      target: { value: 'a4f98e10-771b-11ef-9c21-0242ac12c210' },
    });
    await user.click(screen.getByRole('button', { name: 'Check on IBM' }));
    expect(
      await screen.findByText('IBM Group Verified · Payments SRE (2 members)'),
    ).toBeInTheDocument();
    expect(screen.getByLabelText('Friendly alias row 1')).toHaveValue('Payments SRE');

    // Sync Groups from IBM (403 forbidden) shows scope hint
    harness.sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'SYNC_GROUPS',
      cachedGroups: {
        groups: [],
        syncedAt: null,
        status: 'forbidden',
        errorMessage: '403: enable public.groups scope on API key',
      },
      latencyMs: 28,
    });
    await user.click(screen.getByRole('button', { name: 'Sync Groups from IBM' }));
    expect(await screen.findByTestId('sync-groups-status')).toHaveTextContent(
      '403: enable public.groups scope on API key',
    );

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
    expect(screen.getByTestId('pac-script-preview')).toHaveTextContent('ocm.example.com');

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
    await user.paste('corp\\john.doe');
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
    fireEvent.change(await screen.findByLabelText('Team group ID row 1'), {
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

    // Navigate to Connection via hash, test blank URL state, custom intervals, error TEST_CONNECTION, and save failure
    window.location.hash = '#connection';
    act(() => {
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
    expect(await screen.findByText('45s (custom)')).toBeInTheDocument();
    expect(screen.getByText('48h (custom)')).toBeInTheDocument();
    expect(
      screen.getByText('Enter your IBM On-Call Manager API Base URL to connect.'),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Test Connection & Sync Attributes' }),
    ).toBeDisabled();

    fireEvent.change(screen.getByLabelText('API Base URL'), {
      target: { value: 'https://ocm.internal/api' },
    });
    expect(screen.getByLabelText(/Incident Web UI URL Template/)).toHaveValue(
      'https://ocm.internal/incidents/{id}',
    );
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
    expect(screen.getByTestId('conn-host-permission-tip')).toHaveTextContent(
      'Tip: Click Grant Host Access above to authorize requests to https://ocm.internal/*.',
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

  it('resolves group names and uncached UUIDs to canonical IBM GUIDs, upgrades name-keyed rows on Check on IBM, and handles 404/403 fallbacks', async () => {
    const base = createSampleState();
    const initial = createSampleState({
      incidentsById: {
        '33333333-3333-4333-8333-333333333333': {
          incident: {
            id: '33333333-3333-4333-8333-333333333333',
            displayId: 'INC-95001',
            summary: 'Observed group name test',
            priority: 2,
            state: 'assignedToTeam',
            owner: '-',
            team: 'payments-sre',
            createdTime: '2026-12-03T12:00:00Z',
            eventSources: ['Prometheus'],
          },
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: '2026-12-03T12:00:05Z',
          lastAlertedAt: null,
          notes: [],
        },
      },
      config: {
        ...base.config,
        teamAliases: {},
      },
    });
    harness.setState(initial);

    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Alert Filters (Mix & Match)' }),
    ).toBeInTheDocument();

    const newGroupInput = screen.getByLabelText('New team group ID');
    const newAliasInput = screen.getByLabelText('New team friendly alias');

    // 1) Typing uncached group name "payments-sre" + clicking "+ Add Alias" shows Resolving..., calls RESOLVE_GROUP (byId: false),
    //    stores GUID -> Payments SRE, upserts cachedGroups, and shows inline monospace feedback
    let resolveDeferred!: (val: unknown) => void;
    const deferredPromise = new Promise<unknown>((resolve) => {
      resolveDeferred = resolve;
    });
    harness.sendMessage.mockReturnValueOnce(deferredPromise);

    fireEvent.change(newGroupInput, { target: { value: 'payments-sre' } });
    expect(newAliasInput).toHaveValue('payments-sre');
    await user.click(screen.getByRole('button', { name: '+ Add Alias' }));
    expect(screen.getByRole('button', { name: 'Resolving...' })).toBeDisabled();

    act(() => {
      resolveDeferred({
        ok: true,
        type: 'RESOLVE_GROUP',
        found: true,
        group: {
          id: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
          name: 'payments-sre',
          label: 'Payments SRE',
          notifyUnassignedShifts: true,
          users: ['john.doe', 'jane.doe'],
        },
        latencyMs: 44,
        httpStatus: 200,
        message: 'Resolved',
      });
    });

    expect(await screen.findByLabelText('Team group ID row 1')).toHaveValue(
      'a4f98e10-771b-11ef-9c21-0242ac12c210',
    );
    expect(screen.getByLabelText('Friendly alias row 1')).toHaveValue('Payments SRE');
    expect(screen.getByTestId('add-alias-feedback')).toHaveTextContent(
      'Resolved "payments-sre" → a4f98e10-771b-11ef-9c21-0242ac12c210 (alias: Payments SRE)',
    );
    expect(screen.getByRole('button', { name: /Synced IBM Groups \(1\)/ })).toBeInTheDocument();
    expect(harness.sendMessage).toHaveBeenCalledWith({
      type: 'RESOLVE_GROUP',
      query: 'payments-sre',
      byId: false,
    });

    // 2) Observed chip for cached group name pre-fills canonical GUID and label
    const observedChip = within(screen.getByTestId('observed-teams-strip')).getByRole('button', {
      name: /\+ payments-sre · Payments SRE \(1\)/,
    });
    await user.click(observedChip);
    expect(newGroupInput).toHaveValue('a4f98e10-771b-11ef-9c21-0242ac12c210');
    expect(newAliasInput).toHaveValue('Payments SRE');

    // 3) Pasting uncached UUID with blank alias resolves via RESOLVE_GROUP (byId: true) and stores GUID -> Network & Security
    fireEvent.change(newGroupInput, {
      target: { value: 'b5e89f20-771b-11ef-9c21-0242ac12c220' },
    });
    expect(newAliasInput).toHaveValue('');
    await user.click(screen.getByRole('button', { name: '+ Add Alias' }));

    expect(await screen.findByLabelText('Team group ID row 2')).toHaveValue(
      'b5e89f20-771b-11ef-9c21-0242ac12c220',
    );
    expect(screen.getByLabelText('Friendly alias row 2')).toHaveValue('Network & Security');
    expect(
      harness.requests.some(
        (r) =>
          r.type === 'RESOLVE_GROUP' &&
          r.query === 'b5e89f20-771b-11ef-9c21-0242ac12c220' &&
          r.byId === true,
      ),
    ).toBe(true);

    // 4) Typing cached label case-insensitively with whitespace resolves from cache (findCachedGroup matches group.label)
    const resolveCallsBeforeLabel = harness.requests.filter(
      (r) => r.type === 'RESOLVE_GROUP',
    ).length;
    fireEvent.change(newGroupInput, { target: { value: '  network & security  ' } });
    expect(newAliasInput).toHaveValue('Network & Security');
    await user.click(screen.getByRole('button', { name: '+ Add Alias' }));
    expect(screen.getByTestId('add-alias-feedback')).toHaveTextContent(
      'Resolved "network & security" → b5e89f20-771b-11ef-9c21-0242ac12c220 (alias: Network & Security)',
    );
    expect(harness.requests.filter((r) => r.type === 'RESOLVE_GROUP').length).toBe(
      resolveCallsBeforeLabel,
    );

    // 5) Uncached UUID + blank alias on 404 keeps input and asks user for a friendly alias
    fireEvent.change(newGroupInput, {
      target: { value: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' },
    });
    await user.click(screen.getByRole('button', { name: '+ Add Alias' }));
    expect(await screen.findByTestId('add-alias-feedback')).toHaveTextContent(
      'Could not resolve GUID "dddddddd-dddd-4ddd-8ddd-dddddddddddd" on IBM (HTTP 404)',
    );
    expect(newGroupInput).toHaveValue('dddddddd-dddd-4ddd-8ddd-dddddddddddd');

    // 6) Group name fallback on 404 & 403 stores name cleanly without blocking
    fireEvent.change(newGroupInput, { target: { value: 'legacy-unknown-404' } });
    await user.click(screen.getByRole('button', { name: '+ Add Alias' }));
    expect(await screen.findByTestId('add-alias-feedback')).toHaveTextContent(
      'Added "legacy-unknown-404" as name (not resolved to GUID on IBM)',
    );
    expect(screen.getByLabelText('Team group ID row 3')).toHaveValue('legacy-unknown-404');

    harness.sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'RESOLVE_GROUP',
      found: false,
      latencyMs: 18,
      httpStatus: 403,
      message: 'Forbidden',
    });
    fireEvent.change(newGroupInput, { target: { value: 'restricted-403' } });
    await user.click(screen.getByRole('button', { name: '+ Add Alias' }));
    expect(await screen.findByTestId('add-alias-feedback')).toHaveTextContent(
      'Added "restricted-403" as name (not resolved to GUID on IBM · 403 public.groups)',
    );
    expect(screen.getByLabelText('Team group ID row 4')).toHaveValue('restricted-403');

    // 7) Check on IBM upgrades existing name-keyed rows to canonical GUID (preserving custom alias or applying label)
    fireEvent.change(screen.getByLabelText('Team group ID row 3'), {
      target: { value: 'platform-core' },
    });
    fireEvent.change(screen.getByLabelText('Friendly alias row 3'), {
      target: { value: 'Custom Platform Alias' },
    });
    fireEvent.change(screen.getByLabelText('Team group ID row 4'), {
      target: { value: 'network-security' },
    });
    fireEvent.change(screen.getByLabelText('Friendly alias row 4'), {
      target: { value: 'network-security' },
    });

    const aliasTable = screen.getByRole('table', { name: 'Team group aliases' });
    const row3 = within(aliasTable).getAllByRole('row')[3];
    expect(row3).toBeDefined();
    if (row3 !== undefined) {
      harness.sendMessage.mockResolvedValueOnce({
        ok: true,
        type: 'RESOLVE_GROUP',
        found: true,
        group: {
          id: 'e6f70830-771b-11ef-9c21-0242ac12c230',
          name: 'platform-core',
          label: 'Platform Core Official',
          users: ['john.doe', 'jane.doe', 'oncall-primary'],
        },
        latencyMs: 51,
        httpStatus: 200,
        message: 'Resolved',
      });
      await user.click(within(row3).getByRole('button', { name: 'Check on IBM' }));
      expect(
        await within(aliasTable).findByText(
          'Resolved to GUID · Platform Core Official (3 members)',
        ),
      ).toBeInTheDocument();
      expect(screen.getByLabelText('Team group ID row 3')).toHaveValue(
        'e6f70830-771b-11ef-9c21-0242ac12c230',
      );
      expect(screen.getByLabelText('Friendly alias row 3')).toHaveValue('Custom Platform Alias');
    }

    const row4 = within(aliasTable).getAllByRole('row')[4];
    expect(row4).toBeDefined();
    if (row4 !== undefined) {
      await user.click(within(row4).getByRole('button', { name: 'Check on IBM' }));
      expect(
        await within(aliasTable).findByText('Resolved to GUID · Network & Security (1 members)'),
      ).toBeInTheDocument();
      expect(screen.getByDisplayValue('b5e89f20-771b-11ef-9c21-0242ac12c220')).toBeInTheDocument();
      expect(screen.getByDisplayValue('Network & Security')).toBeInTheDocument();
    }

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('supports multi-line Bulk Group Import with comments, custom aliases, invalid lines, cached & live GUID resolution, and fallback handling', async () => {
    const base = createSampleState();
    const initial = createSampleState({
      cachedGroups: {
        groups: [
          {
            id: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
            name: 'payments-sre',
            label: 'Payments SRE',
            users: ['john.doe'],
          },
        ],
        syncedAt: '2026-12-03T12:00:00.000Z',
        status: 'ok',
        errorMessage: null,
      },
      config: {
        ...base.config,
        teamAliases: {},
      },
    });
    harness.setState(initial);

    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Alert Filters (Mix & Match)' }),
    ).toBeInTheDocument();

    const toggleBtn = screen.getByTestId('toggle-bulk-group-import');
    expect(toggleBtn).toHaveAttribute('aria-expanded', 'false');
    await user.click(toggleBtn);
    expect(toggleBtn).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByTestId('bulk-group-panel')).toBeInTheDocument();

    const bulkInput = screen.getByTestId('bulk-group-textarea');
    const resolveBtn = screen.getByTestId('bulk-group-submit');
    expect(resolveBtn).toBeDisabled();

    const rawLines = [
      '# Production teams list',
      '// Duplicate entries are skipped case-insensitively',
      'payments-sre # resolved from cache',
      'PAYMENTS-SRE',
      'network-security => Custom NetSec // override alias',
      'legacy-404 = Legacy Custom',
      'restricted-403',
      '- => Queue Zero',
      "bad'quote-group",
    ].join('\n');

    fireEvent.change(bulkInput, { target: { value: rawLines } });

    // Live parse preview counts & invalid line diagnostics
    expect(screen.getByTestId('bulk-parse-summary')).toHaveTextContent(
      '5 groups ready · 4 comments ignored · 1 duplicate skipped',
    );
    expect(screen.getByTestId('bulk-parse-errors')).toHaveTextContent('Line 9:');
    expect(resolveBtn).toBeEnabled();

    // Check vitest-axe with Bulk Import open and invalid line shown
    expect(await axe(container)).toHaveNoViolations();

    // Pre-existing harness resolves network-security (200) & 404 for legacy-404; mock 403 once for restricted-403
    harness.sendMessage.mockImplementation((rawReq: unknown): Promise<unknown> => {
      const req = rawReq as ExtensionRequest;
      harness.requests.push(req);
      if (req.type === 'RESOLVE_GROUP') {
        const q = req.query.trim().toLowerCase();
        if (q === 'network-security') {
          return Promise.resolve({
            ok: true,
            type: 'RESOLVE_GROUP',
            found: true,
            group: {
              id: 'b5e89f20-771b-11ef-9c21-0242ac12c220',
              name: 'network-security',
              label: 'Network & Security',
              users: ['oncall-primary'],
            },
            latencyMs: 28,
            httpStatus: 200,
            message: 'Resolved',
          });
        }
        if (q === 'restricted-403') {
          return Promise.resolve({
            ok: true,
            type: 'RESOLVE_GROUP',
            found: false,
            latencyMs: 19,
            httpStatus: 403,
            message: 'Forbidden',
          });
        }
        return Promise.resolve({
          ok: true,
          type: 'RESOLVE_GROUP',
          found: false,
          latencyMs: 15,
          httpStatus: 404,
          message: 'Not found',
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: initial });
    });

    await user.click(resolveBtn);

    expect(await screen.findByTestId('bulk-import-feedback')).toHaveTextContent(
      'Added 5 groups (2 resolved to GUID, 3 stored as name) · 4 comments ignored · 1 invalid line kept',
    );

    // Invalid line remains in textarea while resolved lines were removed
    expect(bulkInput).toHaveValue("bad'quote-group");

    // Cache was updated with network-security (1 -> 2 groups)
    expect(screen.getByRole('button', { name: /Synced IBM Groups \(2\)/ })).toBeInTheDocument();

    // Verify mapped alias rows: payments-sre & network-security stored under GUIDs, fallback names & '-' stored cleanly
    const aliasTable = screen.getByRole('table', { name: 'Team group aliases' });
    expect(
      within(aliasTable).getByDisplayValue('a4f98e10-771b-11ef-9c21-0242ac12c210'),
    ).toBeInTheDocument();
    expect(within(aliasTable).getByDisplayValue('Payments SRE')).toBeInTheDocument();
    expect(
      within(aliasTable).getByDisplayValue('b5e89f20-771b-11ef-9c21-0242ac12c220'),
    ).toBeInTheDocument();
    expect(within(aliasTable).getByDisplayValue('Custom NetSec')).toBeInTheDocument();
    expect(within(aliasTable).getByDisplayValue('legacy-404')).toBeInTheDocument();
    expect(within(aliasTable).getByDisplayValue('Legacy Custom')).toBeInTheDocument();
    expect(within(aliasTable).getByLabelText('Team group ID row 4')).toHaveValue('restricted-403');
    expect(within(aliasTable).getByLabelText('Friendly alias row 4')).toHaveValue('restricted-403');
    expect(within(aliasTable).getByDisplayValue('-')).toBeInTheDocument();
    expect(within(aliasTable).getByDisplayValue('Queue Zero')).toBeInTheDocument();

    // Clear button clears kept invalid line cleanly
    await user.click(
      within(screen.getByTestId('bulk-group-panel')).getByRole('button', { name: 'Clear' }),
    );
    expect(bulkInput).toHaveValue('');
  }, 15000);

  it('requires explicit pre-download credentials notice before config export and imports config JSON safely without overwriting local credentials', async () => {
    const base = createSampleState();
    const stateWithCreds = createSampleState({
      config: {
        ...base.config,
        apiKeyName: 'sre-watcher-prod',
        pollIntervalSeconds: 30,
        proxyConfig: {
          mode: 'scoped',
          scheme: 'HTTPS',
          host: 'swg.internal',
          port: 8443,
          username: 'corp\\john.doe',
        },
      },
      hasSecrets: { apiKeyPassword: true, proxyPassword: true },
    });
    harness.setState(stateWithCreds);

    const origCreateDescriptor = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
    const origRevokeDescriptor = Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL');
    const exportedPayloads: string[] = [];
    const origBlob = globalThis.Blob;

    class CapturingBlob extends origBlob {
      constructor(parts?: BlobPart[], options?: BlobPropertyBag) {
        super(parts, options);
        if (parts !== undefined) {
          exportedPayloads.push(parts.map((p) => (typeof p === 'string' ? p : '')).join(''));
        }
      }
    }

    const createObjectUrl = vi.fn().mockReturnValue('blob:mock-config-export');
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
    vi.stubGlobal('Blob', CapturingBlob);

    try {
      const user = userEvent.setup();
      const writeText = vi.fn().mockResolvedValue(undefined);
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText },
      });

      const { container } = render(<OptionsApp />);
      await user.click(await screen.findByRole('button', { name: 'Connection & Shift' }));
      await user.click(screen.getByLabelText('API Key Password'));
      await user.paste('super-secret-ibm-pw');

      await user.click(screen.getByRole('button', { name: 'Diagnostics' }));
      expect(
        await screen.findByRole('heading', { name: 'Configuration Backup (Import / Export)' }),
      ).toBeInTheDocument();

      // 1) Clicking Download Config JSON opens pre-download notice and does NOT start download yet
      const anchorClickSpy = vi
        .spyOn(HTMLAnchorElement.prototype, 'click')
        .mockImplementation(() => undefined);

      await user.click(screen.getByTestId('export-config-trigger'));
      const notice = screen.getByTestId('export-credentials-notice');
      expect(notice).toBeInTheDocument();
      expect(notice).toHaveTextContent(/No credentials or API keys are stored/i);
      expect(notice).toHaveTextContent(/IBM API Key Name/i);
      expect(notice).toHaveTextContent(/Proxy Username/i);
      expect(notice).toHaveTextContent(/re-entered/i);
      expect(createObjectUrl).not.toHaveBeenCalled();
      expect(anchorClickSpy).not.toHaveBeenCalled();

      // Cancel closes without downloading
      await user.click(screen.getByTestId('cancel-export-download'));
      expect(screen.queryByTestId('export-credentials-notice')).not.toBeInTheDocument();
      expect(createObjectUrl).not.toHaveBeenCalled();

      // Re-open notice -> Continue & Download JSON produces strictly credential-free JSON
      await user.click(screen.getByTestId('export-config-trigger'));
      await user.click(screen.getByTestId('confirm-export-download'));
      expect(createObjectUrl).toHaveBeenCalledTimes(1);
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectUrl).toHaveBeenCalledWith('blob:mock-config-export');
      expect(screen.queryByTestId('export-credentials-notice')).not.toBeInTheDocument();
      expect(screen.getByTestId('config-transfer-status')).toHaveTextContent(
        /Downloaded credential-free configuration JSON/,
      );

      const exportedText = exportedPayloads[0] ?? '';
      expect(exportedText).toContain('"credentialsExcluded": true');
      expect(exportedText).not.toContain('sre-watcher-prod');
      expect(exportedText).not.toContain('super-secret-ibm-pw');
      expect(exportedText).not.toContain('corp\\\\john.doe');
      expect(exportedText).not.toContain('corp\\john.doe');
      expect(exportedText).not.toContain('"username"');
      expect(exportedText).not.toContain('apiKeyPassword');
      expect(exportedText).not.toContain('proxyPassword');
      expect(exportedText).not.toContain('reverseProxyHeaders');

      // Re-open notice -> Continue & Copy JSON writes credential-free JSON to clipboard
      await user.click(screen.getByTestId('export-config-trigger'));
      await user.click(screen.getByTestId('confirm-export-copy'));
      await waitFor(() => {
        expect(writeText).toHaveBeenCalledTimes(1);
      });
      expect(screen.getByTestId('config-transfer-status')).toHaveTextContent(
        /Copied credential-free configuration JSON/,
      );

      // 2) Import via Paste JSON: invalid JSON error, then valid JSON with leaked credential warnings + axe check
      await user.click(screen.getByRole('button', { name: 'Paste JSON' }));
      const pasteArea = screen.getByTestId('import-config-textarea');
      fireEvent.change(pasteArea, { target: { value: '{not valid json' } });
      expect(screen.getByTestId('import-config-error')).toHaveTextContent(/Invalid JSON syntax/);

      const leakedPayload = JSON.stringify({
        schemaVersion: 1,
        app: 'shiftalert-ocm',
        config: {
          ...createDefaultConfig(),
          apiKeyName: 'someone-else-key',
          apiKeyPassword: 'leaked-password-123',
          pollIntervalSeconds: 15,
          proxyConfig: {
            mode: 'scoped',
            scheme: 'HTTPS',
            host: 'swg.internal',
            port: 8443,
            username: 'leaked-proxy-user',
          },
          teamAliases: {
            '11111111-1111-4111-8111-111111111111': 'Imported Team One',
          },
          alertRules: [
            {
              id: 'imported-rule-1',
              name: 'Imported P1 Rule',
              enabled: true,
              rootGroup: {
                kind: 'group',
                combinator: 'ALL',
                items: [
                  {
                    kind: 'condition',
                    field: 'priority',
                    operator: 'is',
                    value: '1',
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
        },
      });
      fireEvent.change(pasteArea, { target: { value: leakedPayload } });

      const preview = screen.getByTestId('import-config-preview');
      expect(preview).toHaveTextContent('Rules: 1');
      expect(preview).toHaveTextContent('Team aliases: 1');
      expect(preview).toHaveTextContent('Proxy mode: scoped');
      expect(preview).toHaveTextContent('Poll interval: 15s');

      const warningsList = screen.getByTestId('import-config-warnings');
      expect(warningsList).toHaveTextContent(/Stripped apiKeyName/);
      expect(warningsList).toHaveTextContent(/apiKeyPassword/);
      expect(warningsList).toHaveTextContent(/proxyConfig\.username/);

      // Re-open Export notice simultaneously with Import preview and assert 0 axe violations
      await user.click(screen.getByTestId('export-config-trigger'));
      expect(await axe(container)).toHaveNoViolations();
      await user.click(screen.getByTestId('cancel-export-download'));

      // Apply in default 'replace' mode -> preserves local apiKeyName & matching proxy username
      await user.click(screen.getByTestId('apply-import-config'));
      expect(screen.getByTestId('config-transfer-status')).toHaveTextContent(
        /Imported configuration applied to draft/,
      );

      // 3) Import via File Upload in 'merge_rules_aliases' mode -> preserves pollInterval (15s) and existing rule, adds new alias/rule
      const mergePayload = JSON.stringify({
        schemaVersion: 1,
        app: 'shiftalert-ocm',
        exportedAt: '2026-12-03T13:30:00.000Z',
        credentialsExcluded: true,
        config: {
          ...createDefaultConfig(),
          pollIntervalSeconds: 120,
          teamAliases: {
            '22222222-2222-4222-8222-222222222222': 'Merged Second Team',
          },
          alertRules: [
            {
              id: 'merged-rule-2',
              name: 'Merged Second Rule',
              enabled: true,
              rootGroup: {
                kind: 'group',
                combinator: 'ALL',
                items: [
                  {
                    kind: 'condition',
                    field: 'priority',
                    operator: '<=',
                    value: '2',
                  },
                ],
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
      });
      const file = new File([mergePayload], 'team-rules.json', { type: 'application/json' });
      const fileInput = screen.getByTestId('import-config-file');
      await user.upload(fileInput, file);

      expect(await screen.findByTestId('import-config-preview')).toHaveTextContent(
        'Poll interval: 120s',
      );
      await user.click(
        screen.getByRole('radio', { name: 'Merge Alert Rules & Team Aliases only' }),
      );
      await user.click(screen.getByTestId('apply-import-config'));

      // Verify Connection tab still retains local apiKeyName ('sre-watcher-prod') and replaced poll interval (15s, not 120s)
      await user.click(screen.getByRole('button', { name: 'Connection & Shift' }));
      expect(screen.getByLabelText('API Key Name')).toHaveValue('sre-watcher-prod');
      expect(screen.getByLabelText('Poll Interval')).toHaveValue('15');

      // Verify Filters tab now has both replaced + merged rules and aliases
      await user.click(screen.getByRole('button', { name: /Alert Filters/ }));
      expect(screen.getByDisplayValue('Imported P1 Rule')).toBeInTheDocument();
      expect(screen.getByDisplayValue('Merged Second Rule')).toBeInTheDocument();
      expect(screen.getByDisplayValue('Imported Team One')).toBeInTheDocument();
      expect(screen.getByDisplayValue('Merged Second Team')).toBeInTheDocument();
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
  }, 20000);

  it('configures IBM ACK behavior with state/resolutionCode, group sync, grouped user sync, API-key user prefill, live payload preview, and validation', async () => {
    window.location.hash = '#alerts';
    const base = createSampleState();
    const initial = createSampleState({
      config: {
        ...base.config,
        apiKeyName: 'john.doe@example.com',
      },
    });
    harness.setState(initial);

    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Acknowledge Button Behavior' }),
    ).toBeInTheDocument();
    expect(screen.getByTestId('ack-mode-local')).toBeChecked();

    // Switch to ibm_update mode
    await user.click(screen.getByTestId('ack-mode-ibm'));
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'POST /api/incimgmt/v1/{id} → {"state":"inProgress"}',
    );

    // Selecting resolved shows resolutionCode dropdown & updates payload
    await user.selectOptions(screen.getByTestId('ack-target-state'), 'resolved');
    expect(screen.getByTestId('ack-resolution-code')).toBeInTheDocument();
    await user.selectOptions(screen.getByTestId('ack-resolution-code'), 'rejected');
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      '{"state":"resolved","resolutionCode":"rejected"}',
    );

    // Switching back to inProgress hides resolutionCode cleanly
    await user.selectOptions(screen.getByTestId('ack-target-state'), 'inProgress');
    expect(screen.queryByTestId('ack-resolution-code')).not.toBeInTheDocument();

    // Enable Group assignment, sync groups from IBM, and select Payments SRE GUID
    await user.selectOptions(screen.getByTestId('ack-team-action'), 'assign');
    await user.click(screen.getByTestId('ack-sync-groups'));
    expect(await screen.findByText(/Synced 2 groups/)).toBeInTheDocument();

    await user.selectOptions(
      screen.getByTestId('ack-team-select'),
      'a4f98e10-771b-11ef-9c21-0242ac12c210',
    );
    expect(screen.getByTestId('ack-team-input')).toHaveValue(
      'a4f98e10-771b-11ef-9c21-0242ac12c210',
    );

    // Enable Owner assignment, sync users, verify auto-prefill + grouped optgroups + manual prefill
    await user.selectOptions(screen.getByTestId('ack-owner-action'), 'assign');
    expect(screen.getByTestId('ack-owner-input')).toHaveValue('john.doe@example.com');

    // Clear owner, sync users, and confirm sync auto-prefills matched API-key user
    await user.clear(screen.getByTestId('ack-owner-input'));
    await user.click(screen.getByTestId('ack-sync-users'));
    expect(await screen.findByText(/Synced 3 users/)).toBeInTheDocument();
    expect(screen.getByTestId('ack-owner-input')).toHaveValue('john.doe@example.com');
    expect(screen.getByTestId('ack-user-prefill-hint')).toHaveTextContent(
      'Auto-matched from API key: john.doe@example.com',
    );

    const ownerSelect = screen.getByTestId('ack-owner-select');
    const optgroups = ownerSelect.querySelectorAll('optgroup');
    expect(optgroups).toHaveLength(2);
    const firstOptgroup = optgroups[0];
    const secondOptgroup = optgroups[1];
    expect(firstOptgroup).toBeDefined();
    expect(secondOptgroup).toBeDefined();
    if (firstOptgroup !== undefined && secondOptgroup !== undefined) {
      expect(firstOptgroup).toHaveAttribute('label', 'Selected Group Members');
      expect(secondOptgroup).toHaveAttribute('label', 'All Synced Users');
      expect(within(firstOptgroup).getByText(/John Doe/)).toBeInTheDocument();
      expect(within(firstOptgroup).getByText(/Jane Doe/)).toBeInTheDocument();
      expect(within(secondOptgroup).getByText(/On-Call Primary/)).toBeInTheDocument();
    }

    // Clear and click Prefill from API Key button
    await user.clear(screen.getByTestId('ack-owner-input'));
    await user.click(screen.getByTestId('ack-prefill-user'));
    expect(screen.getByTestId('ack-owner-input')).toHaveValue('john.doe@example.com');

    // Pick Jane Doe from dropdown & toggle fallback checkbox
    await user.selectOptions(ownerSelect, 'jane.doe@example.com');
    expect(screen.getByTestId('ack-owner-input')).toHaveValue('jane.doe@example.com');
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'POST /api/incimgmt/v1/{id} → {"state":"inProgress","owner":"jane.doe@example.com","team":"a4f98e10-771b-11ef-9c21-0242ac12c210"}',
    );

    const silenceCheckbox = screen.getByTestId('ack-silence-on-error');
    await user.click(silenceCheckbox);
    expect(silenceCheckbox).toBeChecked();

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('shows ACK payload validation errors, honest whoami hint for tenant keys, and graceful 403 Users API hint', async () => {
    window.location.hash = '#alerts';
    const base = createSampleState();
    const tenantState = createSampleState({
      config: {
        ...base.config,
        apiKeyName: 'tenant-999/key-abc123',
      },
    });
    harness.setState(tenantState);

    const user = userEvent.setup();
    render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Acknowledge Button Behavior' }),
    ).toBeInTheDocument();

    await user.click(screen.getByTestId('ack-mode-ibm'));

    // All three 'keep' triggers validation error in payload preview
    await user.selectOptions(screen.getByTestId('ack-target-state'), 'keep');
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'Choose at least one field to update in IBM On-Call Manager (state, group, or user).',
    );

    // Assign group with empty ID shows validation error
    await user.selectOptions(screen.getByTestId('ack-team-action'), 'assign');
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'Select or enter a target group ID when "Assign to group" is enabled.',
    );

    // Reset teamAction -> assign owner with tenant key ID -> shows honest whoami hint & no prefill button & empty owner error
    await user.selectOptions(screen.getByTestId('ack-team-action'), 'keep');
    await user.selectOptions(screen.getByTestId('ack-owner-action'), 'assign');
    expect(screen.queryByTestId('ack-prefill-user')).not.toBeInTheDocument();
    expect(screen.getByTestId('ack-user-prefill-hint')).toHaveTextContent(
      'IBM API keys do not expose a whoami endpoint. Use Sync Users to pick from IBM On-Call Manager or enter your user ID (email).',
    );
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'Select or enter a target user ID when "Assign to user" is enabled.',
    );

    // Sync Users returns 403 -> shows graceful 403 hint without failing
    harness.sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'SYNC_USERS',
      cachedUsers: {
        users: [],
        syncedAt: '2026-12-03T15:12:00.000Z',
        status: 'forbidden',
        errorMessage: 'API key lacks public.users / an.all scope.',
      },
      latencyMs: 24,
    });
    await user.click(screen.getByTestId('ack-sync-users'));
    expect(await screen.findByTestId('ack-user-prefill-hint')).toHaveTextContent(
      'Users API returned 403 (requires public.users scope). Enter your IBM user email manually.',
    );

    // Clear team / owner produces '-' in payload preview
    await user.selectOptions(screen.getByTestId('ack-team-action'), 'clear');
    await user.selectOptions(screen.getByTestId('ack-owner-action'), 'clear');
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'POST /api/incimgmt/v1/{id} → {"owner":"-","team":"-"}',
    );
  }, 15000);

  it('links/unlinks API Base URL and Incident Web UI URL Template, manages dynamic host permissions, and guards blank Scoped PAC preview', async () => {
    window.location.hash = '#connection';
    const base = createSampleState();
    const blankState = createSampleState({
      config: {
        ...base.config,
        apiBaseUrl: '',
        incidentWebUrlTemplate: '',
      },
    });
    harness.setState(blankState);

    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Connection, Auth & Shift Metadata' }),
    ).toBeInTheDocument();

    const apiInput = screen.getByLabelText('API Base URL');
    const webInput = screen.getByLabelText(/Incident Web UI URL Template/);

    // Neutral placeholders with zero hardcoded IBM hostname
    expect(apiInput).toHaveAttribute('placeholder', 'https://your-ocm-host.example.com/api');
    expect(webInput).toHaveAttribute(
      'placeholder',
      'https://your-ocm-host.example.com/incidents/{id}',
    );
    expect(screen.queryByTestId('conn-host-permission-status')).not.toBeInTheDocument();
    expect(screen.getByTestId('web-url-link-badge')).toHaveTextContent('Linked to API Base URL');

    // 1) Editing 1st (API Base URL) updates BOTH 1st & 2nd while linked
    fireEvent.change(apiInput, { target: { value: 'https://ocm.eu-de.example.com/api' } });
    expect(apiInput).toHaveValue('https://ocm.eu-de.example.com/api');
    expect(webInput).toHaveValue('https://ocm.eu-de.example.com/incidents/{id}');

    // Dynamic Host Permission strip detects missing permission & Grant Host Access requests origin
    expect(await screen.findByTestId('conn-host-permission-status')).toHaveTextContent(
      'Host access required for https://ocm.eu-de.example.com/*',
    );
    await user.click(screen.getByTestId('conn-grant-host-permission'));
    await waitFor(() => {
      expect(harness.permissionsRequest).toHaveBeenCalledWith({
        origins: ['https://ocm.eu-de.example.com/*'],
      });
    });
    expect(await screen.findByTestId('conn-host-permission-status')).toHaveTextContent(
      'Host access granted (https://ocm.eu-de.example.com/*)',
    );
    expect(screen.queryByTestId('conn-grant-host-permission')).not.toBeInTheDocument();

    // 2) Editing 2nd (Incident Web UI URL Template) does NOT affect 1st AND unlinks them
    fireEvent.change(webInput, {
      target: { value: 'https://portal.custom.example.com/ticket/{id}' },
    });
    expect(apiInput).toHaveValue('https://ocm.eu-de.example.com/api');
    expect(webInput).toHaveValue('https://portal.custom.example.com/ticket/{id}');
    expect(screen.getByTestId('web-url-link-badge')).toHaveTextContent('Unlinked (custom)');
    expect(screen.getByTestId('toggle-web-url-link')).toHaveTextContent('Link to API Base URL');

    // 3) Editing 1st AFTER editing 2nd does NOT overwrite 2nd
    fireEvent.change(apiInput, { target: { value: 'https://ocm2.example.com/tenant/api' } });
    expect(apiInput).toHaveValue('https://ocm2.example.com/tenant/api');
    expect(webInput).toHaveValue('https://portal.custom.example.com/ticket/{id}');

    // Verify permission strip updates for new origin and vitest-axe passes in unlinked + permission-required state
    expect(await screen.findByTestId('conn-host-permission-status')).toHaveTextContent(
      'Host access required for https://ocm2.example.com/*',
    );
    expect(await axe(container)).toHaveNoViolations();

    // 4) Clicking 'Link to API Base URL' re-links and derives 2nd from 1st immediately
    await user.click(screen.getByTestId('toggle-web-url-link'));
    expect(screen.getByTestId('web-url-link-badge')).toHaveTextContent('Linked to API Base URL');
    expect(webInput).toHaveValue('https://ocm2.example.com/tenant/incidents/{id}');

    // Subsequent edits to 1st update BOTH again
    fireEvent.change(apiInput, { target: { value: 'https://ocm3.example.com/api' } });
    expect(webInput).toHaveValue('https://ocm3.example.com/incidents/{id}');

    // Clicking Unlink leaves values as-is and stops auto-sync
    await user.click(screen.getByTestId('toggle-web-url-link'));
    expect(screen.getByTestId('web-url-link-badge')).toHaveTextContent('Unlinked (custom)');
    fireEvent.change(apiInput, { target: { value: '' } });
    expect(webInput).toHaveValue('https://ocm3.example.com/incidents/{id}');

    expect(await axe(container)).toHaveNoViolations();

    // Verify ProxyTab Scoped PAC handles blank apiBaseUrl gracefully and has neutral copy
    await user.click(screen.getByRole('button', { name: /Proxy Manager/ }));
    expect(screen.getByText(/your configured IBM On-Call Manager host/)).toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: /Scoped PAC/ }));
    expect(screen.getByTestId('pac-validation-error')).toHaveTextContent(
      'Set API Base URL in Connection & Shift to generate a host-scoped PAC script.',
    );
  }, 15000);

  it('configures Current User in ConnectionTab and supports Assign to current user with API-key inference in AlertsTab', async () => {
    window.location.hash = '#connection';
    const base = createSampleState();
    const initial = createSampleState({
      config: {
        ...base.config,
        apiKeyName: 'john.doe@example.com',
        currentUserId: '',
      },
    });
    harness.setState(initial);

    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(await screen.findByTestId('conn-current-user-section')).toBeInTheDocument();
    expect(screen.getByTestId('conn-use-inferred-user')).toHaveTextContent(
      'Use john.doe@example.com',
    );
    expect(screen.getByTestId('conn-current-user-section')).toHaveTextContent(
      'Used by "Assign to current user" in Alerts & Audio -> Acknowledge Button Behavior.',
    );

    // Sync Users auto-fills currentUserId when blank and inferUserFromApiKey matches
    await user.click(screen.getByTestId('conn-sync-users'));
    expect(await screen.findByTestId('conn-sync-users-status')).toHaveTextContent('Synced 3 users');
    expect(screen.getByTestId('conn-current-user-input')).toHaveValue('john.doe@example.com');

    // Dropdown & manual input edit both update currentUserId
    await user.selectOptions(
      screen.getByTestId('conn-current-user-select'),
      'oncall-primary@example.com',
    );
    expect(screen.getByTestId('conn-current-user-input')).toHaveValue('oncall-primary@example.com');

    const connUserInput = screen.getByTestId('conn-current-user-input');
    await user.clear(connUserInput);
    await user.click(connUserInput);
    await user.paste('john.doe@example.com');
    expect(connUserInput).toHaveValue('john.doe@example.com');

    expect(await axe(container)).toHaveNoViolations();

    // Switch to Alerts & Audio -> Owner assignment shows saved Current User in option label
    await user.click(screen.getByRole('button', { name: 'Alerts & Audio' }));
    await user.click(screen.getByTestId('ack-mode-ibm'));

    const ownerActionSelect = screen.getByTestId('ack-owner-action');
    expect(
      within(ownerActionSelect).getByText(
        'Assign to current user (John Doe (john.doe@example.com))',
      ),
    ).toBeInTheDocument();

    await user.selectOptions(ownerActionSelect, 'current_user');
    expect(screen.getByTestId('ack-current-user-panel')).toBeInTheDocument();
    expect(screen.getByTestId('ack-current-user-status')).toHaveTextContent(
      'Current user: John Doe (john.doe@example.com) (saved in Connection & Shift)',
    );
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'POST /api/incimgmt/v1/{id} → {"state":"inProgress","owner":"john.doe@example.com"}',
    );

    // Change inline current user via dropdown, then restore via Prefill from API Key
    await user.selectOptions(screen.getByTestId('ack-current-user-select'), 'jane.doe@example.com');
    expect(screen.getByTestId('ack-current-user-input')).toHaveValue('jane.doe@example.com');
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'POST /api/incimgmt/v1/{id} → {"state":"inProgress","owner":"jane.doe@example.com"}',
    );
    await user.click(screen.getByTestId('ack-prefill-user'));
    expect(screen.getByTestId('ack-current-user-input')).toHaveValue('john.doe@example.com');

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('auto-syncs users quietly once for current_user API-key matching and validates missing Current User', async () => {
    window.location.hash = '#alerts';
    const base = createSampleState();
    const inferredOnlyState = createSampleState({
      config: {
        ...base.config,
        apiKeyName: 'john.doe@example.com',
        currentUserId: '',
      },
    });
    harness.setState(inferredOnlyState);

    const user = userEvent.setup();
    render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Acknowledge Button Behavior' }),
    ).toBeInTheDocument();

    // Switching to ibm_update quietly triggers one SYNC_USERS call and populates directory for API-key match
    await user.click(screen.getByTestId('ack-mode-ibm'));
    await waitFor(() => {
      expect(harness.requests.filter((r) => r.type === 'SYNC_USERS')).toHaveLength(1);
    });

    const ownerActionSelect = screen.getByTestId('ack-owner-action');
    expect(
      await within(ownerActionSelect).findByText(
        'Assign to current user (John Doe (john.doe@example.com))',
      ),
    ).toBeInTheDocument();

    await user.selectOptions(ownerActionSelect, 'current_user');
    expect(screen.getByTestId('ack-current-user-status')).toHaveTextContent(
      'Current user: John Doe (john.doe@example.com) (auto-matched from API key)',
    );
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'POST /api/incimgmt/v1/{id} → {"state":"inProgress","owner":"john.doe@example.com"}',
    );

    // Clear with non-matching tenant API key triggers current_user validation message
    await user.click(screen.getByRole('button', { name: 'Connection & Shift' }));
    const apiKeyInput = screen.getByLabelText('API Key Name');
    await user.clear(apiKeyInput);
    await user.click(apiKeyInput);
    await user.paste('tenant-999/key-xyz');
    await user.click(screen.getByRole('button', { name: 'Alerts & Audio' }));

    expect(
      within(screen.getByTestId('ack-owner-action')).getByText('Assign to current user (not set)'),
    ).toBeInTheDocument();
    expect(screen.getByTestId('ack-current-user-status')).toHaveTextContent(
      'Current user is not set yet. Select your IBM user below or in Connection & Shift.',
    );
    expect(screen.getByTestId('ack-payload-preview')).toHaveTextContent(
      'Set your Current User in Connection & Shift (or Sync Users with a matching API key) to assign to current user.',
    );
  }, 15000);

  it('exposes all 6 new sirens in P1-P5 matrix selects and Siren Library with per-sound Play/Stop preview switching and zero axe violations', async () => {
    window.location.hash = '#alerts';
    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Siren & Sound Library (Test & Preview)' }),
    ).toBeInTheDocument();

    const p1Select = screen.getByLabelText('P1 Sound Profile');
    const newSirenIds = [
      'siren_klaxon',
      'siren_european',
      'siren_wail',
      'siren_pager_beep',
      'siren_radar_pulse',
      'siren_airhorn',
    ] as const;
    for (const id of newSirenIds) {
      expect(p1Select.querySelector(`option[value="${id}"]`)).not.toBeNull();
    }

    // Siren library renders all 7 sirens and 4 chimes cleanly
    const libPanel = screen.getByTestId('siren-library-panel');
    expect(within(libPanel).getByText('7 sirens · 4 chimes')).toBeInTheDocument();

    // 1) Play & Stop Submarine Klaxon in Library
    const klaxonBtn = screen.getByTestId('test-sound-siren_klaxon');
    expect(klaxonBtn).toHaveAttribute('aria-pressed', 'false');
    await user.click(klaxonBtn);

    expect(klaxonBtn).toHaveTextContent('Stop');
    expect(klaxonBtn).toHaveAttribute('aria-pressed', 'true');
    expect(
      harness.requests.some(
        (r) => r.type === 'PLAY_SIREN' && r.soundProfile === 'siren_klaxon' && r.loop === true,
      ),
    ).toBe(true);

    const stopCallsBefore = harness.requests.filter((r) => r.type === 'STOP_SIREN').length;
    await user.click(klaxonBtn);
    expect(klaxonBtn).toHaveTextContent('Play');
    expect(klaxonBtn).toHaveAttribute('aria-pressed', 'false');
    expect(harness.requests.filter((r) => r.type === 'STOP_SIREN').length).toBe(
      stopCallsBefore + 1,
    );

    // 2) Switching active preview between Klaxon -> Classic On-Call Pager
    await user.click(klaxonBtn);
    const pagerBtn = screen.getByTestId('test-sound-siren_pager_beep');
    await user.click(pagerBtn);
    expect(klaxonBtn).toHaveTextContent('Play');
    expect(klaxonBtn).toHaveAttribute('aria-pressed', 'false');
    expect(pagerBtn).toHaveTextContent('Stop');
    expect(pagerBtn).toHaveAttribute('aria-pressed', 'true');
    expect(
      harness.requests.some(
        (r) => r.type === 'PLAY_SIREN' && r.soundProfile === 'siren_pager_beep',
      ),
    ).toBe(true);

    // 3) Per-row Play on P1 after choosing siren_airhorn updates matrix & previews siren_airhorn
    await user.selectOptions(p1Select, 'siren_airhorn');
    const p1PlayBtn = screen.getByTestId('play-priority-sound-1');
    await user.click(p1PlayBtn);
    expect(pagerBtn).toHaveTextContent('Play');
    expect(p1PlayBtn).toHaveTextContent('Stop');
    expect(
      harness.requests.some(
        (r) => r.type === 'PLAY_SIREN' && r.priority === 1 && r.soundProfile === 'siren_airhorn',
      ),
    ).toBe(true);

    // 4) Setting P5 Sound Profile to 'none' disables play-priority-sound-5
    const p5PlayBtn = screen.getByTestId('play-priority-sound-5');
    expect(p5PlayBtn).toBeEnabled();
    await user.selectOptions(screen.getByLabelText('P5 Sound Profile'), 'none');
    expect(p5PlayBtn).toBeDisabled();

    // Verify matrix update persists via Save Changes
    await user.click(screen.getByRole('button', { name: 'Save Changes' }));
    await waitFor(() => {
      const saveReq = [...harness.requests].reverse().find((r) => r.type === 'UPDATE_CONFIG');
      expect(saveReq).toBeDefined();
      if (saveReq?.type === 'UPDATE_CONFIG') {
        expect(saveReq.config.priorityAlertMatrix['1'].soundProfile).toBe('siren_airhorn');
        expect(saveReq.config.priorityAlertMatrix['5'].soundProfile).toBe('none');
      }
    });

    expect(await axe(container)).toHaveNoViolations();
  }, 15000);

  it('displays import network/proxy diff, leaves network untouched by default, warns & clears apiKeyName when opted in, and checks vitest-axe', async () => {
    window.location.hash = '#diagnostics';
    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Configuration Backup (Import / Export)' }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Paste JSON' }));
    const pasteArea = screen.getByTestId('import-config-textarea');

    const differentNetworkPayload = JSON.stringify({
      schemaVersion: 1,
      app: 'shiftalert-ocm',
      exportedAt: '2026-12-03T18:00:00.000Z',
      credentialsExcluded: true,
      config: {
        ...createDefaultConfig(),
        apiBaseUrl: 'https://ocm-new.example.com/api',
        incidentWebUrlTemplate: 'https://ocm-new.example.com/incidents/{id}',
        pollIntervalSeconds: 60,
        proxyConfig: {
          mode: 'scoped',
          scheme: 'HTTPS',
          host: 'swg.internal',
          port: 8443,
        },
      },
    });

    fireEvent.change(pasteArea, { target: { value: differentNetworkPayload } });

    const diffBlock = screen.getByTestId('import-network-diff');
    expect(diffBlock).toHaveTextContent('Network & Proxy Changes Detected');
    expect(diffBlock).toHaveTextContent(
      'API Base URL: https://ocm.example.com/api → https://ocm-new.example.com/api',
    );
    expect(diffBlock).toHaveTextContent(
      'Incident Web URL: https://ocm.example.com/incidents/{id} → https://ocm-new.example.com/incidents/{id}',
    );
    expect(diffBlock).toHaveTextContent(
      'Proxy: System Default → Scoped PAC (HTTPS swg.internal:8443)',
    );
    expect(diffBlock).toHaveTextContent(
      'Current API Base URL, Incident Web URL, and Proxy settings will remain untouched.',
    );

    const optInCheckbox = screen.getByTestId('import-include-network-proxy');
    expect(optInCheckbox).not.toBeChecked();
    expect(screen.queryByTestId('import-network-warning')).not.toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();

    // Switching to merge mode hides network diff block, switching back keeps opt-in unchecked
    await user.click(screen.getByRole('radio', { name: 'Merge Alert Rules & Team Aliases only' }));
    expect(screen.queryByTestId('import-network-diff')).not.toBeInTheDocument();
    await user.click(
      screen.getByRole('radio', { name: 'Replace settings (keep local credentials)' }),
    );
    expect(screen.getByTestId('import-include-network-proxy')).not.toBeChecked();

    // Apply without opt-in -> preserves API URL, Incident Web URL, Proxy mode, and apiKeyName
    await user.click(screen.getByTestId('apply-import-config'));
    expect(screen.getByTestId('config-transfer-status')).toHaveTextContent(
      'Imported configuration applied to draft (network & local credentials untouched). Click Save Changes to persist.',
    );
    expect(screen.getByTestId('draft-feedback-banner')).toHaveTextContent(
      'Imported configuration loaded into draft (network & local credentials untouched). Click Save Changes to persist.',
    );

    await user.click(screen.getByRole('button', { name: 'Connection & Shift' }));
    expect(screen.getByLabelText('API Base URL')).toHaveValue('https://ocm.example.com/api');
    expect(screen.getByLabelText('API Key Name')).toHaveValue('sre-watcher-prod');
    expect(screen.getByLabelText('Poll Interval')).toHaveValue('60');

    // Return to Diagnostics, paste payload again -> opt-in resets to unchecked, then opt in
    await user.click(screen.getByRole('button', { name: 'Diagnostics' }));
    await user.click(screen.getByRole('button', { name: 'Paste JSON' }));
    fireEvent.change(screen.getByTestId('import-config-textarea'), {
      target: { value: differentNetworkPayload },
    });

    const resetCheckbox = screen.getByTestId('import-include-network-proxy');
    expect(resetCheckbox).not.toBeChecked();

    await user.click(resetCheckbox);
    expect(resetCheckbox).toBeChecked();
    expect(screen.getByTestId('import-network-warning')).toHaveTextContent(
      'Warning: Applying a different API host or proxy will clear stored passwords on Save. Only enable this for configs from a trusted source.',
    );
    expect(await axe(container)).toHaveNoViolations();

    // Pasting new JSON resets opt-in back to false before applying
    const secondPayload = JSON.stringify({
      schemaVersion: 1,
      app: 'shiftalert-ocm',
      config: {
        ...createDefaultConfig(),
        apiBaseUrl: 'https://ocm-third.example.com/api',
        incidentWebUrlTemplate: 'https://ocm-third.example.com/incidents/{id}',
        proxyConfig: {
          mode: 'scoped',
          scheme: 'HTTPS',
          host: 'swg.internal',
          port: 8443,
        },
      },
    });
    fireEvent.change(screen.getByTestId('import-config-textarea'), {
      target: { value: secondPayload },
    });
    expect(screen.getByTestId('import-include-network-proxy')).not.toBeChecked();
    expect(screen.queryByTestId('import-network-warning')).not.toBeInTheDocument();

    await user.click(screen.getByTestId('import-include-network-proxy'));
    await user.click(screen.getByTestId('apply-import-config'));

    expect(screen.getByTestId('config-transfer-status')).toHaveTextContent(
      'Imported configuration applied to draft (API/proxy target changed — re-enter credentials after saving). Click Save Changes to persist.',
    );
    expect(screen.getByTestId('draft-feedback-banner')).toHaveTextContent(
      'Imported configuration loaded into draft (API/proxy target changed — re-enter credentials after saving). Click Save Changes to persist.',
    );
    expect(await axe(container)).toHaveNoViolations();

    // Verify new API URL, Web URL, Proxy mode applied and apiKeyName cleared on origin change
    await user.click(screen.getByRole('button', { name: 'Connection & Shift' }));
    expect(screen.getByLabelText('API Base URL')).toHaveValue('https://ocm-third.example.com/api');
    expect(screen.getByLabelText(/Incident Web UI URL Template/)).toHaveValue(
      'https://ocm-third.example.com/incidents/{id}',
    );
    expect(screen.getByLabelText('API Key Name')).toHaveValue('');

    await user.click(screen.getByRole('button', { name: /Proxy Manager/ }));
    expect(screen.getByRole('radio', { name: /Scoped PAC/ })).toBeChecked();
  }, 20000);

  it('enforces strict https:// or loopback http:// URLs, portless canonical host patterns, and safe https:// PAC URL validation across ConnectionTab & ProxyTab', async () => {
    window.location.hash = '#connection';
    const base = createSampleState();
    harness.setState(
      createSampleState({
        config: {
          ...base.config,
          apiBaseUrl: '',
          incidentWebUrlTemplate: '',
        },
      }),
    );

    const user = userEvent.setup();
    const { container } = render(<OptionsApp />);

    expect(
      await screen.findByRole('heading', { name: 'Connection, Auth & Shift Metadata' }),
    ).toBeInTheDocument();

    const apiInput = screen.getByLabelText('API Base URL');

    // 1) Reject cleartext non-loopback http://
    fireEvent.change(apiInput, { target: { value: 'http://remote.example.com/api' } });
    expect(screen.getByTestId('conn-api-url-error')).toHaveTextContent(
      'Enter an https:// API Base URL (http:// is allowed only for localhost / 127.0.0.1).',
    );
    expect(screen.queryByTestId('conn-host-permission-status')).not.toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Test Connection & Sync Attributes' }),
    ).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'Save Changes' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Validation error/);
    expect(await axe(container)).toHaveNoViolations();

    // 2) Allow loopback http://127.0.0.1:8080/api and request canonical portless pattern
    fireEvent.change(apiInput, { target: { value: 'http://127.0.0.1:8080/api' } });
    expect(screen.queryByTestId('conn-api-url-error')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Test Connection & Sync Attributes' })).toBeEnabled();
    expect(await screen.findByTestId('conn-host-permission-status')).toHaveTextContent(
      'Host access required for http://127.0.0.1/*',
    );

    await user.click(screen.getByTestId('conn-grant-host-permission'));
    await waitFor(() => {
      expect(harness.permissionsRequest).toHaveBeenCalledWith({
        origins: ['http://127.0.0.1/*'],
      });
    });

    // 3) Allow https://ocm.example.com:8443/api and strip port for canonical Chrome origin pattern
    fireEvent.change(apiInput, { target: { value: 'https://ocm.example.com:8443/api' } });
    expect(screen.queryByTestId('conn-api-url-error')).not.toBeInTheDocument();
    expect(await screen.findByTestId('conn-host-permission-status')).toHaveTextContent(
      'Host access required for https://ocm.example.com/*',
    );

    await user.click(screen.getByTestId('conn-grant-host-permission'));
    await waitFor(() => {
      expect(harness.permissionsRequest).toHaveBeenCalledWith({
        origins: ['https://ocm.example.com/*'],
      });
    });

    // 4) ProxyTab PAC URL rejects data:/http: schemes and states honest browser-wide fail-open copy
    await user.click(screen.getByRole('button', { name: /Proxy Manager/ }));
    await user.click(screen.getByRole('radio', { name: /PAC URL/ }));

    expect(screen.getByTestId('pac-url-helper')).toHaveTextContent(
      'Browser-wide PAC URL (https:// only): Chrome applies PAC URLs to all browser traffic (fail-open: mandatory=false).',
    );
    const pacUrlInput = screen.getByLabelText('Corporate PAC File URL');

    fireEvent.change(pacUrlInput, {
      target: { value: 'data:text/plain,function FindProxyForURL(){return "DIRECT";}' },
    });
    expect(screen.getByTestId('pac-url-error')).toHaveTextContent(
      'PAC URL must use https:// (data:, http:, and file: URLs are blocked).',
    );

    fireEvent.change(pacUrlInput, { target: { value: 'http://pac.example.com/proxy.pac' } });
    expect(screen.getByTestId('pac-url-error')).toHaveTextContent(
      'PAC URL must use https:// (data:, http:, and file: URLs are blocked).',
    );
    expect(await axe(container)).toHaveNoViolations();

    fireEvent.change(pacUrlInput, { target: { value: 'https://pac.example.com/proxy.pac' } });
    expect(screen.queryByTestId('pac-url-error')).not.toBeInTheDocument();

    // 5) ProxyTab Reverse Proxy rejects cleartext non-loopback http:// and requests canonical portless origin
    await user.click(screen.getByRole('radio', { name: /Reverse Proxy/ }));
    const relayInput = screen.getByLabelText('Reverse Proxy / Gateway API Base URL');
    fireEvent.change(relayInput, { target: { value: 'http://relay.example.com/api' } });
    expect(screen.getByTestId('reverse-url-error')).toHaveTextContent(
      'Reverse proxy URL must use https:// (http:// allowed only for localhost / 127.0.0.1).',
    );
    expect(screen.getByRole('button', { name: 'Request Host Permission' })).toBeDisabled();

    fireEvent.change(relayInput, { target: { value: 'https://relay.example.com:9443/api' } });
    expect(screen.queryByTestId('reverse-url-error')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Request Host Permission' }));
    await waitFor(() => {
      expect(harness.permissionsRequest).toHaveBeenCalledWith({
        origins: ['https://relay.example.com/*'],
      });
    });

    expect(await axe(container)).toHaveNoViolations();
  }, 20000);
});
