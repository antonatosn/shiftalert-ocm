import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import {
  createDefaultCachedGroups,
  createDefaultCachedUsers,
  createDefaultConfig,
  createDefaultNotificationHealth,
  createDefaultWatchdogState,
} from '../../src/shared/schemas.js';
import type {
  Event,
  ExtensionRequest,
  ExtensionResponse,
  ExtensionRuntimeState,
  LocalIncidentRecord,
  TimelineEntry,
} from '../../src/shared/types.js';
import { toSearchableIncidents } from '../../src/ui/components/IncidentRow.js';
import {
  buildIncidentMarkdownReport,
  escapeMarkdownInline,
  SidePanelApp,
} from '../../src/ui/sidepanel/SidePanelApp.js';

function createRuntimeState(
  incidentsById: Record<string, LocalIncidentRecord>,
  overrides?: {
    apiBaseUrl?: string;
    incidentWebUrlTemplate?: string;
    teamAliases?: Record<string, string>;
    cachedGroups?: ExtensionRuntimeState['cachedGroups'];
    cachedUsers?: ExtensionRuntimeState['cachedUsers'];
  },
): ExtensionRuntimeState {
  return {
    config: {
      ...createDefaultConfig(),
      ...(overrides?.apiBaseUrl !== undefined ? { apiBaseUrl: overrides.apiBaseUrl } : {}),
      ...(overrides?.incidentWebUrlTemplate !== undefined
        ? { incidentWebUrlTemplate: overrides.incidentWebUrlTemplate }
        : {}),
      teamAliases: overrides?.teamAliases ?? { 'team-pay': 'Payments SRE' },
    },
    hasSecrets: { apiKeyPassword: true },
    incidentsById,
    watchdog: {
      ...createDefaultWatchdogState(),
      lastSuccessAt: new Date(Date.now() - 8000).toISOString(),
    },
    notificationHealth: {
      ...createDefaultNotificationHealth(),
      platform: 'mac',
      desktopDeliveryStatus: 'blocked_suspected',
    },
    pollLogs: [],
    cachedIncidentAttributes: [],
    cachedEventAttributes: [],
    cachedGroups: overrides?.cachedGroups ?? createDefaultCachedGroups(),
    cachedUsers: overrides?.cachedUsers ?? createDefaultCachedUsers(),
  };
}

function createIncidents(): Record<string, LocalIncidentRecord> {
  const now = Date.now();
  return {
    'inc-checkout': {
      incident: {
        id: 'inc-checkout',
        displayId: 'INC-94821',
        summary: 'Primary Checkout PostgreSQL write pool exhausted in eu-de',
        priority: 1,
        state: 'assignedToTeam',
        owner: '-',
        team: 'team-pay',
        createdTime: new Date(now - 300_000).toISOString(),
        escalationTime: new Date(now + 222_000).toISOString(),
        eventSources: ['Prometheus'],
        resource: { displayName: 'checkout-db', name: 'prod-checkout-db-01' },
        urls: [
          {
            url: 'https://runbooks.corp.internal/checkout-db/failover',
            description: 'Checkout DB Failover & Pool Drain',
          },
        ],
      },
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: new Date(now - 300_000).toISOString(),
      lastAlertedAt: null,
      notes: [
        {
          id: 'note-1',
          createdAt: '2026-11-29T16:33:00.000Z',
          text: 'Checked pg_stat_activity: 410 idle-in-transaction sessions.',
        },
      ],
    },
    'inc-kafka': {
      incident: {
        id: 'inc-kafka',
        displayId: 'INC-94819',
        summary: 'Kafka consumer lag on billing-settlement-eu exceeding 45k',
        priority: 2,
        state: 'inProgress',
        owner: 'john.doe',
        team: 'Core Platform',
        createdTime: new Date(now - 600_000).toISOString(),
        eventSources: ['Alertmanager'],
        resource: { name: 'billing-kafka' },
      },
      triageBucket: 'acknowledged',
      localAckedAt: new Date(now - 120_000).toISOString(),
      localAckedBy: 'john.doe',
      snoozedUntil: null,
      firstSeenAt: new Date(now - 600_000).toISOString(),
      lastAlertedAt: null,
      notes: [],
    },
  };
}

const CHECKOUT_EVENTS: readonly Event[] = [
  {
    id: 'ev-1',
    summary: 'pgbouncer_pool_waiting_clients > 250',
    severity: 100,
    flapping: true,
    resource: { displayName: 'prod-checkout-db-01', name: 'checkout-db' },
    runbook: 'https://runbooks.corp.internal/checkout-db/idle-tx',
    urls: [{ url: 'https://kibana.corp.internal/checkout', description: 'Kibana Logs' }],
  },
];

const CHECKOUT_TIMELINE: readonly TimelineEntry[] = [
  {
    id: 'tl-1',
    type: 'created',
    timestamp: '2026-11-29T16:30:15.000Z',
    policyName: 'P1-Checkout-SLO',
    description: 'Triggered by Policy P1-Checkout-SLO',
  },
  {
    id: 'tl-2',
    type: 'ownerchange',
    timestamp: '2026-11-29T16:32:18.000Z',
    team: 'Payments SRE',
    owner: 'john.doe',
  },
];

const KAFKA_EVENTS: readonly Event[] = [
  {
    id: 'ev-k1',
    summary: 'billing-worker-v3 lag > 25k',
    severity: 80,
    flapping: false,
    resource: { name: 'billing-kafka' },
    runbook: [
      { name: 'Kafka Partition Rebalance', url: 'https://runbooks.corp.internal/kafka/rebalance' },
    ],
  },
];

const KAFKA_TIMELINE: readonly TimelineEntry[] = [
  {
    id: 'tl-k1',
    type: 'comment',
    timestamp: '2026-11-29T16:28:00.000Z',
    commentBy: 'john.doe',
    comment: 'Scaling consumer pods to 12',
  },
  {
    id: 'tl-k2',
    type: 'statechange',
    timestamp: '2026-11-29T16:29:00.000Z',
    newState: 'inProgress',
  },
];

describe('SidePanelApp', () => {
  const originalChrome = (globalThis as { chrome?: typeof chrome }).chrome;
  const originalClipboard = navigator.clipboard;

  afterEach(() => {
    if (originalChrome === undefined) {
      delete (globalThis as { chrome?: unknown }).chrome;
    } else {
      (globalThis as { chrome?: typeof chrome }).chrome = originalChrome;
    }
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: originalClipboard,
    });
    delete document.documentElement.dataset['theme'];
    vi.restoreAllMocks();
  });

  it('requests opt-in tabs permission, tracks tab switch listeners, matches active tab domain to runbooks, and fetches events & timeline lazily', async () => {
    const user = userEvent.setup();
    const state = createRuntimeState(createIncidents());
    const requestPermission = vi.fn().mockResolvedValue(true);
    const tabsQuery = vi
      .fn()
      .mockResolvedValueOnce([
        { url: 'https://grafana.corp.internal/d/checkout-db', title: 'Checkout DB Pool' },
      ])
      .mockResolvedValue([
        { url: 'https://kafka-ui.corp.internal/clusters/billing-kafka', title: 'Kafka UI' },
      ]);
    const createTab = vi.fn().mockResolvedValue({ id: 99 });

    let onActivatedCb: (() => void) | undefined;
    let onUpdatedCb:
      | ((tabId: number, changeInfo: chrome.tabs.OnUpdatedInfo, tab: chrome.tabs.Tab) => void)
      | undefined;

    (globalThis as { chrome?: unknown }).chrome = {
      runtime: {
        getURL: (p: string) => `chrome-extension://id/${p}`,
        openOptionsPage: vi.fn().mockResolvedValue(undefined),
      },
      permissions: {
        contains: vi.fn().mockResolvedValue(false),
        request: requestPermission,
      },
      tabs: {
        query: tabsQuery,
        create: createTab,
        onActivated: {
          addListener: vi.fn((fn: () => void) => {
            onActivatedCb = fn;
          }),
          removeListener: vi.fn(),
        },
        onUpdated: {
          addListener: vi.fn((fn: NonNullable<typeof onUpdatedCb>) => {
            onUpdatedCb = fn;
          }),
          removeListener: vi.fn(),
        },
      },
    };

    const reqHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'FETCH_INCIDENT_DETAILS') {
        if (req.incidentId === 'inc-checkout') {
          return Promise.resolve({
            ok: true,
            type: 'FETCH_INCIDENT_DETAILS',
            incidentId: req.incidentId,
            events: CHECKOUT_EVENTS,
            timeline: CHECKOUT_TIMELINE,
          });
        }
        return Promise.resolve({
          ok: true,
          type: 'FETCH_INCIDENT_DETAILS',
          incidentId: req.incidentId,
          events: KAFKA_EVENTS,
          timeline: KAFKA_TIMELINE,
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state });
    });

    const { container } = render(<SidePanelApp initialState={state} requestHandler={reqHandler} />);

    expect(screen.getByText('TAB CONTEXT · OPT-IN')).toBeInTheDocument();
    expect(screen.getByText('macOS DND may hide alerts')).toBeInTheDocument();

    // Lazy details fetch for selected incident (inc-checkout)
    await waitFor(() => {
      expect(screen.getByText('pgbouncer_pool_waiting_clients > 250')).toBeInTheDocument();
    });
    expect(screen.getByText(/FLAPPING/)).toBeInTheDocument();
    expect(
      screen.getByText('[P1-Checkout-SLO] Triggered by Policy P1-Checkout-SLO'),
    ).toBeInTheDocument();

    // Enable optional tabs permission
    await user.click(screen.getByRole('button', { name: 'Enable Tab Context' }));
    await waitFor(() => {
      expect(screen.getByText('TAB CONTEXT · checkout-db')).toBeInTheDocument();
    });
    expect(screen.getByText('Matched')).toBeInTheDocument();
    expect(
      screen.getAllByRole('link', { name: /Checkout DB Failover & Pool Drain/i }).length,
    ).toBeGreaterThan(0);

    // Fire tab change listeners (onActivated & onUpdated)
    await act(async () => {
      onActivatedCb?.();
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(screen.getByText('TAB CONTEXT · billing-kafka')).toBeInTheDocument();
    });

    await act(async () => {
      onUpdatedCb?.(1, { status: 'complete' }, { active: true } as chrome.tabs.Tab);
      await Promise.resolve();
    });

    // Switch to second incident and verify lazy timeline + RunbookRef[] rendering
    await user.click(screen.getByRole('button', { name: /INC-94819/i }));
    await waitFor(() => {
      expect(screen.getByText('@john.doe: Scaling consumer pods to 12')).toBeInTheDocument();
    });
    expect(screen.getByText('State -> inProgress')).toBeInTheDocument();
    expect(
      screen.getAllByRole('link', { name: /Kafka Partition Rebalance/i }).length,
    ).toBeGreaterThan(0);

    // Force refresh details
    await user.click(screen.getByRole('button', { name: 'Refresh details' }));
    expect(reqHandler).toHaveBeenCalledWith({
      type: 'FETCH_INCIDENT_DETAILS',
      incidentId: 'inc-kafka',
      forceRefresh: true,
    });

    // NotificationBanner default openOptions (#alerts) + dismiss
    await user.click(screen.getByRole('button', { name: 'Fix Alerts →' }));
    await waitFor(() => {
      expect(createTab).toHaveBeenCalledWith({
        url: 'chrome-extension://id/src/ui/options/options.html#alerts',
      });
    });
    await user.click(screen.getByRole('button', { name: 'Dismiss notification warning' }));
    expect(screen.queryByText('macOS DND may hide alerts')).not.toBeInTheDocument();

    expect(await axe(container)).toHaveNoViolations();
  });

  it('filters incidents with fuzzy search, adds local notes, copies Markdown, and dispatches Ack & Resolve', async () => {
    const user = userEvent.setup();
    let currentState = createRuntimeState(createIncidents(), {
      apiBaseUrl: 'https://ocm.example.com/api',
    });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    const onOpenOptions = vi.fn();
    const onOpenUrl = vi.fn();

    const reqHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'FETCH_INCIDENT_DETAILS') {
        return Promise.resolve({
          ok: true,
          type: 'FETCH_INCIDENT_DETAILS',
          incidentId: req.incidentId,
          events: CHECKOUT_EVENTS,
          timeline: CHECKOUT_TIMELINE,
        });
      }
      if (req.type === 'ADD_INCIDENT_NOTE') {
        return Promise.resolve({
          ok: true,
          type: 'ADD_INCIDENT_NOTE',
          incidentId: req.incidentId,
          note: {
            id: 'note-2',
            createdAt: '2026-11-29T16:40:00.000Z',
            text: req.text,
          },
        });
      }
      if (req.type === 'ACK_INCIDENT') {
        const rec = currentState.incidentsById[req.incidentId];
        if (rec !== undefined) {
          currentState = {
            ...currentState,
            incidentsById: {
              ...currentState.incidentsById,
              [req.incidentId]: {
                ...rec,
                triageBucket: 'acknowledged',
                localAckedAt: new Date().toISOString(),
              },
            },
          };
        }
        return Promise.resolve({
          ok: true,
          type: 'ACK_INCIDENT',
          incidentId: req.incidentId,
          state: currentState,
        });
      }
      if (req.type === 'RESOLVE_INCIDENT') {
        const rec = currentState.incidentsById[req.incidentId];
        if (rec !== undefined) {
          currentState = {
            ...currentState,
            incidentsById: {
              ...currentState.incidentsById,
              [req.incidentId]: { ...rec, triageBucket: 'resolved' },
            },
          };
        }
        return Promise.resolve({
          ok: true,
          type: 'RESOLVE_INCIDENT',
          incidentId: req.incidentId,
          state: currentState,
        });
      }
      if (req.type === 'POLL_NOW') {
        return Promise.resolve({ ok: true, type: 'POLL_NOW', state: currentState });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: currentState });
    });

    const { container } = render(
      <SidePanelApp
        initialState={currentState}
        requestHandler={reqHandler}
        initialTabsPermission={true}
        initialActiveTab={{ url: 'https://unknown.corp/home', title: 'Home' }}
        onOpenOptions={onOpenOptions}
        onOpenUrl={onOpenUrl}
      />,
    );

    expect(screen.getByText('No match')).toBeInTheDocument();

    // Wait for initial details fetch
    await waitFor(() => {
      expect(screen.getByText('EVENTS (1)')).toBeInTheDocument();
    });

    // Add local note
    const noteInput = screen.getByLabelText('Add incident note');
    await user.type(noteInput, 'Restarted checkout-worker-7f9b');
    await user.click(screen.getByRole('button', { name: 'Add' }));
    expect(reqHandler).toHaveBeenCalledWith({
      type: 'ADD_INCIDENT_NOTE',
      incidentId: 'inc-checkout',
      text: 'Restarted checkout-worker-7f9b',
    });
    expect(screen.getByText('Restarted checkout-worker-7f9b')).toBeInTheDocument();

    // Copy Markdown
    await user.click(screen.getByRole('button', { name: 'Copy Markdown' }));
    expect(writeText).toHaveBeenCalledTimes(1);
    const copiedMd = String(writeText.mock.calls[0]?.[0] ?? '');
    expect(copiedMd).toContain('## INC-94821 (P1) — checkout-db');
    expect(copiedMd).toContain('Restarted checkout-worker-7f9b');
    expect(screen.getByText('Copied!')).toBeInTheDocument();

    // Fuzzy search filtering + highlight + empty search result
    const searchInput = screen.getByLabelText('Fuzzy search active incidents');
    await user.type(searchInput, 'kfk');
    expect(container.querySelectorAll('mark.fuzzy-hl').length).toBeGreaterThan(0);
    await user.clear(searchInput);
    await user.type(searchInput, 'nomatchxyz');
    expect(screen.getByText(/No active incidents match/)).toBeInTheDocument();
    await user.clear(searchInput);

    // Triage actions & external navigation
    await user.click(screen.getByRole('button', { name: 'Open Incident ↗' }));
    expect(onOpenUrl).toHaveBeenCalledWith('https://ocm.example.com/incidents/inc-checkout');

    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    expect(reqHandler).toHaveBeenCalledWith({
      type: 'ACK_INCIDENT',
      incidentId: 'inc-checkout',
    });

    await user.click(screen.getByRole('button', { name: 'Resolve' }));
    expect(reqHandler).toHaveBeenCalledWith({
      type: 'RESOLVE_INCIDENT',
      incidentId: 'inc-checkout',
    });

    await user.click(screen.getByRole('button', { name: 'Poll now' }));
    expect(reqHandler).toHaveBeenCalledWith({ type: 'POLL_NOW' });

    await user.click(screen.getByRole('button', { name: 'Options' }));
    expect(onOpenOptions).toHaveBeenCalledWith(undefined);
  });

  it('handles load failure and retry cleanly', async () => {
    const state = createRuntimeState({});
    const reqHandler = vi
      .fn()
      .mockResolvedValueOnce({ ok: false, error: 'Failed to load workspace' })
      .mockResolvedValueOnce({ ok: true, type: 'GET_STATE', state });

    render(<SidePanelApp requestHandler={reqHandler} />);
    await waitFor(() => {
      expect(screen.getByText('Failed to load workspace')).toBeInTheDocument();
    });

    await act(async () => {
      screen.getByRole('button', { name: 'Retry' }).click();
      await Promise.resolve();
    });
    expect(screen.getByText('No active incidents in queue.')).toBeInTheDocument();
  });

  it('resolves raw UUID teams via cachedGroups in header, timeline, fuzzy search, and Markdown export with manual override', async () => {
    const user = userEvent.setup();
    const guidTeam = 'a4f98e10-771b-11ef-9c21-0242ac12c210';
    const overrideGuid = 'b5a09f20-771b-11ef-9c21-0242ac12d321';
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    const now = Date.now();
    const incidents: Record<string, LocalIncidentRecord> = {
      'inc-guid': {
        incident: {
          id: 'inc-guid',
          displayId: 'INC-95100',
          summary: 'Payment worker deadlock',
          priority: 1,
          state: 'assignedToTeam',
          owner: '-',
          team: guidTeam,
          createdTime: new Date(now - 120_000).toISOString(),
          eventSources: ['Prometheus'],
          resource: { name: 'payment-worker' },
        },
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: new Date(now - 120_000).toISOString(),
        lastAlertedAt: null,
        notes: [],
      },
      'inc-override': {
        incident: {
          id: 'inc-override',
          displayId: 'INC-95101',
          summary: 'BGP flap detected',
          priority: 2,
          state: 'assignedToTeam',
          owner: '-',
          team: overrideGuid,
          createdTime: new Date(now - 180_000).toISOString(),
          eventSources: ['Alertmanager'],
          resource: { name: 'edge-router' },
        },
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: new Date(now - 180_000).toISOString(),
        lastAlertedAt: null,
        notes: [],
      },
    };

    const state = createRuntimeState(incidents, {
      teamAliases: { [overrideGuid]: 'Custom Core Net' },
      cachedGroups: {
        groups: [
          { id: guidTeam, name: 'payments-sre', label: 'Payments SRE', users: ['john.doe'] },
          { id: overrideGuid, name: 'netsec', label: 'Network & Security', users: ['jane.doe'] },
        ],
        syncedAt: '2026-12-03T11:40:00.000Z',
        status: 'ok',
      },
    });

    const reqHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'FETCH_INCIDENT_DETAILS') {
        return Promise.resolve({
          ok: true,
          type: 'FETCH_INCIDENT_DETAILS',
          incidentId: req.incidentId,
          events: [],
          timeline: [
            {
              id: 'tl-guid',
              type: 'ownerchange',
              timestamp: '2026-12-03T11:39:00.000Z',
              team: guidTeam,
            },
          ],
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state });
    });

    const { container } = render(
      <SidePanelApp
        initialState={state}
        requestHandler={reqHandler}
        initialTabsPermission={false}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('Assigned to Payments SRE')).toBeInTheDocument();
    });
    expect(screen.getAllByText('Payments SRE').length).toBeGreaterThanOrEqual(2);

    // Copy Markdown includes resolved group label for header and timeline
    await user.click(screen.getByRole('button', { name: 'Copy Markdown' }));
    const copiedMd = String(writeText.mock.calls[0]?.[0] ?? '');
    expect(copiedMd).toContain('**Team / Owner:** Payments SRE');
    expect(copiedMd).toContain('Assigned to Payments SRE');

    // Fuzzy search matches manual override alias and displays overridden label
    await user.type(screen.getByLabelText('Fuzzy search active incidents'), 'Custom Core');
    expect(screen.getByRole('button', { name: /INC-95101/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /INC-95100/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /INC-95101/i }));
    await waitFor(() => {
      expect(screen.getAllByText('Custom Core Net').length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.queryByText('Network & Security')).not.toBeInTheDocument();

    expect(await axe(container)).toHaveNoViolations();
  });

  it('surfaces inline ack-error-banner and ack-warning-banner with dismiss controls and 0 axe violations', async () => {
    const user = userEvent.setup();
    const incidents = createIncidents();
    const state = createRuntimeState(incidents);
    const checkoutRec = incidents['inc-checkout'];
    expect(checkoutRec).toBeDefined();
    if (checkoutRec === undefined) {
      return;
    }

    const reqHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'FETCH_INCIDENT_DETAILS') {
        return Promise.resolve({
          ok: true,
          type: 'FETCH_INCIDENT_DETAILS',
          incidentId: req.incidentId,
          events: [],
          timeline: [],
        });
      }
      if (req.type === 'ACK_INCIDENT') {
        if (reqHandler.mock.calls.filter(([r]) => r.type === 'ACK_INCIDENT').length === 1) {
          return Promise.resolve({
            ok: false,
            error: 'IBM write failed (409 Bad state transition)',
            code: 'server',
          });
        }
        return Promise.resolve({
          ok: true,
          type: 'ACK_INCIDENT',
          incidentId: req.incidentId,
          ibmUpdated: false,
          warning: 'Updated locally; IBM OCM returned 503.',
          state: {
            ...state,
            incidentsById: {
              ...state.incidentsById,
              'inc-checkout': {
                ...checkoutRec,
                triageBucket: 'acknowledged',
                localAckedAt: new Date().toISOString(),
              },
            },
          },
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state });
    });

    const onOpenUrlWhenBlank = vi.fn();
    const { container } = render(
      <SidePanelApp
        initialState={state}
        requestHandler={reqHandler}
        initialTabsPermission={false}
        onOpenUrl={onOpenUrlWhenBlank}
      />,
    );

    await user.click(screen.getByRole('button', { name: 'Open Incident ↗' }));
    expect(onOpenUrlWhenBlank).not.toHaveBeenCalled();

    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    expect(screen.getByTestId('ack-error-banner')).toHaveTextContent('409 Bad state transition');
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Dismiss acknowledge error' }));
    expect(screen.queryByTestId('ack-error-banner')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    expect(screen.getByTestId('ack-warning-banner')).toHaveTextContent(
      'Updated locally; IBM OCM returned 503.',
    );
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Dismiss acknowledge warning' }));
    expect(screen.queryByTestId('ack-warning-banner')).not.toBeInTheDocument();
  });

  it('handles prototype team names safely in SidePanelApp and escapes Markdown injection in reports', async () => {
    const now = Date.now();
    const incidents: Record<string, LocalIncidentRecord> = {
      'inc-md': {
        incident: {
          id: 'inc-md',
          displayId: 'INC-#99[1]\n# FakeHeading',
          summary: '# Forged Heading\r\n[Phish](https://evil.example)\t| col |',
          description:
            '![tracker](https://evil.example/px.gif)\n> Quoted injection `code` *b* _u_ ~s~ \\ <tag>',
          priority: 1,
          state: 'assignedToTeam',
          owner: 'john.doe_1',
          team: 'constructor',
          createdTime: new Date(now - 60_000).toISOString(),
          eventSources: ['Prometheus'],
          resource: { displayName: 'svc![px](https://evil.example)' },
        },
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: new Date(now - 60_000).toISOString(),
        lastAlertedAt: null,
        notes: [
          {
            id: 'n-1',
            createdAt: '2026-12-03T12:00:00.000Z',
            text: '# NoteHeading\n![note-img](https://evil.example/n.gif)',
          },
        ],
      },
    };

    const items = toSearchableIncidents(incidents, { 'team-a': 'Alpha' });
    const targetItem = items[0];
    expect(targetItem).toBeDefined();
    if (targetItem === undefined) {
      return;
    }

    expect(escapeMarkdownInline('  a\r\n\t# Heading [x](https://y)  ')).toBe(
      'a \\# Heading \\[x\\]\\(https://y\\)',
    );
    expect(
      escapeMarkdownInline('![img](https://evil.example/p.gif) | <a> ~b~ `c` *d* _e_ >q \\s'),
    ).toBe(
      '\\!\\[img\\]\\(https://evil.example/p.gif\\) \\| \\<a\\> \\~b\\~ \\`c\\` \\*d\\* \\_e\\_ \\>q \\\\s',
    );

    const maliciousEvents: readonly Event[] = [
      {
        id: 'ev-mal',
        summary: '![ev](https://evil.example/e.png)\n# Forged Event',
        severity: 100,
        flapping: true,
        resource: { displayName: 'db[prod]' },
      },
    ];
    const maliciousTimeline: readonly TimelineEntry[] = [
      {
        id: 'tl-mal-1',
        type: 'comment',
        timestamp: '2026-12-03T12:01:00.000Z',
        commentBy: 'jane[doe]',
        comment: '[Click here](https://evil.example)\n> injected',
      },
      {
        id: 'tl-mal-2',
        type: 'ownerchange',
        timestamp: '2026-12-03T12:02:00.000Z',
        team: 'toString',
        owner: 'john*doe',
      },
      {
        id: 'tl-mal-3',
        type: 'comment',
        timestamp: '`injected` [link](https://evil.example)',
        commentBy: 'bot',
        comment: 'Bad timestamp test',
      },
    ];

    const md = buildIncidentMarkdownReport(targetItem, maliciousEvents, maliciousTimeline, {});
    expect(
      md.startsWith(
        '## INC-\\#99\\[1\\] \\# FakeHeading (P1) — svc\\!\\[px\\]\\(https://evil.example\\)',
      ),
    ).toBe(true);
    expect(md).toContain(
      '- **Summary:** \\# Forged Heading \\[Phish\\]\\(https://evil.example\\) \\| col \\|',
    );
    expect(md).toContain(
      '- **Description:** \\!\\[tracker\\]\\(https://evil.example/px.gif\\) \\> Quoted injection \\`code\\` \\*b\\* \\_u\\_ \\~s\\~ \\\\ \\<tag\\>',
    );
    expect(md).toContain('- **Team / Owner:** constructor / @john.doe\\_1');
    expect(md).toContain(
      '- [sev 100] db\\[prod\\]: \\!\\[ev\\]\\(https://evil.example/e.png\\) \\# Forged Event [FLAPPING]',
    );
    expect(md).toContain('@jane\\[doe\\]: \\[Click here\\]\\(https://evil.example\\) \\> injected');
    expect(md).toContain('Assigned to toString / @john\\*doe');
    // L8: invalid timestamps fall back to --:-- without backtick breakout
    expect(md).toContain('- `--:--` @bot: Bad timestamp test');
    expect(md).not.toContain('`injected`');
    expect(md).toContain('\\# NoteHeading \\!\\[note-img\\]\\(https://evil.example/n.gif\\)');
    // Verify no unescaped Markdown headings, images, or links were injected inside untrusted sections
    expect(md).not.toMatch(/^\s*# FakeHeading/m);
    expect(md).not.toMatch(/^\s*# Forged Heading/m);
    expect(md).not.toContain('![tracker]');
    expect(md).not.toContain('[Phish](');

    const state = createRuntimeState(incidents);
    const reqHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'FETCH_INCIDENT_DETAILS') {
        return Promise.resolve({
          ok: true,
          type: 'FETCH_INCIDENT_DETAILS',
          incidentId: req.incidentId,
          events: maliciousEvents,
          timeline: maliciousTimeline,
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state });
    });

    const { container } = render(
      <SidePanelApp
        initialState={state}
        requestHandler={reqHandler}
        initialTabsPermission={false}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('Assigned to toString / @john*doe')).toBeInTheDocument();
    });
    expect(await axe(container)).toHaveNoViolations();
  });

  it('displays destination hostname and cross-origin warning tooltips on external runbook links (L8)', async () => {
    const state = createRuntimeState(createIncidents(), {
      apiBaseUrl: 'https://ocm.example.com/api',
    });
    const reqHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'FETCH_INCIDENT_DETAILS') {
        return Promise.resolve({
          ok: true,
          type: 'FETCH_INCIDENT_DETAILS',
          incidentId: req.incidentId,
          events: CHECKOUT_EVENTS,
          timeline: CHECKOUT_TIMELINE,
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state });
    });

    render(
      <SidePanelApp
        initialState={state}
        requestHandler={reqHandler}
        initialTabsPermission={false}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('EVENTS (1)')).toBeInTheDocument();
    });
    const runbookLink = screen.getByRole('link', {
      name: /Checkout DB Failover & Pool Drain/i,
    });
    expect(runbookLink).toHaveTextContent('runbooks.corp.internal');
    expect(runbookLink.getAttribute('title')).toContain(
      'External destination (runbooks.corp.internal)',
    );
    expect(runbookLink.getAttribute('title')).toContain(
      'https://runbooks.corp.internal/checkout-db/failover',
    );
  });
});
