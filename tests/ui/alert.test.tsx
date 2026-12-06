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
  ExtensionRequest,
  ExtensionResponse,
  ExtensionRuntimeState,
  LocalIncidentRecord,
} from '../../src/shared/types.js';
import { AlertApp } from '../../src/ui/alert/AlertApp.js';

function createAlertState(overrides?: {
  sirenPlaying?: boolean;
  apiBaseUrl?: string;
  incidentWebUrlTemplate?: string;
  incidentsById?: Record<string, LocalIncidentRecord>;
  notificationHealth?: Partial<ExtensionRuntimeState['notificationHealth']>;
  teamAliases?: Record<string, string>;
  cachedGroups?: ExtensionRuntimeState['cachedGroups'];
  cachedUsers?: ExtensionRuntimeState['cachedUsers'];
}): ExtensionRuntimeState {
  const now = Date.now();
  const defaultIncidents: Record<string, LocalIncidentRecord> = {
    'inc-p2': {
      incident: {
        id: 'inc-p2',
        displayId: 'INC-94819',
        summary: 'Kafka consumer lag on billing-settlement-eu',
        priority: 2,
        state: 'assignedToTeam',
        owner: '-',
        team: 'Core Platform',
        createdTime: new Date(now - 90_000).toISOString(),
        escalationTime: new Date(now + 400_000).toISOString(),
        eventSources: ['Alertmanager'],
        resource: { name: 'billing-kafka' },
      },
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: new Date(now - 90_000).toISOString(),
      lastAlertedAt: null,
      cachedEvents: [
        {
          id: 'ev-p2',
          summary: 'billing-worker-v3 lag = 48,210',
          severity: 80,
          flapping: false,
          resource: { name: 'kafka-eu-broker-03' },
          runbook: 'https://runbooks.corp.internal/kafka/lag',
          urls: [{ url: 'https://grafana.corp.internal/kafka', description: 'Kafka Grafana' }],
        },
      ],
      notes: [],
    },
    'inc-p1': {
      incident: {
        id: 'inc-p1',
        displayId: 'INC-94821',
        summary: 'Primary Checkout PostgreSQL write connection pool exhausted',
        priority: 1,
        state: 'unassigned',
        owner: '-',
        team: 'team-pay',
        createdTime: new Date(now - 120_000).toISOString(),
        escalationTime: new Date(now + 222_000).toISOString(),
        eventSources: ['Prometheus'],
        resource: { displayName: 'checkout-db' },
        urls: [
          {
            url: 'https://runbooks.corp.internal/checkout-db/failover',
            description: 'Failover Runbook',
          },
        ],
      },
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: new Date(now - 120_000).toISOString(),
      lastAlertedAt: null,
      notes: [],
    },
  };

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
    incidentsById: overrides?.incidentsById ?? defaultIncidents,
    watchdog: {
      ...createDefaultWatchdogState(),
      sirenPlaying: overrides?.sirenPlaying ?? true,
      activeAlarmIncidentIds: ['inc-p1', 'inc-p2'],
      activeAlarmPriority: 1,
    },
    notificationHealth: {
      ...createDefaultNotificationHealth(),
      ...overrides?.notificationHealth,
    },
    pollLogs: [],
    cachedIncidentAttributes: [],
    cachedEventAttributes: [],
    cachedGroups: overrides?.cachedGroups ?? createDefaultCachedGroups(),
    cachedUsers: overrides?.cachedUsers ?? createDefaultCachedUsers(),
  };
}

describe('AlertApp', () => {
  const originalChrome = (globalThis as { chrome?: typeof chrome }).chrome;

  afterEach(() => {
    vi.useRealTimers();
    if (originalChrome === undefined) {
      delete (globalThis as { chrome?: unknown }).chrome;
    } else {
      (globalThis as { chrome?: typeof chrome }).chrome = originalChrome;
    }
    delete document.documentElement.dataset['theme'];
    vi.restoreAllMocks();
  });

  it('renders unacknowledged P1/P2 alerts, fetches correlated events/runbooks, and handles Acknowledge / Open / Silence Siren', async () => {
    const user = userEvent.setup();
    let currentState = createAlertState({
      sirenPlaying: true,
      apiBaseUrl: 'https://ocm.example.com/api',
    });
    const onOpenUrl = vi.fn();
    const onCloseWindow = vi.fn();

    const reqHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'FETCH_INCIDENT_DETAILS') {
        return Promise.resolve({
          ok: true,
          type: 'FETCH_INCIDENT_DETAILS',
          incidentId: req.incidentId,
          events: [
            {
              id: 'ev-p1',
              summary: 'pgbouncer_pool_waiting_clients > 250',
              severity: 100,
              flapping: true,
              resource: { name: 'prod-checkout-db-01' },
              runbook: [{ name: 'Kill Idle Tx', url: 'https://runbooks.corp.internal/idle-tx' }],
            },
          ],
          timeline: [],
        });
      }
      if (req.type === 'SILENCE_ALARM') {
        currentState = {
          ...currentState,
          watchdog: { ...currentState.watchdog, sirenPlaying: false },
        };
        return Promise.resolve({ ok: true, type: 'SILENCE_ALARM', state: currentState });
      }
      if (req.type === 'ACK_INCIDENT') {
        const rec = currentState.incidentsById[req.incidentId];
        if (rec !== undefined) {
          currentState = {
            ...currentState,
            watchdog: {
              ...currentState.watchdog,
              sirenPlaying: false,
              activeAlarmIncidentIds: currentState.watchdog.activeAlarmIncidentIds.filter(
                (id) => id !== req.incidentId,
              ),
            },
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
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: currentState });
    });

    const { container } = render(
      <AlertApp
        initialState={currentState}
        initialFocusIncidentId="inc-p1"
        requestHandler={reqHandler}
        onOpenUrl={onOpenUrl}
        onCloseWindow={onCloseWindow}
      />,
    );

    expect(screen.getByText('CRITICAL PAGE')).toBeInTheDocument();
    expect(screen.getByText('· 2 unacknowledged')).toBeInTheDocument();
    expect(screen.getByText(/Elapsed 02:0[01]/)).toBeInTheDocument();

    // Correlated event lazily fetched for P1 + string runbook on P2
    await waitFor(() => {
      expect(screen.getByText('pgbouncer_pool_waiting_clients > 250')).toBeInTheDocument();
    });
    expect(screen.getByText(/FLAPPING/)).toBeInTheDocument();
    const failoverLink = screen.getByRole('link', { name: /Failover Runbook/i });
    expect(failoverLink).toHaveAttribute(
      'href',
      'https://runbooks.corp.internal/checkout-db/failover',
    );
    // L8: cross-origin runbook link displays destination hostname & warning tooltip
    expect(failoverLink).toHaveTextContent('runbooks.corp.internal');
    expect(failoverLink.getAttribute('title')).toContain(
      'External destination (runbooks.corp.internal)',
    );
    expect(screen.getByRole('link', { name: /Kill Idle Tx/i })).toHaveAttribute(
      'href',
      'https://runbooks.corp.internal/idle-tx',
    );
    expect(screen.getByRole('link', { name: /Kafka Grafana/i })).toHaveAttribute(
      'href',
      'https://grafana.corp.internal/kafka',
    );

    expect(await axe(container)).toHaveNoViolations();

    // Silence siren button
    await user.click(screen.getByRole('button', { name: 'Silence Siren' }));
    expect(reqHandler).toHaveBeenCalledWith({ type: 'SILENCE_ALARM' });
    expect(screen.getByRole('button', { name: 'Siren Silenced' })).toBeInTheDocument();

    // Open Incident button
    await user.click(screen.getByRole('button', { name: 'Open Incident INC-94821' }));
    expect(onOpenUrl).toHaveBeenCalledWith('https://ocm.example.com/incidents/inc-p1');

    // Acknowledge both critical pages -> Cleared state auto-closes when last page is clean
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    expect(onCloseWindow).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94819' }));
    expect(onCloseWindow).toHaveBeenCalledTimes(1);

    expect(screen.getByText('All critical pages acknowledged')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Close Window' }));
    expect(onCloseWindow).toHaveBeenCalledTimes(2);
  });

  it('handles NotificationBanner default options link, action errors, and live elapsed timer ticks', async () => {
    const user = userEvent.setup();
    const createTab = vi.fn().mockResolvedValue({ id: 42 });
    (globalThis as { chrome?: unknown }).chrome = {
      runtime: {
        getURL: (p: string) => `chrome-extension://id/${p}`,
        openOptionsPage: vi.fn().mockResolvedValue(undefined),
      },
      tabs: {
        create: createTab,
      },
    };

    const stateWithNotifDenied = createAlertState({
      notificationHealth: { chromePermissionLevel: 'denied' },
    });
    const errorReq = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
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
        return Promise.resolve({ ok: false, error: 'Ack failed' });
      }
      if (req.type === 'SILENCE_ALARM') {
        return Promise.resolve({ ok: false, error: 'Silence failed' });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: stateWithNotifDenied });
    });

    render(<AlertApp initialState={stateWithNotifDenied} requestHandler={errorReq} />);

    await user.click(screen.getByRole('button', { name: 'Fix Alerts →' }));
    await waitFor(() => {
      expect(createTab).toHaveBeenCalledWith({
        url: 'chrome-extension://id/src/ui/options/options.html#alerts',
      });
    });

    await user.click(screen.getByRole('button', { name: 'Silence Siren' }));
    expect(screen.getByText('Silence failed')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    expect(screen.getByTestId('ack-error-banner')).toHaveTextContent('Ack failed');
  });

  it('ticks live elapsed timers every second and handles initial load failure', async () => {
    vi.useFakeTimers();
    const state = createAlertState();
    const reqHandler = vi
      .fn()
      .mockResolvedValueOnce({ ok: false, error: 'Failed to load alert state' })
      .mockResolvedValue({ ok: true, type: 'GET_STATE', state });

    const { unmount } = render(<AlertApp requestHandler={reqHandler} />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.getByText('Failed to load alert state')).toBeInTheDocument();
    unmount();

    render(<AlertApp initialState={createAlertState()} requestHandler={reqHandler} />);
    const initialElapsed = screen.getAllByText(/Elapsed 02:0/)[0]?.textContent;
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    const nextElapsed = screen.getAllByText(/Elapsed 02:0/)[0]?.textContent;
    expect(nextElapsed).not.toBe(initialElapsed);
  });

  it('resolves raw UUID teams from cachedGroups and applies manual teamAliases overrides cleanly', async () => {
    const guidTeam = 'a4f98e10-771b-11ef-9c21-0242ac12c210';
    const overrideGuid = 'b5a09f20-771b-11ef-9c21-0242ac12d321';
    const now = Date.now();
    const state = createAlertState({
      teamAliases: { [overrideGuid]: 'Custom NetSec' },
      cachedGroups: {
        groups: [
          { id: guidTeam, name: 'payments-sre', label: 'Payments SRE', users: ['john.doe'] },
          { id: overrideGuid, name: 'netsec', label: 'Network & Security', users: ['jane.doe'] },
        ],
        syncedAt: '2026-12-03T11:40:00.000Z',
        status: 'ok',
      },
      incidentsById: {
        'inc-guid-1': {
          incident: {
            id: 'inc-guid-1',
            displayId: 'INC-95201',
            summary: 'Checkout DB connection spike',
            priority: 1,
            state: 'assignedToTeam',
            owner: '-',
            team: guidTeam,
            createdTime: new Date(now - 60_000).toISOString(),
            eventSources: ['Prometheus'],
            resource: { name: 'checkout-db' },
          },
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: new Date(now - 60_000).toISOString(),
          lastAlertedAt: null,
          cachedEvents: [],
          notes: [],
        },
        'inc-guid-2': {
          incident: {
            id: 'inc-guid-2',
            displayId: 'INC-95202',
            summary: 'Edge firewall sync delay',
            priority: 2,
            state: 'assignedToTeam',
            owner: '-',
            team: overrideGuid,
            createdTime: new Date(now - 90_000).toISOString(),
            eventSources: ['Alertmanager'],
            resource: { name: 'edge-fw' },
          },
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: new Date(now - 90_000).toISOString(),
          lastAlertedAt: null,
          cachedEvents: [],
          notes: [],
        },
      },
    });

    const { container } = render(<AlertApp initialState={state} requestHandler={vi.fn()} />);

    expect(screen.getByText(/Payments SRE/)).toBeInTheDocument();
    expect(screen.getByText(/Custom NetSec/)).toBeInTheDocument();
    expect(screen.queryByText(/Network & Security/)).not.toBeInTheDocument();

    expect(await axe(container)).toHaveNoViolations();
  });

  it('keeps alert window open on ACK error or warning and renders ack banners accessibly', async () => {
    const user = userEvent.setup();
    const baseState = createAlertState();
    const p1Rec = baseState.incidentsById['inc-p1'];
    expect(p1Rec).toBeDefined();
    if (p1Rec === undefined) {
      return;
    }

    const singleP1State = createAlertState({
      incidentsById: { 'inc-p1': p1Rec },
    });
    const onCloseWindow = vi.fn();
    const onOpenUrlWhenBlank = vi.fn();

    let ackCall = 0;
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
        ackCall += 1;
        if (ackCall === 1) {
          return Promise.resolve({
            ok: false,
            error: 'IBM write failed (403 Forbidden)',
            code: 'auth',
          });
        }
        return Promise.resolve({
          ok: true,
          type: 'ACK_INCIDENT',
          incidentId: req.incidentId,
          ibmUpdated: false,
          warning: 'Local alarm silenced; IBM OCM update failed (500).',
          state: {
            ...singleP1State,
            watchdog: {
              ...singleP1State.watchdog,
              sirenPlaying: false,
              activeAlarmIncidentIds: [],
            },
            incidentsById: {
              'inc-p1': {
                ...p1Rec,
                triageBucket: 'acknowledged',
                localAckedAt: new Date().toISOString(),
              },
            },
          },
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: singleP1State });
    });

    const { container } = render(
      <AlertApp
        initialState={singleP1State}
        requestHandler={reqHandler}
        onOpenUrl={onOpenUrlWhenBlank}
        onCloseWindow={onCloseWindow}
      />,
    );

    // 0. Open Incident with blank apiBaseUrl/template/incidentURL does not call onOpenUrl
    await user.click(screen.getByRole('button', { name: 'Open Incident INC-94821' }));
    expect(onOpenUrlWhenBlank).not.toHaveBeenCalled();

    // 1. Failed ACK -> stays open, renders ack-error-banner
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    expect(screen.getByTestId('ack-error-banner')).toHaveTextContent('403 Forbidden');
    expect(onCloseWindow).not.toHaveBeenCalled();
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Dismiss acknowledge error' }));
    expect(screen.queryByTestId('ack-error-banner')).not.toBeInTheDocument();

    // 2. Fallback warning ACK (even with 0 remaining critical items) -> stays open, renders ack-warning-banner
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    expect(screen.getByTestId('ack-warning-banner')).toHaveTextContent(
      'IBM OCM update failed (500)',
    );
    expect(onCloseWindow).not.toHaveBeenCalled();
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Dismiss acknowledge warning' }));
    expect(screen.queryByTestId('ack-warning-banner')).not.toBeInTheDocument();
  });

  it('renders incidents with prototype-property team names safely in AlertApp', async () => {
    const now = Date.now();
    const state = createAlertState({
      incidentsById: {
        'inc-proto-1': {
          incident: {
            id: 'inc-proto-1',
            displayId: 'INC-96100',
            summary: 'Prototype team key alert check',
            priority: 1,
            state: 'assignedToTeam',
            owner: '-',
            team: 'constructor',
            createdTime: new Date(now - 60_000).toISOString(),
            eventSources: ['Prometheus'],
            resource: { name: 'checkout-db' },
          },
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: new Date(now - 60_000).toISOString(),
          lastAlertedAt: null,
          cachedEvents: [],
          notes: [],
        },
        'inc-proto-2': {
          incident: {
            id: 'inc-proto-2',
            displayId: 'INC-96101',
            summary: 'toString team key alert check',
            priority: 2,
            state: 'assignedToTeam',
            owner: '-',
            team: 'toString',
            createdTime: new Date(now - 90_000).toISOString(),
            eventSources: ['Prometheus'],
            resource: { name: 'billing-kafka' },
          },
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: new Date(now - 90_000).toISOString(),
          lastAlertedAt: null,
          cachedEvents: [],
          notes: [],
        },
      },
    });

    const { container } = render(<AlertApp initialState={state} requestHandler={vi.fn()} />);

    expect(screen.getByText(/INC-96100 · checkout-db · constructor/)).toBeInTheDocument();
    expect(screen.getByText(/INC-96101 · billing-kafka · toString/)).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('clears stale ack-error-banner when background state update reconciles the incident out of criticalItems', async () => {
    const user = userEvent.setup();
    const baseState = createAlertState();
    const p1Rec = baseState.incidentsById['inc-p1'];
    expect(p1Rec).toBeDefined();
    if (p1Rec === undefined) {
      return;
    }

    const singleP1State = createAlertState({
      incidentsById: { 'inc-p1': p1Rec },
    });
    const reconciledState = createAlertState({
      sirenPlaying: false,
      incidentsById: {
        'inc-p1': {
          ...p1Rec,
          incident: { ...p1Rec.incident, state: 'resolved' },
          triageBucket: 'resolved',
          localAckedAt: new Date().toISOString(),
        },
      },
    });

    const storageListeners: ((changes: Record<string, unknown>, areaName: string) => void)[] = [];
    (globalThis as { chrome?: unknown }).chrome = {
      storage: {
        onChanged: {
          addListener: (fn: (changes: Record<string, unknown>, areaName: string) => void) => {
            storageListeners.push(fn);
          },
          removeListener: vi.fn(),
        },
      },
    };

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
        return Promise.resolve({
          ok: false,
          error: 'IBM OCM update failed: Bad state transition: Unable to update incident',
          code: 'server',
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: reconciledState });
    });

    render(<AlertApp initialState={singleP1State} requestHandler={reqHandler} />);

    // 1. Failed ACK shows red error banner while incident is still unacknowledged
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    expect(screen.getByTestId('ack-error-banner')).toHaveTextContent('Bad state transition');

    // 2. Background poll updates storage and resolves the incident -> count drops to 0 and stale error clears
    act(() => {
      for (const listener of storageListeners) {
        listener({ incidentsById: { newValue: reconciledState.incidentsById } }, 'local');
      }
    });

    await waitFor(() => {
      expect(screen.getByText('All critical pages acknowledged')).toBeInTheDocument();
    });
    expect(screen.queryByTestId('ack-error-banner')).not.toBeInTheDocument();
  });
});
