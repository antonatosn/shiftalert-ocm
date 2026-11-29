import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import {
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
  incidentsById?: Record<string, LocalIncidentRecord>;
  notificationHealth?: Partial<ExtensionRuntimeState['notificationHealth']>;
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
      teamAliases: { 'team-pay': 'Payments SRE' },
    },
    hasSecrets: { apiKeyPassword: true, proxyPassword: false },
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
    let currentState = createAlertState({ sirenPlaying: true });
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
    expect(screen.getByRole('link', { name: /Failover Runbook/i })).toHaveAttribute(
      'href',
      'https://runbooks.corp.internal/checkout-db/failover',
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
    expect(onOpenUrl).toHaveBeenCalledWith('https://oncallmanager.ibm.com/incidents/inc-p1');

    // Acknowledge both critical pages -> Cleared state
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94819' }));

    expect(screen.getByText('All critical pages acknowledged')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Close Window' }));
    expect(onCloseWindow).toHaveBeenCalledTimes(1);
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
    expect(screen.getByText('Ack failed')).toBeInTheDocument();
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
});
