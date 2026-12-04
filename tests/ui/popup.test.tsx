import { act, render, screen, waitFor, within } from '@testing-library/react';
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
  OsPlatform,
} from '../../src/shared/types.js';
import { ErrorBoundary } from '../../src/ui/components/ErrorBoundary.js';
import { HighlightText } from '../../src/ui/components/HighlightText.js';
import {
  buildIncidentWebUrl,
  deriveServiceSlug,
  describeExternalLink,
  formatAckMetadata,
  formatCompactAge,
  formatDurationSeconds,
  formatEscalationLabel,
  getOwnRecordValue,
  openExternalUrl,
  resolveTeamDisplay,
  sanitizeExternalUrl,
} from '../../src/ui/components/IncidentRow.js';
import { NotificationBanner } from '../../src/ui/components/NotificationBanner.js';
import { PopupApp } from '../../src/ui/popup/PopupApp.js';

function createRuntimeState(overrides?: {
  config?: Partial<ExtensionRuntimeState['config']>;
  watchdog?: Partial<ExtensionRuntimeState['watchdog']>;
  notificationHealth?: Partial<ExtensionRuntimeState['notificationHealth']>;
  cachedGroups?: ExtensionRuntimeState['cachedGroups'];
  cachedUsers?: ExtensionRuntimeState['cachedUsers'];
  incidentsById?: Record<string, LocalIncidentRecord>;
}): ExtensionRuntimeState {
  const baseConfig = createDefaultConfig();
  return {
    config: {
      ...baseConfig,
      shiftLabel: 'Primary until Tue 09:00 UTC',
      teamAliases: { 'team-pay-uuid': 'Payments SRE' },
      ...overrides?.config,
    },
    hasSecrets: { apiKeyPassword: true },
    incidentsById: overrides?.incidentsById ?? {},
    watchdog: {
      ...createDefaultWatchdogState(),
      lastSuccessAt: new Date(Date.now() - 11_000).toISOString(),
      ...overrides?.watchdog,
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

function createSampleRecords(): Record<string, LocalIncidentRecord> {
  const now = Date.now();
  return {
    'inc-trig-1': {
      incident: {
        id: 'inc-trig-1',
        displayId: 'INC-94821',
        summary:
          'Primary Checkout PostgreSQL write connection pool exhausted across eu-de-az2 causing 18.4% HTTP 503 failures on /v2/checkout/commit and replica replication lag exceeding 90s',
        priority: 1,
        state: 'assignedToTeam',
        owner: '-',
        team: 'team-pay-uuid',
        createdTime: new Date(now - 300_000).toISOString(),
        escalationTime: new Date(now + 222_000).toISOString(),
        eventSources: ['Prometheus'],
        resource: { displayName: 'checkout-db', name: 'prod-checkout-db-01' },
      },
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: new Date(now - 300_000).toISOString(),
      lastAlertedAt: null,
      notes: [],
    },
    'inc-trig-2': {
      incident: {
        id: 'inc-trig-2',
        displayId: 'INC-94819',
        summary: 'Kafka consumer lag on billing-settlement-eu exceeding 45,000 messages',
        priority: 2,
        state: 'assignedToIndividual',
        owner: 'john.doe',
        team: 'Core Platform',
        createdTime: new Date(now - 600_000).toISOString(),
        escalationTime: new Date(now + 530_000).toISOString(),
        eventSources: ['Alertmanager'],
        resource: { name: 'billing-kafka' },
      },
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: new Date(now - 600_000).toISOString(),
      lastAlertedAt: null,
      notes: [],
    },
    'inc-ack-1': {
      incident: {
        id: 'inc-ack-1',
        displayId: 'INC-94811',
        summary: 'TLS certificate expiring in 48h for webhook-relay.example.com',
        priority: 2,
        state: 'inProgress',
        owner: 'jane.doe',
        team: 'Core Platform',
        createdTime: new Date(now - 900_000).toISOString(),
        eventSources: ['Cert-Manager'],
        resource: { name: 'webhook-relay' },
      },
      triageBucket: 'acknowledged',
      localAckedAt: new Date(now - 240_000).toISOString(),
      localAckedBy: 'jane.doe',
      snoozedUntil: null,
      firstSeenAt: new Date(now - 900_000).toISOString(),
      lastAlertedAt: null,
      notes: [],
    },
    'inc-res-1': {
      incident: {
        id: 'inc-res-1',
        displayId: 'INC-94700',
        summary: 'Already resolved incident',
        priority: 3,
        state: 'resolved',
        owner: 'jane.doe',
        team: 'Core Platform',
        createdTime: new Date(now - 3_600_000).toISOString(),
        eventSources: ['Datadog'],
      },
      triageBucket: 'resolved',
      localAckedAt: new Date(now - 3_000_000).toISOString(),
      snoozedUntil: null,
      firstSeenAt: new Date(now - 3_600_000).toISOString(),
      lastAlertedAt: null,
      notes: [],
    },
  };
}

describe('PopupApp & shared triage components', () => {
  const originalChrome = (globalThis as { chrome?: typeof chrome }).chrome;
  const originalOpenDescriptor = Object.getOwnPropertyDescriptor(window, 'open');

  afterEach(() => {
    vi.useRealTimers();
    if (originalChrome === undefined) {
      delete (globalThis as { chrome?: unknown }).chrome;
    } else {
      (globalThis as { chrome?: typeof chrome }).chrome = originalChrome;
    }
    if (originalOpenDescriptor !== undefined) {
      Object.defineProperty(window, 'open', originalOpenDescriptor);
    }
    delete document.documentElement.dataset['theme'];
    vi.restoreAllMocks();
  });

  it('covers HighlightText, NotificationBanner platforms, and IncidentRow formatting helpers cleanly', () => {
    const { container, rerender } = render(
      <div>
        <HighlightText text="checkout-db" ranges={[{ start: 0, end: 5 }]} className="mono" />
        <HighlightText text="out-of-bounds" ranges={[{ start: 100, end: 110 }]} className="oob" />
        <HighlightText text="plain" ranges={[]} />
        <HighlightText text="" ranges={[{ start: 0, end: 1 }]} />
      </div>,
    );
    expect(container.querySelectorAll('mark.fuzzy-hl')).toHaveLength(1);
    expect(container.querySelector('mark.fuzzy-hl')?.textContent).toBe('check');

    // NotificationBanner across all OsPlatform variants
    const platforms: readonly [OsPlatform, string][] = [
      ['win', 'Windows DND may hide alerts'],
      ['mac', 'macOS DND may hide alerts'],
      ['cros', 'ChromeOS DND may hide alerts'],
      ['linux', 'Linux DND may hide alerts'],
      ['other', 'OS DND may hide alerts'],
    ];
    for (const [platform, expectedText] of platforms) {
      rerender(
        <NotificationBanner
          health={{
            ...createDefaultNotificationHealth(),
            platform,
            desktopDeliveryStatus: 'blocked_suspected',
          }}
          onOpenAlertsGuide={vi.fn()}
        />,
      );
      expect(screen.getByText(expectedText)).toBeInTheDocument();
    }

    const now = Date.parse('2026-11-29T17:00:00.000Z');
    const records = createSampleRecords();
    const trig1 = records['inc-trig-1'];
    const ack1 = records['inc-ack-1'];
    expect(trig1).toBeDefined();
    expect(ack1).toBeDefined();
    if (trig1 !== undefined && ack1 !== undefined) {
      expect(deriveServiceSlug(trig1)).toBe('checkout-db');
      expect(
        deriveServiceSlug({
          ...trig1,
          incident: { ...trig1.incident, resource: undefined, eventSources: [] },
          cachedEvents: [{ summary: 'ev', severity: 80, resource: { name: 'ev-svc' } }],
        }),
      ).toBe('ev-svc');
      expect(
        deriveServiceSlug({
          ...trig1,
          incident: { ...trig1.incident, resource: undefined, eventSources: [] },
          cachedEvents: [],
        }),
      ).toBe('ocm-service');
    }

    expect(resolveTeamDisplay('team-1', { 'team-1': 'Payments' })).toBe('Payments');
    expect(resolveTeamDisplay('-', {})).toBe('Default');
    expect(resolveTeamDisplay('devops', {})).toBe('devops');

    expect(formatDurationSeconds(222)).toBe('03:42');
    expect(formatDurationSeconds(3661)).toBe('01:01:01');
    expect(formatCompactAge(null, now)).toBe('--');
    expect(formatCompactAge('not-a-date', now)).toBe('--');
    expect(formatCompactAge('2026-11-29T16:59:49.000Z', now)).toBe('11s');
    expect(formatCompactAge('2026-11-29T16:56:00.000Z', now)).toBe('4m');
    expect(formatCompactAge('2026-11-29T15:00:00.000Z', now)).toBe('2h');
    expect(formatCompactAge('2026-11-27T17:00:00.000Z', now)).toBe('2d');

    if (ack1 !== undefined) {
      expect(
        formatEscalationLabel(
          { ...ack1, incident: { ...ack1.incident, escalationTime: undefined } },
          now,
        ),
      ).toContain('Open');
      expect(
        formatAckMetadata(
          {
            ...ack1,
            localAckedAt: '2026-11-29T16:59:45.000Z',
            localAckedBy: 'jane.doe',
          },
          now,
        ),
      ).toBe("Ack'd just now by @jane.doe");
      expect(
        formatAckMetadata(
          {
            ...ack1,
            localAckedAt: null,
            localAckedBy: null,
            incident: { ...ack1.incident, owner: '-' },
          },
          now,
        ),
      ).toBe("Ack'd");
    }

    expect(
      describeExternalLink('https://ocm.example.com/incidents/1', 'https://ocm.example.com/api'),
    ).toEqual({ hostname: 'ocm.example.com', isCrossOrigin: false });
    expect(
      describeExternalLink('https://runbooks.other.example/doc', 'https://ocm.example.com/api'),
    ).toEqual({ hostname: 'runbooks.other.example', isCrossOrigin: true });
    expect(describeExternalLink('not-a-url', 'https://ocm.example.com/api')).toEqual({
      hostname: '',
      isCrossOrigin: false,
    });
    expect(sanitizeExternalUrl('javascript:alert(1)')).toBeUndefined();
    expect(sanitizeExternalUrl('not a url')).toBeUndefined();
    expect(sanitizeExternalUrl('https://ocm.example.com/inc/1')).toBe(
      'https://ocm.example.com/inc/1',
    );
    if (trig1 !== undefined) {
      expect(
        buildIncidentWebUrl(trig1.incident, 'https://relay.internal/view/{displayId}/{id}'),
      ).toBe('https://relay.internal/view/INC-94821/inc-trig-1');
      // Zero hardcoded vendor URL fallback when template, incidentURL, and apiBaseUrl are blank
      expect(buildIncidentWebUrl(trig1.incident, '', '')).toBeUndefined();
      expect(buildIncidentWebUrl(trig1.incident, '')).toBeUndefined();
      // Derives incident URL from apiBaseUrl when template and incidentURL are blank
      expect(buildIncidentWebUrl(trig1.incident, '', 'https://ocm.example.com/api')).toBe(
        'https://ocm.example.com/incidents/inc-trig-1',
      );
      expect(buildIncidentWebUrl(trig1.incident, '', 'https://ocm.example.com/tenant/api/')).toBe(
        'https://ocm.example.com/tenant/incidents/inc-trig-1',
      );
      expect(
        buildIncidentWebUrl(
          { ...trig1.incident, incidentURL: 'https://ocm.direct.example/i/99' },
          '',
          'https://ocm.example.com/api',
        ),
      ).toBe('https://ocm.direct.example/i/99');
    }

    const openSpy = vi.fn();
    Object.defineProperty(window, 'open', { configurable: true, value: openSpy });
    delete (globalThis as { chrome?: unknown }).chrome;
    openExternalUrl('https://ocm.example.com/incidents/1');
    expect(openSpy).toHaveBeenCalledWith(
      'https://ocm.example.com/incidents/1',
      '_blank',
      'noopener,noreferrer',
    );
  });

  it('renders triggered top and acknowledged middle sections with anti-cliche markup, click selection, and double-click open', async () => {
    const user = userEvent.setup();
    const state = createRuntimeState({
      config: { theme: 'dark', apiBaseUrl: 'https://ocm.example.com/api' },
      incidentsById: createSampleRecords(),
    });
    const onOpenUrl = vi.fn();
    const { container } = render(
      <PopupApp initialState={state} requestHandler={vi.fn()} onOpenUrl={onOpenUrl} />,
    );

    expect(document.documentElement.dataset['theme']).toBe('dark');
    expect(screen.getByText('Sync 11s')).toBeInTheDocument();
    expect(screen.getByText('TRIGGERED (2)')).toBeInTheDocument();
    expect(screen.getByText('ACKNOWLEDGED (1)')).toBeInTheDocument();
    expect(screen.queryByText('INC-94700')).not.toBeInTheDocument();

    const triggeredSection = screen.getByRole('region', { name: 'Triggered incidents section' });
    expect(within(triggeredSection).getByText('INC-94821')).toBeInTheDocument();
    expect(within(triggeredSection).getByText('checkout-db')).toBeInTheDocument();
    expect(within(triggeredSection).getByText(/Escalates in 03:4[12]/)).toBeInTheDocument();

    const ackedSection = screen.getByRole('region', { name: 'Acknowledged incidents section' });
    expect(within(ackedSection).getByText('INC-94811')).toBeInTheDocument();
    expect(within(ackedSection).getByText("Ack'd 4m ago by @jane.doe")).toBeInTheDocument();

    expect(screen.getByText('On-call • Primary until Tue 09:00 UTC')).toBeInTheDocument();

    // Verify anti-cliché visual constraints: no border-l-4 or rounded-2xl/rounded-xl bloat
    expect(container.querySelector('.border-l-4')).toBeNull();
    expect(container.querySelector('.rounded-2xl')).toBeNull();
    expect(container.querySelector('.rounded-xl')).toBeNull();

    // Click acknowledged row to select it, and double-click triggered row to open URL
    const ackRowBtn = container.querySelector('[data-row-select="inc-ack-1"]');
    expect(ackRowBtn).not.toBeNull();
    if (ackRowBtn !== null) {
      await user.click(ackRowBtn);
      expect(container.querySelector('[data-inc-id="inc-ack-1"]')).toHaveAttribute(
        'data-focused',
        'true',
      );
    }

    const trigRowBtn = container.querySelector('[data-row-select="inc-trig-1"]');
    expect(trigRowBtn).not.toBeNull();
    if (trigRowBtn !== null) {
      await user.dblClick(trigRowBtn);
      expect(onOpenUrl).toHaveBeenCalledWith('https://ocm.example.com/incidents/inc-trig-1');
    }

    expect(await axe(container)).toHaveNoViolations();
  });

  it('supports button actions (Ack, Resolve, Mute P3-P5, Side Panel, Options)', async () => {
    const user = userEvent.setup();
    let currentState = createRuntimeState({ incidentsById: createSampleRecords() });
    const onOpenOptions = vi.fn();
    const onOpenSidePanel = vi.fn();
    const requestHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'ACK_INCIDENT') {
        const target = currentState.incidentsById[req.incidentId];
        if (target !== undefined) {
          currentState = {
            ...currentState,
            incidentsById: {
              ...currentState.incidentsById,
              [req.incidentId]: {
                ...target,
                triageBucket: 'acknowledged',
                localAckedAt: new Date().toISOString(),
                localAckedBy: 'john.doe',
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
        const target = currentState.incidentsById[req.incidentId];
        if (target !== undefined) {
          currentState = {
            ...currentState,
            incidentsById: {
              ...currentState.incidentsById,
              [req.incidentId]: { ...target, triageBucket: 'resolved' },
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
      if (req.type === 'TOGGLE_LOW_URGENCY_MUTE') {
        const muted = req.muted ?? !currentState.config.lowUrgencyMuted;
        currentState = {
          ...currentState,
          config: { ...currentState.config, lowUrgencyMuted: muted },
        };
        return Promise.resolve({
          ok: true,
          type: 'TOGGLE_LOW_URGENCY_MUTE',
          lowUrgencyMuted: muted,
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: currentState });
    });

    render(
      <PopupApp
        initialState={currentState}
        requestHandler={requestHandler}
        onOpenOptions={onOpenOptions}
        onOpenSidePanel={onOpenSidePanel}
      />,
    );

    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    expect(requestHandler).toHaveBeenCalledWith({
      type: 'ACK_INCIDENT',
      incidentId: 'inc-trig-1',
    });
    expect(screen.getByText('TRIGGERED (1)')).toBeInTheDocument();
    expect(screen.getByText('ACKNOWLEDGED (2)')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Resolve INC-94811' }));
    expect(requestHandler).toHaveBeenCalledWith({
      type: 'RESOLVE_INCIDENT',
      incidentId: 'inc-ack-1',
    });
    expect(screen.queryByText('INC-94811')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Mute P3–P5' }));
    expect(screen.getByRole('button', { name: 'Low-urg muted' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );

    await user.click(screen.getByRole('button', { name: 'Open Side Panel' }));
    expect(onOpenSidePanel).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Open Options' }));
    expect(onOpenOptions).toHaveBeenCalledWith(undefined);
  });

  it('supports full keyboard triage (/, fuzzy search + <mark>, Clear button, ArrowDown out of search, Esc, J/K/Arrow, A, R, Enter)', async () => {
    const user = userEvent.setup();
    let currentState = createRuntimeState({
      config: { incidentWebUrlTemplate: 'https://ocm.example.com/incidents/{id}' },
      incidentsById: createSampleRecords(),
    });
    const onOpenUrl = vi.fn();

    const requestHandler = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'ACK_INCIDENT') {
        const target = currentState.incidentsById[req.incidentId];
        if (target !== undefined) {
          currentState = {
            ...currentState,
            incidentsById: {
              ...currentState.incidentsById,
              [req.incidentId]: {
                ...target,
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
        const target = currentState.incidentsById[req.incidentId];
        if (target !== undefined) {
          currentState = {
            ...currentState,
            incidentsById: {
              ...currentState.incidentsById,
              [req.incidentId]: { ...target, triageBucket: 'resolved' },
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
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: currentState });
    });

    const { container } = render(
      <PopupApp
        initialState={currentState}
        requestHandler={requestHandler}
        onOpenUrl={onOpenUrl}
      />,
    );

    // Focus search with '/'
    await user.keyboard('/');
    const searchInput = screen.getByLabelText('Fuzzy search incidents');
    expect(searchInput).toHaveFocus();

    // Fuzzy query with partial/subsequence tokens renders <mark class="fuzzy-hl">
    await user.type(searchInput, 'chk db');
    expect(container.querySelectorAll('mark.fuzzy-hl').length).toBeGreaterThan(0);
    expect(screen.getByText('TRIGGERED (1)')).toBeInTheDocument();
    expect(screen.queryByText('INC-94819')).not.toBeInTheDocument();

    // Clear search button resets query and keeps input focused
    await user.click(screen.getByRole('button', { name: 'Clear search' }));
    expect(searchInput).toHaveValue('');
    expect(searchInput).toHaveFocus();

    // Non-matching query shows clean empty-search message
    await user.type(searchInput, 'zzzznonexistent');
    expect(screen.getByText(/No incidents match/)).toBeInTheDocument();

    // Escape clears search and blurs input
    await user.keyboard('{Escape}');
    expect(searchInput).toHaveValue('');
    expect(searchInput).not.toHaveFocus();
    expect(screen.getByText('TRIGGERED (2)')).toBeInTheDocument();

    // ArrowDown from search input blurs search and focuses row 0
    await user.keyboard('/{ArrowDown}');
    expect(searchInput).not.toHaveFocus();

    // Navigate J / K / ArrowDown / ArrowUp
    const getFocusedId = (): string | null =>
      container.querySelector('[data-focused="true"]')?.getAttribute('data-inc-id') ?? null;

    expect(getFocusedId()).toBe('inc-trig-1');
    await user.keyboard('j');
    expect(getFocusedId()).toBe('inc-trig-2');
    await user.keyboard('{ArrowDown}');
    expect(getFocusedId()).toBe('inc-ack-1');
    await user.keyboard('k');
    expect(getFocusedId()).toBe('inc-trig-2');
    await user.keyboard('{ArrowUp}');
    expect(getFocusedId()).toBe('inc-trig-1');

    // Enter opens focused incident URL
    await user.keyboard('{Enter}');
    expect(onOpenUrl).toHaveBeenCalledWith('https://ocm.example.com/incidents/inc-trig-1');

    // 'a' acknowledges focused triggered row
    await user.keyboard('a');
    expect(requestHandler).toHaveBeenCalledWith({
      type: 'ACK_INCIDENT',
      incidentId: 'inc-trig-1',
    });

    // 'r' resolves currently focused row (now inc-trig-2 at index 0)
    await user.keyboard('r');
    expect(requestHandler).toHaveBeenCalledWith({
      type: 'RESOLVE_INCIDENT',
      incidentId: 'inc-trig-2',
    });
  });

  it('renders loading, quiet-shift empty, off-shift muted, all watchdog error categories, and notification-denied states accessibly', async () => {
    const user = userEvent.setup();
    const onOpenOptions = vi.fn();

    // 1. Initial Loading State (pending GET_STATE)
    let resolvePending: ((res: ExtensionResponse) => void) | undefined;
    const pendingReq = vi.fn(
      () =>
        new Promise<ExtensionResponse>((resolve) => {
          resolvePending = resolve;
        }),
    );
    const { container, rerender } = render(
      <PopupApp requestHandler={pendingReq} onOpenOptions={onOpenOptions} />,
    );
    expect(screen.getByRole('progressbar', { name: 'Syncing incidents' })).toBeInTheDocument();
    expect(screen.getByText('Polling IBM OCM queue…')).toBeInTheDocument();

    // Resolve to Quiet Shift Empty State in Light theme
    const emptyLight = createRuntimeState({ config: { theme: 'light' }, incidentsById: {} });
    act(() => {
      resolvePending?.({ ok: true, type: 'GET_STATE', state: emptyLight });
    });
    await act(async () => {
      await Promise.resolve();
    });
    expect(document.documentElement.dataset['theme']).toBe('light');
    expect(screen.getByText('No active incidents')).toBeInTheDocument();
    expect(screen.getByText('Queue quiet · Primary until Tue 09:00 UTC')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();

    // 2. Off-Shift Muted State
    const toggleShiftReq = vi.fn((req: ExtensionRequest): Promise<ExtensionResponse> => {
      if (req.type === 'TOGGLE_SHIFT_STATUS') {
        return Promise.resolve({
          ok: true,
          type: 'TOGGLE_SHIFT_STATUS',
          onDuty: req.onDuty ?? true,
        });
      }
      return Promise.resolve({ ok: true, type: 'GET_STATE', state: emptyLight });
    });
    const offShiftState = createRuntimeState({
      config: { onDuty: false, shiftLabel: 'Next shift Thu 09:00 UTC' },
    });
    rerender(
      <PopupApp
        initialState={offShiftState}
        requestHandler={toggleShiftReq}
        onOpenOptions={onOpenOptions}
      />,
    );
    expect(screen.getByText('Off-shift: audio & notifications paused')).toBeInTheDocument();
    expect(screen.getByText('Off-call • Next shift Thu 09:00 UTC')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Muted (Off-shift)' })).toBeDisabled();
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Go On-Call' }));
    expect(toggleShiftReq).toHaveBeenCalledWith({ type: 'TOGGLE_SHIFT_STATUS', onDuty: true });

    // 3. Watchdog Error Strips across categories (auth_error, filter_syntax, offline)
    const watchdogCases: readonly [
      ExtensionRuntimeState['watchdog']['status'],
      ExtensionRuntimeState['watchdog']['lastErrorCategory'],
      string,
      string,
    ][] = [
      ['auth_error', 'auth', 'Fix Auth →', '#connection'],
      ['degraded', 'filter_syntax', 'Fix Filter →', '#filters'],
      ['offline', 'network', 'Diagnostics →', '#diagnostics'],
    ];

    for (const [status, lastErrorCategory, buttonName, expectedHash] of watchdogCases) {
      rerender(
        <PopupApp
          initialState={createRuntimeState({
            watchdog: {
              status,
              lastErrorCategory,
              lastErrorMessage: 'Error encountered',
              lastSuccessAt: new Date(Date.now() - 240_000).toISOString(),
            },
          })}
          requestHandler={toggleShiftReq}
          onOpenOptions={onOpenOptions}
        />,
      );
      await user.click(screen.getByRole('button', { name: buttonName }));
      expect(onOpenOptions).toHaveBeenCalledWith(expectedHash);
    }

    // 4. Notification-Denied Banner
    const deniedState = createRuntimeState({
      notificationHealth: {
        chromePermissionLevel: 'denied',
        hasNotificationsPermission: true,
        platform: 'win',
        desktopDeliveryStatus: 'blocked_suspected',
      },
    });
    rerender(
      <PopupApp
        initialState={deniedState}
        requestHandler={toggleShiftReq}
        onOpenOptions={onOpenOptions}
      />,
    );
    expect(screen.getByText('Desktop notifications blocked in Chrome')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Fix Alerts →' }));
    expect(onOpenOptions).toHaveBeenCalledWith('#alerts');

    await user.click(screen.getByRole('button', { name: 'Dismiss notification warning' }));
    expect(screen.queryByText('Desktop notifications blocked in Chrome')).not.toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('connects to chrome.runtime.sendMessage, chrome.storage.onChanged, and chrome.sidePanel/options defaults', async () => {
    const user = userEvent.setup();
    const state = createRuntimeState({
      incidentsById: createSampleRecords(),
      notificationHealth: {
        chromePermissionLevel: 'denied',
      },
    });
    const sendMessage = vi.fn().mockResolvedValue({ ok: true, type: 'GET_STATE', state });
    let storageListener:
      ((changes: Record<string, chrome.storage.StorageChange>, area: string) => void) | undefined;
    const openSidePanel = vi.fn().mockResolvedValue(undefined);
    const createTab = vi.fn().mockResolvedValue({ id: 10 });
    const openOptionsPage = vi.fn().mockResolvedValue(undefined);

    (globalThis as { chrome?: unknown }).chrome = {
      runtime: {
        sendMessage,
        getURL: (p: string) => `chrome-extension://id/${p}`,
        openOptionsPage,
      },
      storage: {
        onChanged: {
          addListener: vi.fn((fn: typeof storageListener) => {
            storageListener = fn;
          }),
          removeListener: vi.fn(),
        },
      },
      windows: {
        getCurrent: vi.fn().mockResolvedValue({ id: 77 }),
      },
      sidePanel: {
        open: openSidePanel,
      },
      tabs: {
        create: createTab,
      },
    };

    render(<PopupApp />);
    await waitFor(() => {
      expect(screen.getByText('INC-94821')).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: 'Open Side Panel' }));
    await waitFor(() => {
      expect(openSidePanel).toHaveBeenCalledWith({ windowId: 77 });
    });

    await user.click(screen.getByRole('button', { name: 'Open Options' }));
    expect(openOptionsPage).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Fix Alerts →' }));
    await waitFor(() => {
      expect(createTab).toHaveBeenCalledWith({
        url: 'chrome-extension://id/src/ui/options/options.html#alerts',
      });
    });

    await act(async () => {
      storageListener?.({}, 'local');
      await Promise.resolve();
    });
    expect(sendMessage).toHaveBeenCalledTimes(2);
  });

  it('ticks countdown timers every second and handles transport error + retry', async () => {
    vi.useFakeTimers();
    const state = createRuntimeState({ incidentsById: createSampleRecords() });
    const req = vi
      .fn()
      .mockResolvedValueOnce({ ok: false, error: 'Background worker unavailable' })
      .mockResolvedValueOnce({ ok: true, type: 'GET_STATE', state });

    render(<PopupApp requestHandler={req} />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.getByText('Unable to reach background monitor')).toBeInTheDocument();

    await act(async () => {
      screen.getByRole('button', { name: 'Retry' }).click();
      await Promise.resolve();
    });
    expect(screen.getByText('INC-94821')).toBeInTheDocument();

    const beforeCountdown = screen.getByText(/Escalates in 03:4/).textContent;
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    const afterCountdown = screen.getByText(/Escalates in 03:/).textContent;
    expect(afterCountdown).not.toBe(beforeCountdown);
  });

  it('resolves raw group UUIDs from cachedGroups for display & fuzzy search and lets manual teamAliases override', async () => {
    const user = userEvent.setup();
    const guidTeam = 'a4f98e10-771b-11ef-9c21-0242ac12c210';
    const overrideGuid = 'b5a09f20-771b-11ef-9c21-0242ac12d321';
    const now = Date.now();
    const incidents: Record<string, LocalIncidentRecord> = {
      'inc-guid-1': {
        incident: {
          id: 'inc-guid-1',
          displayId: 'INC-95001',
          summary: 'Checkout latency elevated',
          priority: 1,
          state: 'assignedToTeam',
          owner: '-',
          team: guidTeam,
          createdTime: new Date(now - 60_000).toISOString(),
          eventSources: ['Prometheus'],
          resource: { name: 'checkout-api' },
        },
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: new Date(now - 60_000).toISOString(),
        lastAlertedAt: null,
        notes: [],
      },
      'inc-guid-2': {
        incident: {
          id: 'inc-guid-2',
          displayId: 'INC-95002',
          summary: 'Edge firewall rule sync lag',
          priority: 2,
          state: 'assignedToTeam',
          owner: '-',
          team: overrideGuid,
          createdTime: new Date(now - 120_000).toISOString(),
          eventSources: ['Alertmanager'],
          resource: { name: 'edge-fw' },
        },
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: new Date(now - 120_000).toISOString(),
        lastAlertedAt: null,
        notes: [],
      },
    };

    const state = createRuntimeState({
      config: {
        teamAliases: {
          [overrideGuid]: 'Custom NetSec Override',
        },
      },
      cachedGroups: {
        groups: [
          {
            id: guidTeam,
            name: 'payments-sre',
            label: 'Payments SRE',
            users: ['john.doe'],
          },
          {
            id: overrideGuid,
            name: 'netsec',
            label: 'Network & Security',
            users: ['jane.doe'],
          },
        ],
        syncedAt: '2026-12-03T11:40:00.000Z',
        status: 'ok',
      },
      incidentsById: incidents,
    });

    const { container } = render(<PopupApp initialState={state} requestHandler={vi.fn()} />);

    expect(screen.getByText(/Payments SRE/)).toBeInTheDocument();
    expect(screen.getByText(/Custom NetSec Override/)).toBeInTheDocument();
    expect(screen.queryByText(/Network & Security/)).not.toBeInTheDocument();

    // Fuzzy search matches resolved cached group label ("Payments")
    await user.keyboard('/');
    await user.type(screen.getByLabelText('Fuzzy search incidents'), 'Payments');
    expect(screen.getByText('INC-95001')).toBeInTheDocument();
    expect(screen.queryByText('INC-95002')).not.toBeInTheDocument();
    expect(container.querySelectorAll('mark.fuzzy-hl').length).toBeGreaterThan(0);

    expect(await axe(container)).toHaveNoViolations();
  });

  it('surfaces inline ack-error-banner and ack-warning-banner with dismiss controls and 0 axe violations', async () => {
    const user = userEvent.setup();
    const records = createSampleRecords();
    const trig1Rec = records['inc-trig-1'];
    expect(trig1Rec).toBeDefined();
    if (trig1Rec === undefined) {
      return;
    }
    const state = createRuntimeState({ incidentsById: records });
    const reqHandler = vi
      .fn<(req: ExtensionRequest) => Promise<ExtensionResponse>>()
      .mockResolvedValueOnce({
        ok: false,
        error: 'IBM OCM rejected update (403 Forbidden: missing cem.incidents.edit_incidents)',
        code: 'auth',
      })
      .mockResolvedValueOnce({
        ok: true,
        type: 'ACK_INCIDENT',
        incidentId: 'inc-trig-1',
        ibmUpdated: false,
        warning: 'IBM OCM write failed (500); alarm silenced locally as fallback.',
        state: {
          ...state,
          incidentsById: {
            ...state.incidentsById,
            'inc-trig-1': {
              ...trig1Rec,
              triageBucket: 'acknowledged',
              localAckedAt: new Date().toISOString(),
            },
          },
        },
      });

    const onOpenUrlWhenBlank = vi.fn();
    const { container } = render(
      <PopupApp initialState={state} requestHandler={reqHandler} onOpenUrl={onOpenUrlWhenBlank} />,
    );

    // Double-clicking a row with blank apiBaseUrl/template/incidentURL must not open any URL
    const trigRowBtn = container.querySelector('[data-row-select="inc-trig-1"]');
    expect(trigRowBtn).not.toBeNull();
    if (trigRowBtn !== null) {
      await user.dblClick(trigRowBtn);
      expect(onOpenUrlWhenBlank).not.toHaveBeenCalled();
    }

    // 1. Failed ACK -> ack-error-banner rendered and dismissible
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    const errBanner = screen.getByTestId('ack-error-banner');
    expect(errBanner).toHaveTextContent('cem.incidents.edit_incidents');
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Dismiss acknowledge error' }));
    expect(screen.queryByTestId('ack-error-banner')).not.toBeInTheDocument();

    // 2. Warning ACK -> ack-warning-banner rendered and dismissible
    await user.click(screen.getByRole('button', { name: 'Acknowledge INC-94821' }));
    const warnBanner = screen.getByTestId('ack-warning-banner');
    expect(warnBanner).toHaveTextContent('alarm silenced locally as fallback');
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: 'Dismiss acknowledge warning' }));
    expect(screen.queryByTestId('ack-warning-banner')).not.toBeInTheDocument();
  });

  it('handles prototype-property team names safely without crashing PopupApp', async () => {
    const baseAliases = { 'team-pay-uuid': 'Payments SRE' };
    expect(resolveTeamDisplay('constructor', baseAliases)).toBe('constructor');
    expect(resolveTeamDisplay('toString', baseAliases)).toBe('toString');
    expect(resolveTeamDisplay('valueOf', baseAliases)).toBe('valueOf');
    expect(resolveTeamDisplay('__proto__', baseAliases)).toBe('__proto__');
    expect(resolveTeamDisplay('prototype', baseAliases)).toBe('prototype');
    expect(getOwnRecordValue(baseAliases, 'toString')).toBeUndefined();
    expect(getOwnRecordValue(baseAliases, 'team-pay-uuid')).toBe('Payments SRE');

    const now = Date.now();
    const state = createRuntimeState({
      incidentsById: {
        'inc-ctor': {
          incident: {
            id: 'inc-ctor',
            displayId: 'INC-96001',
            summary: 'Service using constructor team key',
            priority: 1,
            state: 'assignedToTeam',
            owner: '-',
            team: 'constructor',
            createdTime: new Date(now - 30_000).toISOString(),
            eventSources: ['Prometheus'],
            resource: { name: 'proto-svc' },
          },
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: new Date(now - 30_000).toISOString(),
          lastAlertedAt: null,
          notes: [],
        },
        'inc-tostr': {
          incident: {
            id: 'inc-tostr',
            displayId: 'INC-96002',
            summary: 'Service using toString team key',
            priority: 2,
            state: 'inProgress',
            owner: 'john.doe',
            team: 'toString',
            createdTime: new Date(now - 60_000).toISOString(),
            eventSources: ['Prometheus'],
            resource: { name: 'string-svc' },
          },
          triageBucket: 'acknowledged',
          localAckedAt: new Date(now - 30_000).toISOString(),
          localAckedBy: 'john.doe',
          snoozedUntil: null,
          firstSeenAt: new Date(now - 60_000).toISOString(),
          lastAlertedAt: null,
          notes: [],
        },
      },
    });

    const { container } = render(<PopupApp initialState={state} requestHandler={vi.fn()} />);

    expect(screen.getByText('INC-96001')).toBeInTheDocument();
    expect(screen.getByText(/· constructor$/)).toBeInTheDocument();
    expect(screen.getByText('INC-96002')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('renders ErrorBoundary fallback with Try Again and Reload View recovery and 0 axe violations', async () => {
    const user = userEvent.setup();
    vi.spyOn(console, 'error').mockImplementation(() => undefined);

    let shouldThrow = true;
    function Bomb(): never {
      if (shouldThrow) {
        throw new Error('Synthetic render failure');
      }
      throw new Error('Unexpected throw after reset');
    }
    function ToggleChild() {
      if (shouldThrow) {
        return <Bomb />;
      }
      return <div data-testid="recovered-child">Recovered Popup</div>;
    }

    const { container } = render(
      <ErrorBoundary surfaceName="Popup Triage">
        <ToggleChild />
      </ErrorBoundary>,
    );

    const fallback = screen.getByTestId('app-error-boundary');
    expect(fallback).toHaveAttribute('role', 'alert');
    expect(fallback).toHaveTextContent('Popup Triage encountered a render error');
    expect(fallback).toHaveTextContent('Synthetic render failure');
    expect(await axe(container)).toHaveNoViolations();

    const origLocDescriptor = Object.getOwnPropertyDescriptor(window, 'location');
    const reloadSpy = vi.fn();
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { reload: reloadSpy },
    });
    try {
      await user.click(screen.getByRole('button', { name: 'Reload View' }));
      expect(reloadSpy).toHaveBeenCalledTimes(1);
    } finally {
      if (origLocDescriptor !== undefined) {
        Object.defineProperty(window, 'location', origLocDescriptor);
      }
    }

    shouldThrow = false;
    await user.click(screen.getByRole('button', { name: 'Try Again' }));
    expect(screen.queryByTestId('app-error-boundary')).not.toBeInTheDocument();
    expect(screen.getByTestId('recovered-child')).toHaveTextContent('Recovered Popup');
  });

  it('redacts sensitive tokens and handles non-Error thrown values safely in ErrorBoundary (L9)', () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    function ThrowSecretString(): never {
      // eslint-disable-next-line @typescript-eslint/only-throw-error
      throw 'Crash with Basic dXNlcjpzZWNyZXQ= and Bearer tok_123456';
    }
    render(
      <ErrorBoundary surfaceName="Secret Safe Surface">
        <ThrowSecretString />
      </ErrorBoundary>,
    );
    const fallback = screen.getByTestId('app-error-boundary');
    expect(fallback).toHaveTextContent('[REDACTED]');
    expect(fallback).not.toHaveTextContent('dXNlcjpzZWNyZXQ=');
    expect(fallback).not.toHaveTextContent('tok_123456');
  });
});
