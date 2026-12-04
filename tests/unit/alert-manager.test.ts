import { describe, expect, it, vi } from 'vitest';
import {
  buildIncidentWebUrl,
  createAlertManager,
  INCIDENT_NOTIFICATION_PREFIX,
  MAX_NOTIFICATION_MESSAGE_LENGTH,
  MAX_NOTIFICATION_TITLE_LENGTH,
  parseIncidentIdFromNotificationId,
  resolveEffectiveAlertPolicy,
  sanitizeNotificationText,
  WATCHDOG_NOTIFICATION_ID,
} from '../../src/background/alert-manager.js';
import type {
  ChromeActionAdapter,
  ChromeAdapters,
  ChromeNotificationsAdapter,
  ChromeOffscreenAdapter,
  ChromeRuntimeAdapter,
  ChromeTabsAdapter,
  ChromeWindowsAdapter,
} from '../../src/shared/chrome-adapters.js';
import { createDefaultConfig, createDefaultWatchdogState } from '../../src/shared/schemas.js';
import type { StorageRepository } from '../../src/shared/storage.js';
import type {
  ExtensionConfig,
  Incident,
  LocalIncidentRecord,
  WatchdogState,
} from '../../src/shared/types.js';

function makeIncident(overrides: Partial<Incident> = {}): Incident {
  return {
    id: 'inc-p1',
    displayId: 'INC-9001',
    summary: 'Primary DB unreachable',
    priority: 1,
    state: 'unassigned',
    owner: '-',
    team: 'uuid-pay',
    createdTime: '2026-11-29T10:00:00.000Z',
    lastChanged: '2026-11-29T10:01:00.000Z',
    eventSources: ['checkout-db'],
    ...overrides,
  };
}

function makeOffscreenContext(): chrome.runtime.ExtensionContext {
  return {
    contextType: 'OFFSCREEN_DOCUMENT',
    documentUrl: 'chrome-extension://ext/src/offscreen/offscreen.html',
  } as chrome.runtime.ExtensionContext;
}

function createAlertHarness(initialConfig?: Partial<ExtensionConfig>) {
  const config: ExtensionConfig = {
    ...createDefaultConfig(),
    teamAliases: { 'uuid-pay': 'Payments SRE' },
    ...initialConfig,
  };
  let incidentsById: Record<string, LocalIncidentRecord> = {};
  let watchdog: WatchdogState = createDefaultWatchdogState();
  let offscreenContexts: chrome.runtime.ExtensionContext[] = [];
  let createdWindowId = 55;

  const notifCreate = vi.fn<ChromeNotificationsAdapter['create']>((id) => Promise.resolve(id));
  const notifUpdate = vi.fn<ChromeNotificationsAdapter['update']>(() => Promise.resolve(true));
  const notifClear = vi.fn<ChromeNotificationsAdapter['clear']>(() => Promise.resolve(true));
  const getPermissionLevel = vi.fn<ChromeNotificationsAdapter['getPermissionLevel']>(() =>
    Promise.resolve('granted'),
  );
  const onPermissionLevelChanged = vi.fn<ChromeNotificationsAdapter['onPermissionLevelChanged']>(
    () => () => undefined,
  );

  const hasOffscreenDocument = vi.fn<ChromeOffscreenAdapter['hasOffscreenDocument']>(() =>
    Promise.resolve(offscreenContexts.length > 0),
  );
  const createDocument = vi.fn<ChromeOffscreenAdapter['createDocument']>(() => {
    offscreenContexts = [makeOffscreenContext()];
    return Promise.resolve();
  });
  const closeDocument = vi.fn<ChromeOffscreenAdapter['closeDocument']>(() => {
    offscreenContexts = [];
    return Promise.resolve();
  });

  const sendMessage = vi.fn<(message: unknown) => Promise<unknown>>(() =>
    Promise.resolve({ ok: true }),
  );
  const getURL = vi.fn<ChromeRuntimeAdapter['getURL']>((p) => `chrome-extension://ext/${p}`);
  const getContexts = vi.fn<ChromeRuntimeAdapter['getContexts']>(() =>
    Promise.resolve(offscreenContexts),
  );
  const getPlatformInfo = vi.fn<ChromeRuntimeAdapter['getPlatformInfo']>(() =>
    Promise.resolve({ os: 'win', arch: 'x86-64' }),
  );

  const windowsCreate = vi.fn<ChromeWindowsAdapter['create']>(() =>
    Promise.resolve({ id: createdWindowId } as chrome.windows.Window),
  );
  const windowsUpdate = vi.fn<ChromeWindowsAdapter['update']>((id) =>
    Promise.resolve({ id } as chrome.windows.Window),
  );
  const windowsGet = vi.fn<ChromeWindowsAdapter['get']>((id) => {
    if (id !== createdWindowId) {
      return Promise.reject(new Error('Window not found'));
    }
    return Promise.resolve({ id } as chrome.windows.Window);
  });

  const setBadgeText = vi.fn<ChromeActionAdapter['setBadgeText']>(() => Promise.resolve());
  const setBadgeBackgroundColor = vi.fn<ChromeActionAdapter['setBadgeBackgroundColor']>(() =>
    Promise.resolve(),
  );
  const setIcon = vi.fn<ChromeActionAdapter['setIcon']>(() => Promise.resolve());
  const setTitle = vi.fn<ChromeActionAdapter['setTitle']>(() => Promise.resolve());

  const createTab = vi.fn<ChromeTabsAdapter['createTab']>((url) =>
    Promise.resolve({ id: 1, url } as chrome.tabs.Tab),
  );
  const createTabRaw = vi.fn<ChromeTabsAdapter['create']>((props) =>
    Promise.resolve({ id: 1, url: props.url } as chrome.tabs.Tab),
  );
  const queryTabs = vi.fn<ChromeTabsAdapter['query']>(() => Promise.resolve([]));

  const saveIncidentsById = vi.fn<StorageRepository['saveIncidentsById']>((next) => {
    incidentsById = { ...next };
    return Promise.resolve();
  });
  const saveWatchdogState = vi.fn<StorageRepository['saveWatchdogState']>((next) => {
    watchdog = next;
    return Promise.resolve();
  });

  const adapters: Pick<
    ChromeAdapters,
    'notifications' | 'offscreen' | 'runtime' | 'windows' | 'action' | 'tabs'
  > = {
    notifications: {
      create: notifCreate,
      update: notifUpdate,
      clear: notifClear,
      getPermissionLevel,
      onPermissionLevelChanged,
    },
    offscreen: { hasOffscreenDocument, createDocument, closeDocument },
    runtime: {
      sendMessage: <TRes = unknown>(message: unknown) => sendMessage(message) as Promise<TRes>,
      getURL,
      getContexts,
      getPlatformInfo,
    },
    windows: { create: windowsCreate, update: windowsUpdate, get: windowsGet },
    action: { setBadgeText, setBadgeBackgroundColor, setIcon, setTitle },
    tabs: { createTab, create: createTabRaw, query: queryTabs },
  };

  const storage: Pick<
    StorageRepository,
    | 'getConfig'
    | 'getIncidentsById'
    | 'saveIncidentsById'
    | 'getWatchdogState'
    | 'saveWatchdogState'
  > = {
    getConfig: () => Promise.resolve(config),
    getIncidentsById: () => Promise.resolve(incidentsById),
    saveIncidentsById,
    getWatchdogState: () => Promise.resolve(watchdog),
    saveWatchdogState,
  };

  return {
    adapters,
    storage,
    spies: {
      notifCreate,
      createDocument,
      closeDocument,
      sendMessage,
      getContexts,
      windowsCreate,
      windowsUpdate,
      setBadgeText,
      setBadgeBackgroundColor,
      setIcon,
      createTab,
    },
    setOffscreenOpen: (open: boolean) => {
      offscreenContexts = open ? [makeOffscreenContext()] : [];
    },
    invalidateWindow: () => {
      createdWindowId = 999;
    },
  };
}

describe('alert-manager', () => {
  it('parses notification IDs, builds incident URLs, and resolves shift/mute/rule policies', () => {
    expect(parseIncidentIdFromNotificationId(`${INCIDENT_NOTIFICATION_PREFIX}abc-1`)).toBe('abc-1');
    expect(parseIncidentIdFromNotificationId('other-id')).toBeNull();

    const cfg = createDefaultConfig();
    expect(buildIncidentWebUrl(cfg, makeIncident({ id: 'inc 1' }))).toBeNull();
    expect(
      buildIncidentWebUrl(
        { ...cfg, apiBaseUrl: 'https://ocm.example.com/api' },
        makeIncident({ id: 'inc 1' }),
      ),
    ).toBe('https://ocm.example.com/incidents/inc%201');
    expect(
      buildIncidentWebUrl(
        { ...cfg, incidentWebUrlTemplate: 'javascript:alert(1)' },
        makeIncident({ id: 'x1' }),
      ),
    ).toBeNull();
    expect(
      buildIncidentWebUrl(
        {
          ...cfg,
          apiBaseUrl: 'https://ocm.example.com/api',
          incidentWebUrlTemplate: 'javascript:alert(1)',
        },
        makeIncident({ id: 'x1' }),
      ),
    ).toBe('https://ocm.example.com/incidents/x1');

    expect(resolveEffectiveAlertPolicy(1, { ...cfg, onDuty: false })).toMatchObject({
      notify: false,
      siren: false,
      focusWindow: false,
    });

    expect(resolveEffectiveAlertPolicy(3, { ...cfg, lowUrgencyMuted: true })).toMatchObject({
      notify: false,
      siren: false,
    });
    expect(resolveEffectiveAlertPolicy(1, { ...cfg, lowUrgencyMuted: true })).toMatchObject({
      notify: true,
      siren: true,
      focusWindow: true,
    });

    expect(
      resolveEffectiveAlertPolicy(1, cfg, { type: 'suppress', reason: 'Maintenance' }),
    ).toMatchObject({
      notify: false,
      siren: false,
      focusWindow: false,
    });
  });

  it('creates persistent notifications with max 2 buttons, opens offscreen audio safely, focuses window, and stops cleanly', async () => {
    const h = createAlertHarness({ pollIntervalSeconds: 5 });
    const mgr = createAlertManager(h.adapters, h.storage, () => 1_764_410_400_000);
    const cfg = { ...createDefaultConfig(), pollIntervalSeconds: 5 };
    const inc = makeIncident({ id: 'inc-p1', priority: 1 });
    const record: LocalIncidentRecord = {
      incident: inc,
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: '2026-11-29T10:00:00.000Z',
      lastAlertedAt: '2026-11-29T10:00:00.000Z',
      notes: [],
    };

    const res = await mgr.dispatchAlerts([{ reason: 'new_incident', incident: inc, priority: 1 }], {
      config: { ...cfg, teamAliases: { 'uuid-pay': 'Payments SRE' } },
      incidentsById: { 'inc-p1': record },
      watchdog: createDefaultWatchdogState(),
      activeAlarmIncidentIds: ['inc-p1'],
      highestActivePriority: 1,
    });

    expect(res.sirenPlaying).toBe(true);
    expect(h.spies.notifCreate).toHaveBeenCalledWith(
      'ocm-incident:inc-p1',
      expect.objectContaining({
        requireInteraction: true,
        priority: 2,
        buttons: [{ title: 'Acknowledge' }, { title: 'Open Incident' }],
      }),
    );

    expect(h.spies.getContexts).toHaveBeenCalled();
    expect(h.spies.createDocument).toHaveBeenCalledWith(
      expect.objectContaining({
        reasons: ['AUDIO_PLAYBACK', 'WORKERS'],
      }),
    );
    expect(h.spies.sendMessage).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'PLAY_SIREN', priority: 1, loop: true }),
    );
    expect(h.spies.windowsCreate).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'popup', focused: true }),
    );

    await mgr.dispatchAlerts([{ reason: 'escalated', incident: inc, priority: 1 }], {
      config: cfg,
      incidentsById: { 'inc-p1': record },
      watchdog: createDefaultWatchdogState(),
      activeAlarmIncidentIds: ['inc-p1'],
      highestActivePriority: 1,
    });
    expect(h.spies.createDocument).toHaveBeenCalledTimes(1);
    expect(h.spies.windowsUpdate).toHaveBeenCalledWith(55, { focused: true });

    // With 5s fast poll active, stopping siren stops audio without closing offscreen
    await mgr.stopSiren();
    expect(h.spies.sendMessage).toHaveBeenCalledWith({ type: 'STOP_SIREN' });
    expect(h.spies.closeDocument).not.toHaveBeenCalled();

    // With default 30s polling (fast poll off) when silent, stopping siren closes offscreen cleanly
    const hSlow = createAlertHarness();
    const mgrSlow = createAlertManager(hSlow.adapters, hSlow.storage, () => 1_764_410_400_000);
    await mgrSlow.playSiren(1, 0.8, true);
    await mgrSlow.stopSiren();
    expect(hSlow.spies.closeDocument).toHaveBeenCalledTimes(1);

    await mgrSlow.syncFastPollTimer(5000);
    expect(hSlow.spies.sendMessage).toHaveBeenCalledWith({
      type: 'SET_FAST_POLL',
      intervalMs: 5000,
    });
    // Idempotent duplicate sync skips redundant IPC
    const msgCount = hSlow.spies.sendMessage.mock.calls.length;
    await mgrSlow.syncFastPollTimer(5000);
    expect(hSlow.spies.sendMessage).toHaveBeenCalledTimes(msgCount);

    await mgrSlow.syncFastPollTimer(null);
    expect(hSlow.spies.sendMessage).toHaveBeenCalledWith({
      type: 'SET_FAST_POLL',
      intervalMs: null,
    });
    expect(hSlow.spies.closeDocument).toHaveBeenCalledTimes(2);
  });

  it('counts ONLY unacknowledged triggered incidents in badge and reflects shift icon + watchdog orange !', async () => {
    const h = createAlertHarness();
    const mgr = createAlertManager(h.adapters, h.storage);
    const cfg = createDefaultConfig();

    const incidentsById: Record<string, LocalIncidentRecord> = {
      t1: {
        incident: makeIncident({ id: 't1', priority: 1 }),
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      },
      a1: {
        incident: makeIncident({ id: 'a1', priority: 1 }),
        triageBucket: 'acknowledged',
        localAckedAt: '2026-11-29T10:01:00.000Z',
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      },
      r1: {
        incident: makeIncident({ id: 'r1', priority: 2 }),
        triageBucket: 'resolved',
        localAckedAt: '2026-11-29T10:01:00.000Z',
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      },
    };

    await mgr.syncToolbarState(cfg, incidentsById, createDefaultWatchdogState());
    expect(h.spies.setIcon).toHaveBeenCalledWith({
      path: expect.objectContaining({ 16: 'icons/icon-16.png' }) as Record<number, string>,
    });
    expect(h.spies.setBadgeText).toHaveBeenCalledWith({ text: '1' });

    await mgr.syncToolbarState({ ...cfg, onDuty: false }, {}, createDefaultWatchdogState());
    expect(h.spies.setIcon).toHaveBeenCalledWith({
      path: expect.objectContaining({ 16: 'icons/icon-offshift-16.png' }) as Record<number, string>,
    });
    expect(h.spies.setBadgeText).toHaveBeenCalledWith({ text: '' });

    const errorWatchdog: WatchdogState = {
      ...createDefaultWatchdogState(),
      status: 'auth_error',
      lastErrorMessage: '401 Invalid API key',
    };
    await mgr.syncToolbarState(cfg, incidentsById, errorWatchdog);
    expect(h.spies.setBadgeText).toHaveBeenCalledWith({ text: '!' });
    expect(h.spies.setBadgeBackgroundColor).toHaveBeenCalledWith({ color: '#EA580C' });

    await mgr.notifyWatchdogError(errorWatchdog);
    expect(h.spies.notifCreate).toHaveBeenCalledWith(
      WATCHDOG_NOTIFICATION_ID,
      expect.objectContaining({
        title: 'ShiftAlert — Monitoring Auth Error',
        requireInteraction: true,
      }),
    );
  });

  it('simulates alerts, opens incident tabs, formats 99+ badges, and handles rule profiles', async () => {
    const h = createAlertHarness();
    const mgr = createAlertManager(h.adapters, h.storage, () => 1_764_410_400_000);

    const sim = await mgr.simulateAlert(2);
    expect(sim.incidentId).toMatch(/^sim-/);
    expect(sim.incidentsById[sim.incidentId]?.triageBucket).toBe('triggered');
    expect(sim.watchdog.sirenPlaying).toBe(true);

    const simP1 = await mgr.simulateAlert(1);
    expect(simP1.watchdog.activeAlarmPriority).toBe(1);
    const simP3 = await mgr.simulateAlert(3);
    expect(simP3.watchdog.activeAlarmPriority).toBe(1);

    await mgr.openIncidentInTab(createDefaultConfig(), makeIncident({ id: 'inc-blank' }));
    expect(h.spies.createTab).not.toHaveBeenCalled();

    await mgr.openIncidentInTab(
      { ...createDefaultConfig(), apiBaseUrl: 'https://ocm.example.com/api' },
      makeIncident({ id: 'inc-open' }),
    );
    expect(h.spies.createTab).toHaveBeenCalledWith('https://ocm.example.com/incidents/inc-open');

    const manyTriggered: Record<string, LocalIncidentRecord> = {};
    for (let i = 0; i < 105; i += 1) {
      manyTriggered[`t-${String(i)}`] = {
        incident: makeIncident({ id: `t-${String(i)}`, priority: 3 }),
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      };
    }
    await mgr.syncToolbarState(createDefaultConfig(), manyTriggered, createDefaultWatchdogState());
    expect(h.spies.setBadgeText).toHaveBeenCalledWith({ text: '99+' });

    h.invalidateWindow();
    await mgr.openOrFocusAlertWindow();
    expect(h.spies.windowsCreate).toHaveBeenCalled();

    expect(
      await mgr.reconcileActiveAudio({ ...createDefaultConfig(), onDuty: false }, manyTriggered),
    ).toBe(false);

    h.setOffscreenOpen(false);
    await mgr.stopSiren();
    await mgr.clearIncidentNotification('missing-id');
    await mgr.clearWatchdogNotification();

    const cfg = createDefaultConfig();
    expect(
      resolveEffectiveAlertPolicy(3, cfg, { type: 'alert', profile: 'p2_urgent' }).soundPriority,
    ).toBe(2);
    expect(
      resolveEffectiveAlertPolicy(4, cfg, { type: 'alert', profile: 'p3_chime' }).soundPriority,
    ).toBe(3);
    expect(
      resolveEffectiveAlertPolicy(5, cfg, { type: 'alert', profile: 'p4_ping' }).soundPriority,
    ).toBe(4);
    expect(
      resolveEffectiveAlertPolicy(1, cfg, { type: 'alert', profile: 'p5_subtle' }).soundPriority,
    ).toBe(5);
    expect(resolveEffectiveAlertPolicy(1, cfg, { type: 'alert', profile: 'none' }).siren).toBe(
      false,
    );
  });

  it('resolves custom soundProfile policies and forwards them through dispatchAlerts, reconcileActiveAudio, and playSiren', async () => {
    const h = createAlertHarness();
    const mgr = createAlertManager(h.adapters, h.storage, () => 1_764_410_400_000);
    const defaultCfg = createDefaultConfig();

    // Matrix custom siren + rule custom siren resolution
    const matrixCfg = {
      ...defaultCfg,
      priorityAlertMatrix: {
        ...defaultCfg.priorityAlertMatrix,
        1: { ...defaultCfg.priorityAlertMatrix['1'], soundProfile: 'siren_european' as const },
        2: { ...defaultCfg.priorityAlertMatrix['2'], soundProfile: 'siren_radar_pulse' as const },
      },
    };
    expect(resolveEffectiveAlertPolicy(1, matrixCfg)).toMatchObject({
      siren: true,
      soundProfile: 'siren_european',
      loop: true,
    });
    expect(
      resolveEffectiveAlertPolicy(3, matrixCfg, { type: 'alert', profile: 'siren_airhorn' }),
    ).toMatchObject({
      siren: true,
      soundProfile: 'siren_airhorn',
      loop: true,
    });

    // dispatchAlerts selects winning highest-priority incident's soundProfile (P1 overrides P2)
    const incP1 = makeIncident({ id: 'inc-eu', priority: 1 });
    const incP2 = makeIncident({ id: 'inc-radar', priority: 2 });
    const recP1: LocalIncidentRecord = {
      incident: incP1,
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: '2026-11-29T10:00:00.000Z',
      lastAlertedAt: '2026-11-29T10:00:00.000Z',
      notes: [],
    };
    const recP2: LocalIncidentRecord = {
      ...recP1,
      incident: incP2,
    };

    await mgr.dispatchAlerts(
      [
        { reason: 'new_incident', incident: incP2, priority: 2 },
        { reason: 'new_incident', incident: incP1, priority: 1 },
      ],
      {
        config: matrixCfg,
        incidentsById: { 'inc-eu': recP1, 'inc-radar': recP2 },
        watchdog: createDefaultWatchdogState(),
        activeAlarmIncidentIds: ['inc-eu', 'inc-radar'],
        highestActivePriority: 1,
      },
    );
    expect(h.spies.sendMessage).toHaveBeenLastCalledWith({
      type: 'PLAY_SIREN',
      priority: 1,
      volume: matrixCfg.volume,
      loop: true,
      soundProfile: 'siren_european',
    });

    // reconcileActiveAudio forwards the winning rule/matrix soundProfile
    await mgr.reconcileActiveAudio(matrixCfg, {
      'inc-radar': {
        ...recP2,
        matchedAction: { type: 'alert', profile: 'siren_klaxon' },
      },
    });
    expect(h.spies.sendMessage).toHaveBeenLastCalledWith({
      type: 'PLAY_SIREN',
      priority: 2,
      volume: matrixCfg.volume,
      loop: true,
      soundProfile: 'siren_klaxon',
    });

    // 'none' profile skips playing cleanly
    const countBeforeNone = h.spies.sendMessage.mock.calls.length;
    await mgr.playSiren(1, 0.9, true, 'none');
    expect(h.spies.sendMessage.mock.calls.length).toBe(countBeforeNone);
  });

  it('safely formats notification context when incident.team collides with Object.prototype keys', async () => {
    const h = createAlertHarness();
    const mgr = createAlertManager(h.adapters, h.storage, () => 1_764_410_400_000);
    const inc = makeIncident({ id: 'inc-proto-team', team: 'constructor', priority: 2 });
    await mgr.dispatchAlerts([{ reason: 'new_incident', incident: inc, priority: 2 }], {
      config: { ...createDefaultConfig(), teamAliases: { 'team-a': 'Payments' } },
      incidentsById: {
        'inc-proto-team': {
          incident: inc,
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: '2026-11-29T10:00:00.000Z',
          lastAlertedAt: '2026-11-29T10:00:00.000Z',
          notes: [],
        },
      },
      watchdog: createDefaultWatchdogState(),
      activeAlarmIncidentIds: ['inc-proto-team'],
      highestActivePriority: 2,
    });

    const callOptions = h.spies.notifCreate.mock.calls[0]?.[1];
    expect(callOptions?.message).toContain('· constructor ·');
    expect(callOptions?.message).not.toContain('native code');
  });

  it('strips control characters and bounds title/message lengths on desktop notifications (L9)', async () => {
    expect(sanitizeNotificationText('  Alert\r\n\t\u0007with\u001Fcontrols  ', 80)).toBe(
      'Alert with controls',
    );
    const bounded = sanitizeNotificationText('A'.repeat(200), 40);
    expect(bounded.length).toBeLessThanOrEqual(40);
    expect(bounded.endsWith('…')).toBe(true);

    const h = createAlertHarness();
    const mgr = createAlertManager(h.adapters, h.storage, () => 1_764_410_400_000);
    const noisyInc = makeIncident({
      id: 'inc-noisy',
      displayId: `INC-${'9'.repeat(160)}`,
      summary: `Line1\r\n\u0000\u001B[31m${'X'.repeat(400)}`,
      team: 'Core\tTeam\nOps',
      priority: 1,
    });

    await mgr.dispatchAlerts([{ reason: 'new_incident', incident: noisyInc, priority: 1 }], {
      config: createDefaultConfig(),
      incidentsById: {
        'inc-noisy': {
          incident: noisyInc,
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: '2026-11-29T10:00:00.000Z',
          lastAlertedAt: '2026-11-29T10:00:00.000Z',
          notes: [],
        },
      },
      watchdog: createDefaultWatchdogState(),
      activeAlarmIncidentIds: ['inc-noisy'],
      highestActivePriority: 1,
    });

    // eslint-disable-next-line no-control-regex
    const controlCharRegex = /[\r\n\u0000-\u001F\u007F]/;
    const incNotif = h.spies.notifCreate.mock.calls[0]?.[1];
    expect(incNotif?.title?.length ?? 0).toBeLessThanOrEqual(MAX_NOTIFICATION_TITLE_LENGTH);
    expect(incNotif?.message?.length ?? 0).toBeLessThanOrEqual(MAX_NOTIFICATION_MESSAGE_LENGTH);
    expect(incNotif?.message).not.toMatch(controlCharRegex);

    await mgr.notifyWatchdogError({
      ...createDefaultWatchdogState(),
      status: 'offline',
      lastErrorMessage: `Bad\n\r\u0007${'E'.repeat(400)}`,
    });
    const wdNotif = h.spies.notifCreate.mock.calls[1]?.[1];
    expect(wdNotif?.title?.length ?? 0).toBeLessThanOrEqual(MAX_NOTIFICATION_TITLE_LENGTH);
    expect(wdNotif?.message?.length ?? 0).toBeLessThanOrEqual(MAX_NOTIFICATION_MESSAGE_LENGTH);
    expect(wdNotif?.message).not.toMatch(controlCharRegex);
  });
});
