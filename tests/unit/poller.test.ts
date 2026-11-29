import { describe, expect, it, vi } from 'vitest';
import { createAlertManager } from '../../src/background/alert-manager.js';
import { createOcmApiClient } from '../../src/background/api-client.js';
import {
  computeNextPollDelaySeconds,
  createPollerController,
  MAX_BACKOFF_SECONDS,
  POLL_ALARM_NAME,
} from '../../src/background/poller.js';
import { createProxyManager } from '../../src/background/proxy-manager.js';
import type {
  ChromeActionAdapter,
  ChromeAdapters,
  ChromeAlarmsAdapter,
  ChromeNotificationsAdapter,
  ChromeOffscreenAdapter,
  ChromePermissionsAdapter,
  ChromeProxyAdapter,
  ChromeRuntimeAdapter,
  ChromeStorageAreaAdapter,
  ChromeTabsAdapter,
  ChromeWindowsAdapter,
  HttpClient,
} from '../../src/shared/chrome-adapters.js';
import { createDefaultConfig } from '../../src/shared/schemas.js';
import { createStorageRepository } from '../../src/shared/storage.js';
import type { Incident } from '../../src/shared/types.js';

function createMemoryArea(): ChromeStorageAreaAdapter {
  const map = new Map<string, unknown>();
  return {
    get: (keys) => {
      if (typeof keys === 'string') {
        const val = map.get(keys);
        return Promise.resolve(val === undefined ? {} : { [keys]: val });
      }
      return Promise.resolve(Object.fromEntries(map.entries()));
    },
    set: (items) => {
      for (const [k, v] of Object.entries(items)) {
        map.set(k, structuredClone(v));
      }
      return Promise.resolve();
    },
    remove: (keys) => {
      if (typeof keys === 'string') {
        map.delete(keys);
        return Promise.resolve();
      }
      for (const k of keys) map.delete(k);
      return Promise.resolve();
    },
    clear: () => {
      map.clear();
      return Promise.resolve();
    },
  };
}

function makeIncident(overrides: Partial<Incident> = {}): Incident {
  return {
    id: '12345678-1234-1111-8000-1234567890ab',
    displayId: 'INC-2001',
    summary: 'Kafka consumer lag critical',
    priority: 1,
    state: 'unassigned',
    owner: '-',
    team: 'Data Platform',
    createdTime: '2026-11-29T10:00:00.000Z',
    lastChanged: '2026-11-29T10:01:00.000Z',
    eventSources: ['kafka-cluster'],
    ...overrides,
  };
}

function createPollerHarness(fetchFn: HttpClient['fetch'], initialNowMs = 1_764_410_400_000) {
  let nowMs = initialNowMs;
  const alarmsMap = new Map<string, chrome.alarms.Alarm>();
  let offscreenOpen = false;

  const alarmCreate = vi.fn<ChromeAlarmsAdapter['create']>((name, info) => {
    alarmsMap.set(name, {
      name,
      scheduledTime: nowMs + (info.delayInMinutes ?? 1) * 60_000,
      ...(info.periodInMinutes !== undefined ? { periodInMinutes: info.periodInMinutes } : {}),
    });
    return Promise.resolve();
  });
  const alarmGet = vi.fn<ChromeAlarmsAdapter['get']>((name) =>
    Promise.resolve(alarmsMap.get(name)),
  );
  const alarmGetAll = vi.fn<ChromeAlarmsAdapter['getAll']>(() =>
    Promise.resolve([...alarmsMap.values()]),
  );
  const alarmClear = vi.fn<ChromeAlarmsAdapter['clear']>((name) =>
    Promise.resolve(alarmsMap.delete(name)),
  );

  const notifCreate = vi.fn<ChromeNotificationsAdapter['create']>((id) => Promise.resolve(id));
  const notifUpdate = vi.fn<ChromeNotificationsAdapter['update']>(() => Promise.resolve(true));
  const notifClear = vi.fn<ChromeNotificationsAdapter['clear']>(() => Promise.resolve(true));
  const getPermLevel = vi.fn<ChromeNotificationsAdapter['getPermissionLevel']>(() =>
    Promise.resolve('granted'),
  );
  const onPermChanged = vi.fn<ChromeNotificationsAdapter['onPermissionLevelChanged']>(
    () => () => undefined,
  );

  const getContexts = vi.fn<ChromeRuntimeAdapter['getContexts']>(() =>
    Promise.resolve(
      offscreenOpen
        ? [
            {
              contextType: 'OFFSCREEN_DOCUMENT' as unknown as chrome.runtime.ContextType,
            } as chrome.runtime.ExtensionContext,
          ]
        : [],
    ),
  );

  const sendMessage = vi.fn<(message: unknown) => Promise<unknown>>(() =>
    Promise.resolve({ ok: true }),
  );
  const localArea = createMemoryArea();
  const localSetSpy = vi.spyOn(localArea, 'set');
  const sessionArea = createMemoryArea();
  const sessionSetSpy = vi.spyOn(sessionArea, 'set');

  const adapters: ChromeAdapters = {
    storage: { local: localArea, session: sessionArea },
    alarms: {
      create: alarmCreate,
      get: alarmGet,
      getAll: alarmGetAll,
      clear: alarmClear,
    },
    proxy: {
      getSettings: vi.fn<ChromeProxyAdapter['getSettings']>(() =>
        Promise.resolve({
          levelOfControl: 'controllable_by_this_extension',
          value: {},
        }),
      ),
      setPacScript: vi.fn<ChromeProxyAdapter['setPacScript']>(() => Promise.resolve()),
      setPacUrl: vi.fn<ChromeProxyAdapter['setPacUrl']>(() => Promise.resolve()),
      clear: vi.fn<ChromeProxyAdapter['clear']>(() => Promise.resolve()),
    },
    notifications: {
      create: notifCreate,
      update: notifUpdate,
      clear: notifClear,
      getPermissionLevel: getPermLevel,
      onPermissionLevelChanged: onPermChanged,
    },
    action: {
      setBadgeText: vi.fn<ChromeActionAdapter['setBadgeText']>(() => Promise.resolve()),
      setBadgeBackgroundColor: vi.fn<ChromeActionAdapter['setBadgeBackgroundColor']>(() =>
        Promise.resolve(),
      ),
      setIcon: vi.fn<ChromeActionAdapter['setIcon']>(() => Promise.resolve()),
      setTitle: vi.fn<ChromeActionAdapter['setTitle']>(() => Promise.resolve()),
    },
    offscreen: {
      hasOffscreenDocument: vi.fn<ChromeOffscreenAdapter['hasOffscreenDocument']>(() =>
        Promise.resolve(offscreenOpen),
      ),
      createDocument: vi.fn<ChromeOffscreenAdapter['createDocument']>(() => {
        offscreenOpen = true;
        return Promise.resolve();
      }),
      closeDocument: vi.fn<ChromeOffscreenAdapter['closeDocument']>(() => {
        offscreenOpen = false;
        return Promise.resolve();
      }),
    },
    windows: {
      create: vi.fn<ChromeWindowsAdapter['create']>(() =>
        Promise.resolve({ id: 10 } as chrome.windows.Window),
      ),
      update: vi.fn<ChromeWindowsAdapter['update']>((id) =>
        Promise.resolve({ id } as chrome.windows.Window),
      ),
      get: vi.fn<ChromeWindowsAdapter['get']>((id) =>
        Promise.resolve({ id } as chrome.windows.Window),
      ),
    },
    permissions: {
      contains: vi.fn<ChromePermissionsAdapter['contains']>(() => Promise.resolve(true)),
      request: vi.fn<ChromePermissionsAdapter['request']>(() => Promise.resolve(true)),
      remove: vi.fn<ChromePermissionsAdapter['remove']>(() => Promise.resolve(true)),
    },
    runtime: {
      sendMessage: <TRes = unknown>(message: unknown) => sendMessage(message) as Promise<TRes>,
      getURL: vi.fn<ChromeRuntimeAdapter['getURL']>((p) => `chrome-extension://ext/${p}`),
      getContexts,
      getPlatformInfo: vi.fn<ChromeRuntimeAdapter['getPlatformInfo']>(() =>
        Promise.resolve({ os: 'win', arch: 'x86-64' }),
      ),
    },
    tabs: {
      createTab: vi.fn<ChromeTabsAdapter['createTab']>((url) =>
        Promise.resolve({ id: 1, url } as chrome.tabs.Tab),
      ),
      create: vi.fn<ChromeTabsAdapter['create']>((props) =>
        Promise.resolve({ id: 1, url: props.url } as chrome.tabs.Tab),
      ),
      query: vi.fn<ChromeTabsAdapter['query']>(() => Promise.resolve([])),
    },
    http: { fetch: fetchFn },
  };

  const storage = createStorageRepository(adapters.storage);
  const apiClient = createOcmApiClient(adapters.http, { now: () => nowMs });
  const proxyManager = createProxyManager(adapters, storage, () => nowMs);
  const alertManager = createAlertManager(adapters, storage, () => nowMs);
  const poller = createPollerController({
    adapters,
    storage,
    apiClient,
    proxyManager,
    alertManager,
    now: () => nowMs,
  });

  return {
    adapters,
    spies: { alarmCreate, notifCreate, sendMessage, localSetSpy, sessionSetSpy },
    storage,
    poller,
    alarmsMap,
    advanceTime: (ms: number) => {
      nowMs += ms;
    },
  };
}

describe('poller', () => {
  it('computes exponential backoff delays starting at 5s and capped at 15 minutes', () => {
    expect(computeNextPollDelaySeconds(5, 0)).toBe(5);
    expect(computeNextPollDelaySeconds(5, 1)).toBe(10);
    expect(computeNextPollDelaySeconds(5, 2)).toBe(20);
    expect(computeNextPollDelaySeconds(5, 3)).toBe(40);
    expect(computeNextPollDelaySeconds(30, 0)).toBe(30);
    expect(computeNextPollDelaySeconds(30, 1)).toBe(60);
    expect(computeNextPollDelaySeconds(30, 2)).toBe(120);
    expect(computeNextPollDelaySeconds(30, 3)).toBe(240);
    expect(computeNextPollDelaySeconds(30, 10)).toBe(MAX_BACKOFF_SECONDS);
    expect(computeNextPollDelaySeconds(1, 0)).toBe(5);
  });

  it('orchestrates poll -> diff -> alert -> ack/snooze/resolve -> silence -> notes -> details', async () => {
    const inc = makeIncident();
    const fetchMock = vi.fn<HttpClient['fetch']>((url) => {
      if (url.includes('/incidentquery/v2')) {
        return Promise.resolve(
          new Response(JSON.stringify({ incidents: [inc], hasMore: false }), { status: 200 }),
        );
      }
      if (url.endsWith('/events')) {
        return Promise.resolve(
          new Response(JSON.stringify([{ summary: 'Lag > 100k', severity: 100, flapping: true }]), {
            status: 200,
          }),
        );
      }
      if (url.endsWith('/timeline')) {
        return Promise.resolve(
          new Response(
            JSON.stringify([{ type: 'created', timestamp: '2026-11-29T10:00:00.000Z' }]),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith(`/${inc.id}`)) {
        return Promise.resolve(new Response(JSON.stringify(inc), { status: 200 }));
      }
      return Promise.resolve(new Response('[]', { status: 200 }));
    });

    const h = createPollerHarness(fetchMock);
    await h.storage.saveConfig({
      ...createDefaultConfig(),
      apiKeyName: 'oncall-user',
      alertRules: [
        {
          id: 'rule-sev',
          name: 'High severity kafka',
          enabled: true,
          rootGroup: {
            combinator: 'ALL',
            items: [{ field: 'severity', operator: '>=', value: 80 }],
          },
          action: { type: 'alert', profile: 'p1_siren', focusWindow: true },
        },
      ],
    });
    await h.storage.saveSecrets({
      apiKeyPassword: 'super-secret-password',
      proxyPassword: '',
      reverseProxyHeaders: {},
    });

    await h.poller.initialize();
    expect(h.alarmsMap.has(POLL_ALARM_NAME)).toBe(true);

    const state1 = await h.poller.pollNow();
    expect(state1.watchdog.status).toBe('healthy');
    expect(state1.watchdog.sirenPlaying).toBe(true);
    expect(state1.incidentsById[inc.id]?.triageBucket).toBe('triggered');
    expect(state1.pollLogs[0]?.ok).toBe(true);

    const details = await h.poller.fetchIncidentDetails(inc.id);
    expect(details.events).toHaveLength(1);
    expect(details.timeline).toHaveLength(1);
    const cachedDetails = await h.poller.fetchIncidentDetails(inc.id, false);
    expect(cachedDetails.events).toHaveLength(1);
    const refreshedDetails = await h.poller.fetchIncidentDetails(inc.id, true);
    expect(refreshedDetails.timeline).toHaveLength(1);

    await h.poller.pollNow();

    const note = await h.poller.addIncidentNote(inc.id, 'Checking consumer group');
    expect(note.text).toBe('Checking consumer group');

    const silenced = await h.poller.silenceAlarm(inc.id);
    expect(silenced.watchdog.sirenPlaying).toBe(false);
    expect(silenced.incidentsById[inc.id]?.triageBucket).toBe('triggered');

    const snoozed = await h.poller.snoozeIncident(inc.id, 10);
    expect(snoozed.snoozedUntil).toBeTruthy();

    const acked = await h.poller.ackIncident(inc.id);
    expect(acked.incidentsById[inc.id]?.triageBucket).toBe('acknowledged');
    expect(acked.incidentsById[inc.id]?.notes).toHaveLength(1);

    const resolved = await h.poller.resolveIncident(inc.id);
    expect(resolved.incidentsById[inc.id]?.triageBucket).toBe('resolved');

    expect(await h.poller.toggleLowUrgencyMute(true)).toBe(true);
    expect(await h.poller.toggleShiftStatus(false)).toBe(false);
  });

  it('triggers immediate watchdog alert on 401/403, applies exponential backoff on repeated failures, and wakes from sleep', async () => {
    let mode: '500' | '401' | '200' = '500';
    const fetchMock = vi.fn<HttpClient['fetch']>((url) => {
      if (url.includes('/incidentattributes')) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              { attribute: 'priority', type: 'number' },
              { attribute: 'state', type: 'string' },
            ]),
            { status: 200 },
          ),
        );
      }
      if (url.includes('/eventattributes')) {
        return Promise.resolve(
          new Response(JSON.stringify([{ attribute: 'severity', type: 'number' }]), {
            status: 200,
          }),
        );
      }
      if (mode === '500') {
        return Promise.resolve(
          new Response(JSON.stringify({ message: 'Internal Server Error' }), { status: 500 }),
        );
      }
      if (mode === '401') {
        return Promise.resolve(
          new Response(JSON.stringify({ message: 'Unauthorized key=super-secret-password' }), {
            status: 401,
          }),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ incidents: [], hasMore: false }), { status: 200 }),
      );
    });

    const h = createPollerHarness(fetchMock);
    await h.storage.saveConfig({
      ...createDefaultConfig(),
      pollIntervalSeconds: 30,
      watchdogThreshold: 3,
      apiKeyName: 'user',
    });
    await h.storage.saveSecrets({
      apiKeyPassword: 'super-secret-password',
      proxyPassword: '',
      reverseProxyHeaders: {},
    });

    const fail1 = await h.poller.pollNow();
    expect(fail1.watchdog.status).toBe('degraded');
    expect(fail1.watchdog.consecutiveFailures).toBe(1);
    expect(h.spies.alarmCreate).toHaveBeenLastCalledWith(POLL_ALARM_NAME, {
      delayInMinutes: 1,
      periodInMinutes: 1,
    });

    const fail2 = await h.poller.pollNow();
    expect(fail2.watchdog.status).toBe('degraded');
    expect(fail2.watchdog.consecutiveFailures).toBe(2);
    expect(h.spies.alarmCreate).toHaveBeenLastCalledWith(POLL_ALARM_NAME, {
      delayInMinutes: 2,
      periodInMinutes: 2,
    });

    const fail3 = await h.poller.pollNow();
    expect(fail3.watchdog.status).toBe('offline');
    expect(h.spies.notifCreate).toHaveBeenCalled();

    mode = '401';
    const failAuth = await h.poller.pollNow();
    expect(failAuth.watchdog.status).toBe('auth_error');
    expect(failAuth.watchdog.lastErrorMessage).not.toContain('super-secret-password');
    expect(failAuth.pollLogs[0]?.errorMessage).not.toContain('super-secret-password');

    mode = '200';
    h.advanceTime(35_000);
    await h.poller.handleIdleStateChanged('active');
    const recovered = await h.storage.getWatchdogState();
    expect(recovered.status).toBe('healthy');
    expect(recovered.consecutiveFailures).toBe(0);

    const diag = await h.poller.testConnection();
    expect(diag.ok).toBe(true);
    const cached = await h.storage.getCachedAttributes();
    expect(cached.incidentAttributes).toHaveLength(2);

    const [p1, p2] = await Promise.all([h.poller.pollNow(), h.poller.pollNow()]);
    expect(p1.watchdog.status).toBe('healthy');
    expect(p2.watchdog.status).toBe('healthy');

    await h.poller.handleAlarm('unrelated-alarm');
    await h.poller.handleAlarm(POLL_ALARM_NAME);
    await h.poller.handleIdleStateChanged('idle');
    await h.poller.handleIdleStateChanged('active');

    await expect(h.poller.ackIncident('non-existent-id')).rejects.toThrow('not found');
    await expect(h.poller.addIncidentNote('non-existent-id', 'note')).rejects.toThrow(
      'does not exist',
    );
    await h.storage.saveIncidentsById({
      'sim-999': {
        incident: makeIncident({ id: 'sim-999' }),
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      },
    });
    await expect(h.poller.addIncidentNote('sim-999', '   ')).rejects.toThrow('cannot be empty');
    const simDetails = await h.poller.fetchIncidentDetails('sim-999');
    expect(simDetails.events).toEqual([]);
    expect(simDetails.timeline).toEqual([]);

    await h.poller.updateSecrets({
      apiKeyPassword: 'new-password',
      proxyPassword: 'proxy-password',
      reverseProxyHeaders: { 'X-Gateway': 'token' },
    });
    const proxyDiag = await h.poller.testProxy({ mode: 'system' });
    expect(proxyDiag.ok).toBe(true);
    const cfgUpdate = await h.poller.updateConfig({
      ...createDefaultConfig(),
      pollIntervalSeconds: 60,
    });
    expect(cfgUpdate.config.pollIntervalSeconds).toBe(60);

    const overrideDiag = await h.poller.testConnection(
      { ...createDefaultConfig(), apiKeyName: 'override-user' },
      { apiKeyPassword: 'override-password' },
    );
    expect(overrideDiag.ok).toBe(true);
  });

  it('supports 5s fast polling, 30s MV3 alarm watchdog, backoff pause/resume, 304 ETag cache, and dirty-write elision', async () => {
    const inc = makeIncident({ lastChanged: '2026-11-29T10:01:00.000Z' });
    let serverMode: '200' | '304' | '429' | 'mutated' = '200';
    let v2Calls = 0;

    const fetchMock = vi.fn<HttpClient['fetch']>((url, init) => {
      if (url.includes('/incidentquery/v2')) {
        v2Calls += 1;
        const headers = init?.headers as Record<string, string>;
        if (serverMode === '429') {
          return Promise.resolve(
            new Response(JSON.stringify({ message: 'Rate limited' }), { status: 429 }),
          );
        }
        if (serverMode === '304' && headers['If-None-Match'] === '"etag-v1"') {
          return Promise.resolve(
            new Response(null, { status: 304, headers: { ETag: '"etag-v1"' } }),
          );
        }
        if (serverMode === 'mutated') {
          const updated = { ...inc, lastChanged: '2026-11-29T10:02:00.000Z', state: 'inProgress' };
          return Promise.resolve(
            new Response(JSON.stringify({ incidents: [updated], hasMore: false }), {
              status: 200,
              headers: { ETag: '"etag-v2"' },
            }),
          );
        }
        return Promise.resolve(
          new Response(JSON.stringify({ incidents: [inc], hasMore: false }), {
            status: 200,
            headers: { ETag: '"etag-v1"' },
          }),
        );
      }
      return Promise.resolve(new Response('[]', { status: 200 }));
    });

    const h = createPollerHarness(fetchMock);
    await h.storage.saveConfig({
      ...createDefaultConfig(),
      pollIntervalSeconds: 5,
      apiKeyName: 'fast-user',
      serverIncidentFilter: "state != 'closed'",
    });
    await h.storage.saveSecrets({
      apiKeyPassword: 'secret',
      proxyPassword: '',
      reverseProxyHeaders: {},
    });

    // Initialize starts 30s MV3 alarm floor AND 5000ms offscreen fast poll
    await h.poller.initialize();
    expect(h.spies.alarmCreate).toHaveBeenCalledWith(POLL_ALARM_NAME, {
      delayInMinutes: 0.5,
      periodInMinutes: 0.5,
    });
    expect(h.spies.sendMessage).toHaveBeenCalledWith({
      type: 'SET_FAST_POLL',
      intervalMs: 5000,
    });

    // 1. Initial 200 OK poll stores ETag in session cache & writes initial incident
    await h.poller.handleFastPollTick();
    expect(v2Calls).toBe(1);
    const cacheAfter1 = await h.storage.getHttpCache();
    expect(cacheAfter1?.etag).toBe('"etag-v1"');

    // Immediate tick within minGapMs is skipped cleanly
    h.advanceTime(1000);
    await h.poller.handleFastPollTick();
    expect(v2Calls).toBe(1);

    // 2. After 5s, server returns 304 Not Modified -> zero local storage writes!
    h.advanceTime(4000);
    serverMode = '304';
    const localWritesBefore304 = h.spies.localSetSpy.mock.calls.length;
    await h.poller.handleFastPollTick();
    expect(v2Calls).toBe(2);
    expect(h.spies.localSetSpy.mock.calls.length).toBe(localWritesBefore304);
    const logsAfter304 = await h.storage.getPollLogs();
    expect(logsAfter304[0]?.httpStatus).toBe(304);
    expect(logsAfter304[0]?.notModified).toBe(true);

    // 3. 30s alarm tick skips redundant poll if fast poll just ran 2s ago
    h.advanceTime(2000);
    await h.poller.handleAlarm(POLL_ALARM_NAME);
    expect(v2Calls).toBe(2);

    // 4. After 60s checkpoint, even a 304 flushes telemetry to local storage
    h.advanceTime(61_000);
    await h.poller.handleFastPollTick();
    expect(v2Calls).toBe(3);
    expect(h.spies.localSetSpy.mock.calls.length).toBeGreaterThan(localWritesBefore304);

    // 5. 429 exponential backoff: 5s -> 10s -> 20s -> 40s (>=30s pauses fast poll), then recovery resumes 5s!
    serverMode = '429';
    h.advanceTime(5000);
    await h.poller.pollNow(); // failure 1 -> 10s
    await h.poller.pollNow(); // failure 2 -> 20s
    await h.poller.pollNow(); // failure 3 -> 40s (>=30s stops fast poll timer!)
    expect(h.spies.sendMessage).toHaveBeenCalledWith({
      type: 'SET_FAST_POLL',
      intervalMs: null,
    });

    // While in >=30s backoff, fast poll tick stays disabled
    await h.poller.handleFastPollTick();

    // Recover with mutated 200 OK -> resumes 5000ms fast poll and updates ETag!
    serverMode = 'mutated';
    h.advanceTime(40_000);
    const recovered = await h.poller.pollNow();
    expect(recovered.watchdog.status).toBe('healthy');
    expect(recovered.incidentsById[inc.id]?.triageBucket).toBe('acknowledged');
    expect((await h.storage.getHttpCache())?.etag).toBe('"etag-v2"');
    expect(h.spies.sendMessage).toHaveBeenLastCalledWith({
      type: 'SET_FAST_POLL',
      intervalMs: 5000,
    });

    // validateFilter: rejects invalid local syntax without hitting network, and probes IBM on valid syntax
    const callsBeforeInvalid = fetchMock.mock.calls.length;
    const localInvalid = await h.poller.validateFilter({
      incidentFilter: "(team == 'devops')",
    });
    expect(localInvalid.valid).toBe(false);
    expect(localInvalid.latencyMs).toBe(0);
    expect(fetchMock.mock.calls.length).toBe(callsBeforeInvalid);

    const validProbe = await h.poller.validateFilter({
      incidentFilter: "team == 'Data Platform'",
      lookbackHours: 720,
    });
    expect(validProbe.valid).toBe(true);
    expect(validProbe.matchedCount).toBe(1);
    expect(validProbe.httpStatus).toBe(200);
    // Read-only probe must not overwrite session ETag cache
    expect((await h.storage.getHttpCache())?.etag).toBe('"etag-v2"');

    serverMode = '429';
    const serverErrProbe = await h.poller.validateFilter({
      incidentFilter: "team == 'Data Platform'",
    });
    expect(serverErrProbe.valid).toBe(false);
    expect(serverErrProbe.httpStatus).toBe(429);
  });
});
