import { describe, expect, it, vi } from 'vitest';
import { createAlertManager } from '../../src/background/alert-manager.js';
import { createOcmApiClient } from '../../src/background/api-client.js';
import {
  computeNextPollDelaySeconds,
  createPollerController,
  GROUPS_FORBIDDEN_MESSAGE,
  GROUPS_SYNC_COOLDOWN_MS,
  GROUPS_SYNC_STALE_MS,
  MAX_BACKOFF_SECONDS,
  POLL_ALARM_NAME,
  USERS_FORBIDDEN_MESSAGE,
} from '../../src/background/poller.js';
import type {
  ChromeActionAdapter,
  ChromeAdapters,
  ChromeAlarmsAdapter,
  ChromeNotificationsAdapter,
  ChromeOffscreenAdapter,
  ChromePermissionsAdapter,
  ChromeRuntimeAdapter,
  ChromeStorageAreaAdapter,
  ChromeTabsAdapter,
  ChromeWindowsAdapter,
  HttpClient,
} from '../../src/shared/chrome-adapters.js';
import { createDefaultAckBehavior, createDefaultConfig } from '../../src/shared/schemas.js';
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
      persistAcrossSessions: false,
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
              contextType: 'OFFSCREEN_DOCUMENT',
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
  const alertManager = createAlertManager(adapters, storage, () => nowMs);
  const poller = createPollerController({
    adapters,
    storage,
    apiClient,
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
      apiBaseUrl: 'https://ocm.example.com/api',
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
      apiOrigin: 'https://ocm.example.com',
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
    expect(acked.ibmUpdated).toBe(false);
    expect(acked.state.incidentsById[inc.id]?.triageBucket).toBe('acknowledged');
    expect(acked.state.incidentsById[inc.id]?.notes).toHaveLength(1);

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
      apiBaseUrl: 'https://ocm.example.com/api',
      pollIntervalSeconds: 30,
      watchdogThreshold: 3,
      apiKeyName: 'user',
    });
    await h.storage.saveSecrets({
      apiKeyPassword: 'super-secret-password',
      apiOrigin: 'https://ocm.example.com',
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
    });
    const cfgUpdate = await h.poller.updateConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      pollIntervalSeconds: 60,
    });
    expect(cfgUpdate.config.pollIntervalSeconds).toBe(60);
    expect(cfgUpdate.hasSecrets).toEqual({ apiKeyPassword: true });

    const overrideDiag = await h.poller.testConnection(
      {
        ...createDefaultConfig(),
        apiBaseUrl: 'https://ocm.example.com/api',
        apiKeyName: 'override-user',
      },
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
      apiBaseUrl: 'https://ocm.example.com/api',
      pollIntervalSeconds: 5,
      apiKeyName: 'fast-user',
      serverIncidentFilter: "state != 'closed'",
    });
    await h.storage.saveSecrets({
      apiKeyPassword: 'secret',
      apiOrigin: 'https://ocm.example.com',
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

  it('syncs and resolves groups, preserves cache across 403/500 errors, and handles identifier fallback cleanly', async () => {
    const group1Uuid = '11111111-2222-3333-4444-555555555555';
    const group2Uuid = '22222222-2222-3333-4444-555555555555';
    const group3Uuid = '33333333-2222-3333-4444-555555555555';

    let groupsMode: '200' | '403' | '500' = '200';
    let lookupMode: 'normal' | '403' | '500' = 'normal';
    const fetchMock = vi.fn<HttpClient['fetch']>((url) => {
      if (url.endsWith('/groups/v1')) {
        if (groupsMode === '403') {
          return Promise.resolve(
            new Response(
              JSON.stringify({ error: { statusCode: 403, message: 'Forbidden: public.groups' } }),
              { status: 403 },
            ),
          );
        }
        if (groupsMode === '500') {
          return Promise.resolve(
            new Response(JSON.stringify({ message: 'Upstream down key=group-secret-pw' }), {
              status: 500,
            }),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: group1Uuid,
                name: 'payments_sre',
                label: 'Payments SRE',
                users: ['john.doe@example.com'],
              },
            ]),
            { status: 200 },
          ),
        );
      }

      if (lookupMode === '403') {
        return Promise.resolve(
          new Response(JSON.stringify({ error: { message: 'Missing scope' } }), { status: 403 }),
        );
      }
      if (lookupMode === '500') {
        return Promise.resolve(
          new Response(JSON.stringify({ message: 'Lookup failed with group-secret-pw' }), {
            status: 500,
          }),
        );
      }

      if (url.includes(`/groups/v1/${group2Uuid}?groupId=true`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ id: group2Uuid, name: 'edge_gw', label: 'Edge Gateway', users: [] }),
            { status: 200 },
          ),
        );
      }
      // Fallback case: non-UUID string looked up as groupId=false -> 404, then groupId=true -> 200
      if (url.includes('/groups/v1/legacy-numeric-id?groupId=false')) {
        return Promise.resolve(new Response('Not found', { status: 404 }));
      }
      if (url.includes('/groups/v1/legacy-numeric-id?groupId=true')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: group3Uuid,
              name: 'legacy-numeric-id',
              users: ['jane.doe@example.com'],
            }),
            { status: 200 },
          ),
        );
      }
      // Upsert existing group1 with updated label
      if (url.includes('/groups/v1/payments_sre?groupId=false')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: group1Uuid,
              name: 'payments_sre',
              label: 'Payments Platform SRE',
              users: ['john.doe@example.com', 'oncall@example.com'],
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response('Not found', { status: 404 }));
    });

    const h = createPollerHarness(fetchMock);
    await h.storage.saveConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'ops-user',
    });
    await h.storage.saveSecrets({
      apiKeyPassword: 'group-secret-pw',
      apiOrigin: 'https://ocm.example.com',
    });

    // 1. Initial 200 sync
    const okSync = await h.poller.syncGroups();
    expect(okSync.cachedGroups.status).toBe('ok');
    expect(okSync.cachedGroups.groups).toHaveLength(1);
    const firstSyncedAt = okSync.cachedGroups.syncedAt;
    expect(firstSyncedAt).toBeTruthy();

    // 2. 403 preserves previous groups & syncedAt and reports actionable guidance
    groupsMode = '403';
    const forbiddenSync = await h.poller.syncGroups();
    expect(forbiddenSync.cachedGroups.status).toBe('forbidden');
    expect(forbiddenSync.cachedGroups.errorMessage).toBe(GROUPS_FORBIDDEN_MESSAGE);
    expect(forbiddenSync.cachedGroups.groups).toHaveLength(1);
    expect(forbiddenSync.cachedGroups.syncedAt).toBe(firstSyncedAt);

    // 3. 500 preserves previous groups & syncedAt and redacts secrets
    groupsMode = '500';
    const errSync = await h.poller.syncGroups();
    expect(errSync.cachedGroups.status).toBe('error');
    expect(errSync.cachedGroups.errorMessage).not.toContain('group-secret-pw');
    expect(errSync.cachedGroups.groups).toHaveLength(1);

    // 4. resolveGroup handles empty query, UUID auto-id, name fallback, upsert, and 404 without extra call
    const emptyRes = await h.poller.resolveGroup('   ');
    expect(emptyRes.found).toBe(false);
    expect(emptyRes.httpStatus).toBe(400);

    const uuidRes = await h.poller.resolveGroup(group2Uuid);
    expect(uuidRes.found).toBe(true);
    expect(uuidRes.httpStatus).toBe(200);
    expect(uuidRes.group?.label).toBe('Edge Gateway');

    const fallbackRes = await h.poller.resolveGroup('legacy-numeric-id');
    expect(fallbackRes.found).toBe(true);
    expect(fallbackRes.group?.id).toBe(group3Uuid);

    const upsertRes = await h.poller.resolveGroup('payments_sre', false);
    expect(upsertRes.found).toBe(true);
    expect(upsertRes.group?.label).toBe('Payments Platform SRE');

    const cachedAfterResolve = await h.storage.getCachedGroups();
    expect(cachedAfterResolve.groups).toHaveLength(3);
    expect(cachedAfterResolve.groups.find((g) => g.id === group1Uuid)?.label).toBe(
      'Payments Platform SRE',
    );

    const callsBeforeExplicit404 = fetchMock.mock.calls.length;
    const notFoundExplicit = await h.poller.resolveGroup('definitely-missing', false);
    expect(notFoundExplicit.found).toBe(false);
    expect(notFoundExplicit.httpStatus).toBe(404);
    expect(fetchMock.mock.calls.length - callsBeforeExplicit404).toBe(1);

    lookupMode = '403';
    const resolveForbidden = await h.poller.resolveGroup('anything', false);
    expect(resolveForbidden.found).toBe(false);
    expect(resolveForbidden.httpStatus).toBe(403);
    expect(resolveForbidden.message).toBe(GROUPS_FORBIDDEN_MESSAGE);

    lookupMode = '500';
    const resolveErr = await h.poller.resolveGroup('anything', false);
    expect(resolveErr.found).toBe(false);
    expect(resolveErr.httpStatus).toBe(500);
    expect(resolveErr.message).not.toContain('group-secret-pw');
  });

  it('auto-syncs groups on poll, resolves GUIDs in Stage 2 rules & notifications, handles forbidden gracefully, and resets on credential change', async () => {
    const paymentsGuid = 'aaaaaaaa-1111-2222-3333-444444444444';
    const platformGuid = 'bbbbbbbb-1111-2222-3333-444444444444';
    const newIncGuid = 'cccccccc-1111-2222-3333-444444444444';

    let groupsCalls = 0;
    let groupsForbidden = false;
    let includePlatformGroup = false;
    let activeTeam = paymentsGuid;
    let query304 = false;

    const fetchMock = vi.fn<HttpClient['fetch']>((url) => {
      if (url.endsWith('/incidentattributes')) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              { attribute: 'priority', type: 'number' },
              { attribute: 'state', type: 'string' },
              { attribute: 'team', type: 'string' },
            ]),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith('/eventattributes')) {
        return Promise.resolve(new Response('[]', { status: 200 }));
      }
      if (url.endsWith('/groups/v1')) {
        groupsCalls += 1;
        if (groupsForbidden) {
          return Promise.resolve(
            new Response(JSON.stringify({ error: 'Forbidden' }), { status: 403 }),
          );
        }
        const list = [
          { id: paymentsGuid, name: 'payments_sre', label: 'Payments SRE', users: [] },
          ...(includePlatformGroup
            ? [{ id: platformGuid, name: 'platform_sre', label: 'Core Platform', users: [] }]
            : []),
        ];
        return Promise.resolve(new Response(JSON.stringify(list), { status: 200 }));
      }
      if (url.includes('/incidentquery/v2')) {
        if (query304) {
          return Promise.resolve(
            new Response(null, { status: 304, headers: { ETag: '"g-etag"' } }),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              incidents: [
                makeIncident({
                  id:
                    activeTeam === paymentsGuid
                      ? '12345678-1234-1111-8000-1234567890ab'
                      : newIncGuid,
                  displayId: activeTeam === paymentsGuid ? 'INC-GUID-1' : 'INC-GUID-2',
                  team: activeTeam,
                }),
              ],
              hasMore: false,
            }),
            { status: 200, headers: { ETag: '"g-etag"' } },
          ),
        );
      }
      return Promise.resolve(new Response('[]', { status: 200 }));
    });

    const h = createPollerHarness(fetchMock);
    const baseCfg = {
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'ops-user',
      pollIntervalSeconds: 30,
      alertRules: [
        {
          id: 'rule-team-label',
          name: 'Match resolved group label',
          enabled: true,
          rootGroup: {
            combinator: 'ALL' as const,
            items: [{ field: 'team' as const, operator: 'is' as const, value: 'Payments SRE' }],
          },
          action: { type: 'alert' as const, profile: 'p1_siren' as const, focusWindow: false },
        },
        {
          id: 'rule-platform-label',
          name: 'Match second group label',
          enabled: true,
          rootGroup: {
            combinator: 'ALL' as const,
            items: [{ field: 'team' as const, operator: 'is' as const, value: 'Core Platform' }],
          },
          action: { type: 'alert' as const, profile: 'p1_siren' as const, focusWindow: false },
        },
      ],
    };
    await h.storage.saveConfig(baseCfg);
    await h.storage.saveSecrets({
      apiKeyPassword: 'secret-1',
      apiOrigin: 'https://ocm.example.com',
    });

    // 1. Initial poll auto-syncs /groups/v1 BEFORE diff engine so Payments GUID resolves immediately
    const poll1 = await h.poller.pollNow();
    expect(groupsCalls).toBe(1);
    expect(poll1.cachedGroups.status).toBe('ok');
    expect(poll1.incidentsById['12345678-1234-1111-8000-1234567890ab']?.matchedRuleId).toBe(
      'rule-team-label',
    );
    expect(h.spies.notifCreate).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({
        message: expect.stringContaining('Payments SRE') as unknown as string,
      }),
    );

    // 2. Active incident with unknown team within <5m cooldown does NOT re-call /groups/v1
    activeTeam = platformGuid;
    includePlatformGroup = true;
    h.advanceTime(60_000);
    await h.poller.pollNow();
    expect(groupsCalls).toBe(1);

    // 3. After >= 5 min cooldown, unmapped active team triggers re-sync and resolves new GUID
    h.advanceTime(GROUPS_SYNC_COOLDOWN_MS);
    const poll3 = await h.poller.pollNow();
    expect(groupsCalls).toBe(2);
    expect(poll3.incidentsById[newIncGuid]?.matchedRuleId).toBe('rule-platform-label');

    // 4. Stale >= 30 min cache refreshes even on 304 Not Modified
    query304 = true;
    h.advanceTime(GROUPS_SYNC_STALE_MS);
    await h.poller.pollNow();
    expect(groupsCalls).toBe(3);

    // 5. testConnection() never fails when /groups/v1 returns 403; marks status 'forbidden'
    groupsForbidden = true;
    query304 = false;
    const diag = await h.poller.testConnection();
    expect(diag.ok).toBe(true);
    expect(groupsCalls).toBe(4);
    expect((await h.storage.getCachedGroups()).status).toBe('forbidden');

    // 6. Subsequent pollNow() skips /groups/v1 while forbidden
    h.advanceTime(GROUPS_SYNC_STALE_MS);
    await h.poller.pollNow();
    expect(groupsCalls).toBe(4);

    // 7. Unrelated config change keeps 'forbidden'; credential/URL change resets to 'idle'
    await h.poller.updateConfig({ ...baseCfg, pollIntervalSeconds: 60 });
    expect((await h.storage.getCachedGroups()).status).toBe('forbidden');

    await h.poller.updateSecrets({ apiKeyPassword: 'secret-2' });
    expect((await h.storage.getCachedGroups()).status).toBe('idle');

    // 8. Resuming sync works once forbidden cleared and server allows 200
    groupsForbidden = false;
    await h.poller.pollNow();
    expect(groupsCalls).toBe(5);
    expect((await h.storage.getCachedGroups()).status).toBe('ok');

    // 9. Changing apiBaseUrl also resets 'forbidden' -> 'idle'
    groupsForbidden = true;
    await h.poller.syncGroups();
    expect((await h.storage.getCachedGroups()).status).toBe('forbidden');
    await h.poller.updateConfig({
      ...baseCfg,
      apiBaseUrl: 'https://ocm-eu.example.com/api',
    });
    expect((await h.storage.getCachedGroups()).status).toBe('idle');
  });

  it('syncs users cleanly across 200/403/500 and executes ACK updates in local_only vs ibm_update modes', async () => {
    const inc = makeIncident({
      id: '12345678-1234-1111-8000-1234567890ab',
      state: 'unassigned',
      owner: '-',
      team: 'unassigned-guid',
    });
    const resolvedInc = makeIncident({
      id: '22345678-1234-1111-8000-1234567890ab',
      displayId: 'INC-2002',
      state: 'unassigned',
    });

    let usersMode: '200' | '403' | '500' = '200';
    let postMode: '200' | '303' | '409' | '500' = '200';
    let lastPostedBody: unknown;
    let postCalls = 0;

    const fetchMock = vi.fn<HttpClient['fetch']>((url, init) => {
      if (url.includes('/users/v1')) {
        if (usersMode === '403') {
          return Promise.resolve(
            new Response(JSON.stringify({ error: 'Forbidden' }), { status: 403 }),
          );
        }
        if (usersMode === '500') {
          return Promise.resolve(
            new Response(JSON.stringify({ message: 'Failed key=ack-secret-pw' }), { status: 500 }),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: 'john.doe@example.com',
                fullName: 'John Doe',
                emailAddress: 'john.doe@example.com',
                groups: ['payments-guid'],
                roles: ['operator'],
              },
            ]),
            { status: 200 },
          ),
        );
      }

      if (url.includes('/incimgmt/v1/')) {
        postCalls += 1;
        const bodyText = typeof init?.body === 'string' ? init.body : '{}';
        const parsedBody = JSON.parse(bodyText) as Record<string, unknown>;
        lastPostedBody = parsedBody;
        if (postMode === '303') {
          return Promise.resolve(new Response(null, { status: 303 }));
        }
        if (postMode === '409') {
          return Promise.resolve(
            new Response(JSON.stringify({ message: 'Cannot transition state' }), { status: 409 }),
          );
        }
        if (postMode === '500') {
          return Promise.resolve(
            new Response(JSON.stringify({ message: 'Upstream ack-secret-pw error' }), {
              status: 500,
            }),
          );
        }
        const targetState = parsedBody['state'] === 'resolved' ? 'resolved' : 'inProgress';
        const ownerVal =
          typeof parsedBody['owner'] === 'string' ? parsedBody['owner'] : 'john.doe@example.com';
        const teamVal =
          typeof parsedBody['team'] === 'string' ? parsedBody['team'] : 'payments-guid';
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ...(url.includes(resolvedInc.id) ? resolvedInc : inc),
              state: targetState,
              owner: ownerVal,
              team: teamVal,
            }),
            { status: 200 },
          ),
        );
      }

      if (url.includes('/incidentquery/v2')) {
        return Promise.resolve(
          new Response(JSON.stringify({ incidents: [inc, resolvedInc], hasMore: false }), {
            status: 200,
            headers: { ETag: '"ack-etag-1"' },
          }),
        );
      }

      return Promise.resolve(new Response('[]', { status: 200 }));
    });

    const h = createPollerHarness(fetchMock);
    const baseCfg = {
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'john.doe@example.com',
    };
    await h.storage.saveConfig(baseCfg);
    await h.storage.saveSecrets({
      apiKeyPassword: 'ack-secret-pw',
      apiOrigin: 'https://ocm.example.com',
    });

    // 1. syncUsers across 200 -> 403 -> 500 preserving previously synced users
    const usersOk = await h.poller.syncUsers();
    expect(usersOk.cachedUsers.status).toBe('ok');
    expect(usersOk.cachedUsers.users).toHaveLength(1);

    usersMode = '403';
    h.advanceTime(5000);
    const usersForbidden = await h.poller.syncUsers();
    expect(usersForbidden.cachedUsers.status).toBe('forbidden');
    expect(usersForbidden.cachedUsers.errorMessage).toBe(USERS_FORBIDDEN_MESSAGE);
    expect(usersForbidden.cachedUsers.users).toHaveLength(1);
    expect(usersForbidden.cachedUsers.syncedAt).toBeTruthy();

    usersMode = '500';
    const usersErr = await h.poller.syncUsers();
    expect(usersErr.cachedUsers.status).toBe('error');
    expect(usersErr.cachedUsers.errorMessage).not.toContain('ack-secret-pw');
    expect(usersErr.cachedUsers.users).toHaveLength(1);

    // 2. Poll populates ETag & triggered incidents; local_only ack does not POST /incimgmt
    await h.poller.pollNow();
    expect((await h.storage.getHttpCache())?.etag).toBe('"ack-etag-1"');

    const localAck = await h.poller.ackIncident(inc.id);
    expect(localAck.ibmUpdated).toBe(false);
    expect(localAck.state.incidentsById[inc.id]?.triageBucket).toBe('acknowledged');
    expect(postCalls).toBe(0);

    // Re-seed triggered status & ETag cache via config update -> ibm_update
    await h.storage.saveIncidentsById({
      [inc.id]: {
        incident: inc,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      },
      [resolvedInc.id]: {
        incident: resolvedInc,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      },
    });
    await h.storage.setHttpCache({
      queryKey: 'cached-key',
      etag: '"ack-etag-1"',
      cachedAt: '2026-11-29T10:00:00.000Z',
    });

    // 3. Invalid ibm_update payload rejects cleanly before HTTP call
    await h.poller.updateConfig({
      ...baseCfg,
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'keep',
        teamAction: 'keep',
        ownerAction: 'keep',
      },
    });
    await expect(h.poller.ackIncident(inc.id)).rejects.toThrow('Choose at least one field');
    expect(postCalls).toBe(0);

    // 4. ibm_update 200 OK updates state/team/owner, sets localAckedBy, and clears ETag cache
    await h.storage.setHttpCache({
      queryKey: 'cached-key',
      etag: '"ack-etag-1"',
      cachedAt: '2026-11-29T10:00:00.000Z',
    });
    await h.poller.updateConfig({
      ...baseCfg,
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'inProgress',
        teamAction: 'assign',
        teamId: 'payments-guid',
        ownerAction: 'assign',
        owner: 'john.doe@example.com',
        silenceLocallyOnApiError: false,
      },
    });

    const ibmAck = await h.poller.ackIncident(inc.id);
    expect(ibmAck.ibmUpdated).toBe(true);
    expect(ibmAck.warning).toBeUndefined();
    expect(postCalls).toBe(1);
    expect(lastPostedBody).toEqual({
      state: 'inProgress',
      team: 'payments-guid',
      owner: 'john.doe@example.com',
    });
    expect(ibmAck.state.incidentsById[inc.id]?.incident.state).toBe('inProgress');
    expect(ibmAck.state.incidentsById[inc.id]?.incident.owner).toBe('john.doe@example.com');
    expect(ibmAck.state.incidentsById[inc.id]?.localAckedBy).toBe('john.doe@example.com');
    expect(ibmAck.state.incidentsById[inc.id]?.triageBucket).toBe('acknowledged');
    expect(await h.storage.getHttpCache()).toBeNull();

    // 5. ibm_update resolving an incident via 303 moves triageBucket to 'resolved' & patches optimistically
    postMode = '303';
    h.advanceTime(1000);
    await h.poller.updateConfig({
      ...baseCfg,
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'resolved',
        resolutionCode: 'rejected',
        teamAction: 'clear',
        ownerAction: 'clear',
      },
    });
    const ibmResolve = await h.poller.ackIncident(resolvedInc.id);
    expect(ibmResolve.ibmUpdated).toBe(true);
    expect(ibmResolve.state.incidentsById[resolvedInc.id]?.triageBucket).toBe('resolved');
    expect(ibmResolve.state.incidentsById[resolvedInc.id]?.incident.team).toBe('-');
    expect(ibmResolve.state.incidentsById[resolvedInc.id]?.incident.owner).toBe('-');
    expect(ibmResolve.state.incidentsById[resolvedInc.id]?.localAckedBy).toBe(
      'john.doe@example.com',
    );

    // 6. Failure with silenceLocallyOnApiError: false throws & keeps incident triggered
    await h.storage.saveIncidentsById({
      [inc.id]: {
        incident: inc,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      },
    });
    postMode = '409';
    await h.poller.updateConfig({
      ...baseCfg,
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'inProgress',
        silenceLocallyOnApiError: false,
      },
    });
    await expect(h.poller.ackIncident(inc.id)).rejects.toThrow(
      /IBM OCM update failed:.*Bad state transition/i,
    );
    expect((await h.storage.getIncidentsById())[inc.id]?.triageBucket).toBe('triggered');

    // 7. Failure with silenceLocallyOnApiError: true silences locally, redacts secret, returns warning
    postMode = '500';
    await h.poller.updateConfig({
      ...baseCfg,
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'inProgress',
        silenceLocallyOnApiError: true,
      },
    });
    const silencedFallback = await h.poller.ackIncident(inc.id);
    expect(silencedFallback.ibmUpdated).toBe(false);
    expect(silencedFallback.warning).toContain('Silenced locally, but IBM OCM update failed:');
    expect(silencedFallback.warning).not.toContain('ack-secret-pw');
    expect(silencedFallback.state.incidentsById[inc.id]?.triageBucket).toBe('acknowledged');
  });

  it('skips background polling cleanly without offline watchdog errors when API Base URL is blank', async () => {
    const noFetch = vi.fn<HttpClient['fetch']>(() => {
      throw new Error('fetch should not run while API Base URL is blank');
    });
    const h = createPollerHarness(noFetch);
    await h.storage.saveConfig({
      ...createDefaultConfig(),
      apiBaseUrl: '',
      apiKeyName: 'fresh-user',
    });

    const state = await h.poller.pollNow();
    expect(noFetch).not.toHaveBeenCalled();
    expect(state.watchdog.status).toBe('healthy');
    expect(state.watchdog.consecutiveFailures).toBe(0);
    expect(state.watchdog.isPolling).toBe(false);

    // Clearing previously unhealthy watchdog when user empties URL resets cleanly
    await h.storage.saveWatchdogState({
      ...state.watchdog,
      status: 'offline',
      consecutiveFailures: 3,
      lastErrorCategory: 'network',
      lastErrorMessage: 'Old network error',
    });
    const resetState = await h.poller.pollNow();
    expect(resetState.watchdog.status).toBe('healthy');
    expect(resetState.watchdog.consecutiveFailures).toBe(0);
    expect(resetState.watchdog.lastErrorMessage).toBeNull();

    const groupsRes = await h.poller.syncGroups();
    expect(groupsRes.cachedGroups.status).toBe('error');
    expect(groupsRes.cachedGroups.errorMessage).toContain('API Base URL is not configured');

    const usersRes = await h.poller.syncUsers();
    expect(usersRes.cachedUsers.status).toBe('error');
    expect(usersRes.cachedUsers.errorMessage).toContain('API Base URL is not configured');

    const resolveRes = await h.poller.resolveGroup('payments_sre');
    expect(resolveRes.found).toBe(false);
    expect(resolveRes.message).toContain('API Base URL is not configured');

    const filterRes = await h.poller.validateFilter({ incidentFilter: "state != 'closed'" });
    expect(filterRes.valid).toBe(false);
    expect(filterRes.message).toContain('API Base URL is not configured');
    expect(noFetch).not.toHaveBeenCalled();
  });

  it('resolves current_user on ibm_update ACK, best-effort syncs users on testConnection, and resets forbidden users on credential/URL change', async () => {
    const inc = makeIncident({
      id: '32345678-1234-1111-8000-1234567890ab',
      displayId: 'INC-CURR-1',
      state: 'unassigned',
      owner: '-',
    });

    let usersMode: '200' | '403' = '200';
    let usersFetchCount = 0;
    let lastPostedBody: Record<string, unknown> | undefined;
    let postCalls = 0;

    const fetchMock = vi.fn<HttpClient['fetch']>((url, init) => {
      if (url.endsWith('/incidentattributes')) {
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
      if (url.endsWith('/eventattributes')) {
        return Promise.resolve(new Response('[]', { status: 200 }));
      }
      if (url.includes('/users/v1')) {
        usersFetchCount += 1;
        if (usersMode === '403') {
          return Promise.resolve(
            new Response(JSON.stringify({ error: 'Forbidden' }), { status: 403 }),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: 'john.doe@example.com',
                fullName: 'John Doe',
                emailAddress: 'john.doe@example.com',
                groups: ['grp-1'],
                roles: ['operator'],
              },
            ]),
            { status: 200 },
          ),
        );
      }
      if (url.includes('/incimgmt/v1/')) {
        postCalls += 1;
        const bodyText = typeof init?.body === 'string' ? init.body : '{}';
        const parsed = JSON.parse(bodyText) as Record<string, unknown>;
        lastPostedBody = parsed;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ...inc,
              state: 'inProgress',
              owner: typeof parsed['owner'] === 'string' ? parsed['owner'] : '-',
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes('/incidentquery/v2')) {
        return Promise.resolve(
          new Response(JSON.stringify({ incidents: [inc], hasMore: false }), { status: 200 }),
        );
      }
      return Promise.resolve(new Response('[]', { status: 200 }));
    });

    const h = createPollerHarness(fetchMock);
    const seedTriggered = async (): Promise<void> => {
      await h.storage.saveIncidentsById({
        [inc.id]: {
          incident: inc,
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: '2026-11-29T10:00:00.000Z',
          lastAlertedAt: '2026-11-29T10:00:00.000Z',
          notes: [],
        },
      });
    };

    const baseCfg = {
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'john.doe@example.com',
      currentUserId: 'custom.responder@example.com',
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update' as const,
        targetState: 'inProgress' as const,
        ownerAction: 'current_user' as const,
      },
    };
    await h.storage.saveConfig(baseCfg);
    await h.storage.saveSecrets({
      apiKeyPassword: 'curr-user-pw',
      apiOrigin: 'https://ocm.example.com',
    });

    // 1. testConnection() best-effort syncs users when status !== 'forbidden'
    const diagOk = await h.poller.testConnection();
    expect(diagOk.ok).toBe(true);
    expect(usersFetchCount).toBe(1);
    expect((await h.storage.getCachedUsers()).status).toBe('ok');
    expect((await h.storage.getCachedUsers()).users[0]?.id).toBe('john.doe@example.com');

    // 2. ackIncident with ownerAction: 'current_user' uses explicit config.currentUserId
    await seedTriggered();
    const explicitAck = await h.poller.ackIncident(inc.id);
    expect(explicitAck.ibmUpdated).toBe(true);
    expect(lastPostedBody).toEqual({
      state: 'inProgress',
      owner: 'custom.responder@example.com',
    });
    expect(explicitAck.state.incidentsById[inc.id]?.localAckedBy).toBe(
      'custom.responder@example.com',
    );

    // 3. ackIncident with ownerAction: 'current_user' falls back to API-key inference via cachedUsers when currentUserId is ''
    await seedTriggered();
    await h.poller.updateConfig({
      ...baseCfg,
      currentUserId: '',
    });
    const inferredAck = await h.poller.ackIncident(inc.id);
    expect(inferredAck.ibmUpdated).toBe(true);
    expect(lastPostedBody).toEqual({
      state: 'inProgress',
      owner: 'john.doe@example.com',
    });
    expect(inferredAck.state.incidentsById[inc.id]?.localAckedBy).toBe('john.doe@example.com');

    // 4. ackIncident with ownerAction: 'current_user' rejects cleanly when neither currentUserId nor API key resolves
    await seedTriggered();
    const callsBeforeUnresolved = postCalls;
    await h.poller.updateConfig({
      ...baseCfg,
      currentUserId: '',
      apiKeyName: 'tenant-key-9f8e7d6c5b',
    });
    await expect(h.poller.ackIncident(inc.id)).rejects.toThrow(
      'Set your Current User in Connection & Shift',
    );
    expect(postCalls).toBe(callsBeforeUnresolved);

    // 5. testConnection() never fails when /users/v1 returns 403, then skips best-effort sync while forbidden
    usersMode = '403';
    const diagForbidden = await h.poller.testConnection();
    expect(diagForbidden.ok).toBe(true);
    expect(usersFetchCount).toBe(2);
    expect((await h.storage.getCachedUsers()).status).toBe('forbidden');

    const diagSkipped = await h.poller.testConnection();
    expect(diagSkipped.ok).toBe(true);
    expect(usersFetchCount).toBe(2);

    // 6. Unrelated config change keeps 'forbidden'; credential/URL change resets cachedUsers.status -> 'idle'
    await h.poller.updateConfig({
      ...baseCfg,
      apiKeyName: 'tenant-key-9f8e7d6c5b',
      pollIntervalSeconds: 60,
    });
    expect((await h.storage.getCachedUsers()).status).toBe('forbidden');

    await h.poller.updateConfig({
      ...baseCfg,
      apiKeyName: 'new-api-user@example.com',
    });
    expect((await h.storage.getCachedUsers()).status).toBe('idle');

    // Also resets on apiBaseUrl change
    await h.poller.syncUsers();
    expect((await h.storage.getCachedUsers()).status).toBe('forbidden');
    await h.poller.updateConfig({
      ...baseCfg,
      apiBaseUrl: 'https://ocm-eu.example.com/api',
      apiKeyName: 'new-api-user@example.com',
    });
    expect((await h.storage.getCachedUsers()).status).toBe('idle');
  });

  it('binds secrets to API origin, migrates legacy secrets on initialize, clears before saving on origin/storage switches, rejects unbound saves, and handles prototype keys safely (M1, M4)', async () => {
    const fetchMock = vi.fn<HttpClient['fetch']>((_url, init) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      if (headers['Authorization']?.includes('Basic ') === true) {
        return Promise.resolve(
          new Response(JSON.stringify([{ name: 'priority', type: 'number' }]), { status: 200 }),
        );
      }
      return Promise.resolve(new Response('[]', { status: 200 }));
    });
    const h = createPollerHarness(fetchMock);

    const baseCfg = {
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'john.doe@example.com',
    };
    await h.storage.saveConfig(baseCfg);

    // 1. initialize() runs migrateLegacyStorage to backfill apiOrigin for pre-v1.0.2 upgrades
    await h.storage.saveSecrets({ apiKeyPassword: 'legacy-upgrade-pw', apiOrigin: '' });
    await h.poller.initialize();
    const migrated = await h.storage.getSecrets();
    expect(migrated.apiKeyPassword).toBe('legacy-upgrade-pw');
    expect(migrated.apiOrigin).toBe('https://ocm.example.com');

    // 2. updateSecrets automatically binds apiOrigin
    await h.poller.updateSecrets({
      apiKeyPassword: 'saved-api-password',
    });
    const boundSecrets = await h.storage.getSecrets();
    expect(boundSecrets.apiOrigin).toBe('https://ocm.example.com');

    // 3. testConnection override targeting another API origin NEVER sends stored API password
    fetchMock.mockClear();
    const isolatedDiag = await h.poller.testConnection({
      ...baseCfg,
      apiBaseUrl: 'https://evil-override.example/api',
    });
    expect(isolatedDiag.ok).toBe(true);
    expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(2);
    for (const call of fetchMock.mock.calls) {
      const callHeaders = (call[1]?.headers ?? {}) as Record<string, string>;
      expect(callHeaders['Authorization']).toBe(`Basic ${btoa('john.doe@example.com:')}`);
    }

    // 4. Explicit secretsOverride with different origin binds only the override secret without mutating storage
    fetchMock.mockClear();
    await h.poller.testConnection(
      { ...baseCfg, apiBaseUrl: 'https://other-ocm.example/api' },
      { apiKeyPassword: 'probe-only-password' },
    );
    const probeHeaders = (fetchMock.mock.calls[0]?.[1]?.headers ?? {}) as Record<string, string>;
    expect(probeHeaders['Authorization']).toBe(
      `Basic ${btoa('john.doe@example.com:probe-only-password')}`,
    );
    expect((await h.storage.getSecrets()).apiKeyPassword).toBe('saved-api-password');

    // 5. Simultaneous API origin change + sessionOnlySecrets toggle clears secrets from BOTH areas and reports hasSecrets: false
    const originFlipResult = await h.poller.updateConfig({
      ...baseCfg,
      apiBaseUrl: 'https://ocm-eu.example.com/api',
      sessionOnlySecrets: true,
    });
    expect(originFlipResult.hasSecrets).toEqual({ apiKeyPassword: false });
    expect((await h.storage.getSecrets(false)).apiKeyPassword).toBe('');
    expect((await h.storage.getSecrets(true)).apiKeyPassword).toBe('');

    // 6. Saving a non-empty password while API Base URL is blank fails closed instead of writing an unbound secret
    await h.poller.updateConfig({
      ...baseCfg,
      apiBaseUrl: '',
      sessionOnlySecrets: false,
    });
    await expect(h.poller.updateSecrets({ apiKeyPassword: 'unbound-secret' })).rejects.toThrow(
      /valid API Base URL/i,
    );
    expect((await h.storage.getSecrets(false)).apiKeyPassword).toBe('');

    // 7. Clearing secrets via updateSecrets resets bindings cleanly
    await h.poller.updateConfig({
      ...baseCfg,
      apiBaseUrl: 'https://ocm-eu.example.com/api',
    });
    await h.poller.updateSecrets({ apiKeyPassword: 'new-api-password' });
    expect((await h.storage.getSecrets()).apiOrigin).toBe('https://ocm-eu.example.com');
    await h.poller.updateSecrets({ apiKeyPassword: '' });
    expect((await h.storage.getSecrets()).apiOrigin).toBe('');

    // 8. M4: prototype-key incident IDs ("toString", "constructor") do not hit Object.prototype methods
    await expect(h.poller.ackIncident('toString')).rejects.toThrow('not found');
    await expect(h.poller.addIncidentNote('constructor', 'note')).rejects.toThrow('does not exist');
  });

  it('reconciles HTTP 409 ACK conflicts against live IBM OCM state, diagnoses missing-owner transitions, and strips redundant same-state updates', async () => {
    const incId = '42345678-1234-1111-8000-1234567890ab';
    const baseInc = makeIncident({
      id: incId,
      displayId: 'INC-4091',
      state: 'assignedToTeam',
      owner: '-',
      team: 'payments-sre',
    });

    let liveIncident: Incident = baseInc;
    let postStatus: 200 | 409 = 409;
    let lastPostedBody: Record<string, unknown> | undefined;

    const fetchMock = vi.fn<HttpClient['fetch']>((url, init) => {
      if (url.includes(`/incimgmt/v1/${incId}`)) {
        const bodyText = typeof init?.body === 'string' ? init.body : '{}';
        lastPostedBody = JSON.parse(bodyText) as Record<string, unknown>;
        if (postStatus === 409) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                error: 'Unable to update incident due to bad transition request',
              }),
              { status: 409 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ...liveIncident,
              ...(typeof lastPostedBody['owner'] === 'string'
                ? { owner: lastPostedBody['owner'] }
                : {}),
              ...(typeof lastPostedBody['team'] === 'string'
                ? { team: lastPostedBody['team'] }
                : {}),
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes(`/incidentquery/v1/${incId}`)) {
        return Promise.resolve(new Response(JSON.stringify(liveIncident), { status: 200 }));
      }
      return Promise.resolve(new Response('[]', { status: 200 }));
    });

    const h = createPollerHarness(fetchMock);
    const baseCfg = {
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'john.doe@example.com',
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update' as const,
        targetState: 'inProgress' as const,
        ownerAction: 'keep' as const,
        silenceLocallyOnApiError: false,
      },
    };
    await h.storage.saveConfig(baseCfg);
    await h.storage.saveSecrets({
      apiKeyPassword: 'secret-409-pw',
      apiOrigin: 'https://ocm.example.com',
    });

    const seedTriggered = async (incident: Incident): Promise<void> => {
      await h.storage.saveIncidentsById({
        [incId]: {
          incident,
          triageBucket: 'triggered',
          localAckedAt: null,
          snoozedUntil: null,
          firstSeenAt: '2026-11-29T10:00:00.000Z',
          lastAlertedAt: '2026-11-29T10:00:00.000Z',
          notes: [],
        },
      });
      await h.storage.setHttpCache({
        queryKey: 'k1',
        etag: '"etag-409"',
        cachedAt: '2026-11-29T10:00:00.000Z',
      });
    };

    // 1. 409 when incident is still assignedToTeam with owner '-' -> refreshes server metadata and throws actionable diagnostic
    liveIncident = { ...baseInc, team: 'core-sre' };
    await seedTriggered(baseInc);
    await expect(h.poller.ackIncident(incId)).rejects.toThrow(
      /current: state=assignedToTeam, owner=-, team=core-sre; sent: \{"state":"inProgress"\}.*requires an owner to enter inProgress/i,
    );
    const afterRealConflict = (await h.storage.getIncidentsById())[incId];
    expect(afterRealConflict?.triageBucket).toBe('triggered');
    expect(afterRealConflict?.incident.team).toBe('core-sre');

    // 2. 409 when IBM OCM already resolved the incident -> reconciles locally to 'resolved', clears ETag cache, returns clear warning
    liveIncident = { ...baseInc, state: 'resolved', owner: 'jane.doe@example.com' };
    await seedTriggered(baseInc);
    const resolvedSync = await h.poller.ackIncident(incId);
    expect(resolvedSync.ibmUpdated).toBe(false);
    expect(resolvedSync.warning).toBe('Incident is already resolved on IBM OCM — synced locally.');
    expect(resolvedSync.state.incidentsById[incId]?.triageBucket).toBe('resolved');
    expect(resolvedSync.state.incidentsById[incId]?.incident.state).toBe('resolved');
    expect(await h.storage.getHttpCache()).toBeNull();

    // 3. 409 when IBM OCM already moved the incident to inProgress -> reconciles locally to 'acknowledged' with server owner
    liveIncident = { ...baseInc, state: 'inProgress', owner: 'jane.doe@example.com' };
    await seedTriggered(baseInc);
    const inProgressSync = await h.poller.ackIncident(incId);
    expect(inProgressSync.ibmUpdated).toBe(false);
    expect(inProgressSync.warning).toBe(
      'Incident is already inProgress on IBM OCM (owner: jane.doe@example.com) — synced locally.',
    );
    expect(inProgressSync.state.incidentsById[incId]?.triageBucket).toBe('acknowledged');
    expect(inProgressSync.state.incidentsById[incId]?.localAckedBy).toBe('jane.doe@example.com');

    // 4. 409 real conflict with silenceLocallyOnApiError: true silences locally and carries diagnostic hint
    liveIncident = { ...baseInc, state: 'assignedToTeam', owner: '-', team: 'payments-sre' };
    await seedTriggered(baseInc);
    await h.poller.updateConfig({
      ...baseCfg,
      ackBehavior: {
        ...baseCfg.ackBehavior,
        silenceLocallyOnApiError: true,
      },
    });
    const fallbackRes = await h.poller.ackIncident(incId);
    expect(fallbackRes.ibmUpdated).toBe(false);
    expect(fallbackRes.state.incidentsById[incId]?.triageBucket).toBe('acknowledged');
    expect(fallbackRes.warning).toContain('Silenced locally, but IBM OCM update failed:');
    expect(fallbackRes.warning).toContain('requires an owner to enter inProgress');

    // 5. Same-state reassignment strips redundant 'state' from payload before POST
    postStatus = 200;
    liveIncident = { ...baseInc, state: 'assignedToIndividual', owner: 'john.doe@example.com' };
    await seedTriggered(liveIncident);
    await h.poller.updateConfig({
      ...baseCfg,
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'assignedToIndividual',
        ownerAction: 'assign',
        owner: 'jane.doe@example.com',
      },
    });
    const sameStateRes = await h.poller.ackIncident(incId);
    expect(sameStateRes.ibmUpdated).toBe(true);
    expect(lastPostedBody).toEqual({ owner: 'jane.doe@example.com' });
  });
});
