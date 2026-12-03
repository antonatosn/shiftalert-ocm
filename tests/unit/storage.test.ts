import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createChromeActionAdapter,
  createChromeAlarmsAdapter,
  createChromeNotificationsAdapter,
  createChromeOffscreenAdapter,
  createChromePermissionsAdapter,
  createChromeProxyAdapter,
  createChromeRuntimeAdapter,
  createChromeStorageAdapter,
  createChromeTabsAdapter,
  createChromeWindowsAdapter,
  createDefaultChromeAdapters,
  createFetchHttpClient,
  type ChromeStorageAdapter,
  type ChromeStorageAreaAdapter,
} from '../../src/shared/chrome-adapters.js';
import {
  createDefaultCachedGroups,
  createDefaultCachedUsers,
  createDefaultConfig,
  createDefaultNotificationHealth,
  createDefaultSecrets,
  createDefaultWatchdogState,
} from '../../src/shared/schemas.js';
import {
  ATTRIBUTES_CACHE_STORAGE_KEY,
  CONFIG_STORAGE_KEY,
  createStorageRepository,
  GROUPS_CACHE_STORAGE_KEY,
  HTTP_CACHE_STORAGE_KEY,
  INCIDENTS_STORAGE_KEY,
  NOTIFICATION_HEALTH_STORAGE_KEY,
  POLL_LOGS_STORAGE_KEY,
  SECRETS_STORAGE_KEY,
  USERS_CACHE_STORAGE_KEY,
  WATCHDOG_STORAGE_KEY,
} from '../../src/shared/storage.js';
import type { LocalIncidentRecord, PollLogEntry } from '../../src/shared/types.js';

function isReadonlyStringArray(
  keys: string | readonly string[] | Record<string, unknown>,
): keys is readonly string[] {
  return Array.isArray(keys);
}

function createMemoryStorageArea(): ChromeStorageAreaAdapter & {
  store: Map<string, unknown>;
} {
  const store = new Map<string, unknown>();
  return {
    store,
    get: async (keys) => {
      await Promise.resolve();
      if (keys === undefined || keys === null) {
        return Object.fromEntries(store.entries());
      }
      if (typeof keys === 'string') {
        const val = store.get(keys);
        return val === undefined ? {} : { [keys]: val };
      }
      if (isReadonlyStringArray(keys)) {
        const out: Record<string, unknown> = {};
        for (const k of keys) {
          const val = store.get(k);
          if (val !== undefined) {
            out[k] = val;
          }
        }
        return out;
      }
      const out: Record<string, unknown> = {};
      for (const [k, defVal] of Object.entries(keys)) {
        out[k] = store.has(k) ? store.get(k) : defVal;
      }
      return out;
    },
    set: async (items) => {
      await Promise.resolve();
      for (const [k, v] of Object.entries(items)) {
        store.set(k, structuredClone(v));
      }
    },
    remove: async (keys) => {
      await Promise.resolve();
      if (typeof keys === 'string') {
        store.delete(keys);
        return;
      }
      for (const k of keys) {
        store.delete(k);
      }
    },
    clear: async () => {
      await Promise.resolve();
      store.clear();
    },
  };
}

function createMemoryStorageAdapter(): {
  adapter: ChromeStorageAdapter;
  localStore: Map<string, unknown>;
  sessionStore: Map<string, unknown>;
} {
  const local = createMemoryStorageArea();
  const session = createMemoryStorageArea();
  return {
    adapter: { local, session },
    localStore: local.store,
    sessionStore: session.store,
  };
}

describe('StorageRepository', () => {
  it('returns safe defaults on empty or corrupted storage values', async () => {
    const { adapter, localStore } = createMemoryStorageAdapter();
    const repo = createStorageRepository(adapter);

    const cfg = await repo.getConfig();
    expect(cfg.apiBaseUrl).toBe('');
    expect(cfg.incidentWebUrlTemplate).toBe('');

    repo.invalidateCache();
    localStore.set(CONFIG_STORAGE_KEY, { pollIntervalSeconds: 'broken' });
    localStore.set(WATCHDOG_STORAGE_KEY, { consecutiveFailures: -5 });
    localStore.set(INCIDENTS_STORAGE_KEY, 'not-an-object');
    localStore.set(POLL_LOGS_STORAGE_KEY, 42);
    localStore.set(ATTRIBUTES_CACHE_STORAGE_KEY, null);
    localStore.set(GROUPS_CACHE_STORAGE_KEY, { status: 'invalid' });
    localStore.set(USERS_CACHE_STORAGE_KEY, { status: 'invalid' });
    localStore.set(NOTIFICATION_HEALTH_STORAGE_KEY, { platform: 'dos' });

    expect((await repo.getConfig()).pollIntervalSeconds).toBe(30);
    expect((await repo.getWatchdogState()).status).toBe('healthy');
    expect(await repo.getIncidentsById()).toEqual({});
    expect(await repo.getPollLogs()).toEqual([]);
    expect((await repo.getCachedAttributes()).incidentAttributes).toEqual([]);
    expect(await repo.getCachedGroups()).toEqual(createDefaultCachedGroups());
    expect(await repo.getCachedUsers()).toEqual(createDefaultCachedUsers());
    expect((await repo.getNotificationHealth()).desktopDeliveryStatus).toBe('untested');
  });

  it('stores secrets in local storage by default and migrates cleanly to/from session storage', async () => {
    const { adapter, localStore, sessionStore } = createMemoryStorageAdapter();
    const repo = createStorageRepository(adapter);

    await repo.saveSecrets({
      apiKeyPassword: 'secret-api-password',
      proxyPassword: 'secret-proxy-password',
      reverseProxyHeaders: { 'X-Relay-Token': 'relay-secret' },
      apiOrigin: 'https://ocm.example.com',
      proxyTarget: 'proxy.example.com:1080',
    });

    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(true);
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    const savedSecrets = await repo.getSecrets();
    expect(savedSecrets.apiKeyPassword).toBe('secret-api-password');
    expect(savedSecrets.apiOrigin).toBe('https://ocm.example.com');
    expect(savedSecrets.proxyTarget).toBe('proxy.example.com:1080');

    const sessionCfg = { ...createDefaultConfig(), sessionOnlySecrets: true };
    await repo.saveConfig(sessionCfg);

    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(true);
    expect((await repo.getSecrets()).proxyPassword).toBe('secret-proxy-password');

    const updated = await repo.updateSecrets({ apiKeyPassword: 'rotated-password' });
    expect(updated.apiKeyPassword).toBe('rotated-password');
    expect(updated.proxyPassword).toBe('secret-proxy-password');
    expect(updated.apiOrigin).toBe('https://ocm.example.com');
    expect(updated.proxyTarget).toBe('proxy.example.com:1080');
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);

    const rebound = await repo.updateSecrets({
      apiOrigin: 'https://ocm-eu.example.com',
      proxyTarget: '',
    });
    expect(rebound.apiOrigin).toBe('https://ocm-eu.example.com');
    expect(rebound.proxyTarget).toBe('');

    // Toggle back to persistent local storage
    await repo.saveConfig({ ...sessionCfg, sessionOnlySecrets: false });
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(true);
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect((await repo.getSecrets()).apiKeyPassword).toBe('rotated-password');

    await repo.clearSecrets();
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(false);

    // Toggling sessionOnlySecrets when no secrets exist clears stale key cleanly
    await repo.saveConfig({ ...sessionCfg, sessionOnlySecrets: true });
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);
  });

  it('maintains bounded ring buffer for poll logs and persists incidents, attributes, watchdog, and notificationHealth', async () => {
    const { adapter } = createMemoryStorageAdapter();
    const repo = createStorageRepository(adapter);

    for (let i = 0; i < 6; i += 1) {
      const entry: PollLogEntry = {
        id: `poll-${String(i)}`,
        timestamp: `2026-11-29T16:00:0${String(i)}.000Z`,
        endpoint: '/incidentquery/v2',
        proxyMode: 'system',
        httpStatus: 200,
        latencyMs: 50 + i,
        incidentCount: i,
        ok: true,
      };
      await repo.appendPollLog(entry, 4);
    }

    const logs = await repo.getPollLogs();
    expect(logs).toHaveLength(4);
    expect(logs[0]?.id).toBe('poll-5');
    expect(logs[3]?.id).toBe('poll-2');

    const incidentRecord: LocalIncidentRecord = {
      incident: {
        id: 'a8f12e40-771b-11ef-9c21-0242ac120001',
        displayId: 'INC-1',
        summary: 'Test alert',
        priority: 1,
        state: 'unassigned',
        owner: '-',
        team: 'payments-sre',
        createdTime: '2026-11-29T16:00:00.000Z',
        eventSources: ['Prometheus'],
      },
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: '2026-11-29T16:00:01.000Z',
      lastAlertedAt: '2026-11-29T16:00:01.000Z',
      notes: [],
    };
    await repo.saveIncidentsById({ [incidentRecord.incident.id]: incidentRecord });

    await repo.saveWatchdogState({
      ...createDefaultWatchdogState(),
      consecutiveFailures: 2,
      status: 'degraded',
    });

    await repo.saveCachedAttributes({
      incidentAttributes: [{ name: 'priority', attribute: 'priority', type: 'integer' }],
      eventAttributes: [{ name: 'severity', attribute: 'severity', type: 'integer' }],
      fetchedAt: '2026-11-29T16:05:00.000Z',
    });

    await repo.saveCachedGroups({
      groups: [{ id: 'g1', name: 'payments-sre', label: 'Payments SRE', users: ['john.doe'] }],
      syncedAt: '2026-12-03T11:40:00.000Z',
      status: 'ok',
    });

    await repo.saveCachedUsers({
      users: [
        {
          id: 'john.doe@example.com',
          fullName: 'John Doe',
          emailAddress: 'john.doe@example.com',
          groups: ['g1'],
          roles: ['Responder'],
        },
      ],
      syncedAt: '2026-12-03T15:00:00.000Z',
      status: 'ok',
    });

    await repo.saveNotificationHealth({
      ...createDefaultNotificationHealth(),
      platform: 'win',
      desktopDeliveryStatus: 'verified',
      lastVerifiedAt: '2026-11-29T16:06:00.000Z',
      checkedAt: '2026-11-29T16:06:00.000Z',
    });

    await repo.saveSecrets({ ...createDefaultSecrets(), apiKeyPassword: 'pw' });

    const state = await repo.getRuntimeState();
    expect(state.hasSecrets.apiKeyPassword).toBe(true);
    expect(state.hasSecrets.proxyPassword).toBe(false);
    expect(Object.keys(state.incidentsById)).toHaveLength(1);
    expect(state.watchdog.status).toBe('degraded');
    expect(state.notificationHealth.desktopDeliveryStatus).toBe('verified');
    expect(state.cachedIncidentAttributes).toHaveLength(1);
    expect(state.cachedGroups.groups).toHaveLength(1);
    expect(state.cachedUsers.users).toHaveLength(1);
    expect(state.pollLogs).toHaveLength(4);

    await repo.clearPollLogs();
    expect(await repo.getPollLogs()).toEqual([]);
  });

  it('provides hot read-through cache, session HTTP ETag cache, and hot watchdog/poll-log writes without disk churn', async () => {
    const { adapter, localStore, sessionStore } = createMemoryStorageAdapter();
    const localGetSpy = vi.spyOn(adapter.local, 'get');
    const localSetSpy = vi.spyOn(adapter.local, 'set');
    const sessionSetSpy = vi.spyOn(adapter.session, 'set');
    const repo = createStorageRepository(adapter);

    // Warm caches via initial reads
    await repo.getConfig();
    await repo.getSecrets();
    await repo.getIncidentsById();
    await repo.getCachedAttributes();
    await repo.getCachedGroups();
    await repo.getCachedUsers();
    await repo.getNotificationHealth();
    const initialLocalGets = localGetSpy.mock.calls.length;

    // Repeated reads hit memory cache with zero additional local.get calls
    await repo.getConfig();
    await repo.getSecrets();
    await repo.getIncidentsById();
    await repo.getCachedAttributes();
    await repo.getCachedGroups();
    await repo.getCachedUsers();
    await repo.getNotificationHealth();
    expect(localGetSpy.mock.calls.length).toBe(initialLocalGets);

    // invalidateCache forces fresh reads
    repo.invalidateCache();
    await repo.getConfig();
    expect(localGetSpy.mock.calls.length).toBe(initialLocalGets + 1);

    // HTTP cache lives strictly in chrome.storage.session
    expect(await repo.getHttpCache()).toBeNull();
    await repo.setHttpCache({
      queryKey: 'v2:default',
      etag: 'W/"rev-10"',
      cachedAt: '2026-11-29T18:38:00.000Z',
    });
    expect(sessionStore.has(HTTP_CACHE_STORAGE_KEY)).toBe(true);
    expect(localStore.has(HTTP_CACHE_STORAGE_KEY)).toBe(false);
    expect((await repo.getHttpCache())?.etag).toBe('W/"rev-10"');

    // Clear HTTP cache
    await repo.clearHttpCache();
    expect(await repo.getHttpCache()).toBeNull();
    expect(sessionStore.has(HTTP_CACHE_STORAGE_KEY)).toBe(false);

    // Hot watchdog/poll-log writes with flushToLocal=false write only to session
    localSetSpy.mockClear();
    sessionSetSpy.mockClear();

    const hotWatchdog = {
      ...createDefaultWatchdogState(),
      lastAttemptAt: '2026-11-29T18:38:05.000Z',
      lastSuccessAt: '2026-11-29T18:38:05.000Z',
    };
    await repo.saveWatchdogHot(hotWatchdog, false);
    expect(sessionSetSpy).toHaveBeenCalledTimes(1);
    expect(localSetSpy).not.toHaveBeenCalled();

    const hotLog: PollLogEntry = {
      id: 'hot-1',
      timestamp: '2026-11-29T18:38:05.000Z',
      endpoint: '/incidentquery/v2',
      proxyMode: 'system',
      httpStatus: 304,
      latencyMs: 9,
      incidentCount: 1,
      ok: true,
      notModified: true,
    };
    await repo.appendPollLogHot(hotLog, false);
    expect(sessionSetSpy).toHaveBeenCalledTimes(2);
    expect(localSetSpy).not.toHaveBeenCalled();

    // After invalidating memory cache, getWatchdog() & getPollLogs() prefer fresh session state over local
    repo.invalidateCache();
    expect((await repo.getWatchdog()).lastSuccessAt).toBe('2026-11-29T18:38:05.000Z');
    expect((await repo.getPollLogs())[0]?.notModified).toBe(true);

    // flushToLocal=true persists to both session and local
    await repo.saveWatchdogHot(hotWatchdog, true);
    await repo.appendPollLogHot({ ...hotLog, id: 'hot-2' }, true);
    expect(localSetSpy).toHaveBeenCalledTimes(2);
    expect(localStore.has(WATCHDOG_STORAGE_KEY)).toBe(true);
    expect(localStore.has(POLL_LOGS_STORAGE_KEY)).toBe(true);

    // Fallback to local when session is cleared (cold browser restart)
    sessionStore.clear();
    repo.invalidateCache();
    expect((await repo.getWatchdog()).lastSuccessAt).toBe('2026-11-29T18:38:05.000Z');
    expect((await repo.getPollLogs())[0]?.id).toBe('hot-2');
  });
});

describe('chrome-adapters', () => {
  const originalChrome = (globalThis as { chrome?: typeof chrome }).chrome;

  afterEach(() => {
    if (originalChrome === undefined) {
      delete (globalThis as { chrome?: unknown }).chrome;
    } else {
      (globalThis as { chrome?: typeof chrome }).chrome = originalChrome;
    }
    vi.restoreAllMocks();
  });

  it('throws clear error when chrome runtime is unavailable', async () => {
    delete (globalThis as { chrome?: unknown }).chrome;
    const storage = createChromeStorageAdapter();
    await expect(storage.local.get('k')).rejects.toThrow('Chrome extension APIs are not available');
  });

  it('wraps Chrome extension APIs including notifications, runtime, tabs, proxy, alarms, action, offscreen, windows, permissions, and fetch', async () => {
    let permissionCb: ((level: string) => void) | undefined;
    const proxySetSpy = vi.fn().mockResolvedValue(undefined);
    const mockLocal = {
      get: vi.fn().mockResolvedValue({ foo: 'bar' }),
      set: vi.fn().mockResolvedValue(undefined),
      remove: vi.fn().mockResolvedValue(undefined),
      clear: vi.fn().mockResolvedValue(undefined),
    };
    const mockSession = {
      get: vi.fn().mockResolvedValue({}),
      set: vi.fn().mockResolvedValue(undefined),
      remove: vi.fn().mockResolvedValue(undefined),
      clear: vi.fn().mockResolvedValue(undefined),
    };

    const mockChrome = {
      storage: { local: mockLocal, session: mockSession },
      alarms: {
        create: vi.fn().mockResolvedValue(undefined),
        get: vi.fn().mockResolvedValue(undefined),
        getAll: vi.fn().mockResolvedValue([]),
        clear: vi.fn().mockResolvedValue(true),
      },
      proxy: {
        settings: {
          get: vi
            .fn()
            .mockResolvedValueOnce({ levelOfControl: 'controlled_by_this_extension', value: {} })
            .mockResolvedValueOnce({ levelOfControl: 'unknown_value', value: {} }),
          set: proxySetSpy,
          clear: vi.fn().mockResolvedValue(undefined),
        },
      },
      notifications: {
        create: vi.fn((_id: string, _opts: unknown, cb: (id: string) => void) => {
          cb('notif-1');
        }),
        update: vi.fn((_id: string, _opts: unknown, cb: (ok: boolean) => void) => {
          cb(true);
        }),
        clear: vi.fn((_id: string, cb: (ok: boolean) => void) => {
          cb(true);
        }),
        getPermissionLevel: vi.fn((cb: (level: string) => void) => {
          cb('granted');
        }),
        onPermissionLevelChanged: {
          addListener: vi.fn((cb: (level: string) => void) => {
            permissionCb = cb;
          }),
          removeListener: vi.fn(),
        },
      },
      action: {
        setBadgeText: vi.fn().mockResolvedValue(undefined),
        setBadgeBackgroundColor: vi.fn().mockResolvedValue(undefined),
        setIcon: vi.fn().mockResolvedValue(undefined),
        setTitle: vi.fn().mockResolvedValue(undefined),
      },
      offscreen: {
        Reason: { AUDIO_PLAYBACK: 'AUDIO_PLAYBACK' },
        createDocument: vi.fn().mockResolvedValue(undefined),
        closeDocument: vi.fn().mockResolvedValue(undefined),
      },
      windows: {
        create: vi.fn().mockResolvedValue({ id: 7 }),
        update: vi.fn().mockResolvedValue({ id: 7 }),
        get: vi.fn().mockResolvedValue({ id: 7 }),
      },
      permissions: {
        contains: vi.fn().mockResolvedValue(true),
        request: vi.fn().mockResolvedValue(true),
        remove: vi.fn().mockResolvedValue(true),
      },
      runtime: {
        lastError: undefined as chrome.runtime.LastError | undefined,
        ContextType: { OFFSCREEN_DOCUMENT: 'OFFSCREEN_DOCUMENT' },
        sendMessage: vi.fn().mockResolvedValue({ ok: true }),
        getURL: vi.fn((p: string) => `chrome-extension://abc/${p}`),
        getContexts: vi.fn().mockResolvedValue([{ contextType: 'OFFSCREEN_DOCUMENT' }]),
        getPlatformInfo: vi.fn().mockResolvedValue({ os: 'win', arch: 'x86-64' }),
      },
      tabs: {
        create: vi
          .fn()
          .mockResolvedValue({ id: 12, url: 'chrome://settings/content/notifications' }),
        query: vi.fn().mockResolvedValue([]),
      },
    };

    (globalThis as { chrome?: unknown }).chrome = mockChrome;

    const adapters = createDefaultChromeAdapters();

    await expect(adapters.storage.local.get()).resolves.toEqual({ foo: 'bar' });
    await expect(adapters.storage.local.get('foo')).resolves.toEqual({ foo: 'bar' });
    await expect(adapters.storage.local.get(['foo'])).resolves.toEqual({ foo: 'bar' });
    await expect(adapters.storage.local.get({ foo: 'fallback' })).resolves.toEqual({ foo: 'bar' });
    await adapters.storage.local.set({ a: 1 });
    await adapters.storage.local.remove('a');
    await adapters.storage.local.remove(['a', 'b']);
    await adapters.storage.session.clear();

    await adapters.alarms.create('poll', { periodInMinutes: 0.5 });
    await adapters.alarms.get('poll');
    await adapters.alarms.getAll();
    await expect(adapters.alarms.clear('poll')).resolves.toBe(true);

    expect((await adapters.proxy.getSettings()).levelOfControl).toBe(
      'controlled_by_this_extension',
    );
    expect((await adapters.proxy.getSettings()).levelOfControl).toBe('not_controllable');
    await adapters.proxy.setPacScript('function FindProxyForURL() { return "DIRECT"; }');
    await adapters.proxy.setPacUrl('https://pac.corp.internal/proxy.pac');
    await adapters.proxy.clear();
    expect(proxySetSpy).toHaveBeenNthCalledWith(1, {
      scope: 'regular',
      value: {
        mode: 'pac_script',
        pacScript: {
          data: 'function FindProxyForURL() { return "DIRECT"; }',
          mandatory: false,
        },
      },
    });
    expect(proxySetSpy).toHaveBeenNthCalledWith(2, {
      scope: 'regular',
      value: {
        mode: 'pac_script',
        pacScript: {
          url: 'https://pac.corp.internal/proxy.pac',
          mandatory: false,
        },
      },
    });

    await expect(
      adapters.notifications.create('n1', {
        type: 'basic',
        iconUrl: 'icons/icon-48.png',
        title: 'Test',
        message: 'Alert',
      }),
    ).resolves.toBe('notif-1');
    await expect(adapters.notifications.update('n1', { title: 'Updated' })).resolves.toBe(true);
    await expect(adapters.notifications.clear('n1')).resolves.toBe(true);
    await expect(adapters.notifications.getPermissionLevel()).resolves.toBe('granted');

    const observed: string[] = [];
    const unsubscribe = adapters.notifications.onPermissionLevelChanged((lvl) => {
      observed.push(lvl);
    });
    permissionCb?.('denied');
    permissionCb?.('granted');
    unsubscribe();
    expect(observed).toEqual(['denied', 'granted']);

    // Verify lastError rejection paths on notification callbacks
    mockChrome.runtime.lastError = { message: 'Permission denied' };
    await expect(adapters.notifications.getPermissionLevel()).rejects.toThrow('Permission denied');
    await expect(
      adapters.notifications.create('n2', {
        type: 'basic',
        iconUrl: 'icons/icon-48.png',
        title: 'Fail',
        message: 'Fail',
      }),
    ).rejects.toThrow('Permission denied');
    await expect(adapters.notifications.update('n2', { title: 'Fail' })).rejects.toThrow(
      'Permission denied',
    );
    await expect(adapters.notifications.clear('n2')).rejects.toThrow('Permission denied');
    mockChrome.runtime.lastError = undefined;

    await adapters.action.setBadgeText({ text: '2' });
    await adapters.action.setBadgeBackgroundColor({ color: '#dc2626' });
    await adapters.action.setIcon({ path: { 16: 'icons/icon-16.png' } });
    await adapters.action.setTitle({ title: 'ShiftAlert' });

    await expect(adapters.offscreen.hasOffscreenDocument()).resolves.toBe(true);
    await adapters.offscreen.createDocument({
      url: 'src/offscreen/offscreen.html',
      reasons: [chrome.offscreen.Reason.AUDIO_PLAYBACK],
      justification: 'Play on-call alert siren',
    });
    await adapters.offscreen.closeDocument();

    await expect(adapters.windows.create({ url: 'alert.html' })).resolves.toEqual({ id: 7 });
    await adapters.windows.update(7, { focused: true });
    await adapters.windows.get(7);

    await expect(adapters.permissions.contains({ permissions: ['tabs'] })).resolves.toBe(true);
    await expect(adapters.permissions.request({ permissions: ['tabs'] })).resolves.toBe(true);
    await expect(adapters.permissions.remove({ permissions: ['tabs'] })).resolves.toBe(true);

    await expect(adapters.runtime.sendMessage({ type: 'GET_STATE' })).resolves.toEqual({
      ok: true,
    });
    expect(adapters.runtime.getURL('popup.html')).toBe('chrome-extension://abc/popup.html');
    await expect(adapters.runtime.getContexts({})).resolves.toHaveLength(1);
    await expect(adapters.runtime.getPlatformInfo()).resolves.toEqual({
      os: 'win',
      arch: 'x86-64',
    });

    const createdTab = await adapters.tabs.createTab('chrome://settings/content/notifications');
    expect(createdTab.id).toBe(12);
    await adapters.tabs.create({ url: 'https://ocm.example.com' });
    await adapters.tabs.query({ active: true });

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response('{}', { status: 200 }));
    const http = createFetchHttpClient();
    const res = await http.fetch('https://ocm.example.com/api');
    expect(res.status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // Direct factory smoke checks
    expect(createChromeAlarmsAdapter()).toBeDefined();
    expect(createChromeProxyAdapter()).toBeDefined();
    expect(createChromeNotificationsAdapter()).toBeDefined();
    expect(createChromeActionAdapter()).toBeDefined();
    expect(createChromeOffscreenAdapter()).toBeDefined();
    expect(createChromeWindowsAdapter()).toBeDefined();
    expect(createChromePermissionsAdapter()).toBeDefined();
    expect(createChromeRuntimeAdapter()).toBeDefined();
    expect(createChromeTabsAdapter()).toBeDefined();
  });
});
