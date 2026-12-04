import { afterEach, describe, expect, it, vi } from 'vitest';
import { WATCHDOG_NOTIFICATION_ID } from '../../src/background/alert-manager.js';
import {
  createServiceWorkerApp,
  isTrustedExtensionSender,
  registerServiceWorkerListeners,
} from '../../src/background/service-worker.js';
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

const VALID_UUID = '12345678-1234-1111-8000-1234567890ab';

function makeIncident(): Incident {
  return {
    id: VALID_UUID,
    displayId: 'INC-555',
    summary: 'API gateway 502 spike',
    priority: 1,
    state: 'unassigned',
    owner: '-',
    team: 'Edge SRE',
    createdTime: '2026-11-29T10:00:00.000Z',
    lastChanged: '2026-11-29T10:01:00.000Z',
    eventSources: ['edge-gw'],
  };
}

function createSwAdapters(incident: Incident) {
  let offscreenOpen = false;
  const createTab = vi.fn<ChromeTabsAdapter['createTab']>((url) =>
    Promise.resolve({ id: 1, url } as chrome.tabs.Tab),
  );

  const sendMessage = vi.fn<(message: unknown) => Promise<unknown>>(() =>
    Promise.resolve({ ok: true }),
  );
  const adapters: ChromeAdapters = {
    storage: { local: createMemoryArea(), session: createMemoryArea() },
    alarms: {
      create: vi.fn<ChromeAlarmsAdapter['create']>(() => Promise.resolve()),
      get: vi.fn<ChromeAlarmsAdapter['get']>(() => Promise.resolve(undefined)),
      getAll: vi.fn<ChromeAlarmsAdapter['getAll']>(() => Promise.resolve([])),
      clear: vi.fn<ChromeAlarmsAdapter['clear']>(() => Promise.resolve(true)),
    },
    notifications: {
      create: vi.fn<ChromeNotificationsAdapter['create']>((id) => Promise.resolve(id)),
      update: vi.fn<ChromeNotificationsAdapter['update']>(() => Promise.resolve(true)),
      clear: vi.fn<ChromeNotificationsAdapter['clear']>(() => Promise.resolve(true)),
      getPermissionLevel: vi.fn<ChromeNotificationsAdapter['getPermissionLevel']>(() =>
        Promise.resolve('granted'),
      ),
      onPermissionLevelChanged: vi.fn<ChromeNotificationsAdapter['onPermissionLevelChanged']>(
        () => () => undefined,
      ),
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
        Promise.resolve({ id: 77 } as chrome.windows.Window),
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
      getContexts: vi.fn<ChromeRuntimeAdapter['getContexts']>(() =>
        Promise.resolve(
          offscreenOpen
            ? [
                {
                  contextType: 'OFFSCREEN_DOCUMENT',
                } as chrome.runtime.ExtensionContext,
              ]
            : [],
        ),
      ),
      getPlatformInfo: vi.fn<ChromeRuntimeAdapter['getPlatformInfo']>(() =>
        Promise.resolve({ os: 'mac', arch: 'arm64' }),
      ),
    },
    tabs: {
      createTab,
      create: vi.fn<ChromeTabsAdapter['create']>((props) =>
        Promise.resolve({ id: 1, url: props.url } as chrome.tabs.Tab),
      ),
      query: vi.fn<ChromeTabsAdapter['query']>(() => Promise.resolve([])),
    },
    http: {
      fetch: vi.fn<HttpClient['fetch']>((url) => {
        if (url.includes('/incidentquery/v2')) {
          return Promise.resolve(
            new Response(JSON.stringify({ incidents: [incident], hasMore: false }), {
              status: 200,
            }),
          );
        }
        if (url.includes('/incidentattributes')) {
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
        if (url.includes('/eventattributes')) {
          return Promise.resolve(
            new Response(JSON.stringify([{ attribute: 'severity', type: 'number' }]), {
              status: 200,
            }),
          );
        }
        if (url.endsWith('/events')) {
          return Promise.resolve(
            new Response(JSON.stringify([{ summary: '502 surge', severity: 100 }]), {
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
        if (url.endsWith('/groups/v1')) {
          return Promise.resolve(
            new Response(
              JSON.stringify([
                {
                  id: '99999999-1111-2222-3333-444444444444',
                  name: 'edge_sre',
                  label: 'Edge SRE',
                  users: ['oncall@example.com'],
                },
              ]),
              { status: 200 },
            ),
          );
        }
        if (url.includes('/groups/v1/edge_sre')) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                id: '99999999-1111-2222-3333-444444444444',
                name: 'edge_sre',
                label: 'Edge SRE',
                users: ['oncall@example.com'],
              }),
              { status: 200 },
            ),
          );
        }
        if (url.includes('/groups/v1/missing-group')) {
          return Promise.resolve(new Response('Not found', { status: 404 }));
        }
        if (url.includes('/users/v1')) {
          return Promise.resolve(
            new Response(
              JSON.stringify([
                {
                  id: 'john.doe@example.com',
                  fullName: 'John Doe',
                  emailAddress: 'john.doe@example.com',
                  groups: ['99999999-1111-2222-3333-444444444444'],
                  roles: ['operator'],
                },
              ]),
              { status: 200 },
            ),
          );
        }
        if (url.includes('/incimgmt/v1/')) {
          return Promise.resolve(
            new Response(JSON.stringify({ ...incident, state: 'inProgress' }), { status: 200 }),
          );
        }
        return Promise.resolve(new Response(JSON.stringify(incident), { status: 200 }));
      }),
    },
  };

  return { adapters, createTab, sendMessage };
}

describe('service-worker', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('handles every ExtensionRequest variant exhaustively and validates malformed messages', async () => {
    const inc = makeIncident();
    const { adapters, sendMessage } = createSwAdapters(inc);
    const app = createServiceWorkerApp({ adapters, now: () => 1_764_410_400_000 });

    const invalidRes = await app.handleRequest({ type: 'NON_EXISTENT' });
    expect(invalidRes.ok).toBe(false);
    if (!invalidRes.ok) {
      expect(invalidRes.code).toBe('schema');
    }

    expect(await app.handleRequest({ type: 'GET_STATE' })).toMatchObject({
      ok: true,
      type: 'GET_STATE',
    });

    const cfgUpdate = await app.handleRequest({
      type: 'UPDATE_CONFIG',
      config: {
        ...createDefaultConfig(),
        apiBaseUrl: 'https://ocm.example.com/api',
        apiKeyName: 'ops',
      },
    });
    expect(cfgUpdate).toMatchObject({
      ok: true,
      type: 'UPDATE_CONFIG',
      hasSecrets: { apiKeyPassword: false },
    });

    expect(
      await app.handleRequest({
        type: 'UPDATE_SECRETS',
        secrets: { apiKeyPassword: 'secret-value' },
      }),
    ).toEqual({ ok: true, type: 'UPDATE_SECRETS' });

    expect(await app.handleRequest({ type: 'TEST_CONNECTION' })).toMatchObject({
      ok: true,
      type: 'TEST_CONNECTION',
      diagnostics: { ok: true },
    });

    const diagExport = await app.handleRequest({ type: 'EXPORT_DIAGNOSTICS' });
    expect(diagExport).toMatchObject({ ok: true, type: 'EXPORT_DIAGNOSTICS' });
    if (diagExport.ok && diagExport.type === 'EXPORT_DIAGNOSTICS') {
      expect(diagExport.diagnosticsJson).not.toContain('secret-value');
    }

    expect(await app.handleRequest({ type: 'POLL_NOW' })).toMatchObject({
      ok: true,
      type: 'POLL_NOW',
    });

    expect(
      await app.handleRequest({ type: 'FETCH_INCIDENT_DETAILS', incidentId: VALID_UUID }),
    ).toMatchObject({
      ok: true,
      type: 'FETCH_INCIDENT_DETAILS',
      incidentId: VALID_UUID,
    });

    expect(
      await app.handleRequest({
        type: 'ADD_INCIDENT_NOTE',
        incidentId: VALID_UUID,
        text: 'Restarted gateway pods',
      }),
    ).toMatchObject({
      ok: true,
      type: 'ADD_INCIDENT_NOTE',
      incidentId: VALID_UUID,
    });

    expect(
      await app.handleRequest({ type: 'SILENCE_ALARM', incidentId: VALID_UUID }),
    ).toMatchObject({ ok: true, type: 'SILENCE_ALARM' });

    expect(
      await app.handleRequest({ type: 'SNOOZE_INCIDENT', incidentId: VALID_UUID, minutes: 5 }),
    ).toMatchObject({ ok: true, type: 'SNOOZE_INCIDENT', incidentId: VALID_UUID });

    expect(await app.handleRequest({ type: 'ACK_INCIDENT', incidentId: VALID_UUID })).toMatchObject(
      { ok: true, type: 'ACK_INCIDENT', incidentId: VALID_UUID, ibmUpdated: false },
    );

    expect(
      await app.handleRequest({ type: 'RESOLVE_INCIDENT', incidentId: VALID_UUID }),
    ).toMatchObject({ ok: true, type: 'RESOLVE_INCIDENT', incidentId: VALID_UUID });

    expect(await app.handleRequest({ type: 'TOGGLE_LOW_URGENCY_MUTE', muted: true })).toEqual({
      ok: true,
      type: 'TOGGLE_LOW_URGENCY_MUTE',
      lowUrgencyMuted: true,
    });

    expect(await app.handleRequest({ type: 'TOGGLE_SHIFT_STATUS', onDuty: true })).toEqual({
      ok: true,
      type: 'TOGGLE_SHIFT_STATUS',
      onDuty: true,
    });

    expect(await app.handleRequest({ type: 'SIMULATE_ALERT', priority: 1 })).toMatchObject({
      ok: true,
      type: 'SIMULATE_ALERT',
    });

    expect(
      await app.handleRequest({
        type: 'PLAY_SIREN',
        priority: 2,
        soundProfile: 'siren_wail',
        volume: 0.7,
        loop: false,
      }),
    ).toEqual({ ok: true, type: 'PLAY_SIREN' });
    expect(sendMessage).toHaveBeenCalledWith({
      type: 'PLAY_SIREN',
      priority: 2,
      volume: 0.7,
      loop: false,
      soundProfile: 'siren_wail',
    });

    expect(await app.handleRequest({ type: 'STOP_SIREN' })).toEqual({
      ok: true,
      type: 'STOP_SIREN',
    });

    expect(await app.handleRequest({ type: 'CHECK_NOTIFICATION_HEALTH' })).toMatchObject({
      ok: true,
      type: 'CHECK_NOTIFICATION_HEALTH',
      notificationHealth: { platform: 'mac' },
    });

    expect(await app.handleRequest({ type: 'RUN_DELIVERY_TEST' })).toMatchObject({
      ok: true,
      type: 'RUN_DELIVERY_TEST',
    });

    expect(await app.handleRequest({ type: 'RECORD_DELIVERY_RESULT', seen: true })).toMatchObject({
      ok: true,
      type: 'RECORD_DELIVERY_RESULT',
      notificationHealth: { desktopDeliveryStatus: 'verified' },
    });

    expect(await app.handleRequest({ type: 'OPEN_CHROME_NOTIFICATION_SETTINGS' })).toEqual({
      ok: true,
      type: 'OPEN_CHROME_NOTIFICATION_SETTINGS',
    });

    expect(await app.handleRequest({ type: 'FAST_POLL_TICK' })).toEqual({
      ok: true,
      type: 'FAST_POLL_TICK',
    });

    expect(await app.handleRequest({ type: 'SET_FAST_POLL', intervalMs: 5000 })).toEqual({
      ok: true,
      type: 'SET_FAST_POLL',
      intervalMs: 5000,
    });

    expect(
      await app.handleRequest({
        type: 'VALIDATE_FILTER',
        incidentFilter: "team == 'Edge SRE'",
        lookbackHours: 720,
      }),
    ).toMatchObject({
      ok: true,
      type: 'VALIDATE_FILTER',
      valid: true,
      matchedCount: 1,
      httpStatus: 200,
    });

    expect(await app.handleRequest({ type: 'SYNC_GROUPS' })).toMatchObject({
      ok: true,
      type: 'SYNC_GROUPS',
      cachedGroups: {
        status: 'ok',
        groups: [{ name: 'edge_sre', label: 'Edge SRE' }],
      },
    });

    expect(
      await app.handleRequest({ type: 'RESOLVE_GROUP', query: 'edge_sre', byId: false }),
    ).toMatchObject({
      ok: true,
      type: 'RESOLVE_GROUP',
      found: true,
      httpStatus: 200,
      group: { name: 'edge_sre', label: 'Edge SRE' },
    });

    expect(
      await app.handleRequest({ type: 'RESOLVE_GROUP', query: 'missing-group', byId: false }),
    ).toMatchObject({
      ok: true,
      type: 'RESOLVE_GROUP',
      found: false,
      httpStatus: 404,
    });

    expect(await app.handleRequest({ type: 'SYNC_USERS' })).toMatchObject({
      ok: true,
      type: 'SYNC_USERS',
      cachedUsers: {
        status: 'ok',
        users: [{ id: 'john.doe@example.com', fullName: 'John Doe' }],
      },
    });

    await app.poller.updateConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'john.doe@example.com',
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'inProgress',
      },
    });
    expect(await app.handleRequest({ type: 'ACK_INCIDENT', incidentId: VALID_UUID })).toMatchObject(
      {
        ok: true,
        type: 'ACK_INCIDENT',
        incidentId: VALID_UUID,
        ibmUpdated: true,
      },
    );

    // Strict IBM failure returns { ok: false } and notification button click swallows safely
    const failingAdapters = createSwAdapters(inc);
    const strictFetch = vi.fn<HttpClient['fetch']>((url) => {
      if (url.includes('/incimgmt/v1/')) {
        return Promise.resolve(
          new Response(JSON.stringify({ message: 'Transition denied' }), { status: 409 }),
        );
      }
      if (url.includes('/incidentquery/v2')) {
        return Promise.resolve(
          new Response(JSON.stringify({ incidents: [inc], hasMore: false }), { status: 200 }),
        );
      }
      return Promise.resolve(new Response('[]', { status: 200 }));
    });
    const strictApp = createServiceWorkerApp({
      adapters: { ...failingAdapters.adapters, http: { fetch: strictFetch } },
    });
    await strictApp.poller.updateConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'ops-user',
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'inProgress',
        silenceLocallyOnApiError: false,
      },
    });
    await strictApp.poller.pollNow();
    const strictAckRes = await strictApp.handleRequest({
      type: 'ACK_INCIDENT',
      incidentId: VALID_UUID,
    });
    expect(strictAckRes.ok).toBe(false);
    if (!strictAckRes.ok) {
      expect(strictAckRes.code).toBe('unknown');
      expect(strictAckRes.error).toContain('Bad state transition');
    }
    await expect(
      strictApp.handleNotificationButtonClick(`ocm-incident:${VALID_UUID}`, 0),
    ).resolves.toBeUndefined();

    await strictApp.poller.updateConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'ops-user',
      ackBehavior: {
        ...createDefaultAckBehavior(),
        mode: 'ibm_update',
        targetState: 'inProgress',
        silenceLocallyOnApiError: true,
      },
    });
    const fallbackAckRes = await strictApp.handleRequest({
      type: 'ACK_INCIDENT',
      incidentId: VALID_UUID,
    });
    expect(fallbackAckRes).toMatchObject({
      ok: true,
      type: 'ACK_INCIDENT',
      incidentId: VALID_UUID,
      ibmUpdated: false,
    });
    if (fallbackAckRes.ok && fallbackAckRes.type === 'ACK_INCIDENT') {
      expect(fallbackAckRes.warning).toContain('Silenced locally');
    }
  });

  it('handles notification clicks/buttons and synchronously registers all MV3 top-level listeners', async () => {
    const inc = makeIncident();
    const { adapters, createTab } = createSwAdapters(inc);
    const app = createServiceWorkerApp({ adapters });
    await app.poller.updateConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'ops-user',
    });
    await app.poller.pollNow();

    await app.handleNotificationButtonClick(`ocm-incident:${VALID_UUID}`, 1);
    expect(createTab).toHaveBeenCalledWith(`https://ocm.example.com/incidents/${VALID_UUID}`);

    await app.handleNotificationButtonClick(`ocm-incident:${VALID_UUID}`, 0);
    const stateAfterAck = await app.storage.getRuntimeState();
    expect(stateAfterAck.incidentsById[VALID_UUID]?.triageBucket).toBe('acknowledged');

    await app.handleNotificationClick(WATCHDOG_NOTIFICATION_ID);
    expect(createTab).toHaveBeenCalledWith(
      'chrome-extension://ext/src/ui/options/options.html#connection',
    );

    const listeners: Record<string, ((...args: never[]) => unknown)[]> = {};
    const makeEvent = (name: string) => ({
      addListener: vi.fn((fn: (...args: never[]) => unknown) => {
        const list = listeners[name] ?? [];
        list.push(fn);
        listeners[name] = list;
      }),
      hasListener: vi.fn((fn: (...args: never[]) => unknown) =>
        (listeners[name] ?? []).includes(fn),
      ),
      removeListener: vi.fn((fn: (...args: never[]) => unknown) => {
        listeners[name] = (listeners[name] ?? []).filter((entry) => entry !== fn);
      }),
    });

    const mockChrome = {
      runtime: {
        id: 'ext',
        getURL: vi.fn((p: string) => `chrome-extension://ext/${p}`),
        onInstalled: makeEvent('onInstalled'),
        onStartup: makeEvent('onStartup'),
        onMessage: makeEvent('onMessage'),
      },
      alarms: { onAlarm: makeEvent('onAlarm') },
      notifications: {
        onClicked: makeEvent('onClicked'),
        onButtonClicked: makeEvent('onButtonClicked'),
        onClosed: makeEvent('onClosed'),
        onPermissionLevelChanged: makeEvent('onPermissionLevelChanged'),
      },
      idle: { onStateChanged: makeEvent('onStateChanged') },
    } as unknown as typeof chrome;

    registerServiceWorkerListeners(mockChrome, app);

    expect(listeners['onInstalled']).toHaveLength(1);
    expect(listeners['onStartup']).toHaveLength(1);
    expect(listeners['onAlarm']).toHaveLength(1);
    expect(listeners['onClicked']).toHaveLength(1);
    expect(listeners['onButtonClicked']).toHaveLength(1);
    expect(listeners['onClosed']).toHaveLength(1);
    expect(listeners['onPermissionLevelChanged']).toHaveLength(1);
    expect(listeners['onStateChanged']).toHaveLength(1);
    expect(listeners['onMessage']).toHaveLength(1);

    const onMsg = listeners['onMessage']?.[0] as
      | ((
          msg: unknown,
          sender: chrome.runtime.MessageSender,
          sendResponse: (res: unknown) => void,
        ) => boolean)
      | undefined;
    const trustedSender: chrome.runtime.MessageSender = {
      id: 'ext',
      url: 'chrome-extension://ext/src/ui/popup/popup.html',
    };
    expect(onMsg?.({ type: 'PLAY_SIREN', priority: 1, volume: 0.5 }, trustedSender, vi.fn())).toBe(
      false,
    );
    expect(onMsg?.({ type: 'SET_FAST_POLL', intervalMs: 5000 }, trustedSender, vi.fn())).toBe(
      false,
    );

    const sendResponse = vi.fn();
    expect(onMsg?.({ type: 'GET_STATE' }, trustedSender, sendResponse)).toBe(true);
    await vi.waitFor(() => {
      expect(sendResponse).toHaveBeenCalledWith(
        expect.objectContaining({ ok: true, type: 'GET_STATE' }),
      );
    });

    (listeners['onInstalled']?.[0] as (() => void) | undefined)?.();
    (listeners['onStartup']?.[0] as (() => void) | undefined)?.();
    (listeners['onAlarm']?.[0] as ((a: chrome.alarms.Alarm) => void) | undefined)?.({
      name: 'other-alarm',
      scheduledTime: 0,
      persistAcrossSessions: false,
    });
    (listeners['onClicked']?.[0] as ((id: string) => void) | undefined)?.(
      `ocm-incident:${VALID_UUID}`,
    );
    (listeners['onButtonClicked']?.[0] as ((id: string, idx: number) => void) | undefined)?.(
      WATCHDOG_NOTIFICATION_ID,
      1,
    );
    (listeners['onClosed']?.[0] as ((id: string) => void) | undefined)?.(WATCHDOG_NOTIFICATION_ID);
    (listeners['onPermissionLevelChanged']?.[0] as ((lvl: string) => void) | undefined)?.('denied');
    (listeners['onStateChanged']?.[0] as ((s: `${chrome.idle.IdleState}`) => void) | undefined)?.(
      'idle',
    );

    await app.poller.updateConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'ops-user',
    });
    await app.initializeOnLifecycleEvent(true);
    await app.handleNotificationButtonClick(WATCHDOG_NOTIFICATION_ID, 0);
    await app.handleNotificationClick('unrelated-notification-id');
    const errRes = await app.handleRequest({
      type: 'ADD_INCIDENT_NOTE',
      incidentId: 'missing-id',
      text: 'note',
    });
    expect(errRes).toMatchObject({ ok: false, code: 'unknown' });

    const unconfiguredAdapters = createSwAdapters(inc);
    const unconfiguredFetch = vi.fn<HttpClient['fetch']>(() => {
      throw new Error('fetch should not run');
    });
    const unconfiguredApp = createServiceWorkerApp({
      adapters: { ...unconfiguredAdapters.adapters, http: { fetch: unconfiguredFetch } },
    });
    await unconfiguredApp.poller.updateConfig({
      ...createDefaultConfig(),
      apiBaseUrl: '',
      apiKeyName: 'ops-user',
    });
    await unconfiguredApp.initializeOnLifecycleEvent(true);
    expect(unconfiguredFetch).not.toHaveBeenCalled();

    vi.resetModules();
    vi.stubGlobal('chrome', mockChrome);
    await import('../../src/background/service-worker.js');
    expect(listeners['onInstalled']?.length).toBeGreaterThanOrEqual(2);
  });

  it('redacts real stored secrets and draft passwords in EXPORT_DIAGNOSTICS (L2) and verifies trusted extension senders strictly (L6)', async () => {
    const noFetch = vi.fn<HttpClient['fetch']>(() => {
      throw new Error('fetch must not run without host permission');
    });
    const { adapters: baseAdapters } = createSwAdapters(makeIncident());
    const adapters: ChromeAdapters = {
      ...baseAdapters,
      permissions: {
        ...baseAdapters.permissions,
        contains: vi.fn<ChromePermissionsAdapter['contains']>(() => Promise.resolve(false)),
      },
      http: { fetch: noFetch },
    };

    const app = createServiceWorkerApp({ adapters, now: () => 1_764_410_400_000 });
    await app.storage.saveConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      apiKeyName: 'john.doe-key-name',
    });
    await app.storage.saveSecrets({
      apiKeyPassword: 'real-stored-api-password',
      apiOrigin: 'https://ocm.example.com',
    });
    await app.storage.appendPollLog({
      id: 'log-secret-1',
      timestamp: '2026-11-29T10:00:00.000Z',
      ok: false,
      httpStatus: 500,
      endpoint: '/incidentquery/v2',
      latencyMs: 120,
      incidentCount: 0,
      errorCategory: 'server',
      errorMessage:
        'Failed for john.doe-key-name with real-stored-api-password and draft-secret-999',
    });

    // L2: EXPORT_DIAGNOSTICS redacts real stored apiKeyPassword, apiKeyName, and draft password
    const exportRes = await app.handleRequest({
      type: 'EXPORT_DIAGNOSTICS',
      draftApiKeyPassword: 'draft-secret-999',
    });
    expect(exportRes).toMatchObject({ ok: true, type: 'EXPORT_DIAGNOSTICS' });
    if (exportRes.ok && exportRes.type === 'EXPORT_DIAGNOSTICS') {
      expect(exportRes.diagnosticsJson).not.toContain('real-stored-api-password');
      expect(exportRes.diagnosticsJson).not.toContain('draft-secret-999');
      expect(exportRes.diagnosticsJson).not.toContain('john.doe-key-name');
      expect(exportRes.diagnosticsJson).toContain('[REDACTED]');
    }

    const diagRes = await app.handleRequest({ type: 'TEST_CONNECTION' });
    expect(diagRes).toMatchObject({ ok: true, type: 'TEST_CONNECTION' });
    if (diagRes.ok && diagRes.type === 'TEST_CONNECTION') {
      expect(diagRes.diagnostics.ok).toBe(false);
      expect(diagRes.diagnostics.errorCategory).toBe('auth');
      expect(diagRes.diagnostics.message).toContain('Host permission is not granted');
    }
    expect(noFetch).not.toHaveBeenCalled();

    // L6 unit assertions on isTrustedExtensionSender
    const baseUrl = 'chrome-extension://self-extension-id/';
    expect(isTrustedExtensionSender(undefined, 'self-extension-id', baseUrl)).toBe(false);
    expect(isTrustedExtensionSender({ id: 'self-extension-id' }, undefined, baseUrl)).toBe(false);
    expect(
      isTrustedExtensionSender(
        { id: 'other-evil-extension', url: 'chrome-extension://other-evil-extension/p.html' },
        'self-extension-id',
        baseUrl,
      ),
    ).toBe(false);
    expect(
      isTrustedExtensionSender(
        { id: 'self-extension-id', url: 'https://evil.example/page' },
        'self-extension-id',
        baseUrl,
      ),
    ).toBe(false);
    expect(
      isTrustedExtensionSender(
        {
          id: 'self-extension-id',
          url: `${baseUrl}src/ui/options/options.html`,
          tab: { id: 1, url: 'https://evil.example/' } as chrome.tabs.Tab,
        },
        'self-extension-id',
        baseUrl,
      ),
    ).toBe(false);
    // Extension-origin options tab and popup page are allowed
    expect(
      isTrustedExtensionSender(
        {
          id: 'self-extension-id',
          url: `${baseUrl}src/ui/options/options.html`,
          tab: { id: 1, url: `${baseUrl}src/ui/options/options.html` } as chrome.tabs.Tab,
        },
        'self-extension-id',
        baseUrl,
      ),
    ).toBe(true);
    expect(
      isTrustedExtensionSender(
        { id: 'self-extension-id', url: `${baseUrl}src/ui/popup/popup.html` },
        'self-extension-id',
        baseUrl,
      ),
    ).toBe(true);

    const makeEvent = () => ({
      addListener: vi.fn(),
      removeListener: vi.fn(),
      hasListener: vi.fn(() => false),
    });
    let capturedMsgListener:
      | ((
          message: unknown,
          sender: chrome.runtime.MessageSender,
          sendResponse: (res: unknown) => void,
        ) => boolean)
      | undefined;

    const mockChrome = {
      runtime: {
        id: 'self-extension-id',
        getURL: vi.fn((p: string) => `${baseUrl}${p}`),
        onInstalled: makeEvent(),
        onStartup: makeEvent(),
        onMessage: {
          addListener: vi.fn(
            (
              fn: (
                message: unknown,
                sender: chrome.runtime.MessageSender,
                sendResponse: (res: unknown) => void,
              ) => boolean,
            ) => {
              capturedMsgListener = fn;
            },
          ),
        },
      },
      alarms: { onAlarm: makeEvent() },
      notifications: {
        onClicked: makeEvent(),
        onButtonClicked: makeEvent(),
        onClosed: makeEvent(),
        onPermissionLevelChanged: makeEvent(),
      },
      idle: { onStateChanged: makeEvent() },
    } as unknown as typeof chrome;

    registerServiceWorkerListeners(mockChrome, app);

    const foreignSendResponse = vi.fn();
    expect(
      capturedMsgListener?.(
        { type: 'GET_STATE' },
        { id: 'other-evil-extension' },
        foreignSendResponse,
      ),
    ).toBe(false);
    expect(capturedMsgListener?.({ type: 'GET_STATE' }, {}, foreignSendResponse)).toBe(false);
    expect(foreignSendResponse).not.toHaveBeenCalled();

    const selfSendResponse = vi.fn();
    const selfAccepted = capturedMsgListener?.(
      { type: 'GET_STATE' },
      { id: 'self-extension-id', url: `${baseUrl}src/ui/sidepanel/sidepanel.html` },
      selfSendResponse,
    );
    expect(selfAccepted).toBe(true);
    await vi.waitFor(() => {
      expect(selfSendResponse).toHaveBeenCalledWith(
        expect.objectContaining({ ok: true, type: 'GET_STATE' }),
      );
    });
  });
});
