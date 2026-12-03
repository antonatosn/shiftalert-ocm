import type { NotificationPermissionLevel, ProxyControlLevel } from './types.js';

export interface ChromeStorageAreaAdapter {
  get(
    keys?: string | readonly string[] | Record<string, unknown> | null,
  ): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | readonly string[]): Promise<void>;
  clear(): Promise<void>;
}

export interface ChromeStorageAdapter {
  readonly local: ChromeStorageAreaAdapter;
  readonly session: ChromeStorageAreaAdapter;
}

export interface ChromeAlarmsAdapter {
  create(name: string, alarmInfo: chrome.alarms.AlarmCreateInfo): Promise<void>;
  get(name: string): Promise<chrome.alarms.Alarm | undefined>;
  getAll(): Promise<readonly chrome.alarms.Alarm[]>;
  clear(name: string): Promise<boolean>;
}

export interface ProxySettingsGetResult {
  readonly levelOfControl: ProxyControlLevel;
  readonly value: unknown;
}

export interface ChromeProxyAdapter {
  getSettings(): Promise<ProxySettingsGetResult>;
  setPacScript(pacScriptData: string): Promise<void>;
  setPacUrl(url: string): Promise<void>;
  clear(): Promise<void>;
}

export interface ChromeNotificationsAdapter {
  create(
    notificationId: string,
    options: chrome.notifications.NotificationCreateOptions,
  ): Promise<string>;
  update(
    notificationId: string,
    options: chrome.notifications.NotificationOptions,
  ): Promise<boolean>;
  clear(notificationId: string): Promise<boolean>;
  getPermissionLevel(): Promise<NotificationPermissionLevel>;
  onPermissionLevelChanged(cb: (level: NotificationPermissionLevel) => void): () => void;
}

export type NotificationsAdapter = ChromeNotificationsAdapter;

export interface ChromeActionAdapter {
  setBadgeText(details: chrome.action.BadgeTextDetails): Promise<void>;
  setBadgeBackgroundColor(details: chrome.action.BadgeColorDetails): Promise<void>;
  setIcon(details: chrome.action.TabIconDetails): Promise<void>;
  setTitle(details: chrome.action.TitleDetails): Promise<void>;
}

export interface ChromeOffscreenAdapter {
  hasOffscreenDocument(): Promise<boolean>;
  createDocument(parameters: chrome.offscreen.CreateParameters): Promise<void>;
  closeDocument(): Promise<void>;
}

export interface ChromeWindowsAdapter {
  create(createData: chrome.windows.CreateData): Promise<chrome.windows.Window | undefined>;
  update(windowId: number, updateInfo: chrome.windows.UpdateInfo): Promise<chrome.windows.Window>;
  get(windowId: number): Promise<chrome.windows.Window>;
}

export interface ChromePermissionsAdapter {
  contains(permissions: chrome.permissions.Permissions): Promise<boolean>;
  request(permissions: chrome.permissions.Permissions): Promise<boolean>;
  remove(permissions: chrome.permissions.Permissions): Promise<boolean>;
}

export interface PlatformInfoResult {
  readonly os: string;
  readonly arch: string;
}

export interface ChromeRuntimeAdapter {
  sendMessage<TRes = unknown>(message: unknown): Promise<TRes>;
  getURL(path: string): string;
  getContexts(
    filter: chrome.runtime.ContextFilter,
  ): Promise<readonly chrome.runtime.ExtensionContext[]>;
  getPlatformInfo(): Promise<PlatformInfoResult>;
}

export type RuntimeAdapter = ChromeRuntimeAdapter;

export interface ChromeTabsAdapter {
  createTab(url: string): Promise<chrome.tabs.Tab>;
  create(createProperties: chrome.tabs.CreateProperties): Promise<chrome.tabs.Tab>;
  query(queryInfo: chrome.tabs.QueryInfo): Promise<readonly chrome.tabs.Tab[]>;
}

export type TabsAdapter = ChromeTabsAdapter;

export interface HttpClient {
  fetch(input: string, init?: RequestInit): Promise<Response>;
}

export interface ChromeAdapters {
  readonly storage: ChromeStorageAdapter;
  readonly alarms: ChromeAlarmsAdapter;
  readonly proxy: ChromeProxyAdapter;
  readonly notifications: ChromeNotificationsAdapter;
  readonly action: ChromeActionAdapter;
  readonly offscreen: ChromeOffscreenAdapter;
  readonly windows: ChromeWindowsAdapter;
  readonly permissions: ChromePermissionsAdapter;
  readonly runtime: ChromeRuntimeAdapter;
  readonly tabs: ChromeTabsAdapter;
  readonly http: HttpClient;
}

function getChromeOrThrow(): typeof chrome {
  if (typeof globalThis.chrome === 'undefined') {
    throw new Error('Chrome extension APIs are not available in the current runtime.');
  }
  return globalThis.chrome;
}

function normalizePermissionLevel(level: string): NotificationPermissionLevel {
  return level === 'denied' ? 'denied' : 'granted';
}

function normalizeControlLevel(level: string): ProxyControlLevel {
  switch (level) {
    case 'not_controllable':
    case 'controlled_by_other_extensions':
    case 'controllable_by_this_extension':
    case 'controlled_by_this_extension':
      return level;
    default:
      return 'not_controllable';
  }
}

function isStringArray(
  keys: string | readonly string[] | Record<string, unknown>,
): keys is readonly string[] {
  return Array.isArray(keys);
}

function wrapStorageArea(getArea: () => chrome.storage.StorageArea): ChromeStorageAreaAdapter {
  return {
    get: async (keys) => {
      const area = getArea();
      if (keys === undefined || keys === null) {
        return area.get(null);
      }
      if (typeof keys === 'string') {
        return area.get(keys);
      }
      if (isStringArray(keys)) {
        return area.get([...keys]);
      }
      return area.get(keys);
    },
    set: async (items) => {
      await getArea().set(items);
    },
    remove: async (keys) => {
      const area = getArea();
      if (typeof keys === 'string') {
        await area.remove(keys);
        return;
      }
      await area.remove([...keys]);
    },
    clear: async () => {
      await getArea().clear();
    },
  };
}

export function createChromeStorageAdapter(): ChromeStorageAdapter {
  return {
    local: wrapStorageArea(() => getChromeOrThrow().storage.local),
    session: wrapStorageArea(() => getChromeOrThrow().storage.session),
  };
}

export function createChromeAlarmsAdapter(): ChromeAlarmsAdapter {
  return {
    create: async (name, alarmInfo) => {
      await getChromeOrThrow().alarms.create(name, alarmInfo);
    },
    get: async (name) => {
      const alarm: chrome.alarms.Alarm | undefined = await getChromeOrThrow().alarms.get(name);
      return alarm;
    },
    getAll: async () => getChromeOrThrow().alarms.getAll(),
    clear: async (name) => getChromeOrThrow().alarms.clear(name),
  };
}

export function createChromeProxyAdapter(): ChromeProxyAdapter {
  return {
    getSettings: async () => {
      const res = await getChromeOrThrow().proxy.settings.get({});
      return {
        levelOfControl: normalizeControlLevel(res.levelOfControl),
        value: res.value,
      };
    },
    setPacScript: async (pacScriptData) => {
      await getChromeOrThrow().proxy.settings.set({
        scope: 'regular',
        value: {
          mode: 'pac_script',
          pacScript: {
            data: pacScriptData,
            mandatory: false,
          },
        },
      });
    },
    setPacUrl: async (url) => {
      await getChromeOrThrow().proxy.settings.set({
        scope: 'regular',
        value: {
          mode: 'pac_script',
          pacScript: {
            url,
            mandatory: false,
          },
        },
      });
    },
    clear: async () => {
      await getChromeOrThrow().proxy.settings.clear({ scope: 'regular' });
    },
  };
}

export function createChromeNotificationsAdapter(): ChromeNotificationsAdapter {
  return {
    create: (notificationId, options) =>
      new Promise<string>((resolve, reject) => {
        const api = getChromeOrThrow();
        api.notifications.create(notificationId, options, (createdId) => {
          const err = api.runtime.lastError;
          if (err !== undefined) {
            reject(new Error(err.message ?? 'Failed to create notification'));
            return;
          }
          resolve(createdId);
        });
      }),
    update: (notificationId, options) =>
      new Promise<boolean>((resolve, reject) => {
        const api = getChromeOrThrow();
        api.notifications.update(notificationId, options, (wasUpdated) => {
          const err = api.runtime.lastError;
          if (err !== undefined) {
            reject(new Error(err.message ?? 'Failed to update notification'));
            return;
          }
          resolve(wasUpdated);
        });
      }),
    clear: (notificationId) =>
      new Promise<boolean>((resolve, reject) => {
        const api = getChromeOrThrow();
        api.notifications.clear(notificationId, (wasCleared) => {
          const err = api.runtime.lastError;
          if (err !== undefined) {
            reject(new Error(err.message ?? 'Failed to clear notification'));
            return;
          }
          resolve(wasCleared);
        });
      }),
    getPermissionLevel: () =>
      new Promise<NotificationPermissionLevel>((resolve, reject) => {
        const api = getChromeOrThrow();
        api.notifications.getPermissionLevel((level) => {
          const err = api.runtime.lastError;
          if (err !== undefined) {
            reject(new Error(err.message ?? 'Failed to read notification permission level'));
            return;
          }
          resolve(normalizePermissionLevel(level));
        });
      }),
    onPermissionLevelChanged: (cb) => {
      const api = getChromeOrThrow();
      const listener = (level: string): void => {
        cb(normalizePermissionLevel(level));
      };
      api.notifications.onPermissionLevelChanged.addListener(listener);
      return () => {
        api.notifications.onPermissionLevelChanged.removeListener(listener);
      };
    },
  };
}

export function createChromeActionAdapter(): ChromeActionAdapter {
  return {
    setBadgeText: async (details) => {
      await getChromeOrThrow().action.setBadgeText(details);
    },
    setBadgeBackgroundColor: async (details) => {
      await getChromeOrThrow().action.setBadgeBackgroundColor(details);
    },
    setIcon: async (details) => {
      await getChromeOrThrow().action.setIcon(details);
    },
    setTitle: async (details) => {
      await getChromeOrThrow().action.setTitle(details);
    },
  };
}

export function createChromeOffscreenAdapter(): ChromeOffscreenAdapter {
  return {
    hasOffscreenDocument: async () => {
      const contexts = await getChromeOrThrow().runtime.getContexts({
        contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT],
      });
      return contexts.length > 0;
    },
    createDocument: async (parameters) => {
      await getChromeOrThrow().offscreen.createDocument(parameters);
    },
    closeDocument: async () => {
      await getChromeOrThrow().offscreen.closeDocument();
    },
  };
}

export function createChromeWindowsAdapter(): ChromeWindowsAdapter {
  return {
    create: async (createData) => getChromeOrThrow().windows.create(createData),
    update: async (windowId, updateInfo) => getChromeOrThrow().windows.update(windowId, updateInfo),
    get: async (windowId) => getChromeOrThrow().windows.get(windowId),
  };
}

export function createChromePermissionsAdapter(): ChromePermissionsAdapter {
  return {
    contains: async (permissions) => getChromeOrThrow().permissions.contains(permissions),
    request: async (permissions) => getChromeOrThrow().permissions.request(permissions),
    remove: async (permissions) => getChromeOrThrow().permissions.remove(permissions),
  };
}

export function createChromeRuntimeAdapter(): ChromeRuntimeAdapter {
  return {
    sendMessage: async <TRes = unknown>(message: unknown) =>
      getChromeOrThrow().runtime.sendMessage<unknown, TRes>(message),
    getURL: (path) => getChromeOrThrow().runtime.getURL(path),
    getContexts: async (filter) => getChromeOrThrow().runtime.getContexts(filter),
    getPlatformInfo: async () => {
      const info = await getChromeOrThrow().runtime.getPlatformInfo();
      return { os: info.os, arch: info.arch };
    },
  };
}

export function createChromeTabsAdapter(): ChromeTabsAdapter {
  return {
    createTab: async (url) => getChromeOrThrow().tabs.create({ url }),
    create: async (createProperties) => getChromeOrThrow().tabs.create(createProperties),
    query: async (queryInfo) => getChromeOrThrow().tabs.query(queryInfo),
  };
}

export function createFetchHttpClient(): HttpClient {
  return {
    fetch: (input, init) => globalThis.fetch(input, init),
  };
}

export function createDefaultChromeAdapters(): ChromeAdapters {
  return {
    storage: createChromeStorageAdapter(),
    alarms: createChromeAlarmsAdapter(),
    proxy: createChromeProxyAdapter(),
    notifications: createChromeNotificationsAdapter(),
    action: createChromeActionAdapter(),
    offscreen: createChromeOffscreenAdapter(),
    windows: createChromeWindowsAdapter(),
    permissions: createChromePermissionsAdapter(),
    runtime: createChromeRuntimeAdapter(),
    tabs: createChromeTabsAdapter(),
    http: createFetchHttpClient(),
  };
}
