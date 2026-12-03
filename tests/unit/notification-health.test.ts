import { describe, expect, it, vi } from 'vitest';
import { createNotificationHealthMonitor } from '../../src/background/notification-health.js';
import type {
  ChromeAdapters,
  ChromeNotificationsAdapter,
  ChromePermissionsAdapter,
  ChromeRuntimeAdapter,
  ChromeTabsAdapter,
} from '../../src/shared/chrome-adapters.js';
import { CHROME_NOTIFICATIONS_SETTINGS_URL } from '../../src/shared/os-guides.js';
import { createDefaultConfig, createDefaultNotificationHealth } from '../../src/shared/schemas.js';
import type { StorageRepository } from '../../src/shared/storage.js';
import type { NotificationHealth, NotificationPermissionLevel } from '../../src/shared/types.js';

function createHealthHarness(initialBaseUrl = 'https://ocm.example.com/api') {
  let permLevel: NotificationPermissionLevel = 'granted';
  let hasNotifPerm = true;
  let hasHostPerm = true;
  let platformOs = 'win';
  let storedHealth: NotificationHealth = createDefaultNotificationHealth();
  const config = {
    ...createDefaultConfig(),
    apiBaseUrl: initialBaseUrl,
  };

  const createNotif = vi.fn<ChromeNotificationsAdapter['create']>((id) => Promise.resolve(id));
  const updateNotif = vi.fn<ChromeNotificationsAdapter['update']>(() => Promise.resolve(true));
  const clearNotif = vi.fn<ChromeNotificationsAdapter['clear']>(() => Promise.resolve(true));
  const getPermissionLevel = vi.fn<ChromeNotificationsAdapter['getPermissionLevel']>(() =>
    Promise.resolve(permLevel),
  );
  const onPermissionLevelChanged = vi.fn<ChromeNotificationsAdapter['onPermissionLevelChanged']>(
    () => () => undefined,
  );

  const contains = vi.fn<ChromePermissionsAdapter['contains']>((query) =>
    Promise.resolve(query.permissions !== undefined ? hasNotifPerm : hasHostPerm),
  );
  const request = vi.fn<ChromePermissionsAdapter['request']>(() => Promise.resolve(true));
  const remove = vi.fn<ChromePermissionsAdapter['remove']>(() => Promise.resolve(true));

  const sendMessage = vi.fn<(message: unknown) => Promise<unknown>>(() =>
    Promise.resolve(undefined),
  );
  const getURL = vi.fn<ChromeRuntimeAdapter['getURL']>((p) => `chrome-extension://test/${p}`);
  const getContexts = vi.fn<ChromeRuntimeAdapter['getContexts']>(() => Promise.resolve([]));
  const getPlatformInfo = vi.fn<ChromeRuntimeAdapter['getPlatformInfo']>(() =>
    Promise.resolve({ os: platformOs, arch: 'x86-64' }),
  );

  const createTab = vi.fn<ChromeTabsAdapter['createTab']>((url) =>
    Promise.resolve({ id: 1, url } as chrome.tabs.Tab),
  );
  const createTabRaw = vi.fn<ChromeTabsAdapter['create']>((props) =>
    Promise.resolve({ id: 1, url: props.url } as chrome.tabs.Tab),
  );
  const queryTabs = vi.fn<ChromeTabsAdapter['query']>(() => Promise.resolve([]));

  const saveNotificationHealth = vi.fn<StorageRepository['saveNotificationHealth']>((next) => {
    storedHealth = next;
    return Promise.resolve();
  });

  const adapters: Pick<ChromeAdapters, 'notifications' | 'permissions' | 'runtime' | 'tabs'> = {
    notifications: {
      create: createNotif,
      update: updateNotif,
      clear: clearNotif,
      getPermissionLevel,
      onPermissionLevelChanged,
    },
    permissions: { contains, request, remove },
    runtime: {
      sendMessage: <TRes = unknown>(message: unknown) => sendMessage(message) as Promise<TRes>,
      getURL,
      getContexts,
      getPlatformInfo,
    },
    tabs: { createTab, create: createTabRaw, query: queryTabs },
  };

  const storage: Pick<
    StorageRepository,
    'getConfig' | 'getNotificationHealth' | 'saveNotificationHealth'
  > = {
    getConfig: () => Promise.resolve(config),
    getNotificationHealth: () => Promise.resolve(storedHealth),
    saveNotificationHealth,
  };

  return {
    adapters,
    storage,
    spies: { createNotif, createTab, saveNotificationHealth },
    setState: (opts: {
      permLevel?: NotificationPermissionLevel;
      hasNotifPerm?: boolean;
      hasHostPerm?: boolean;
      os?: string;
    }) => {
      if (opts.permLevel !== undefined) permLevel = opts.permLevel;
      if (opts.hasNotifPerm !== undefined) hasNotifPerm = opts.hasNotifPerm;
      if (opts.hasHostPerm !== undefined) hasHostPerm = opts.hasHostPerm;
      if (opts.os !== undefined) platformOs = opts.os;
    },
    getStoredHealth: () => storedHealth,
  };
}

describe('notification-health', () => {
  it('checks permissions, host origin, and platform OS and records issues when denied/missing', async () => {
    const h = createHealthHarness();
    const monitor = createNotificationHealthMonitor(h.adapters, h.storage, () => 1_764_410_400_000);

    const healthy = await monitor.checkNotificationHealth();
    expect(healthy.chromePermissionLevel).toBe('granted');
    expect(healthy.hasNotificationsPermission).toBe(true);
    expect(healthy.hasHostPermission).toBe(true);
    expect(healthy.platform).toBe('win');
    expect(healthy.issues).toEqual([]);

    h.setState({ permLevel: 'denied', hasHostPerm: false, os: 'mac' });
    const degraded = await monitor.checkNotificationHealth();
    expect(degraded.platform).toBe('mac');
    expect(degraded.chromePermissionLevel).toBe('denied');
    expect(degraded.hasHostPermission).toBe(false);
    expect(degraded.issues).toHaveLength(2);
  });

  it('runs closed-loop DND delivery test and persists verified vs blocked_suspected results', async () => {
    const h = createHealthHarness();
    h.setState({ os: 'cros' });
    const monitor = createNotificationHealthMonitor(h.adapters, h.storage, () => 1_764_410_400_000);

    const testOut = await monitor.runDeliveryTest();
    expect(testOut.notificationId).toContain('ocm-delivery-test-');
    expect(testOut.notificationHealth.platform).toBe('cros');
    expect(h.spies.createNotif).toHaveBeenCalledWith(
      testOut.notificationId,
      expect.objectContaining({
        title: 'ShiftAlert — Desktop Delivery Test',
        requireInteraction: true,
        priority: 2,
      }),
    );

    const blocked = await monitor.recordDeliveryResult(false);
    expect(blocked.desktopDeliveryStatus).toBe('blocked_suspected');
    expect(blocked.lastVerifiedAt).toBeNull();
    expect(blocked.issues.some((msg) => msg.includes('Do Not Disturb'))).toBe(true);

    const verified = await monitor.recordDeliveryResult(true);
    expect(verified.desktopDeliveryStatus).toBe('verified');
    expect(verified.lastVerifiedAt).toBe('2025-11-29T10:00:00.000Z');
    expect(verified.issues).toEqual([]);
    expect(h.getStoredHealth().desktopDeliveryStatus).toBe('verified');
  });

  it('handles permission level changes, delivery test errors, and opens Chrome notification settings', async () => {
    const h = createHealthHarness();
    const monitor = createNotificationHealthMonitor(h.adapters, h.storage, () => 1_764_410_400_000);

    await monitor.openChromeNotificationSettings();
    expect(h.spies.createTab).toHaveBeenCalledWith(CHROME_NOTIFICATIONS_SETTINGS_URL);

    const deniedEvent = await monitor.handlePermissionLevelChanged('denied');
    expect(deniedEvent.chromePermissionLevel).toBe('denied');
    expect(deniedEvent.desktopDeliveryStatus).toBe('blocked_suspected');

    h.setState({ hasNotifPerm: false });
    await expect(monitor.runDeliveryTest()).rejects.toThrow('permission');

    const blankHarness = createHealthHarness('');
    const blankMonitor = createNotificationHealthMonitor(
      blankHarness.adapters,
      blankHarness.storage,
      () => 1_764_410_400_000,
    );
    const blankHealth = await blankMonitor.checkNotificationHealth();
    expect(blankHealth.hasHostPermission).toBe(false);
    expect(blankHealth.issues).toContain(
      'API Base URL is not configured yet (Options -> Connection & Shift).',
    );
  });
});
