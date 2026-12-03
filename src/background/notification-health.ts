import type { ChromeAdapters } from '../shared/chrome-adapters.js';
import { CHROME_NOTIFICATIONS_SETTINGS_URL, normalizeOsPlatform } from '../shared/os-guides.js';
import { toChromeOriginPattern } from '../shared/schemas.js';
import type { StorageRepository } from '../shared/storage.js';
import type {
  DesktopDeliveryStatus,
  NotificationHealth,
  NotificationPermissionLevel,
  OsPlatform,
} from '../shared/types.js';
import { resolveEffectiveApiBaseUrl } from './api-client.js';

export const DELIVERY_TEST_NOTIFICATION_PREFIX = 'ocm-delivery-test-';

export interface NotificationHealthMonitor {
  checkNotificationHealth(): Promise<NotificationHealth>;
  runDeliveryTest(): Promise<{
    readonly notificationId: string;
    readonly notificationHealth: NotificationHealth;
  }>;
  recordDeliveryResult(seen: boolean): Promise<NotificationHealth>;
  handlePermissionLevelChanged(level: NotificationPermissionLevel): Promise<NotificationHealth>;
  openChromeNotificationSettings(): Promise<void>;
}

function buildHealthIssues(params: {
  readonly chromePermissionLevel: NotificationPermissionLevel;
  readonly hasNotificationsPermission: boolean;
  readonly isBaseUrlConfigured: boolean;
  readonly hasHostPermission: boolean;
  readonly originLabel: string;
  readonly desktopDeliveryStatus: DesktopDeliveryStatus;
}): string[] {
  const issues: string[] = [];
  if (!params.hasNotificationsPermission) {
    issues.push('Extension "notifications" permission is missing.');
  }
  if (params.chromePermissionLevel === 'denied') {
    issues.push('Chrome notification permission is set to "denied" for this extension.');
  }
  if (!params.isBaseUrlConfigured) {
    issues.push('API Base URL is not configured yet (Options -> Connection & Shift).');
  } else if (!params.hasHostPermission) {
    issues.push(`Host permission is not granted for API origin (${params.originLabel}).`);
  }
  if (params.desktopDeliveryStatus === 'blocked_suspected') {
    issues.push(
      'Desktop notification banner was not seen during delivery check; OS Do Not Disturb or Focus Assist may be suppressing Chrome alerts.',
    );
  }
  return issues;
}

/**
 * Creates the Notification Health & OS Do-Not-Disturb Verification Monitor.
 */
export function createNotificationHealthMonitor(
  adapters: Pick<ChromeAdapters, 'notifications' | 'permissions' | 'runtime' | 'tabs'>,
  storage: Pick<
    StorageRepository,
    'getConfig' | 'getNotificationHealth' | 'saveNotificationHealth'
  >,
  nowFn: () => number = (): number => Date.now(),
): NotificationHealthMonitor {
  const probeAndPersist = async (overrides?: {
    readonly chromePermissionLevel?: NotificationPermissionLevel | undefined;
    readonly desktopDeliveryStatus?: DesktopDeliveryStatus | undefined;
    readonly lastVerifiedAt?: string | null | undefined;
  }): Promise<NotificationHealth> => {
    const [config, previous, permLevel, hasNotificationsPerm, platformInfo] = await Promise.all([
      storage.getConfig(),
      storage.getNotificationHealth(),
      overrides?.chromePermissionLevel !== undefined
        ? Promise.resolve(overrides.chromePermissionLevel)
        : adapters.notifications.getPermissionLevel(),
      adapters.permissions.contains({ permissions: ['notifications'] }),
      adapters.runtime.getPlatformInfo(),
    ]);

    const effectiveBaseUrl = resolveEffectiveApiBaseUrl(config);
    const isBaseUrlConfigured = effectiveBaseUrl.trim().length > 0;
    const originPattern = isBaseUrlConfigured ? toChromeOriginPattern(effectiveBaseUrl) : null;
    const hasHostPermission =
      originPattern !== null
        ? await adapters.permissions.contains({ origins: [originPattern] })
        : false;

    const platform: OsPlatform = normalizeOsPlatform(platformInfo.os);
    const desktopDeliveryStatus =
      overrides?.desktopDeliveryStatus ?? previous.desktopDeliveryStatus;
    const lastVerifiedAt =
      overrides?.lastVerifiedAt !== undefined
        ? overrides.lastVerifiedAt
        : (previous.lastVerifiedAt ?? null);
    const checkedAt = new Date(nowFn()).toISOString();

    const issues = buildHealthIssues({
      chromePermissionLevel: permLevel,
      hasNotificationsPermission: hasNotificationsPerm,
      isBaseUrlConfigured,
      hasHostPermission,
      originLabel: originPattern ?? effectiveBaseUrl,
      desktopDeliveryStatus,
    });

    const health: NotificationHealth = {
      chromePermissionLevel: permLevel,
      hasNotificationsPermission: hasNotificationsPerm,
      hasHostPermission,
      platform,
      desktopDeliveryStatus,
      lastVerifiedAt,
      checkedAt,
      issues,
    };

    await storage.saveNotificationHealth(health);
    return health;
  };

  const checkNotificationHealth = async (): Promise<NotificationHealth> => probeAndPersist();

  const runDeliveryTest = async (): Promise<{
    readonly notificationId: string;
    readonly notificationHealth: NotificationHealth;
  }> => {
    const currentHealth = await probeAndPersist();
    if (!currentHealth.hasNotificationsPermission) {
      throw new Error(
        'Cannot run desktop delivery test without Chrome "notifications" permission.',
      );
    }

    const notificationId = `${DELIVERY_TEST_NOTIFICATION_PREFIX}${String(nowFn())}`;
    try {
      await adapters.notifications.create(notificationId, {
        type: 'basic',
        iconUrl: adapters.runtime.getURL('icons/icon-128.png'),
        title: 'ShiftAlert — Desktop Delivery Test',
        message:
          'Confirm you see this persistent notification banner. Return to Options -> Alerts & Audio to mark verified.',
        priority: 2,
        requireInteraction: true,
      });
    } catch (err: unknown) {
      await probeAndPersist({ desktopDeliveryStatus: 'blocked_suspected' });
      throw new Error(
        `Desktop delivery test notification failed: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }

    return {
      notificationId,
      notificationHealth: currentHealth,
    };
  };

  const recordDeliveryResult = async (seen: boolean): Promise<NotificationHealth> => {
    const nowIso = new Date(nowFn()).toISOString();
    const previous = await storage.getNotificationHealth();
    return probeAndPersist({
      desktopDeliveryStatus: seen ? 'verified' : 'blocked_suspected',
      lastVerifiedAt: seen ? nowIso : (previous.lastVerifiedAt ?? null),
    });
  };

  const handlePermissionLevelChanged = async (
    level: NotificationPermissionLevel,
  ): Promise<NotificationHealth> =>
    probeAndPersist({
      chromePermissionLevel: level,
      ...(level === 'denied' ? { desktopDeliveryStatus: 'blocked_suspected' } : {}),
    });

  const openChromeNotificationSettings = async (): Promise<void> => {
    await adapters.tabs.createTab(CHROME_NOTIFICATIONS_SETTINGS_URL);
  };

  return {
    checkNotificationHealth,
    runDeliveryTest,
    recordDeliveryResult,
    handlePermissionLevelChanged,
    openChromeNotificationSettings,
  };
}
