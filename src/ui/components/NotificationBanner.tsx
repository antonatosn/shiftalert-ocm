import type { ReactNode } from 'react';
import type { NotificationHealth, OsPlatform } from '../../shared/types.js';

export interface NotificationBannerProps {
  readonly health: NotificationHealth;
  readonly onOpenAlertsGuide: () => void;
  readonly onDismiss?: (() => void) | undefined;
}

function formatPlatformShort(platform: OsPlatform): string {
  switch (platform) {
    case 'win':
      return 'Windows';
    case 'mac':
      return 'macOS';
    case 'cros':
      return 'ChromeOS';
    case 'linux':
      return 'Linux';
    case 'other':
      return 'OS';
  }
}

/**
 * Determines whether the current `NotificationHealth` state warrants a user warning strip.
 */
export function shouldShowNotificationBanner(health: NotificationHealth): boolean {
  return (
    health.chromePermissionLevel === 'denied' ||
    !health.hasNotificationsPermission ||
    health.desktopDeliveryStatus === 'blocked_suspected'
  );
}

/**
 * Restrained single-line banner surfacing Chrome notification permission denials
 * or suspected OS Do-Not-Disturb suppression, linking straight to Options -> Alerts & Audio.
 */
export function NotificationBanner({
  health,
  onOpenAlertsGuide,
  onDismiss,
}: NotificationBannerProps): ReactNode {
  if (!shouldShowNotificationBanner(health)) {
    return null;
  }

  const isDenied = health.chromePermissionLevel === 'denied' || !health.hasNotificationsPermission;
  const message = isDenied
    ? 'Desktop notifications blocked in Chrome'
    : `${formatPlatformShort(health.platform)} DND may hide alerts`;

  return (
    <div
      role="status"
      aria-live="polite"
      className="px-3 py-2 border-b flex items-center justify-between gap-2 text-xs shrink-0"
      style={{
        backgroundColor: 'var(--ext-warn-wash)',
        borderColor: 'var(--ext-hairline)',
      }}
    >
      <span className="font-mono-ops truncate" style={{ color: 'var(--ext-warn)' }}>
        {message}
      </span>
      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={onOpenAlertsGuide}
          className="text-xs font-medium underline cursor-pointer bg-transparent border-0 p-0"
          style={{ color: 'var(--ext-fg)' }}
        >
          Fix Alerts →
        </button>
        {onDismiss !== undefined && (
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss notification warning"
            className="text-xs cursor-pointer bg-transparent border-0 px-1 leading-none"
            style={{ color: 'var(--ext-muted)' }}
          >
            ×
          </button>
        )}
      </div>
    </div>
  );
}
