import type { OsPlatform } from './types.js';

export const CHROME_NOTIFICATIONS_SETTINGS_URL = 'chrome://settings/content/notifications';

export interface OsGuideStep {
  readonly title: string;
  readonly detail: string;
  readonly copyCommand?: string | undefined;
}

export interface OsResolutionGuide {
  readonly os: 'win' | 'mac' | 'cros';
  readonly label: string;
  readonly dndName: string;
  readonly summary: string;
  readonly steps: readonly OsGuideStep[];
  readonly fallbackTip: string;
}

/**
 * Normalizes Chrome `runtime.getPlatformInfo().os` (or user-agent/OS hint strings)
 * into a canonical `OsPlatform` union value.
 */
export function normalizeOsPlatform(os: string): OsPlatform {
  const normalized = os.trim().toLowerCase();
  if (normalized === 'win' || normalized === 'win32' || normalized.includes('windows')) {
    return 'win';
  }
  if (
    normalized === 'mac' ||
    normalized === 'darwin' ||
    normalized.includes('macos') ||
    normalized.includes('mac os')
  ) {
    return 'mac';
  }
  if (
    normalized === 'cros' ||
    normalized.includes('chromeos') ||
    normalized.includes('chrome os')
  ) {
    return 'cros';
  }
  if (normalized === 'linux') {
    return 'linux';
  }
  return 'other';
}

export const OS_RESOLUTION_GUIDES: Readonly<Record<'win' | 'mac' | 'cros', OsResolutionGuide>> = {
  win: {
    os: 'win',
    label: 'Windows 10 / 11',
    dndName: 'Do Not Disturb / Focus Assist',
    summary:
      'Windows Focus Assist and Do Not Disturb silently route Chrome extension notifications directly to Action Center without popping banners.',
    steps: [
      {
        title: 'Allow Google Chrome notifications in Windows Settings',
        detail:
          'Open Windows Notifications settings, ensure "Notifications" is On, then expand "Google Chrome" and enable "Show notification banners" and "Show notifications in notification center".',
        copyCommand: 'ms-settings:notifications',
      },
      {
        title: 'Disable Do Not Disturb / Focus Assist (or set Priority Only)',
        detail:
          'Open Windows Focus / Do Not Disturb settings, turn Do Not Disturb Off (or add Google Chrome to Priority notifications so critical P1/P2 pages break through). Also disable automatic rules like "When duplicating my display" or "During these times".',
        copyCommand: 'ms-settings:quiethours',
      },
      {
        title: 'Verify Chrome browser notification permissions',
        detail:
          'Open Chrome notification settings and confirm "Sites can ask to send notifications" is active and neither Chrome nor this extension is muted.',
        copyCommand: CHROME_NOTIFICATIONS_SETTINGS_URL,
      },
    ],
    fallbackTip:
      'Keep "Focus Alert Window" enabled for P1/P2 and the looping Web Audio Siren turned on — both bypass Windows Do Not Disturb even if OS toast banners are suppressed.',
  },
  mac: {
    os: 'mac',
    label: 'macOS (Ventura / Sonoma / Sequoia)',
    dndName: 'Focus / Do Not Disturb',
    summary:
      'macOS hides temporary "Banners" after a few seconds and suppresses Google Chrome alerts whenever a Focus mode is active unless explicitly allowed.',
    steps: [
      {
        title: 'Switch Google Chrome notification style to Persistent Alerts',
        detail:
          'Open System Settings -> Notifications -> Google Chrome (and Google Chrome Helper (Alerts)), turn "Allow Notifications" On, and select "Alerts" instead of "Banners" so pages stay pinned until dismissed.',
        copyCommand: 'x-apple.systempreferences:com.apple.Notifications-Settings.extension',
      },
      {
        title: 'Allow Google Chrome in Focus / Do Not Disturb',
        detail:
          'Open System Settings -> Focus -> Do Not Disturb (and Work/Sleep Focus profiles) -> Allowed Apps, add Google Chrome, and enable "Time Sensitive Notifications" if prompted.',
        copyCommand: 'x-apple.systempreferences:com.apple.Focus-Settings.extension',
      },
      {
        title: 'Confirm Chrome browser notification setting',
        detail:
          'Open Chrome notification settings and verify notification prompts are not globally blocked.',
        copyCommand: CHROME_NOTIFICATIONS_SETTINGS_URL,
      },
    ],
    fallbackTip:
      'Enable "Focus Alert Window" for P1 incidents and verify the Offscreen Web Audio Siren volume is up so critical pages surface above full-screen apps and Focus modes.',
  },
  cros: {
    os: 'cros',
    label: 'ChromeOS',
    dndName: 'Do Not Disturb (Quick Settings)',
    summary:
      'ChromeOS suppresses desktop notification popups when Quick Settings Do Not Disturb is active or app notifications are toggled off.',
    steps: [
      {
        title: 'Turn off Do Not Disturb in Quick Settings',
        detail:
          'Click the system clock in the bottom-right shelf, select "Notifications", and ensure "Do not disturb" is turned Off.',
      },
      {
        title: 'Allow Chrome & Extension Notifications in ChromeOS Settings',
        detail:
          'Open ChromeOS Settings -> Apps -> Notifications and verify notifications are enabled for Chrome and extension alerts (with Do Not Disturb exceptions if used).',
        copyCommand: 'chrome://os-settings/app-notifications',
      },
      {
        title: 'Confirm Chrome browser notification permissions',
        detail:
          'Open Chrome notification content settings to confirm browser-level notification delivery is allowed.',
        copyCommand: CHROME_NOTIFICATIONS_SETTINGS_URL,
      },
    ],
    fallbackTip:
      'Keep the looping Web Audio Siren and P1 Focus Alert Window enabled so unacknowledged pages remain impossible to miss during active shifts.',
  },
};

/**
 * Returns the OS-specific Desktop Notification & DND troubleshooting guide.
 * Falls back to the Windows guide when running on `'linux'` or `'other'`.
 */
export function getOsGuide(platform: OsPlatform): OsResolutionGuide {
  switch (platform) {
    case 'win':
      return OS_RESOLUTION_GUIDES.win;
    case 'mac':
      return OS_RESOLUTION_GUIDES.mac;
    case 'cros':
      return OS_RESOLUTION_GUIDES.cros;
    case 'linux':
    case 'other':
      return OS_RESOLUTION_GUIDES.win;
  }
}
