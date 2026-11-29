import { useEffect, useRef, useState } from 'react';
import {
  getOsGuide,
  OS_RESOLUTION_GUIDES,
  type OsResolutionGuide,
} from '../../shared/os-guides.js';
import type {
  AlertProfile,
  DesktopDeliveryStatus,
  ExtensionConfig,
  NotificationHealth,
  OsPlatform,
  PriorityAlertMatrix,
  PriorityAlertSetting,
  PriorityKey,
} from '../../shared/types.js';
import { sendExtensionRequest } from '../runtime-client.js';

export interface AlertsTabProps {
  readonly config: ExtensionConfig;
  readonly notificationHealth: NotificationHealth;
  readonly onChangeConfig: (updater: (prev: ExtensionConfig) => ExtensionConfig) => void;
  readonly onNotificationHealthChange: (health: NotificationHealth) => void;
}

const PRIORITY_ROWS: readonly { readonly key: PriorityKey; readonly label: string }[] = [
  { key: '1', label: 'P1' },
  { key: '2', label: 'P2' },
  { key: '3', label: 'P3' },
  { key: '4', label: 'P4' },
  { key: '5', label: 'P5' },
];

const SOUND_PROFILES: readonly { readonly value: AlertProfile; readonly label: string }[] = [
  { value: 'p1_siren', label: 'Looping Siren' },
  { value: 'p2_urgent', label: 'Urgent Chime (3x)' },
  { value: 'p3_chime', label: 'Double Chime' },
  { value: 'p4_ping', label: 'Subtle Ping' },
  { value: 'p5_subtle', label: 'Soft Tick' },
  { value: 'none', label: 'Muted' },
];

const OS_GUIDE_TABS: readonly { readonly os: OsResolutionGuide['os']; readonly label: string }[] = [
  { os: 'win', label: 'Windows' },
  { os: 'mac', label: 'macOS' },
  { os: 'cros', label: 'ChromeOS' },
];

function formatPlatformLabel(platform: OsPlatform): string {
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
      return 'Other OS';
  }
}

function formatDeliveryStatus(status: DesktopDeliveryStatus): {
  readonly label: string;
  readonly color: string;
} {
  switch (status) {
    case 'verified':
      return { label: 'Verified', color: 'var(--ext-ok)' };
    case 'blocked_suspected':
      return { label: 'Blocked / DND Suspected', color: 'var(--ext-warn)' };
    case 'untested':
      return { label: 'Untested', color: 'var(--ext-muted)' };
  }
}

function getMatrixEntry(matrix: PriorityAlertMatrix, key: PriorityKey): PriorityAlertSetting {
  switch (key) {
    case '1':
      return matrix['1'];
    case '2':
      return matrix['2'];
    case '3':
      return matrix['3'];
    case '4':
      return matrix['4'];
    case '5':
      return matrix['5'];
  }
}

function updateMatrixEntry(
  matrix: PriorityAlertMatrix,
  key: PriorityKey,
  nextSetting: PriorityAlertSetting,
): PriorityAlertMatrix {
  return {
    ...matrix,
    [key]: nextSetting,
  };
}

/**
 * Alerts, Desktop Notification & OS DND Readiness, Priority Routing Matrix, and Audio Siren Tab.
 */
export function AlertsTab({
  config,
  notificationHealth,
  onChangeConfig,
  onNotificationHealthChange,
}: AlertsTabProps) {
  const [selectedGuideOs, setSelectedGuideOs] = useState<OsResolutionGuide['os']>(
    () => getOsGuide(notificationHealth.platform).os,
  );
  const [userPickedGuideOs, setUserPickedGuideOs] = useState<boolean>(false);
  const [isCheckingHealth, setIsCheckingHealth] = useState<boolean>(false);
  const [isRunningDeliveryTest, setIsRunningDeliveryTest] = useState<boolean>(false);
  const [awaitingDeliveryConfirm, setAwaitingDeliveryConfirm] = useState<boolean>(false);
  const [deliveryMessage, setDeliveryMessage] = useState<string | null>(null);
  const [copiedCommand, setCopiedCommand] = useState<string | null>(null);
  const [isSirenPreviewing, setIsSirenPreviewing] = useState<boolean>(false);
  const [simulateStatus, setSimulateStatus] = useState<string | null>(null);

  const sirenTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const copyTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (!userPickedGuideOs) {
      setSelectedGuideOs(getOsGuide(notificationHealth.platform).os);
    }
  }, [notificationHealth.platform, userPickedGuideOs]);

  useEffect(() => {
    let cancelled = false;
    void sendExtensionRequest({ type: 'CHECK_NOTIFICATION_HEALTH' }).then((res) => {
      if (!cancelled && res.ok && res.type === 'CHECK_NOTIFICATION_HEALTH') {
        onNotificationHealthChange(res.notificationHealth);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [onNotificationHealthChange]);

  useEffect(() => {
    return () => {
      if (sirenTimeoutRef.current !== null) {
        clearTimeout(sirenTimeoutRef.current);
      }
      if (copyTimeoutRef.current !== null) {
        clearTimeout(copyTimeoutRef.current);
      }
    };
  }, []);

  const activeGuide = OS_RESOLUTION_GUIDES[selectedGuideOs];
  const deliveryBadge = formatDeliveryStatus(notificationHealth.desktopDeliveryStatus);

  const handleRefreshHealth = async (): Promise<void> => {
    setIsCheckingHealth(true);
    try {
      const res = await sendExtensionRequest({ type: 'CHECK_NOTIFICATION_HEALTH' });
      if (res.ok && res.type === 'CHECK_NOTIFICATION_HEALTH') {
        onNotificationHealthChange(res.notificationHealth);
      }
    } finally {
      setIsCheckingHealth(false);
    }
  };

  const handleRunDeliveryTest = async (): Promise<void> => {
    setIsRunningDeliveryTest(true);
    setDeliveryMessage(null);
    try {
      const res = await sendExtensionRequest({ type: 'RUN_DELIVERY_TEST' });
      if (!res.ok) {
        setDeliveryMessage(res.error);
        return;
      }
      if (res.type === 'RUN_DELIVERY_TEST') {
        onNotificationHealthChange(res.notificationHealth);
        setAwaitingDeliveryConfirm(true);
      }
    } finally {
      setIsRunningDeliveryTest(false);
    }
  };

  const handleRecordDeliveryResult = async (seen: boolean): Promise<void> => {
    const res = await sendExtensionRequest({ type: 'RECORD_DELIVERY_RESULT', seen });
    setAwaitingDeliveryConfirm(false);
    if (!res.ok) {
      setDeliveryMessage(res.error);
      return;
    }
    if (res.type === 'RECORD_DELIVERY_RESULT') {
      onNotificationHealthChange(res.notificationHealth);
      setDeliveryMessage(
        seen
          ? 'Desktop notification delivery verified.'
          : 'OS Focus Assist / DND suppression suspected. Follow the steps below.',
      );
    }
  };

  const handleOpenChromeSettings = async (): Promise<void> => {
    await sendExtensionRequest({ type: 'OPEN_CHROME_NOTIFICATION_SETTINGS' });
  };

  const handleCopyCommand = async (cmd: string): Promise<void> => {
    const clipboard =
      typeof navigator !== 'undefined' ? (navigator.clipboard as Clipboard | undefined) : undefined;
    if (clipboard !== undefined && typeof clipboard.writeText === 'function') {
      try {
        await clipboard.writeText(cmd);
        setCopiedCommand(cmd);
        if (copyTimeoutRef.current !== null) {
          clearTimeout(copyTimeoutRef.current);
        }
        copyTimeoutRef.current = setTimeout(() => {
          copyTimeoutRef.current = null;
          setCopiedCommand((curr) => (curr === cmd ? null : curr));
        }, 1800);
      } catch {
        setCopiedCommand(null);
      }
    }
  };

  const handleToggleSirenPreview = async (): Promise<void> => {
    if (isSirenPreviewing) {
      if (sirenTimeoutRef.current !== null) {
        clearTimeout(sirenTimeoutRef.current);
        sirenTimeoutRef.current = null;
      }
      await sendExtensionRequest({ type: 'STOP_SIREN' });
      setIsSirenPreviewing(false);
      return;
    }

    const res = await sendExtensionRequest({
      type: 'PLAY_SIREN',
      priority: 1,
      volume: config.volume,
      loop: false,
    });
    if (res.ok) {
      setIsSirenPreviewing(true);
      sirenTimeoutRef.current = setTimeout(() => {
        sirenTimeoutRef.current = null;
        setIsSirenPreviewing(false);
        void sendExtensionRequest({ type: 'STOP_SIREN' });
      }, 3000);
    }
  };

  const handleSimulateP1 = async (): Promise<void> => {
    setSimulateStatus(null);
    const res = await sendExtensionRequest({ type: 'SIMULATE_ALERT', priority: 1 });
    if (!res.ok) {
      setSimulateStatus(`Failed: ${res.error}`);
      return;
    }
    if (res.type === 'SIMULATE_ALERT') {
      setSimulateStatus(`Simulated P1 alert fired (${res.incidentId}).`);
    }
  };

  const volumePercent = Math.round(config.volume * 100);

  return (
    <section aria-labelledby="alerts-heading" className="space-y-6 max-w-4xl">
      <div className="pb-3 border-b" style={{ borderColor: 'var(--ext-hairline)' }}>
        <h2 id="alerts-heading" className="text-sm font-semibold">
          Alerts, Desktop Notification Readiness &amp; Audio
        </h2>
        <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
          Verify OS notification banners aren&apos;t hidden by Do Not Disturb / Focus Assist and
          configure per-priority alert escalation.
        </p>
      </div>

      {/* Desktop Notification & DND Readiness Panel */}
      <div
        data-testid="notification-health-panel"
        className="border rounded-[4px] divide-y"
        style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline-strong)' }}
      >
        <div className="p-3.5 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold">
              Desktop Notification &amp; DND Readiness (Windows, macOS, ChromeOS)
            </h3>
            <p className="text-xs mt-0.5 font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
              Detected OS: {formatPlatformLabel(notificationHealth.platform)} · Delivery:{' '}
              <span style={{ color: deliveryBadge.color }}>{deliveryBadge.label}</span>
              {notificationHealth.lastVerifiedAt !== null
                ? ` · Last verified ${notificationHealth.lastVerifiedAt}`
                : ''}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isCheckingHealth}
              onClick={() => {
                void handleRefreshHealth();
              }}
              className="px-2.5 py-1 rounded-[4px] border text-xs cursor-pointer disabled:opacity-50"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
            >
              {isCheckingHealth ? 'Checking…' : 'Refresh Health'}
            </button>
            <button
              type="button"
              onClick={() => {
                void handleOpenChromeSettings();
              }}
              className="px-2.5 py-1 rounded-[4px] border text-xs cursor-pointer"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              Open Chrome Notification Settings
            </button>
            <button
              type="button"
              disabled={isRunningDeliveryTest}
              onClick={() => {
                void handleRunDeliveryTest();
              }}
              className="px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer disabled:opacity-50"
              style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
            >
              {isRunningDeliveryTest ? 'Sending Banner…' : 'Test Desktop Delivery'}
            </button>
          </div>
        </div>

        {/* Live Permission Readouts */}
        <div className="px-3.5 py-2.5 grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs font-mono-ops">
          <div>
            <span style={{ color: 'var(--ext-muted)' }}>Chrome Permission: </span>
            <span
              style={{
                color:
                  notificationHealth.chromePermissionLevel === 'granted'
                    ? 'var(--ext-ok)'
                    : 'var(--ext-urgent)',
              }}
            >
              {notificationHealth.chromePermissionLevel}
            </span>
          </div>
          <div>
            <span style={{ color: 'var(--ext-muted)' }}>Extension Permission: </span>
            <span
              style={{
                color: notificationHealth.hasNotificationsPermission
                  ? 'var(--ext-ok)'
                  : 'var(--ext-urgent)',
              }}
            >
              {notificationHealth.hasNotificationsPermission ? 'granted' : 'missing'}
            </span>
          </div>
          <div>
            <span style={{ color: 'var(--ext-muted)' }}>Host Permission: </span>
            <span
              style={{
                color: notificationHealth.hasHostPermission ? 'var(--ext-ok)' : 'var(--ext-warn)',
              }}
            >
              {notificationHealth.hasHostPermission ? 'granted' : 'missing'}
            </span>
          </div>
        </div>

        {/* Active Health Issues */}
        {notificationHealth.issues.length > 0 && (
          <div
            role="alert"
            className="px-3.5 py-2.5 text-xs space-y-1"
            style={{ background: 'var(--ext-warn-wash)', color: 'var(--ext-warn)' }}
          >
            {notificationHealth.issues.map((issue, idx) => (
              <div key={idx} className="font-mono-ops">
                • {issue}
              </div>
            ))}
          </div>
        )}

        {/* Interactive Delivery Confirmation Prompt */}
        {awaitingDeliveryConfirm && (
          <div
            data-testid="delivery-confirm-prompt"
            className="p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs"
            style={{ background: 'var(--ext-focus-bg)' }}
          >
            <span className="font-medium">
              A test <code className="font-mono-ops">requireInteraction</code> banner was
              dispatched. Did you see the desktop banner?
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  void handleRecordDeliveryResult(true);
                }}
                className="px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer"
                style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
              >
                Yes, I saw it
              </button>
              <button
                type="button"
                onClick={() => {
                  void handleRecordDeliveryResult(false);
                }}
                className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer"
                style={{ borderColor: 'var(--ext-warn)', color: 'var(--ext-warn)' }}
              >
                No, I didn&apos;t see it
              </button>
            </div>
          </div>
        )}

        {deliveryMessage !== null && (
          <div
            role="status"
            data-testid="delivery-status-message"
            className="px-3.5 py-2 text-xs font-mono-ops"
            style={{
              color:
                notificationHealth.desktopDeliveryStatus === 'verified'
                  ? 'var(--ext-ok)'
                  : 'var(--ext-warn)',
            }}
          >
            {deliveryMessage}
          </div>
        )}

        {/* OS-Specific Fix Guide Switcher */}
        <div className="p-3.5 space-y-3" style={{ background: 'var(--ext-bg)' }}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold">OS Notification &amp; DND Fix Guide</span>
            <div
              role="group"
              aria-label="Operating system fix guide"
              className="flex items-center gap-1 rounded-[4px] border p-0.5 text-xs"
              style={{
                borderColor: 'var(--ext-hairline-strong)',
                background: 'var(--ext-surface)',
              }}
            >
              {OS_GUIDE_TABS.map((tab) => {
                const active = selectedGuideOs === tab.os;
                return (
                  <button
                    key={tab.os}
                    type="button"
                    aria-pressed={active}
                    onClick={() => {
                      setUserPickedGuideOs(true);
                      setSelectedGuideOs(tab.os);
                    }}
                    className="px-2.5 py-1 rounded-[3px] text-xs font-medium cursor-pointer transition-colors"
                    style={
                      active
                        ? { background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }
                        : { background: 'transparent', color: 'var(--ext-muted)' }
                    }
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div data-testid={`os-guide-${activeGuide.os}`} className="space-y-2.5 text-xs">
            <div className="font-mono-ops" style={{ color: 'var(--ext-fg-2)' }}>
              {activeGuide.label} · {activeGuide.dndName}
            </div>
            <p style={{ color: 'var(--ext-muted)' }}>{activeGuide.summary}</p>
            <ol className="space-y-2 list-decimal list-inside">
              {activeGuide.steps.map((step, idx) => (
                <li key={idx} className="space-y-1">
                  <span className="font-medium" style={{ color: 'var(--ext-fg)' }}>
                    {step.title}
                  </span>
                  <p className="pl-4" style={{ color: 'var(--ext-fg-2)' }}>
                    {step.detail}
                  </p>
                  {step.copyCommand !== undefined && (
                    <div className="pl-4 flex flex-wrap items-center gap-2 pt-0.5">
                      <code
                        className="px-2 py-0.5 rounded-[3px] border font-mono-ops text-xs"
                        style={{
                          background: 'var(--ext-surface)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      >
                        {step.copyCommand}
                      </code>
                      <button
                        type="button"
                        onClick={() => {
                          if (step.copyCommand !== undefined) {
                            void handleCopyCommand(step.copyCommand);
                          }
                        }}
                        className="px-2 py-0.5 rounded-[3px] border text-xs cursor-pointer"
                        style={{
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg-2)',
                        }}
                      >
                        {copiedCommand === step.copyCommand ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  )}
                </li>
              ))}
            </ol>
            <p className="font-mono-ops pt-1" style={{ color: 'var(--ext-muted)' }}>
              Tip: {activeGuide.fallbackTip}
            </p>
          </div>
        </div>
      </div>

      {/* Per-Priority Alert Routing Matrix */}
      <div className="space-y-2">
        <h3 className="text-xs font-semibold">Per-Priority Alert Routing Matrix (P1–P5)</h3>
        <table
          className="w-full text-xs border-collapse"
          aria-label="Priority alert routing matrix"
        >
          <thead>
            <tr
              className="border-b text-left"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-muted)' }}
            >
              <th scope="col" className="py-2 pr-3 font-medium">
                Priority
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Notification
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Audio Siren
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Sound Profile
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Focus Window
              </th>
              <th scope="col" className="py-2 font-medium">
                Re-Nag (min)
              </th>
            </tr>
          </thead>
          <tbody className="divide-y font-mono-ops" style={{ borderColor: 'var(--ext-hairline)' }}>
            {PRIORITY_ROWS.map((row) => {
              const setting = getMatrixEntry(config.priorityAlertMatrix, row.key);
              const updateRow = (patch: Partial<PriorityAlertSetting>): void => {
                onChangeConfig((prev) => ({
                  ...prev,
                  priorityAlertMatrix: updateMatrixEntry(prev.priorityAlertMatrix, row.key, {
                    ...getMatrixEntry(prev.priorityAlertMatrix, row.key),
                    ...patch,
                  }),
                }));
              };

              return (
                <tr key={row.key}>
                  <td
                    className="py-2.5 pr-3 font-semibold"
                    style={{
                      color:
                        row.key === '1'
                          ? 'var(--ext-urgent)'
                          : row.key === '2'
                            ? 'var(--ext-warn)'
                            : 'var(--ext-fg)',
                    }}
                  >
                    {row.label}
                  </td>
                  <td className="py-2.5 pr-3">
                    <input
                      type="checkbox"
                      aria-label={`${row.label} Notification`}
                      checked={setting.notification}
                      onChange={(e) => {
                        updateRow({ notification: e.target.checked });
                      }}
                      className="cursor-pointer"
                    />
                  </td>
                  <td className="py-2.5 pr-3">
                    <input
                      type="checkbox"
                      aria-label={`${row.label} Audio Siren`}
                      checked={setting.siren}
                      onChange={(e) => {
                        updateRow({ siren: e.target.checked });
                      }}
                      className="cursor-pointer"
                    />
                  </td>
                  <td className="py-2.5 pr-3">
                    <select
                      aria-label={`${row.label} Sound Profile`}
                      value={setting.soundProfile}
                      onChange={(e) => {
                        updateRow({ soundProfile: e.target.value as AlertProfile });
                      }}
                      className="px-2 py-1 rounded-[4px] text-xs border outline-none"
                      style={{
                        background: 'var(--ext-input)',
                        borderColor: 'var(--ext-hairline-strong)',
                        color: 'var(--ext-fg)',
                      }}
                    >
                      {SOUND_PROFILES.map((profile) => (
                        <option key={profile.value} value={profile.value}>
                          {profile.label}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="py-2.5 pr-3">
                    <input
                      type="checkbox"
                      aria-label={`${row.label} Focus Window`}
                      checked={setting.focusWindow}
                      onChange={(e) => {
                        updateRow({ focusWindow: e.target.checked });
                      }}
                      className="cursor-pointer"
                    />
                  </td>
                  <td className="py-2.5">
                    <input
                      type="number"
                      min={0}
                      max={1440}
                      aria-label={`${row.label} Re-Nag minutes`}
                      value={setting.reNagMinutes}
                      onChange={(e) => {
                        const parsed = Number.parseInt(e.target.value, 10);
                        const minutes = Number.isFinite(parsed)
                          ? Math.min(1440, Math.max(0, parsed))
                          : 0;
                        updateRow({ reNagMinutes: minutes });
                      }}
                      className="w-20 px-2 py-1 rounded-[4px] text-xs border outline-none"
                      style={{
                        background: 'var(--ext-input)',
                        borderColor: 'var(--ext-hairline-strong)',
                        color: 'var(--ext-fg)',
                      }}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Master Volume, Watchdog Threshold & Simulation */}
      <div
        className="pt-4 border-t grid grid-cols-1 sm:grid-cols-2 gap-4 items-center text-xs"
        style={{ borderColor: 'var(--ext-hairline)' }}
      >
        <div className="flex items-center gap-3">
          <label htmlFor="alerts-volume" className="font-medium shrink-0">
            Master Volume
          </label>
          <input
            id="alerts-volume"
            type="range"
            min={0}
            max={100}
            value={volumePercent}
            onChange={(e) => {
              const pct = Number(e.target.value);
              onChangeConfig((prev) => ({
                ...prev,
                volume: Math.min(1, Math.max(0, pct / 100)),
              }));
            }}
            className="flex-1 cursor-pointer"
          />
          <span className="font-mono-ops w-10 text-right">{String(volumePercent)}%</span>
        </div>

        <div className="flex items-center justify-between sm:justify-end gap-2">
          <label htmlFor="alerts-watchdog-threshold" className="font-medium">
            Watchdog Offline Threshold (failures)
          </label>
          <input
            id="alerts-watchdog-threshold"
            type="number"
            min={1}
            max={20}
            value={config.watchdogThreshold}
            onChange={(e) => {
              const parsed = Number.parseInt(e.target.value, 10);
              const threshold = Number.isFinite(parsed) ? Math.min(20, Math.max(1, parsed)) : 3;
              onChangeConfig((prev) => ({ ...prev, watchdogThreshold: threshold }));
            }}
            className="w-20 px-2 py-1 rounded-[4px] font-mono-ops text-xs border outline-none"
            style={{
              background: 'var(--ext-input)',
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={() => {
            void handleToggleSirenPreview();
          }}
          className="px-3 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer"
          style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
        >
          {isSirenPreviewing ? 'Stop Siren' : 'Preview Siren (3s)'}
        </button>

        <button
          type="button"
          onClick={() => {
            void handleSimulateP1();
          }}
          className="px-3 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer"
          style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
        >
          Simulate P1 Alert
        </button>

        {simulateStatus !== null && (
          <span
            data-testid="simulate-alert-status"
            role="status"
            className="text-xs font-mono-ops"
            style={{ color: 'var(--ext-ok)' }}
          >
            {simulateStatus}
          </span>
        )}
      </div>
    </section>
  );
}
