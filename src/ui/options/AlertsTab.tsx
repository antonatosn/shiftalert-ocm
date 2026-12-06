import { useEffect, useMemo, useRef, useState } from 'react';
import {
  getOsGuide,
  OS_RESOLUTION_GUIDES,
  type OsResolutionGuide,
} from '../../shared/os-guides.js';
import {
  buildIncidentUpdatePayload,
  defaultSoundProfileForPriority,
  getAckBehaviorTransitionWarnings,
  inferUserFromApiKey,
  isLoopingSoundProfile,
  resolveCurrentUserId,
  SOUND_PROFILE_CATALOG,
} from '../../shared/schemas.js';
import type {
  AckBehaviorConfig,
  AckFieldAction,
  AckOwnerAction,
  AckTargetState,
  AlertProfile,
  CachedGroups,
  CachedUsers,
  DesktopDeliveryStatus,
  ExtensionConfig,
  IncidentResolutionCode,
  NotificationHealth,
  OcmGroup,
  OcmUserSummary,
  OsPlatform,
  Priority,
  PriorityAlertMatrix,
  PriorityAlertSetting,
  PriorityKey,
} from '../../shared/types.js';
import { sendExtensionRequest } from '../runtime-client.js';

export interface AlertsTabProps {
  readonly config: ExtensionConfig;
  readonly notificationHealth: NotificationHealth;
  readonly cachedGroups: CachedGroups;
  readonly cachedUsers: CachedUsers;
  readonly onChangeConfig: (updater: (prev: ExtensionConfig) => ExtensionConfig) => void;
  readonly onNotificationHealthChange: (health: NotificationHealth) => void;
  readonly onGroupsSynced: (cachedGroups: CachedGroups) => void;
  readonly onUsersSynced: (cachedUsers: CachedUsers) => void;
}

const PRIORITY_ROWS: readonly { readonly key: PriorityKey; readonly label: string }[] = [
  { key: '1', label: 'P1' },
  { key: '2', label: 'P2' },
  { key: '3', label: 'P3' },
  { key: '4', label: 'P4' },
  { key: '5', label: 'P5' },
];

const SIREN_PROFILES = SOUND_PROFILE_CATALOG.filter((profile) => profile.category === 'siren');
const CHIME_PROFILES = SOUND_PROFILE_CATALOG.filter((profile) => profile.category === 'chime');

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

const ACK_TARGET_STATES: readonly { readonly value: AckTargetState; readonly label: string }[] = [
  { value: 'keep', label: 'Leave state unchanged' },
  { value: 'inProgress', label: 'In Progress (inProgress)' },
  { value: 'assignedToIndividual', label: 'Assigned to Individual (assignedToIndividual)' },
  { value: 'assignedToTeam', label: 'Assigned to Team (assignedToTeam)' },
  { value: 'onHold', label: 'On Hold (onHold)' },
  { value: 'unassigned', label: 'Unassigned (unassigned)' },
  { value: 'resolved', label: 'Resolved (resolved)' },
  { value: 'closed', label: 'Closed (closed)' },
];

interface SelectOption {
  readonly value: string;
  readonly label: string;
}

function buildAckGroupOptions(
  groups: readonly OcmGroup[],
  teamAliases: Readonly<Record<string, string>>,
): readonly SelectOption[] {
  const options: SelectOption[] = [];
  const seen = new Set<string>();

  for (const group of groups) {
    const rawId = group.id?.trim() ?? '';
    const value = rawId.length > 0 ? rawId : group.name.trim();
    if (value.length === 0 || seen.has(value.toLowerCase())) {
      continue;
    }
    seen.add(value.toLowerCase());
    const trimmedLabel = group.label?.trim() ?? '';
    const displayLabel = trimmedLabel.length > 0 ? trimmedLabel : group.name;
    options.push({
      value,
      label: displayLabel !== value ? `${displayLabel} (${value})` : value,
    });
  }

  for (const [key, alias] of Object.entries(teamAliases)) {
    const trimmedKey = key.trim();
    if (trimmedKey.length === 0 || seen.has(trimmedKey.toLowerCase())) {
      continue;
    }
    seen.add(trimmedKey.toLowerCase());
    const trimmedAlias = alias.trim();
    options.push({
      value: trimmedKey,
      label:
        trimmedAlias.length > 0 && trimmedAlias !== trimmedKey
          ? `${trimmedAlias} (${trimmedKey})`
          : trimmedKey,
    });
  }

  return options;
}

function formatUserOption(user: OcmUserSummary): SelectOption {
  const cleanName = user.fullName.trim();
  return {
    value: user.id,
    label: cleanName.length > 0 && cleanName !== user.id ? `${cleanName} (${user.id})` : user.id,
  };
}

function buildGroupedAckUserOptions(
  users: readonly OcmUserSummary[],
  groups: readonly OcmGroup[],
  teamAction: AckFieldAction,
  teamId: string,
): {
  readonly groupMembers: readonly SelectOption[];
  readonly allOtherUsers: readonly SelectOption[];
} {
  const trimmedTeam = teamId.trim();
  if (teamAction !== 'assign' || trimmedTeam.length === 0) {
    return {
      groupMembers: [],
      allOtherUsers: users.map(formatUserOption),
    };
  }

  const lowerTeam = trimmedTeam.toLowerCase();
  const selectedGroup = groups.find(
    (g) => g.id?.trim().toLowerCase() === lowerTeam || g.name.trim().toLowerCase() === lowerTeam,
  );

  const matchingGroupKeys = new Set<string>([lowerTeam]);
  if (selectedGroup !== undefined) {
    const gid = selectedGroup.id?.trim().toLowerCase() ?? '';
    if (gid.length > 0) {
      matchingGroupKeys.add(gid);
    }
    matchingGroupKeys.add(selectedGroup.name.trim().toLowerCase());
  }

  const groupMemberStrings = new Set<string>();
  for (const member of selectedGroup?.users ?? []) {
    const clean = member.trim().toLowerCase();
    if (clean.length > 0) {
      groupMemberStrings.add(clean);
    }
  }

  const groupMembers: SelectOption[] = [];
  const allOtherUsers: SelectOption[] = [];
  const seenGroupOptionLower = new Set<string>();

  for (const user of users) {
    const userGroupHit = user.groups.some((gid) => matchingGroupKeys.has(gid.trim().toLowerCase()));
    const userCandidateIds = [
      user.id.trim().toLowerCase(),
      user.emailAddress.trim().toLowerCase(),
      ...(user.altEmailAddress !== undefined ? [user.altEmailAddress.trim().toLowerCase()] : []),
    ];
    const groupUserHit = userCandidateIds.some(
      (cid) => cid.length > 0 && groupMemberStrings.has(cid),
    );

    const opt = formatUserOption(user);
    if (userGroupHit || groupUserHit) {
      groupMembers.push(opt);
      for (const cid of userCandidateIds) {
        if (cid.length > 0) {
          seenGroupOptionLower.add(cid);
        }
      }
    } else {
      allOtherUsers.push(opt);
    }
  }

  // Fallback: include group.users strings not already present in cachedUsers
  for (const member of selectedGroup?.users ?? []) {
    const clean = member.trim();
    const lower = clean.toLowerCase();
    if (clean.length > 0 && !seenGroupOptionLower.has(lower)) {
      seenGroupOptionLower.add(lower);
      groupMembers.push({ value: clean, label: clean });
    }
  }

  return { groupMembers, allOtherUsers };
}

function renderGroupedUserOptions(
  pickerGroups: {
    readonly groupMembers: readonly SelectOption[];
    readonly allOtherUsers: readonly SelectOption[];
  },
  keyPrefix: string,
) {
  return (
    <>
      <option value="">Select a user…</option>
      {pickerGroups.groupMembers.length > 0 && (
        <optgroup label="Selected Group Members">
          {pickerGroups.groupMembers.map((opt) => (
            <option key={`${keyPrefix}-grp-${opt.value}`} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </optgroup>
      )}
      {pickerGroups.allOtherUsers.length > 0 && (
        <optgroup label="All Synced Users">
          {pickerGroups.allOtherUsers.map((opt) => (
            <option key={`${keyPrefix}-usr-${opt.value}`} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </optgroup>
      )}
    </>
  );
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
  cachedGroups,
  cachedUsers,
  onChangeConfig,
  onNotificationHealthChange,
  onGroupsSynced,
  onUsersSynced,
}: AlertsTabProps) {
  const [pickedGuideOs, setPickedGuideOs] = useState<OsResolutionGuide['os'] | null>(null);
  const selectedGuideOs = pickedGuideOs ?? getOsGuide(notificationHealth.platform).os;
  const [isCheckingHealth, setIsCheckingHealth] = useState<boolean>(false);
  const [isRunningDeliveryTest, setIsRunningDeliveryTest] = useState<boolean>(false);
  const [awaitingDeliveryConfirm, setAwaitingDeliveryConfirm] = useState<boolean>(false);
  const [deliveryMessage, setDeliveryMessage] = useState<string | null>(null);
  const [copiedCommand, setCopiedCommand] = useState<string | null>(null);
  const [activePreviewKey, setActivePreviewKey] = useState<string | null>(null);
  const [simulateStatus, setSimulateStatus] = useState<string | null>(null);
  const [isSyncingGroups, setIsSyncingGroups] = useState<boolean>(false);
  const [ackGroupsFeedback, setAckGroupsFeedback] = useState<{
    readonly ok: boolean;
    readonly warn?: boolean;
    readonly message: string;
  } | null>(null);
  const [isSyncingUsers, setIsSyncingUsers] = useState<boolean>(false);
  const [ackUsersFeedback, setAckUsersFeedback] = useState<{
    readonly ok: boolean;
    readonly warn?: boolean;
    readonly message: string;
  } | null>(null);

  const sirenTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const copyTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const autoSyncedUsersKeyRef = useRef<string | null>(null);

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
    const base = config.apiBaseUrl.trim();
    const keyName = config.apiKeyName.trim();
    if (
      config.ackBehavior.mode !== 'ibm_update' ||
      cachedUsers.status !== 'idle' ||
      cachedUsers.users.length > 0 ||
      base.length === 0 ||
      keyName.length === 0
    ) {
      return;
    }
    const syncKey = `${base}|${keyName}`;
    if (autoSyncedUsersKeyRef.current === syncKey) {
      return;
    }
    autoSyncedUsersKeyRef.current = syncKey;
    let cancelled = false;
    void sendExtensionRequest({ type: 'SYNC_USERS' }).then((res) => {
      if (!cancelled && res.ok && res.type === 'SYNC_USERS') {
        onUsersSynced(res.cachedUsers);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [
    config.ackBehavior.mode,
    config.apiBaseUrl,
    config.apiKeyName,
    cachedUsers.status,
    cachedUsers.users.length,
    onUsersSynced,
  ]);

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

  const inferredUser = useMemo(
    () => inferUserFromApiKey(config.apiKeyName, cachedUsers.users, cachedGroups.groups),
    [config.apiKeyName, cachedUsers.users, cachedGroups.groups],
  );

  const resolvedCurrentUser = useMemo(
    () => resolveCurrentUserId(config, cachedUsers.users, cachedGroups.groups),
    [config, cachedUsers.users, cachedGroups.groups],
  );

  const currentUserDisplay =
    resolvedCurrentUser !== null
      ? resolvedCurrentUser.fullName !== undefined && resolvedCurrentUser.fullName.length > 0
        ? `${resolvedCurrentUser.fullName} (${resolvedCurrentUser.userId})`
        : resolvedCurrentUser.userId
      : 'not set';

  const ackGroupOptions = useMemo(
    () => buildAckGroupOptions(cachedGroups.groups, config.teamAliases),
    [cachedGroups.groups, config.teamAliases],
  );

  const ackUserPickerGroups = useMemo(
    () =>
      buildGroupedAckUserOptions(
        cachedUsers.users,
        cachedGroups.groups,
        config.ackBehavior.teamAction,
        config.ackBehavior.teamId,
      ),
    [
      cachedUsers.users,
      cachedGroups.groups,
      config.ackBehavior.teamAction,
      config.ackBehavior.teamId,
    ],
  );

  const ackPayloadPreview = useMemo(
    () => buildIncidentUpdatePayload(config.ackBehavior, resolvedCurrentUser?.userId),
    [config.ackBehavior, resolvedCurrentUser],
  );

  const ackTransitionWarnings = useMemo(
    () => getAckBehaviorTransitionWarnings(config.ackBehavior),
    [config.ackBehavior],
  );

  const updateAckBehavior = (patch: Partial<AckBehaviorConfig>): void => {
    onChangeConfig((prev) => ({
      ...prev,
      ackBehavior: {
        ...prev.ackBehavior,
        ...patch,
      },
    }));
  };

  const handleAckSyncGroups = async (): Promise<void> => {
    setIsSyncingGroups(true);
    setAckGroupsFeedback(null);
    try {
      const res = await sendExtensionRequest({ type: 'SYNC_GROUPS' });
      if (!res.ok) {
        setAckGroupsFeedback({ ok: false, message: `Error: ${res.error}` });
        return;
      }
      if (res.type === 'SYNC_GROUPS') {
        onGroupsSynced(res.cachedGroups);
        if (res.cachedGroups.status === 'ok') {
          setAckGroupsFeedback({
            ok: true,
            message: `Synced ${String(res.cachedGroups.groups.length)} groups (${String(res.latencyMs)}ms)`,
          });
        } else if (res.cachedGroups.status === 'forbidden') {
          const detail = res.cachedGroups.errorMessage;
          setAckGroupsFeedback({
            ok: false,
            warn: true,
            message:
              detail !== undefined && detail !== null && detail.length > 0
                ? detail
                : '403: enable public.groups scope on API key',
          });
        } else {
          const detail = res.cachedGroups.errorMessage;
          setAckGroupsFeedback({
            ok: false,
            message: `Error: ${detail !== undefined && detail !== null && detail.length > 0 ? detail : 'Group sync failed'}`,
          });
        }
      }
    } finally {
      setIsSyncingGroups(false);
    }
  };

  const handleAckSyncUsers = async (): Promise<void> => {
    setIsSyncingUsers(true);
    setAckUsersFeedback(null);
    try {
      const res = await sendExtensionRequest({ type: 'SYNC_USERS' });
      if (!res.ok) {
        setAckUsersFeedback({ ok: false, message: `Error: ${res.error}` });
        return;
      }
      if (res.type === 'SYNC_USERS') {
        onUsersSynced(res.cachedUsers);
        const nextInferred = inferUserFromApiKey(
          config.apiKeyName,
          res.cachedUsers.users,
          cachedGroups.groups,
        );
        if (nextInferred !== null) {
          onChangeConfig((prev) =>
            prev.ackBehavior.owner.trim() === ''
              ? { ...prev, ackBehavior: { ...prev.ackBehavior, owner: nextInferred.userId } }
              : prev,
          );
        }

        if (res.cachedUsers.status === 'ok') {
          setAckUsersFeedback({
            ok: true,
            message: `Synced ${String(res.cachedUsers.users.length)} users (${String(res.latencyMs)}ms)`,
          });
        } else if (res.cachedUsers.status === 'forbidden') {
          const detail = res.cachedUsers.errorMessage;
          setAckUsersFeedback({
            ok: false,
            warn: true,
            message:
              detail !== undefined && detail !== null && detail.length > 0
                ? detail
                : '403: API key lacks public.users / an.all scope.',
          });
        } else {
          const detail = res.cachedUsers.errorMessage;
          setAckUsersFeedback({
            ok: false,
            message: `Error: ${detail !== undefined && detail !== null && detail.length > 0 ? detail : 'User sync failed'}`,
          });
        }
      }
    } finally {
      setIsSyncingUsers(false);
    }
  };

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

  const stopActivePreview = async (): Promise<void> => {
    if (sirenTimeoutRef.current !== null) {
      clearTimeout(sirenTimeoutRef.current);
      sirenTimeoutRef.current = null;
    }
    setActivePreviewKey(null);
    await sendExtensionRequest({ type: 'STOP_SIREN' });
  };

  const handleToggleSoundPreview = async (
    previewKey: string,
    opts: {
      readonly priority: Priority;
      readonly soundProfile: AlertProfile;
      readonly volume: number;
      readonly loop: boolean;
    },
  ): Promise<void> => {
    if (activePreviewKey === previewKey) {
      await stopActivePreview();
      return;
    }

    if (sirenTimeoutRef.current !== null) {
      clearTimeout(sirenTimeoutRef.current);
      sirenTimeoutRef.current = null;
    }

    if (opts.soundProfile === 'none') {
      setActivePreviewKey(null);
      await sendExtensionRequest({ type: 'STOP_SIREN' });
      return;
    }

    const res = await sendExtensionRequest({
      type: 'PLAY_SIREN',
      priority: opts.priority,
      soundProfile: opts.soundProfile,
      volume: opts.volume,
      loop: opts.loop,
    });
    if (res.ok) {
      setActivePreviewKey(previewKey);
      sirenTimeoutRef.current = setTimeout(() => {
        sirenTimeoutRef.current = null;
        setActivePreviewKey((curr) => (curr === previewKey ? null : curr));
        void sendExtensionRequest({ type: 'STOP_SIREN' });
      }, 3000);
    }
  };

  const handleToggleFooterSirenPreview = async (): Promise<void> => {
    if (activePreviewKey !== null) {
      await stopActivePreview();
      return;
    }
    const p1Profile = config.priorityAlertMatrix['1'].soundProfile;
    await handleToggleSoundPreview('footer-siren', {
      priority: 1,
      soundProfile: p1Profile !== 'none' ? p1Profile : defaultSoundProfileForPriority(1),
      volume: config.volume,
      loop: false,
    });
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
                      setPickedGuideOs(tab.os);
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

      {/* Acknowledge Button Behavior */}
      <div
        data-testid="ack-behavior-panel"
        className="border rounded-[4px] divide-y"
        style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline-strong)' }}
      >
        <div className="p-3.5 space-y-2.5">
          <div>
            <h3 className="text-xs font-semibold">Acknowledge Button Behavior</h3>
            <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
              Choose whether clicking Acknowledge only silences ShiftAlert locally or also updates
              the incident in IBM On-Call Manager.
            </p>
          </div>

          <fieldset className="space-y-2">
            <legend className="text-xs font-medium" style={{ color: 'var(--ext-fg-2)' }}>
              ACK Action Mode
            </legend>
            <div className="space-y-1.5 text-xs">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="radio"
                  name="ack-behavior-mode"
                  data-testid="ack-mode-local"
                  value="local_only"
                  checked={config.ackBehavior.mode === 'local_only'}
                  onChange={() => {
                    updateAckBehavior({ mode: 'local_only' });
                  }}
                />
                <span>Local only (silence alarm &amp; clear badge)</span>
              </label>

              <div className="space-y-0.5">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="radio"
                    name="ack-behavior-mode"
                    data-testid="ack-mode-ibm"
                    value="ibm_update"
                    checked={config.ackBehavior.mode === 'ibm_update'}
                    onChange={() => {
                      updateAckBehavior({ mode: 'ibm_update' });
                    }}
                  />
                  <span>Update incident in IBM On-Call Manager + silence locally</span>
                </label>
                <p className="pl-5 text-[11px]" style={{ color: 'var(--ext-muted)' }}>
                  Sends <code className="font-mono-ops">POST /api/incimgmt/v1/{'{id}'}</code>{' '}
                  (requires <code className="font-mono-ops">cem.incidents.edit_incidents</code> API
                  key feature).
                </p>
              </div>
            </div>
          </fieldset>
        </div>

        {config.ackBehavior.mode === 'ibm_update' && (
          <div className="p-3.5 space-y-4 text-xs" style={{ background: 'var(--ext-bg)' }}>
            {/* 1. Target Incident State & optional Resolution Code */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label htmlFor="ack-target-state" className="block font-medium">
                  Target incident state on acknowledge
                </label>
                <select
                  id="ack-target-state"
                  data-testid="ack-target-state"
                  value={config.ackBehavior.targetState}
                  onChange={(e) => {
                    const nextState = e.target.value as AckTargetState;
                    updateAckBehavior({
                      targetState: nextState,
                      ...(nextState !== 'resolved' && nextState !== 'closed'
                        ? { resolutionCode: '' }
                        : {}),
                    });
                  }}
                  className="w-full px-2.5 py-1.5 rounded-[4px] font-mono-ops text-xs border outline-none"
                  style={{
                    background: 'var(--ext-input)',
                    borderColor: 'var(--ext-hairline-strong)',
                    color: 'var(--ext-fg)',
                  }}
                >
                  {ACK_TARGET_STATES.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              {(config.ackBehavior.targetState === 'resolved' ||
                config.ackBehavior.targetState === 'closed') && (
                <div className="space-y-1">
                  <label htmlFor="ack-resolution-code" className="block font-medium">
                    Resolution code
                  </label>
                  <select
                    id="ack-resolution-code"
                    data-testid="ack-resolution-code"
                    value={config.ackBehavior.resolutionCode}
                    onChange={(e) => {
                      updateAckBehavior({
                        resolutionCode: e.target.value as IncidentResolutionCode,
                      });
                    }}
                    className="w-full px-2.5 py-1.5 rounded-[4px] font-mono-ops text-xs border outline-none"
                    style={{
                      background: 'var(--ext-input)',
                      borderColor: 'var(--ext-hairline-strong)',
                      color: 'var(--ext-fg)',
                    }}
                  >
                    <option value="">Standard (empty)</option>
                    <option value="rejected">Rejected</option>
                  </select>
                </div>
              )}
            </div>

            {/* 2. Assign Group on Acknowledge */}
            <div className="space-y-2 pt-2 border-t" style={{ borderColor: 'var(--ext-hairline)' }}>
              <div className="flex flex-wrap items-end justify-between gap-2">
                <div className="space-y-1 min-w-[220px]">
                  <label htmlFor="ack-team-action" className="block font-medium">
                    Group assignment on acknowledge
                  </label>
                  <select
                    id="ack-team-action"
                    data-testid="ack-team-action"
                    value={config.ackBehavior.teamAction}
                    onChange={(e) => {
                      updateAckBehavior({ teamAction: e.target.value as AckFieldAction });
                    }}
                    className="w-full px-2.5 py-1.5 rounded-[4px] text-xs border outline-none"
                    style={{
                      background: 'var(--ext-input)',
                      borderColor: 'var(--ext-hairline-strong)',
                      color: 'var(--ext-fg)',
                    }}
                  >
                    <option value="keep">Keep current group</option>
                    <option value="assign">Assign to group</option>
                    <option value="clear">Clear group (-)</option>
                  </select>
                </div>

                {config.ackBehavior.teamAction === 'assign' && (
                  <button
                    type="button"
                    data-testid="ack-sync-groups"
                    disabled={isSyncingGroups}
                    onClick={() => {
                      void handleAckSyncGroups();
                    }}
                    className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-50"
                    style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
                  >
                    {isSyncingGroups ? 'Syncing…' : 'Sync Groups'}
                  </button>
                )}
              </div>

              {config.ackBehavior.teamAction === 'assign' && (
                <div className="space-y-2">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1">
                      <label htmlFor="ack-team-select" className="block font-medium">
                        Target group for acknowledge
                      </label>
                      <select
                        id="ack-team-select"
                        data-testid="ack-team-select"
                        value={
                          ackGroupOptions.some((o) => o.value === config.ackBehavior.teamId)
                            ? config.ackBehavior.teamId
                            : ''
                        }
                        onChange={(e) => {
                          updateAckBehavior({ teamId: e.target.value });
                        }}
                        className="w-full px-2.5 py-1.5 rounded-[4px] text-xs border outline-none"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      >
                        <option value="">Select a group…</option>
                        {ackGroupOptions.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="ack-team-input" className="block font-medium">
                        Target group ID
                      </label>
                      <input
                        id="ack-team-input"
                        type="text"
                        data-testid="ack-team-input"
                        value={config.ackBehavior.teamId}
                        placeholder="Group GUID or legacy name"
                        onChange={(e) => {
                          updateAckBehavior({ teamId: e.target.value });
                        }}
                        className="w-full px-2.5 py-1.5 rounded-[4px] font-mono-ops text-xs border outline-none"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      />
                    </div>
                  </div>

                  {ackGroupsFeedback !== null && (
                    <div
                      role="status"
                      className="text-xs font-mono-ops"
                      style={{
                        color: ackGroupsFeedback.ok
                          ? 'var(--ext-ok)'
                          : ackGroupsFeedback.warn === true
                            ? 'var(--ext-warn)'
                            : 'var(--ext-urgent)',
                      }}
                    >
                      {ackGroupsFeedback.message}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* 3. Assign User (Owner) on Acknowledge */}
            <div className="space-y-2 pt-2 border-t" style={{ borderColor: 'var(--ext-hairline)' }}>
              <div className="flex flex-wrap items-end justify-between gap-2">
                <div className="space-y-1 min-w-[260px]">
                  <label htmlFor="ack-owner-action" className="block font-medium">
                    Owner assignment on acknowledge
                  </label>
                  <select
                    id="ack-owner-action"
                    data-testid="ack-owner-action"
                    value={config.ackBehavior.ownerAction}
                    onChange={(e) => {
                      const nextOwnerAction = e.target.value as AckOwnerAction;
                      if (
                        nextOwnerAction === 'assign' &&
                        config.ackBehavior.owner.trim() === '' &&
                        inferredUser !== null
                      ) {
                        updateAckBehavior({
                          ownerAction: nextOwnerAction,
                          owner: inferredUser.userId,
                        });
                        return;
                      }
                      updateAckBehavior({ ownerAction: nextOwnerAction });
                    }}
                    className="w-full px-2.5 py-1.5 rounded-[4px] text-xs border outline-none"
                    style={{
                      background: 'var(--ext-input)',
                      borderColor: 'var(--ext-hairline-strong)',
                      color: 'var(--ext-fg)',
                    }}
                  >
                    <option value="keep">Keep current owner</option>
                    <option value="current_user">
                      Assign to current user ({currentUserDisplay})
                    </option>
                    <option value="assign">Assign to specific user</option>
                    <option value="clear">Clear owner (-)</option>
                  </select>
                </div>

                {(config.ackBehavior.ownerAction === 'current_user' ||
                  config.ackBehavior.ownerAction === 'assign') && (
                  <div className="flex flex-wrap items-center gap-2">
                    {config.ackBehavior.ownerAction === 'assign' && inferredUser !== null && (
                      <button
                        type="button"
                        data-testid="ack-prefill-user"
                        onClick={() => {
                          updateAckBehavior({ owner: inferredUser.userId });
                        }}
                        className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer"
                        style={{
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      >
                        Prefill from API Key
                      </button>
                    )}
                    {config.ackBehavior.ownerAction === 'current_user' &&
                      inferredUser !== null &&
                      config.currentUserId !== inferredUser.userId && (
                        <button
                          type="button"
                          data-testid="ack-prefill-user"
                          onClick={() => {
                            onChangeConfig((prev) => ({
                              ...prev,
                              currentUserId: inferredUser.userId,
                            }));
                          }}
                          className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer"
                          style={{
                            borderColor: 'var(--ext-hairline-strong)',
                            color: 'var(--ext-fg)',
                          }}
                        >
                          Prefill from API Key
                        </button>
                      )}
                    <button
                      type="button"
                      data-testid="ack-sync-users"
                      disabled={isSyncingUsers}
                      onClick={() => {
                        void handleAckSyncUsers();
                      }}
                      className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-50"
                      style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
                    >
                      {isSyncingUsers ? 'Syncing…' : 'Sync Users'}
                    </button>
                  </div>
                )}
              </div>

              {config.ackBehavior.ownerAction === 'current_user' && (
                <div
                  data-testid="ack-current-user-panel"
                  className="p-2.5 rounded-[4px] border space-y-2"
                  style={{
                    background: 'var(--ext-surface)',
                    borderColor: 'var(--ext-hairline)',
                  }}
                >
                  <p
                    data-testid="ack-current-user-status"
                    className="text-xs font-mono-ops"
                    style={{
                      color:
                        resolvedCurrentUser !== null
                          ? 'var(--ext-ok)'
                          : cachedUsers.status === 'forbidden'
                            ? 'var(--ext-warn)'
                            : 'var(--ext-muted)',
                    }}
                  >
                    {resolvedCurrentUser !== null
                      ? `Current user: ${currentUserDisplay} (${resolvedCurrentUser.source === 'configured' ? 'saved in Connection & Shift' : 'auto-matched from API key'})`
                      : cachedUsers.status === 'forbidden'
                        ? 'Current user is not set yet (Users API returned 403 — enter your IBM user email below or in Connection & Shift).'
                        : 'Current user is not set yet. Select your IBM user below or in Connection & Shift.'}
                  </p>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1">
                      <label htmlFor="ack-current-user-select" className="block font-medium">
                        Pick current user
                      </label>
                      <select
                        id="ack-current-user-select"
                        data-testid="ack-current-user-select"
                        value={
                          ackUserPickerGroups.groupMembers.some(
                            (o) => o.value === config.currentUserId,
                          ) ||
                          ackUserPickerGroups.allOtherUsers.some(
                            (o) => o.value === config.currentUserId,
                          )
                            ? config.currentUserId
                            : ''
                        }
                        onChange={(e) => {
                          const currentUserId = e.target.value;
                          onChangeConfig((prev) => ({ ...prev, currentUserId }));
                        }}
                        className="w-full px-2.5 py-1.5 rounded-[4px] text-xs border outline-none"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      >
                        {renderGroupedUserOptions(ackUserPickerGroups, 'curr')}
                      </select>
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="ack-current-user-input" className="block font-medium">
                        Current user ID
                      </label>
                      <input
                        id="ack-current-user-input"
                        type="text"
                        data-testid="ack-current-user-input"
                        value={config.currentUserId}
                        placeholder="john.doe@example.com"
                        onChange={(e) => {
                          const currentUserId = e.target.value;
                          onChangeConfig((prev) => ({ ...prev, currentUserId }));
                        }}
                        className="w-full px-2.5 py-1.5 rounded-[4px] font-mono-ops text-xs border outline-none"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      />
                    </div>
                  </div>
                </div>
              )}

              {config.ackBehavior.ownerAction === 'assign' && (
                <div className="space-y-2">
                  <p
                    data-testid="ack-user-prefill-hint"
                    className="text-xs font-mono-ops"
                    style={{
                      color:
                        inferredUser !== null
                          ? 'var(--ext-ok)'
                          : cachedUsers.status === 'forbidden'
                            ? 'var(--ext-warn)'
                            : 'var(--ext-muted)',
                    }}
                  >
                    {inferredUser !== null
                      ? `Auto-matched from API key: ${inferredUser.userId}`
                      : cachedUsers.status === 'forbidden'
                        ? 'Users API returned 403 (requires public.users scope). Enter your IBM user email manually.'
                        : 'IBM API keys do not expose a whoami endpoint. Use Sync Users to pick from IBM On-Call Manager or enter your user ID (email).'}
                  </p>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1">
                      <label htmlFor="ack-owner-select" className="block font-medium">
                        Pick user from IBM On-Call Manager
                      </label>
                      <select
                        id="ack-owner-select"
                        data-testid="ack-owner-select"
                        value={
                          ackUserPickerGroups.groupMembers.some(
                            (o) => o.value === config.ackBehavior.owner,
                          ) ||
                          ackUserPickerGroups.allOtherUsers.some(
                            (o) => o.value === config.ackBehavior.owner,
                          )
                            ? config.ackBehavior.owner
                            : ''
                        }
                        onChange={(e) => {
                          updateAckBehavior({ owner: e.target.value });
                        }}
                        className="w-full px-2.5 py-1.5 rounded-[4px] text-xs border outline-none"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      >
                        {renderGroupedUserOptions(ackUserPickerGroups, 'owner')}
                      </select>
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="ack-owner-input" className="block font-medium">
                        Target owner user ID
                      </label>
                      <input
                        id="ack-owner-input"
                        type="text"
                        data-testid="ack-owner-input"
                        value={config.ackBehavior.owner}
                        placeholder="jane.doe@example.com"
                        onChange={(e) => {
                          updateAckBehavior({ owner: e.target.value });
                        }}
                        className="w-full px-2.5 py-1.5 rounded-[4px] font-mono-ops text-xs border outline-none"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      />
                    </div>
                  </div>
                </div>
              )}

              {(config.ackBehavior.ownerAction === 'current_user' ||
                config.ackBehavior.ownerAction === 'assign') &&
                ackUsersFeedback !== null && (
                  <div
                    role="status"
                    className="text-xs font-mono-ops"
                    style={{
                      color: ackUsersFeedback.ok
                        ? 'var(--ext-ok)'
                        : ackUsersFeedback.warn === true
                          ? 'var(--ext-warn)'
                          : 'var(--ext-urgent)',
                    }}
                  >
                    {ackUsersFeedback.message}
                  </div>
                )}
            </div>

            {/* 4. Live Payload Preview */}
            <div className="space-y-1 pt-2 border-t" style={{ borderColor: 'var(--ext-hairline)' }}>
              <span className="font-medium" style={{ color: 'var(--ext-muted)' }}>
                Payload Preview
              </span>
              <div
                data-testid="ack-payload-preview"
                role="status"
                className="p-2 rounded-[4px] border font-mono-ops text-xs break-all"
                style={{
                  background: 'var(--ext-surface)',
                  borderColor: ackPayloadPreview.ok ? 'var(--ext-hairline)' : 'var(--ext-urgent)',
                  color: ackPayloadPreview.ok ? 'var(--ext-fg-2)' : 'var(--ext-urgent)',
                }}
              >
                {ackPayloadPreview.ok
                  ? `POST /api/incimgmt/v1/{id} → ${JSON.stringify(ackPayloadPreview.payload)}`
                  : ackPayloadPreview.error}
              </div>

              {ackPayloadPreview.ok && ackTransitionWarnings.length > 0 && (
                <div
                  data-testid="ack-transition-warnings"
                  role="status"
                  className="p-2.5 rounded-[4px] border text-xs space-y-1.5"
                  style={{
                    background: 'var(--ext-warn-wash)',
                    borderColor: 'var(--ext-warn)',
                    color: 'var(--ext-warn)',
                  }}
                >
                  {ackTransitionWarnings.map((warning) => (
                    <p key={warning.code} className="leading-snug">
                      {warning.message}
                    </p>
                  ))}
                  {ackTransitionWarnings.some((w) => w.code === 'missing_owner_for_state') && (
                    <div>
                      <button
                        type="button"
                        data-testid="ack-quickfix-current-user"
                        onClick={() => {
                          updateAckBehavior({ ownerAction: 'current_user' });
                        }}
                        className="px-2 py-1 rounded-[4px] border text-xs font-medium cursor-pointer"
                        style={{
                          background: 'var(--ext-surface)',
                          borderColor: 'var(--ext-warn)',
                          color: 'var(--ext-fg)',
                        }}
                      >
                        Use Current User as Owner
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* 5. Fallback Checkbox */}
            <label className="inline-flex items-center gap-2 cursor-pointer pt-1">
              <input
                type="checkbox"
                data-testid="ack-silence-on-error"
                checked={config.ackBehavior.silenceLocallyOnApiError}
                onChange={(e) => {
                  updateAckBehavior({ silenceLocallyOnApiError: e.target.checked });
                }}
              />
              <span>Still silence alarm locally if IBM update fails</span>
            </label>
          </div>
        )}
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
                    <div className="flex items-center gap-1.5">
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
                        <optgroup label="Sirens">
                          {SIREN_PROFILES.map((profile) => (
                            <option key={profile.id} value={profile.id}>
                              {profile.label}
                            </option>
                          ))}
                        </optgroup>
                        <optgroup label="Chimes & Pings">
                          {CHIME_PROFILES.map((profile) => (
                            <option key={profile.id} value={profile.id}>
                              {profile.label}
                            </option>
                          ))}
                        </optgroup>
                        <option value="none">None (Silent)</option>
                      </select>
                      <button
                        type="button"
                        data-testid={`play-priority-sound-${row.key}`}
                        aria-label={`Test ${row.label} sound`}
                        aria-pressed={activePreviewKey === `priority-${row.key}`}
                        disabled={setting.soundProfile === 'none'}
                        onClick={() => {
                          const prio = Number(row.key) as Priority;
                          void handleToggleSoundPreview(`priority-${row.key}`, {
                            priority: prio,
                            soundProfile: setting.soundProfile,
                            volume: Math.max(0.25, config.volume),
                            loop: isLoopingSoundProfile(setting.soundProfile),
                          });
                        }}
                        className="px-2 py-1 rounded-[4px] border text-xs font-sans font-medium cursor-pointer disabled:opacity-40"
                        style={{
                          borderColor:
                            activePreviewKey === `priority-${row.key}`
                              ? 'var(--ext-urgent)'
                              : 'var(--ext-hairline-strong)',
                          color:
                            activePreviewKey === `priority-${row.key}`
                              ? 'var(--ext-urgent)'
                              : 'var(--ext-fg-2)',
                        }}
                      >
                        {activePreviewKey === `priority-${row.key}` ? 'Stop' : 'Play'}
                      </button>
                    </div>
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

      {/* Siren & Sound Library (Test Each Sound) */}
      <div
        data-testid="siren-library-panel"
        className="border rounded-[4px] divide-y"
        style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline-strong)' }}
      >
        <div className="px-3.5 py-2.5 flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold">
              Siren &amp; Sound Library (Test &amp; Preview)
            </h3>
            <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
              Preview each Web Audio siren or chime for 3 seconds before assigning it to P1–P5.
            </p>
          </div>
          <span className="font-mono-ops text-[11px]" style={{ color: 'var(--ext-muted)' }}>
            {String(SIREN_PROFILES.length)} sirens · {String(CHIME_PROFILES.length)} chimes
          </span>
        </div>

        <div className="divide-y" style={{ borderColor: 'var(--ext-hairline)' }}>
          {SOUND_PROFILE_CATALOG.map((profile) => {
            const previewKey = `lib-${profile.id}`;
            const isPlaying = activePreviewKey === previewKey;
            return (
              <div
                key={profile.id}
                className="px-3.5 py-2 flex items-center justify-between gap-3 text-xs"
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium" style={{ color: 'var(--ext-fg)' }}>
                      {profile.label}
                    </span>
                    <span
                      className="font-mono-ops text-[11px] uppercase px-1.5 py-0.5 rounded-[3px] border"
                      style={{
                        borderColor: 'var(--ext-hairline-strong)',
                        color:
                          profile.category === 'siren' ? 'var(--ext-urgent)' : 'var(--ext-muted)',
                      }}
                    >
                      {profile.category === 'siren' ? 'SIREN' : 'CHIME'}
                    </span>
                  </div>
                  <p className="text-xs truncate" style={{ color: 'var(--ext-muted)' }}>
                    {profile.description}
                  </p>
                </div>

                <button
                  type="button"
                  data-testid={`test-sound-${profile.id}`}
                  aria-label={isPlaying ? `Stop ${profile.label}` : `Play ${profile.label}`}
                  aria-pressed={isPlaying}
                  onClick={() => {
                    void handleToggleSoundPreview(previewKey, {
                      priority: 1,
                      soundProfile: profile.id,
                      volume: Math.max(0.25, config.volume),
                      loop: profile.defaultLoop,
                    });
                  }}
                  className="shrink-0 px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer"
                  style={
                    isPlaying
                      ? {
                          borderColor: 'var(--ext-urgent)',
                          color: 'var(--ext-urgent)',
                        }
                      : {
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }
                  }
                >
                  {isPlaying ? 'Stop' : 'Play'}
                </button>
              </div>
            );
          })}
        </div>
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
            void handleToggleFooterSirenPreview();
          }}
          className="px-3 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer"
          style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
        >
          {activePreviewKey !== null ? 'Stop Siren' : 'Preview Siren (3s)'}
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
