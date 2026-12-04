import type { ChromeAdapters } from '../shared/chrome-adapters.js';
import {
  AlertProfileSchema,
  isLoopingSoundProfile,
  resolveIncidentWebUrl,
} from '../shared/schemas.js';
import type { StorageRepository } from '../shared/storage.js';
import {
  getPriorityAlertSetting,
  type AlertProfile,
  type AlertRuleAction,
  type ExtensionConfig,
  type Incident,
  type LocalIncidentRecord,
  type Priority,
  type WatchdogState,
} from '../shared/types.js';
import {
  countUnacknowledgedIncidents,
  isSnoozedAt,
  SIMULATED_INCIDENT_PREFIX,
  type AlertTriggerReason,
  type DiffAlertEvent,
} from './diff-engine.js';

export const INCIDENT_NOTIFICATION_PREFIX = 'ocm-incident:';
export const WATCHDOG_NOTIFICATION_ID = 'ocm-watchdog-alert';
export const MAX_NOTIFICATION_TITLE_LENGTH = 120;
export const MAX_NOTIFICATION_MESSAGE_LENGTH = 250;

// eslint-disable-next-line no-control-regex
const NOTIFICATION_CONTROL_CHAR_REGEX = /[\u0000-\u001F\u007F]+/g;

/**
 * Strips ASCII control characters, collapses whitespace, and bounds notification text length.
 */
export function sanitizeNotificationText(raw: string, maxLength: number): string {
  const cleaned = raw.replace(NOTIFICATION_CONTROL_CHAR_REGEX, ' ').replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLength) {
    return cleaned;
  }
  return `${cleaned.slice(0, Math.max(1, maxLength - 1)).trimEnd()}…`;
}

const OFFSCREEN_PAGE_PATH = 'src/offscreen/offscreen.html';
const ALERT_WINDOW_PATH = 'src/ui/alert/alert.html';

function resolveOffscreenContextType(): chrome.runtime.ContextType {
  const maybeChrome = globalThis.chrome as typeof chrome | undefined;
  if (maybeChrome?.runtime.ContextType !== undefined) {
    return maybeChrome.runtime.ContextType.OFFSCREEN_DOCUMENT;
  }
  return 'OFFSCREEN_DOCUMENT' as unknown as chrome.runtime.ContextType;
}

function resolveAudioPlaybackReason(): chrome.offscreen.Reason {
  const maybeChrome = globalThis.chrome as typeof chrome | undefined;
  if (maybeChrome?.offscreen.Reason !== undefined) {
    return maybeChrome.offscreen.Reason.AUDIO_PLAYBACK;
  }
  return 'AUDIO_PLAYBACK' as unknown as chrome.offscreen.Reason;
}

function resolveWorkersReason(): chrome.offscreen.Reason {
  const maybeChrome = globalThis.chrome as typeof chrome | undefined;
  if (maybeChrome?.offscreen.Reason !== undefined) {
    return maybeChrome.offscreen.Reason.WORKERS;
  }
  return 'WORKERS' as unknown as chrome.offscreen.Reason;
}

export interface EffectiveAlertPolicy {
  readonly notify: boolean;
  readonly siren: boolean;
  readonly focusWindow: boolean;
  readonly soundPriority: Priority;
  readonly soundProfile: AlertProfile;
  readonly loop: boolean;
}

export interface AlertDispatchContext {
  readonly config: ExtensionConfig;
  readonly incidentsById: Readonly<Record<string, LocalIncidentRecord>>;
  readonly watchdog: WatchdogState;
  readonly activeAlarmIncidentIds: readonly string[];
  readonly highestActivePriority: Priority | null;
  readonly autoClearedIds?: readonly string[] | undefined;
}

export interface AlertManager {
  dispatchAlerts(
    events: readonly DiffAlertEvent[],
    context: AlertDispatchContext,
  ): Promise<{ readonly sirenPlaying: boolean }>;
  reconcileActiveAudio(
    config: ExtensionConfig,
    incidentsById: Readonly<Record<string, LocalIncidentRecord>>,
    nowMs?: number,
  ): Promise<boolean>;
  playSiren(
    priority: Priority,
    volume: number,
    loop?: boolean,
    soundProfile?: AlertProfile,
  ): Promise<void>;
  stopSiren(): Promise<void>;
  syncFastPollTimer(intervalMs: number | null): Promise<void>;
  openOrFocusAlertWindow(): Promise<void>;
  clearIncidentNotification(incidentId: string): Promise<void>;
  notifyWatchdogError(watchdog: WatchdogState): Promise<void>;
  clearWatchdogNotification(): Promise<void>;
  syncToolbarState(
    config: ExtensionConfig,
    incidentsById: Readonly<Record<string, LocalIncidentRecord>>,
    watchdog: WatchdogState,
  ): Promise<void>;
  openIncidentInTab(config: ExtensionConfig, incident: Incident): Promise<void>;
  simulateAlert(priority?: Priority): Promise<{
    readonly incidentId: string;
    readonly incidentsById: Record<string, LocalIncidentRecord>;
    readonly watchdog: WatchdogState;
  }>;
}

/**
 * Extracts an incident ID from an incident desktop notification ID, or `null` for non-incident notifications.
 */
export function parseIncidentIdFromNotificationId(notificationId: string): string | null {
  if (!notificationId.startsWith(INCIDENT_NOTIFICATION_PREFIX)) {
    return null;
  }
  const id = notificationId.slice(INCIDENT_NOTIFICATION_PREFIX.length);
  return id.length > 0 ? id : null;
}

/**
 * Resolves the web console URL for an incident using `resolveIncidentWebUrl` (`null` if unavailable).
 */
export function buildIncidentWebUrl(config: ExtensionConfig, incident: Incident): string | null {
  return resolveIncidentWebUrl(incident, config.incidentWebUrlTemplate, config.apiBaseUrl);
}

function profileToPriority(profile: string | undefined, fallback: Priority): Priority {
  switch (profile as AlertProfile | undefined) {
    case 'p1_siren':
      return 1;
    case 'p2_urgent':
      return 2;
    case 'p3_chime':
      return 3;
    case 'p4_ping':
      return 4;
    case 'p5_subtle':
      return 5;
    default:
      return fallback;
  }
}

/**
 * Resolves effective notification, audio, and focus-window policy for an incident/action,
 * factoring in `onDuty`, `lowUrgencyMuted`, per-rule overrides, and `priorityAlertMatrix`.
 */
export function resolveEffectiveAlertPolicy(
  priority: Priority,
  config: ExtensionConfig,
  matchedAction?: AlertRuleAction,
): EffectiveAlertPolicy {
  if (!config.onDuty) {
    return {
      notify: false,
      siren: false,
      focusWindow: false,
      soundPriority: priority,
      soundProfile: 'none',
      loop: false,
    };
  }

  if (matchedAction?.type === 'suppress') {
    return {
      notify: false,
      siren: false,
      focusWindow: false,
      soundPriority: priority,
      soundProfile: 'none',
      loop: false,
    };
  }

  if (config.lowUrgencyMuted && priority >= 3) {
    return {
      notify: false,
      siren: false,
      focusWindow: false,
      soundPriority: priority,
      soundProfile: 'none',
      loop: false,
    };
  }

  const base = getPriorityAlertSetting(config.priorityAlertMatrix, priority);
  const parsedActionProfile =
    matchedAction?.profile !== undefined
      ? AlertProfileSchema.safeParse(matchedAction.profile)
      : undefined;
  const soundProfile: AlertProfile =
    parsedActionProfile?.success === true ? parsedActionProfile.data : base.soundProfile;
  const profileDisablesSound = soundProfile === 'none';

  const notify = matchedAction?.notify ?? base.notification;
  const siren =
    matchedAction?.sound ??
    (profileDisablesSound ? false : parsedActionProfile?.success === true ? true : base.siren);
  const focusWindow = matchedAction?.focusWindow ?? base.focusWindow;
  const soundPriority = profileToPriority(
    parsedActionProfile?.success === true ? soundProfile : undefined,
    priority,
  );
  const loop = siren ? isLoopingSoundProfile(soundProfile) : false;

  return {
    notify,
    siren,
    focusWindow,
    soundPriority,
    soundProfile,
    loop,
  };
}

function formatTriggerPrefix(reason: AlertTriggerReason): string {
  switch (reason) {
    case 'new_incident':
      return 'NEW PAGE';
    case 'reassigned':
      return 'REASSIGNED';
    case 'escalated':
      return 'ESCALATED';
    case 'reopened':
      return 'REOPENED';
    case 'renag':
      return 'UNACKED REMINDER';
  }
}

function formatNotificationContextMessage(
  incident: Incident,
  reason: AlertTriggerReason,
  teamAliases: Readonly<Record<string, string>>,
): string {
  const rawAlias = Object.hasOwn(teamAliases, incident.team)
    ? teamAliases[incident.team]
    : undefined;
  const teamLabel =
    typeof rawAlias === 'string' && rawAlias.trim().length > 0 ? rawAlias : incident.team;
  const serviceLabel = incident.eventSources[0] ?? incident.resource?.name ?? 'service';
  const ownerLabel = incident.owner === '-' ? 'Unassigned' : `@${incident.owner}`;
  return `${formatTriggerPrefix(reason)} · ${serviceLabel} · ${teamLabel} · ${ownerLabel}`;
}

/**
 * Creates the MV3 Alert Manager coordinating Chrome desktop notifications,
 * offscreen Web Audio siren lifecycle, focus popup windows, and toolbar icon/badge state.
 */
export function createAlertManager(
  adapters: Pick<
    ChromeAdapters,
    'notifications' | 'offscreen' | 'runtime' | 'windows' | 'action' | 'tabs'
  >,
  storage: Pick<
    StorageRepository,
    | 'getConfig'
    | 'getIncidentsById'
    | 'saveIncidentsById'
    | 'getWatchdogState'
    | 'saveWatchdogState'
  >,
  nowFn: () => number = (): number => Date.now(),
): AlertManager {
  let offscreenCreatePromise: Promise<void> | null = null;
  let trackedAlertWindowId: number | null = null;
  let sirenActive = false;
  let fastPollActive = false;
  let lastSyncedFastPollMs: number | null | undefined;

  const isFastPollExpectedActive = async (): Promise<boolean> => {
    const [cfg, wd] = await Promise.all([storage.getConfig(), storage.getWatchdogState()]);
    return cfg.pollIntervalSeconds < 30 && cfg.onDuty && wd.consecutiveFailures === 0;
  };

  const ensureOffscreenDocument = async (): Promise<void> => {
    const contextType = resolveOffscreenContextType();
    const existing = await adapters.runtime.getContexts({
      contextTypes: [contextType],
    });
    if (existing.length > 0) {
      return;
    }

    if (offscreenCreatePromise !== null) {
      await offscreenCreatePromise;
      return;
    }

    offscreenCreatePromise = (async () => {
      const doubleCheck = await adapters.runtime.getContexts({
        contextTypes: [contextType],
      });
      if (doubleCheck.length > 0) {
        return;
      }
      await adapters.offscreen.createDocument({
        url: adapters.runtime.getURL(OFFSCREEN_PAGE_PATH),
        reasons: [resolveAudioPlaybackReason(), resolveWorkersReason()],
        justification:
          'Play synthesized Web Audio alert sirens and host sub-30s background fast-poll heartbeat timer.',
      });
    })();

    try {
      await offscreenCreatePromise;
    } finally {
      offscreenCreatePromise = null;
    }
  };

  const closeOffscreenIfIdle = async (): Promise<void> => {
    const existing = await adapters.runtime.getContexts({
      contextTypes: [resolveOffscreenContextType()],
    });
    if (existing.length === 0) {
      return;
    }
    const wd = await storage.getWatchdogState();
    const keepForSiren = sirenActive || wd.sirenPlaying;
    const keepForFastPoll = fastPollActive || (await isFastPollExpectedActive());
    if (keepForSiren || keepForFastPoll) {
      return;
    }
    try {
      await adapters.offscreen.closeDocument();
      lastSyncedFastPollMs = null;
    } catch {
      // Ignore if already closed.
    }
  };

  const playSiren = async (
    priority: Priority,
    volume: number,
    loop?: boolean,
    soundProfile?: AlertProfile,
  ): Promise<void> => {
    const safeVolume = Math.min(1, Math.max(0, volume));
    if (safeVolume <= 0 || soundProfile === 'none') {
      return;
    }
    await ensureOffscreenDocument();
    sirenActive = true;
    await adapters.runtime.sendMessage({
      type: 'PLAY_SIREN',
      priority,
      volume: safeVolume,
      ...(loop !== undefined ? { loop } : {}),
      ...(soundProfile !== undefined ? { soundProfile } : {}),
    });
  };

  const stopSiren = async (): Promise<void> => {
    sirenActive = false;
    const existing = await adapters.runtime.getContexts({
      contextTypes: [resolveOffscreenContextType()],
    });
    if (existing.length === 0) {
      return;
    }
    try {
      await adapters.runtime.sendMessage({ type: 'STOP_SIREN' });
    } catch {
      // Offscreen document may already be closing; still attempt idle close check.
    }
    const keepForFastPoll = fastPollActive || (await isFastPollExpectedActive());
    if (!keepForFastPoll) {
      try {
        await adapters.offscreen.closeDocument();
        lastSyncedFastPollMs = null;
      } catch {
        // Ignore if already closed.
      }
    }
  };

  const syncFastPollTimer = async (intervalMs: number | null): Promise<void> => {
    const normalizedMs =
      intervalMs !== null && Number.isFinite(intervalMs) && intervalMs > 0
        ? Math.max(1000, Math.floor(intervalMs))
        : null;
    fastPollActive = normalizedMs !== null;

    if (normalizedMs !== null) {
      const existing = await adapters.runtime.getContexts({
        contextTypes: [resolveOffscreenContextType()],
      });
      if (existing.length > 0 && lastSyncedFastPollMs === normalizedMs) {
        return;
      }
      await ensureOffscreenDocument();
      await adapters.runtime.sendMessage({
        type: 'SET_FAST_POLL',
        intervalMs: normalizedMs,
      });
      lastSyncedFastPollMs = normalizedMs;
      return;
    }

    const existing = await adapters.runtime.getContexts({
      contextTypes: [resolveOffscreenContextType()],
    });
    if (existing.length > 0) {
      try {
        await adapters.runtime.sendMessage({
          type: 'SET_FAST_POLL',
          intervalMs: null,
        });
      } catch {
        // Ignore if offscreen document is already closing.
      }
    }
    lastSyncedFastPollMs = null;
    await closeOffscreenIfIdle();
  };

  const openOrFocusAlertWindow = async (): Promise<void> => {
    if (trackedAlertWindowId !== null) {
      try {
        await adapters.windows.get(trackedAlertWindowId);
        await adapters.windows.update(trackedAlertWindowId, { focused: true });
        return;
      } catch {
        trackedAlertWindowId = null;
      }
    }

    const created = await adapters.windows.create({
      url: adapters.runtime.getURL(ALERT_WINDOW_PATH),
      type: 'popup',
      focused: true,
      width: 460,
      height: 540,
    });
    if (created?.id !== undefined) {
      trackedAlertWindowId = created.id;
    }
  };

  const clearIncidentNotification = async (incidentId: string): Promise<void> => {
    try {
      await adapters.notifications.clear(`${INCIDENT_NOTIFICATION_PREFIX}${incidentId}`);
    } catch {
      // Ignore missing notification.
    }
  };

  const notifyWatchdogError = async (watchdog: WatchdogState): Promise<void> => {
    const isAuth = watchdog.status === 'auth_error';
    const title = sanitizeNotificationText(
      isAuth ? 'ShiftAlert — Monitoring Auth Error' : 'ShiftAlert — Monitoring Offline',
      MAX_NOTIFICATION_TITLE_LENGTH,
    );
    const message = sanitizeNotificationText(
      watchdog.lastErrorMessage ??
        (isAuth
          ? 'API key authentication failed (401/403). Update credentials in Options.'
          : 'Repeated polling failures detected. Monitoring may be disconnected.'),
      MAX_NOTIFICATION_MESSAGE_LENGTH,
    );

    await adapters.notifications.create(WATCHDOG_NOTIFICATION_ID, {
      type: 'basic',
      iconUrl: adapters.runtime.getURL('icons/icon-128.png'),
      title,
      message,
      priority: 2,
      requireInteraction: true,
      buttons: [{ title: 'Open Settings' }, { title: 'Retry Now' }],
    });
  };

  const clearWatchdogNotification = async (): Promise<void> => {
    try {
      await adapters.notifications.clear(WATCHDOG_NOTIFICATION_ID);
    } catch {
      // Ignore missing notification.
    }
  };

  const syncToolbarState = async (
    config: ExtensionConfig,
    incidentsById: Readonly<Record<string, LocalIncidentRecord>>,
    watchdog: WatchdogState,
  ): Promise<void> => {
    const iconPaths = config.onDuty
      ? {
          16: 'icons/icon-16.png',
          32: 'icons/icon-32.png',
          48: 'icons/icon-48.png',
          128: 'icons/icon-128.png',
        }
      : {
          16: 'icons/icon-offshift-16.png',
          32: 'icons/icon-offshift-32.png',
          48: 'icons/icon-offshift-48.png',
          128: 'icons/icon-offshift-128.png',
        };

    await adapters.action.setIcon({ path: iconPaths });

    const unackedCount = countUnacknowledgedIncidents(incidentsById);

    if (watchdog.status === 'auth_error' || watchdog.status === 'offline') {
      await Promise.all([
        adapters.action.setBadgeText({ text: '!' }),
        adapters.action.setBadgeBackgroundColor({ color: '#EA580C' }),
        adapters.action.setTitle({
          title: `ShiftAlert — ${watchdog.status === 'auth_error' ? 'Auth Error' : 'Monitoring Offline'}: ${watchdog.lastErrorMessage ?? 'Check diagnostics'}`,
        }),
      ]);
      return;
    }

    const badgeText = unackedCount === 0 ? '' : unackedCount > 99 ? '99+' : String(unackedCount);
    const badgeColor = config.onDuty ? '#DC2626' : '#64748B';
    const shiftStatus = config.onDuty ? 'On-Call Active' : 'Off-Shift';
    const title =
      unackedCount > 0
        ? `ShiftAlert — ${shiftStatus} (${String(unackedCount)} unacknowledged)`
        : `ShiftAlert — ${shiftStatus}`;

    await Promise.all([
      adapters.action.setBadgeText({ text: badgeText }),
      adapters.action.setBadgeBackgroundColor({ color: badgeColor }),
      adapters.action.setTitle({ title }),
    ]);
  };

  const reconcileActiveAudio = async (
    config: ExtensionConfig,
    incidentsById: Readonly<Record<string, LocalIncidentRecord>>,
    nowMs = nowFn(),
  ): Promise<boolean> => {
    if (!config.onDuty || config.volume <= 0) {
      await stopSiren();
      return false;
    }

    let bestSoundPriority: Priority | null = null;
    let bestSoundProfile: AlertProfile | null = null;
    let shouldLoop = false;

    for (const record of Object.values(incidentsById)) {
      if (record.triageBucket !== 'triggered' || isSnoozedAt(record, nowMs)) {
        continue;
      }
      const policy = resolveEffectiveAlertPolicy(
        record.incident.priority,
        config,
        record.matchedAction,
      );
      if (!policy.siren) {
        continue;
      }
      if (
        bestSoundPriority === null ||
        policy.soundPriority < bestSoundPriority ||
        (policy.soundPriority === bestSoundPriority && policy.loop && !shouldLoop)
      ) {
        bestSoundPriority = policy.soundPriority;
        bestSoundProfile = policy.soundProfile;
        shouldLoop = policy.loop;
      }
    }

    if (bestSoundPriority === null) {
      await stopSiren();
      return false;
    }

    await playSiren(bestSoundPriority, config.volume, shouldLoop, bestSoundProfile ?? undefined);
    return true;
  };

  const dispatchAlerts = async (
    events: readonly DiffAlertEvent[],
    context: AlertDispatchContext,
  ): Promise<{ readonly sirenPlaying: boolean }> => {
    const { config, incidentsById, watchdog } = context;

    if (context.autoClearedIds !== undefined) {
      await Promise.all(context.autoClearedIds.map((id) => clearIncidentNotification(id)));
    }

    let shouldOpenFocusWindow = false;
    let highestEventSoundPriority: Priority | null = null;
    let highestEventSoundProfile: AlertProfile | null = null;
    let shouldLoopEventSound = false;

    for (const event of events) {
      const policy = resolveEffectiveAlertPolicy(event.priority, config, event.matchedAction);

      if (policy.notify) {
        const idTag =
          event.incident.displayId.length > 0 ? event.incident.displayId : event.incident.id;
        const notifId = `${INCIDENT_NOTIFICATION_PREFIX}${event.incident.id}`;
        await adapters.notifications.create(notifId, {
          type: 'basic',
          iconUrl: adapters.runtime.getURL('icons/icon-128.png'),
          title: sanitizeNotificationText(
            `[P${String(event.priority)}] ${idTag} — ${event.incident.summary}`,
            MAX_NOTIFICATION_TITLE_LENGTH,
          ),
          message: sanitizeNotificationText(
            formatNotificationContextMessage(event.incident, event.reason, config.teamAliases),
            MAX_NOTIFICATION_MESSAGE_LENGTH,
          ),
          priority: event.priority <= 2 ? 2 : event.priority === 3 ? 1 : 0,
          requireInteraction: event.priority <= 2 || policy.siren,
          buttons: [{ title: 'Acknowledge' }, { title: 'Open Incident' }],
        });
      }

      if (policy.siren) {
        if (
          highestEventSoundPriority === null ||
          policy.soundPriority < highestEventSoundPriority ||
          (policy.soundPriority === highestEventSoundPriority &&
            policy.loop &&
            !shouldLoopEventSound)
        ) {
          highestEventSoundPriority = policy.soundPriority;
          highestEventSoundProfile = policy.soundProfile;
          shouldLoopEventSound = policy.loop;
        }
      }

      if (policy.focusWindow) {
        shouldOpenFocusWindow = true;
      }
    }

    if (shouldOpenFocusWindow && config.onDuty) {
      await openOrFocusAlertWindow();
    }

    let sirenPlaying: boolean;
    if (config.onDuty && context.activeAlarmIncidentIds.length > 0) {
      if (highestEventSoundPriority !== null && config.volume > 0) {
        await playSiren(
          highestEventSoundPriority,
          config.volume,
          shouldLoopEventSound,
          highestEventSoundProfile ?? undefined,
        );
        sirenPlaying = true;
      } else {
        sirenPlaying = await reconcileActiveAudio(config, incidentsById);
      }
    } else {
      await stopSiren();
      sirenPlaying = false;
    }

    await syncToolbarState(config, incidentsById, watchdog);
    return { sirenPlaying };
  };

  const openIncidentInTab = async (config: ExtensionConfig, incident: Incident): Promise<void> => {
    const url = buildIncidentWebUrl(config, incident);
    if (url !== null) {
      await adapters.tabs.createTab(url);
    }
  };

  const simulateAlert = async (
    priority: Priority = 1,
  ): Promise<{
    readonly incidentId: string;
    readonly incidentsById: Record<string, LocalIncidentRecord>;
    readonly watchdog: WatchdogState;
  }> => {
    const nowMs = nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const incidentId = `${SIMULATED_INCIDENT_PREFIX}${String(nowMs)}`;

    const [config, previousIncidentsById, previousWatchdog] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
      storage.getWatchdogState(),
    ]);

    const syntheticIncident: Incident = {
      id: incidentId,
      displayId: `INC-SIM-${String(nowMs).slice(-5)}`,
      summary: `Simulated P${String(priority)} Critical Alert — checkout-db latency spike & connection pool saturation`,
      priority,
      state: 'unassigned',
      owner: '-',
      team: 'Payments SRE',
      createdTime: nowIso,
      lastChanged: nowIso,
      escalationTime: new Date(nowMs + 5 * 60_000).toISOString(),
      eventSources: ['checkout-db-prod', 'prometheus-alertmanager'],
      resource: {
        name: 'checkout-db-prod',
        displayName: 'Checkout Primary DB',
        application: 'checkout-service',
        type: 'PostgreSQL Cluster',
      },
      urls: [
        {
          url: 'https://runbooks.internal/checkout-db-latency',
          description: 'Checkout DB Saturation Runbook',
        },
      ],
    };

    const record: LocalIncidentRecord = {
      incident: syntheticIncident,
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: nowIso,
      lastAlertedAt: nowIso,
      notes: [],
      cachedEvents: [
        {
          id: `sim-ev-${String(nowMs)}`,
          summary: 'PostgreSQL active connections exceeded 95% threshold on primary node',
          severity: priority === 1 ? 100 : 80,
          eventState: 'open',
          flapping: false,
          resource: syntheticIncident.resource,
          runbook: [
            {
              name: 'Checkout DB Saturation Runbook',
              url: 'https://runbooks.internal/checkout-db-latency',
            },
          ],
        },
      ],
    };

    const nextIncidentsById: Record<string, LocalIncidentRecord> = {
      ...previousIncidentsById,
      [incidentId]: record,
    };

    const activeIds = [...new Set([...previousWatchdog.activeAlarmIncidentIds, incidentId])];

    const simulatedEvent: DiffAlertEvent = {
      reason: 'new_incident',
      incident: syntheticIncident,
      priority,
    };

    // Ensure simulated alerts are tested cleanly even when priority matrix has notification enabled
    const dispatchRes = await dispatchAlerts([simulatedEvent], {
      config,
      incidentsById: nextIncidentsById,
      watchdog: previousWatchdog,
      activeAlarmIncidentIds: activeIds,
      highestActivePriority:
        previousWatchdog.activeAlarmPriority === null ||
        priority < previousWatchdog.activeAlarmPriority
          ? priority
          : previousWatchdog.activeAlarmPriority,
    });

    const nextWatchdog: WatchdogState = {
      ...previousWatchdog,
      activeAlarmIncidentIds: activeIds,
      activeAlarmPriority:
        previousWatchdog.activeAlarmPriority === null ||
        priority < previousWatchdog.activeAlarmPriority
          ? priority
          : previousWatchdog.activeAlarmPriority,
      sirenPlaying: dispatchRes.sirenPlaying,
    };

    await Promise.all([
      storage.saveIncidentsById(nextIncidentsById),
      storage.saveWatchdogState(nextWatchdog),
      syncToolbarState(config, nextIncidentsById, nextWatchdog),
    ]);

    return {
      incidentId,
      incidentsById: nextIncidentsById,
      watchdog: nextWatchdog,
    };
  };

  return {
    dispatchAlerts,
    reconcileActiveAudio,
    playSiren,
    stopSiren,
    syncFastPollTimer,
    openOrFocusAlertWindow,
    clearIncidentNotification,
    notifyWatchdogError,
    clearWatchdogNotification,
    syncToolbarState,
    openIncidentInTab,
    simulateAlert,
  };
}
