import type { ChromeAdapters } from '../shared/chrome-adapters.js';
import { validateEventFilters, validateFilterExpression } from '../shared/filter-validator.js';
import { redactString } from '../shared/redact.js';
import {
  buildEffectiveTeamAliases,
  buildIncidentUpdatePayload,
  diagnoseIncidentTransitionConflict,
  getOwnRecordValue,
  isSafeRecordKey,
  normalizeApiOrigin,
  resolveCurrentUserId,
  stripRedundantStateFromUpdatePayload,
} from '../shared/schemas.js';
import type { StorageRepository } from '../shared/storage.js';
import type {
  CachedGroups,
  CachedUsers,
  DiagnosticsResult,
  ErrorCategory,
  Event,
  EventCombiner,
  ExtensionConfig,
  ExtensionRuntimeState,
  ExtensionSecrets,
  Incident,
  IncidentNote,
  LocalIncidentRecord,
  OcmGroup,
  PollLogEntry,
  Priority,
  TimelineEntry,
  WatchdogState,
  WatchdogStatus,
} from '../shared/types.js';
import type { AlertManager } from './alert-manager.js';
import {
  classifyFetchException,
  MISSING_API_BASE_URL_MESSAGE,
  OcmApiError,
  resolveEffectiveApiBaseUrl,
  type OcmApiClient,
  type QueryValidators,
} from './api-client.js';
import {
  areIncidentsMapsEqual,
  evaluateIncidentDiff,
  isSnoozedAt,
  rulesRequireEventData,
  SIMULATED_INCIDENT_PREFIX,
} from './diff-engine.js';

export const POLL_ALARM_NAME = 'ibm-ocm-poll';
export const MIN_POLL_INTERVAL_SECONDS = 5;
export const MIN_ALARM_PERIOD_SECONDS = 30;
export const MAX_BACKOFF_SECONDS = 900;
export const LOCAL_FLUSH_INTERVAL_MS = 60_000;
export const QUERY_WINDOW_BUCKET_MS = 300_000;
export const GROUPS_SYNC_STALE_MS = 30 * 60_000;
export const GROUPS_SYNC_COOLDOWN_MS = 5 * 60_000;
export const GROUPS_FORBIDDEN_MESSAGE =
  'API key lacks public.groups / an.all permission; enable it in IBM OCM API Keys for automatic GUID resolution.';
export const USERS_FORBIDDEN_MESSAGE = 'API key lacks public.users / an.all scope.';
const EVENT_HYDRATION_CONCURRENCY = 4;
const UUID_GROUP_QUERY_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface SecretsPatch {
  readonly apiKeyPassword?: string | undefined;
}

export type IdleStateValue = `${chrome.idle.IdleState}` | chrome.idle.IdleState;

export interface PollerController {
  initialize(): Promise<void>;
  ensurePollAlarm(): Promise<void>;
  schedulePollAlarm(delaySeconds: number): Promise<void>;
  pollNow(): Promise<ExtensionRuntimeState>;
  handleAlarm(alarmName: string): Promise<void>;
  handleFastPollTick(): Promise<void>;
  handleIdleStateChanged(state: IdleStateValue): Promise<void>;
  ackIncident(incidentId: string): Promise<{
    readonly state: ExtensionRuntimeState;
    readonly ibmUpdated: boolean;
    readonly warning?: string | undefined;
  }>;
  resolveIncident(incidentId: string): Promise<ExtensionRuntimeState>;
  snoozeIncident(
    incidentId: string,
    minutes: number,
  ): Promise<{ readonly snoozedUntil: string; readonly state: ExtensionRuntimeState }>;
  silenceAlarm(incidentId?: string): Promise<ExtensionRuntimeState>;
  updateConfig(config: ExtensionConfig): Promise<{
    readonly config: ExtensionConfig;
    readonly hasSecrets: { readonly apiKeyPassword: boolean };
  }>;
  updateSecrets(patch: SecretsPatch): Promise<void>;
  testConnection(
    configOverride?: ExtensionConfig,
    secretsOverride?: SecretsPatch,
  ): Promise<DiagnosticsResult>;
  fetchIncidentDetails(
    incidentId: string,
    forceRefresh?: boolean,
  ): Promise<{
    readonly incident?: Incident | undefined;
    readonly events: readonly Event[];
    readonly timeline: readonly TimelineEntry[];
  }>;
  addIncidentNote(incidentId: string, text: string): Promise<IncidentNote>;
  toggleLowUrgencyMute(muted?: boolean): Promise<boolean>;
  toggleShiftStatus(onDuty?: boolean): Promise<boolean>;
  validateFilter(params: {
    readonly incidentFilter: string;
    readonly eventCombiner?: EventCombiner | undefined;
    readonly eventFilters?: readonly string[] | undefined;
    readonly lookbackHours?: number | undefined;
  }): Promise<{
    readonly valid: boolean;
    readonly matchedCount: number;
    readonly hasMore?: boolean | undefined;
    readonly latencyMs: number;
    readonly httpStatus?: number | undefined;
    readonly message: string;
  }>;
  syncGroups(
    configOverride?: ExtensionConfig,
    secretsOverride?: SecretsPatch,
  ): Promise<{
    readonly cachedGroups: CachedGroups;
    readonly latencyMs: number;
  }>;
  resolveGroup(
    query: string,
    byId?: boolean,
  ): Promise<{
    readonly found: boolean;
    readonly group?: OcmGroup | undefined;
    readonly latencyMs: number;
    readonly httpStatus: number;
    readonly message: string;
  }>;
  syncUsers(): Promise<{
    readonly cachedUsers: CachedUsers;
    readonly latencyMs: number;
  }>;
}

/**
 * Computes exponential backoff delay (seconds) starting from `pollIntervalSeconds` (min 5s)
 * and capped at 15 minutes (`MAX_BACKOFF_SECONDS`).
 */
export function computeNextPollDelaySeconds(
  pollIntervalSeconds: number,
  consecutiveFailures: number,
): number {
  const base = Math.max(MIN_POLL_INTERVAL_SECONDS, Math.floor(pollIntervalSeconds));
  if (consecutiveFailures <= 0) {
    return base;
  }
  const exponent = Math.min(10, consecutiveFailures);
  return Math.min(MAX_BACKOFF_SECONDS, base * 2 ** exponent);
}

/**
 * Quantizes a timestamp downward to a 5-minute window so rolling `starttime` parameters remain
 * stable across 5-second polls and allow HTTP `ETag` / `304 Not Modified` cache hits.
 */
export function quantizeQueryWindowMs(nowMs: number): number {
  const safeMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  return Math.floor(safeMs / QUERY_WINDOW_BUCKET_MS) * QUERY_WINDOW_BUCKET_MS;
}

/**
 * Computes a canonical query key for matching conditional HTTP `ETag` / `Last-Modified` validators.
 */
export function buildQueryCacheKey(config: ExtensionConfig, bucketNowMs: number): string {
  return JSON.stringify([
    resolveEffectiveApiBaseUrl(config),
    config.apiKeyName,
    config.lookbackHours,
    bucketNowMs,
    config.serverIncidentFilter,
    config.eventCombiner,
    config.eventFilters,
  ]);
}

function collectSecretValues(config: ExtensionConfig, secrets: ExtensionSecrets): string[] {
  const out: string[] = [];
  if (config.apiKeyName.trim().length > 0) {
    out.push(config.apiKeyName.trim());
  }
  if (secrets.apiKeyPassword.length > 0) {
    out.push(secrets.apiKeyPassword);
  }
  return out;
}

function computeActiveAlarmSummary(
  incidentsById: Readonly<Record<string, LocalIncidentRecord>>,
  nowMs: number,
): { readonly activeIds: string[]; readonly highestPriority: Priority | null } {
  const activeIds: string[] = [];
  let highestPriority: Priority | null = null;
  for (const [id, record] of Object.entries(incidentsById)) {
    if (
      record.triageBucket === 'triggered' &&
      !isSnoozedAt(record, nowMs) &&
      record.matchedAction?.type !== 'suppress'
    ) {
      activeIds.push(id);
      if (highestPriority === null || record.incident.priority < highestPriority) {
        highestPriority = record.incident.priority;
      }
    }
  }
  return { activeIds, highestPriority };
}

function isCacheFreshForIncident(
  hasCachedValue: boolean,
  cachedLastChanged: string | undefined,
  incidentLastChanged: string | undefined,
): boolean {
  if (!hasCachedValue) {
    return false;
  }
  if (incidentLastChanged === undefined) {
    return cachedLastChanged === undefined;
  }
  return cachedLastChanged === incidentLastChanged;
}

function upsertCachedGroup(existingGroups: readonly OcmGroup[], resolved: OcmGroup): OcmGroup[] {
  let replaced = false;
  const next: OcmGroup[] = [];
  for (const item of existingGroups) {
    const sameId =
      resolved.id !== undefined &&
      resolved.id.length > 0 &&
      item.id !== undefined &&
      item.id === resolved.id;
    const sameName = item.name === resolved.name;
    if (sameId || sameName) {
      if (!replaced) {
        next.push(resolved);
        replaced = true;
      }
    } else {
      next.push(item);
    }
  }
  if (!replaced) {
    next.push(resolved);
  }
  return next;
}

function shouldAutoSyncGroups(params: {
  readonly cachedGroups: CachedGroups;
  readonly manualAliases: Readonly<Record<string, string>>;
  readonly incidents: readonly Incident[];
  readonly lastAttemptMs: number | null;
  readonly nowMs: number;
}): boolean {
  const { cachedGroups, manualAliases, incidents, lastAttemptMs, nowMs } = params;
  if (cachedGroups.status === 'forbidden') {
    return false;
  }
  if (cachedGroups.syncedAt === null) {
    return true;
  }
  const parsedSyncedMs = Date.parse(cachedGroups.syncedAt);
  if (!Number.isFinite(parsedSyncedMs) || nowMs - parsedSyncedMs >= GROUPS_SYNC_STALE_MS) {
    return true;
  }
  const effectiveAliases = buildEffectiveTeamAliases(cachedGroups.groups, manualAliases);
  const hasUnmappedActiveTeam = incidents.some((inc) => {
    if (inc.state === 'resolved' || inc.state === 'closed') {
      return false;
    }
    const team = inc.team.trim();
    return (
      team.length > 0 &&
      team !== '-' &&
      !Object.prototype.hasOwnProperty.call(effectiveAliases, team)
    );
  });
  if (!hasUnmappedActiveTeam) {
    return false;
  }
  const referenceAttemptMs =
    lastAttemptMs !== null ? Math.max(lastAttemptMs, parsedSyncedMs) : parsedSyncedMs;
  return nowMs - referenceAttemptMs >= GROUPS_SYNC_COOLDOWN_MS;
}

/**
 * Creates the MV3 Poll Orchestrator, 5s Fast-Poll Coordinator, Exponential Backoff,
 * Conditional HTTP Cache, and Watchdog controller.
 */
export function createPollerController(params: {
  readonly adapters: Pick<ChromeAdapters, 'alarms'>;
  readonly storage: StorageRepository;
  readonly apiClient: OcmApiClient;
  readonly alertManager: AlertManager;
  readonly now?: (() => number) | undefined;
}): PollerController {
  const { adapters, storage, apiClient, alertManager } = params;
  const nowFn = params.now ?? ((): number => Date.now());

  let inFlightPoll: Promise<ExtensionRuntimeState> | null = null;
  let lastPollStartedAtMs: number | null = null;
  let lastLocalFlushMs: number | null = null;
  let lastGroupSyncAttemptMs: number | null = null;

  const resolveEffectiveConfigAndSecrets = async (
    configOverride?: ExtensionConfig,
    secretsOverride?: SecretsPatch,
  ): Promise<{ readonly config: ExtensionConfig; readonly secrets: ExtensionSecrets }> => {
    const storedConfig = await storage.getConfig();
    const storedSecrets = await storage.getSecrets(storedConfig.sessionOnlySecrets);
    const effectiveConfig = configOverride ?? storedConfig;

    const savedOrigin = normalizeApiOrigin(resolveEffectiveApiBaseUrl(storedConfig));
    const targetOrigin = normalizeApiOrigin(resolveEffectiveApiBaseUrl(effectiveConfig));
    const originMismatch =
      targetOrigin === null ||
      targetOrigin !== savedOrigin ||
      (storedSecrets.apiKeyPassword.length > 0 && storedSecrets.apiOrigin !== targetOrigin);

    const baseApiPassword = originMismatch ? '' : storedSecrets.apiKeyPassword;

    if (secretsOverride === undefined && !originMismatch) {
      return { config: effectiveConfig, secrets: storedSecrets };
    }

    const apiKeyPassword = secretsOverride?.apiKeyPassword ?? baseApiPassword;
    const apiOrigin = apiKeyPassword.length > 0 ? (targetOrigin ?? '') : '';

    return {
      config: effectiveConfig,
      secrets: {
        apiKeyPassword,
        apiOrigin,
      },
    };
  };

  const syncGroupsWithCredentials = async (
    effectiveConfig: ExtensionConfig,
    effectiveSecrets: ExtensionSecrets,
    previousCachedGroups?: CachedGroups,
  ): Promise<{ readonly cachedGroups: CachedGroups; readonly latencyMs: number }> => {
    const baseCache = previousCachedGroups ?? (await storage.getCachedGroups());
    if (resolveEffectiveApiBaseUrl(effectiveConfig).length === 0) {
      const nextCached: CachedGroups = {
        groups: [...baseCache.groups],
        syncedAt: baseCache.syncedAt,
        status: 'error',
        errorMessage: MISSING_API_BASE_URL_MESSAGE,
      };
      await storage.saveCachedGroups(nextCached);
      return { cachedGroups: nextCached, latencyMs: 0 };
    }

    const startedAt = nowFn();
    lastGroupSyncAttemptMs = startedAt;

    try {
      const groups = await apiClient.fetchGroups(effectiveConfig, effectiveSecrets);
      const finishedMs = nowFn();
      const latencyMs = Math.max(0, finishedMs - startedAt);
      const nextCached: CachedGroups = {
        groups: [...groups],
        syncedAt: new Date(finishedMs).toISOString(),
        status: 'ok',
        errorMessage: null,
      };
      await storage.saveCachedGroups(nextCached);
      return { cachedGroups: nextCached, latencyMs };
    } catch (err: unknown) {
      const latencyMs = Math.max(0, nowFn() - startedAt);
      const isForbidden =
        err instanceof OcmApiError && (err.httpStatus === 401 || err.httpStatus === 403);
      const rawMessage = err instanceof Error ? err.message : String(err);
      const nextCached: CachedGroups = {
        groups: [...baseCache.groups],
        syncedAt: baseCache.syncedAt,
        status: isForbidden ? 'forbidden' : 'error',
        errorMessage: isForbidden
          ? GROUPS_FORBIDDEN_MESSAGE
          : redactString(rawMessage, collectSecretValues(effectiveConfig, effectiveSecrets)),
      };
      await storage.saveCachedGroups(nextCached);
      return { cachedGroups: nextCached, latencyMs };
    }
  };

  const syncGroups = async (
    configOverride?: ExtensionConfig,
    secretsOverride?: SecretsPatch,
  ): Promise<{ readonly cachedGroups: CachedGroups; readonly latencyMs: number }> => {
    const [{ config, secrets }, previousCachedGroups] = await Promise.all([
      resolveEffectiveConfigAndSecrets(configOverride, secretsOverride),
      storage.getCachedGroups(),
    ]);
    return syncGroupsWithCredentials(config, secrets, previousCachedGroups);
  };

  const syncUsersWithCredentials = async (
    effectiveConfig: ExtensionConfig,
    effectiveSecrets: ExtensionSecrets,
    previousCachedUsers?: CachedUsers,
  ): Promise<{ readonly cachedUsers: CachedUsers; readonly latencyMs: number }> => {
    const baseCache = previousCachedUsers ?? (await storage.getCachedUsers());
    if (resolveEffectiveApiBaseUrl(effectiveConfig).length === 0) {
      const nextCached: CachedUsers = {
        users: [...baseCache.users],
        syncedAt: baseCache.syncedAt,
        status: 'error',
        errorMessage: MISSING_API_BASE_URL_MESSAGE,
      };
      await storage.saveCachedUsers(nextCached);
      return { cachedUsers: nextCached, latencyMs: 0 };
    }
    const extraSecrets = collectSecretValues(effectiveConfig, effectiveSecrets);
    const startedAt = nowFn();

    try {
      const users = await apiClient.fetchUsers(effectiveConfig, effectiveSecrets, true);
      const finishedMs = nowFn();
      const latencyMs = Math.max(0, finishedMs - startedAt);
      const nextCached: CachedUsers = {
        users: [...users],
        syncedAt: new Date(finishedMs).toISOString(),
        status: 'ok',
        errorMessage: null,
      };
      await storage.saveCachedUsers(nextCached);
      return { cachedUsers: nextCached, latencyMs };
    } catch (err: unknown) {
      const finishedMs = nowFn();
      const latencyMs = Math.max(0, finishedMs - startedAt);
      const isForbidden = err instanceof OcmApiError && err.httpStatus === 403;
      const rawMessage = err instanceof Error ? err.message : String(err);
      const nextCached: CachedUsers = {
        users: [...baseCache.users],
        syncedAt: isForbidden ? new Date(finishedMs).toISOString() : baseCache.syncedAt,
        status: isForbidden ? 'forbidden' : 'error',
        errorMessage: isForbidden
          ? USERS_FORBIDDEN_MESSAGE
          : redactString(rawMessage, extraSecrets),
      };
      await storage.saveCachedUsers(nextCached);
      return { cachedUsers: nextCached, latencyMs };
    }
  };

  const maybeAutoSyncGroups = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    previousCachedGroups: CachedGroups,
    incidents: readonly Incident[],
    nowMs: number,
  ): Promise<CachedGroups> => {
    if (
      !shouldAutoSyncGroups({
        cachedGroups: previousCachedGroups,
        manualAliases: config.teamAliases,
        incidents,
        lastAttemptMs: lastGroupSyncAttemptMs,
        nowMs,
      })
    ) {
      return previousCachedGroups;
    }
    const syncRes = await syncGroupsWithCredentials(config, secrets, previousCachedGroups);
    return syncRes.cachedGroups;
  };

  const schedulePollAlarm = async (delaySeconds: number): Promise<void> => {
    const alarmSeconds = Math.max(MIN_ALARM_PERIOD_SECONDS, Math.floor(delaySeconds));
    const minutes = Math.max(0.5, alarmSeconds / 60);
    await adapters.alarms.create(POLL_ALARM_NAME, {
      delayInMinutes: minutes,
      periodInMinutes: minutes,
    });
  };

  const ensurePollAlarm = async (): Promise<void> => {
    const existing = await adapters.alarms.get(POLL_ALARM_NAME);
    if (existing === undefined) {
      const config = await storage.getConfig();
      await schedulePollAlarm(config.pollIntervalSeconds);
    }
  };

  const syncFastPollLifecycle = async (
    config: ExtensionConfig,
    consecutiveFailures: number,
  ): Promise<void> => {
    const effectiveDelay = computeNextPollDelaySeconds(
      config.pollIntervalSeconds,
      consecutiveFailures,
    );
    const shouldRunFastPoll =
      config.pollIntervalSeconds < MIN_ALARM_PERIOD_SECONDS &&
      config.onDuty &&
      consecutiveFailures === 0 &&
      effectiveDelay < MIN_ALARM_PERIOD_SECONDS;

    await alertManager.syncFastPollTimer(
      shouldRunFastPoll ? config.pollIntervalSeconds * 1000 : null,
    );
  };

  const hydrateEventsIfNeeded = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidents: readonly Incident[],
    previousById: Readonly<Record<string, LocalIncidentRecord>>,
  ): Promise<Record<string, readonly Event[]>> => {
    const eventsByIncidentId: Record<string, readonly Event[]> = {};
    if (!rulesRequireEventData(config.alertRules)) {
      return eventsByIncidentId;
    }

    const needFetch: Incident[] = [];
    for (const inc of incidents) {
      if (inc.state === 'resolved' || inc.state === 'closed' || !isSafeRecordKey(inc.id)) {
        continue;
      }
      const prev = getOwnRecordValue(previousById, inc.id);
      if (
        prev !== undefined &&
        isCacheFreshForIncident(
          prev.cachedEvents !== undefined,
          prev.cachedEventsLastChanged ?? prev.incident.lastChanged,
          inc.lastChanged,
        ) &&
        prev.cachedEvents !== undefined
      ) {
        eventsByIncidentId[inc.id] = prev.cachedEvents;
        continue;
      }
      needFetch.push(inc);
    }

    for (let i = 0; i < needFetch.length; i += EVENT_HYDRATION_CONCURRENCY) {
      const batch = needFetch.slice(i, i + EVENT_HYDRATION_CONCURRENCY);
      await Promise.all(
        batch.map(async (inc) => {
          try {
            const events = await apiClient.fetchIncidentEvents(config, secrets, inc.id);
            eventsByIncidentId[inc.id] = events;
          } catch {
            const prevEvents = getOwnRecordValue(previousById, inc.id)?.cachedEvents;
            if (prevEvents !== undefined) {
              eventsByIncidentId[inc.id] = prevEvents;
            }
          }
        }),
      );
    }

    return eventsByIncidentId;
  };

  const shouldFlushCheckpoint = (nowMs: number): boolean =>
    lastLocalFlushMs === null || nowMs - lastLocalFlushMs >= LOCAL_FLUSH_INTERVAL_MS;

  const executePollCycle = async (): Promise<ExtensionRuntimeState> => {
    const attemptStartedMs = nowFn();
    lastPollStartedAtMs = attemptStartedMs;
    const attemptIso = new Date(attemptStartedMs).toISOString();

    const [
      config,
      previousIncidentsById,
      previousWatchdog,
      cachedAttributes,
      existingHttpCache,
      cachedGroups,
    ] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
      storage.getWatchdogState(),
      storage.getCachedAttributes(),
      storage.getHttpCache(),
      storage.getCachedGroups(),
    ]);
    const secrets = await storage.getSecrets(config.sessionOnlySecrets);
    const extraSecrets = collectSecretValues(config, secrets);

    if (resolveEffectiveApiBaseUrl(config).length === 0) {
      const wasUnhealthy =
        previousWatchdog.status !== 'healthy' || previousWatchdog.consecutiveFailures > 0;
      const idleWatchdog: WatchdogState = {
        ...previousWatchdog,
        status: 'healthy',
        consecutiveFailures: 0,
        lastErrorCategory: null,
        lastErrorMessage: null,
        isPolling: false,
        nextPollAt: null,
      };
      await Promise.all([
        storage.saveWatchdogHot(idleWatchdog, wasUnhealthy),
        syncFastPollLifecycle(config, 0),
        ...(wasUnhealthy
          ? [
              alertManager.clearWatchdogNotification(),
              alertManager.syncToolbarState(config, previousIncidentsById, idleWatchdog),
            ]
          : []),
      ]);
      return await storage.getRuntimeState();
    }

    await storage.saveWatchdogHot(
      {
        ...previousWatchdog,
        isPolling: true,
        lastAttemptAt: attemptIso,
      },
      false,
    );

    const bucketNowMs = quantizeQueryWindowMs(attemptStartedMs);
    const queryKey = buildQueryCacheKey(config, bucketNowMs);
    const validators: QueryValidators | undefined =
      existingHttpCache?.queryKey === queryKey
        ? {
            ...(existingHttpCache.etag !== undefined ? { etag: existingHttpCache.etag } : {}),
            ...(existingHttpCache.lastModified !== undefined
              ? { lastModified: existingHttpCache.lastModified }
              : {}),
          }
        : undefined;

    try {
      const queryRes = await apiClient.queryIncidents(config, secrets, {
        now: bucketNowMs,
        ...(cachedAttributes.incidentAttributes.length > 0
          ? { incidentAttributes: cachedAttributes.incidentAttributes }
          : {}),
        ...(cachedAttributes.eventAttributes.length > 0
          ? { eventAttributes: cachedAttributes.eventAttributes }
          : {}),
        ...(validators !== undefined &&
        (validators.etag !== undefined || validators.lastModified !== undefined)
          ? { validators }
          : {}),
      });

      const finishMs = nowFn();
      const finishIso = new Date(finishMs).toISOString();
      const nextDelaySeconds = config.pollIntervalSeconds;
      const nextPollAt = new Date(finishMs + nextDelaySeconds * 1000).toISOString();
      const wasRecovering =
        previousWatchdog.status !== 'healthy' || previousWatchdog.consecutiveFailures > 0;

      if (queryRes.etag !== undefined || queryRes.lastModified !== undefined) {
        await storage.setHttpCache({
          queryKey,
          ...(queryRes.etag !== undefined ? { etag: queryRes.etag } : {}),
          ...(queryRes.lastModified !== undefined ? { lastModified: queryRes.lastModified } : {}),
          cachedAt: finishIso,
        });
      } else if (!queryRes.notModified && existingHttpCache !== null) {
        await storage.clearHttpCache();
      }

      if (queryRes.notModified) {
        const activeLocalIncidents = Object.values(previousIncidentsById).map(
          (record) => record.incident,
        );
        const syncedGroups = await maybeAutoSyncGroups(
          config,
          secrets,
          cachedGroups,
          activeLocalIncidents,
          finishMs,
        );
        const effectiveConfig: ExtensionConfig = {
          ...config,
          teamAliases: buildEffectiveTeamAliases(syncedGroups.groups, config.teamAliases),
        };
        const shouldFlushToLocal = wasRecovering || shouldFlushCheckpoint(finishMs);
        const notModifiedWatchdog: WatchdogState = {
          status: 'healthy',
          consecutiveFailures: 0,
          lastAttemptAt: attemptIso,
          lastSuccessAt: finishIso,
          lastErrorCategory: null,
          lastErrorMessage: null,
          isPolling: false,
          nextPollAt,
          activeAlarmIncidentIds: [...previousWatchdog.activeAlarmIncidentIds],
          activeAlarmPriority: previousWatchdog.activeAlarmPriority,
          sirenPlaying: previousWatchdog.sirenPlaying,
        };

        const logEntry: PollLogEntry = {
          id: `poll-${String(finishMs)}`,
          timestamp: finishIso,
          endpoint: queryRes.endpointUsed,
          httpStatus: 304,
          latencyMs: queryRes.latencyMs,
          incidentCount: Object.keys(previousIncidentsById).length,
          ok: true,
          notModified: true,
        };

        await Promise.all([
          storage.saveWatchdogHot(notModifiedWatchdog, shouldFlushToLocal),
          storage.appendPollLogHot(logEntry, shouldFlushToLocal),
          syncFastPollLifecycle(effectiveConfig, 0),
          ...(wasRecovering
            ? [
                alertManager.clearWatchdogNotification(),
                alertManager.syncToolbarState(
                  effectiveConfig,
                  previousIncidentsById,
                  notModifiedWatchdog,
                ),
                schedulePollAlarm(nextDelaySeconds),
              ]
            : []),
        ]);

        if (shouldFlushToLocal) {
          lastLocalFlushMs = finishMs;
        }

        return await storage.getRuntimeState();
      }

      const [eventsByIncidentId, syncedGroups] = await Promise.all([
        hydrateEventsIfNeeded(config, secrets, queryRes.incidents, previousIncidentsById),
        maybeAutoSyncGroups(config, secrets, cachedGroups, queryRes.incidents, finishMs),
      ]);
      const effectiveConfig: ExtensionConfig = {
        ...config,
        teamAliases: buildEffectiveTeamAliases(syncedGroups.groups, config.teamAliases),
      };

      const diff = evaluateIncidentDiff({
        incomingIncidents: queryRes.incidents,
        previousIncidentsById,
        config: effectiveConfig,
        eventsByIncidentId,
        now: finishMs,
        markMissingAsResolved: !queryRes.truncatedByPageCap && !queryRes.hitV1LimitWarning,
      });

      const incidentsChanged = !areIncidentsMapsEqual(
        previousIncidentsById,
        diff.nextIncidentsById,
      );
      const hasAlertsOrClears = diff.alertEvents.length > 0 || diff.autoClearedIds.length > 0;
      const shouldFlushToLocal =
        incidentsChanged || hasAlertsOrClears || wasRecovering || shouldFlushCheckpoint(finishMs);

      const healthyWatchdog: WatchdogState = {
        status: 'healthy',
        consecutiveFailures: 0,
        lastAttemptAt: attemptIso,
        lastSuccessAt: finishIso,
        lastErrorCategory: null,
        lastErrorMessage: null,
        isPolling: false,
        nextPollAt,
        activeAlarmIncidentIds: [...diff.activeAlarmIncidentIds],
        activeAlarmPriority: diff.highestActivePriority,
        sirenPlaying: previousWatchdog.sirenPlaying,
      };

      let sirenPlaying = previousWatchdog.sirenPlaying;
      if (hasAlertsOrClears || incidentsChanged || wasRecovering) {
        const dispatchRes = await alertManager.dispatchAlerts(diff.alertEvents, {
          config: effectiveConfig,
          incidentsById: diff.nextIncidentsById,
          watchdog: healthyWatchdog,
          activeAlarmIncidentIds: diff.activeAlarmIncidentIds,
          highestActivePriority: diff.highestActivePriority,
          autoClearedIds: diff.autoClearedIds,
        });
        sirenPlaying = dispatchRes.sirenPlaying;
      }

      const finalWatchdog: WatchdogState = {
        ...healthyWatchdog,
        sirenPlaying,
      };

      const logEntry: PollLogEntry = {
        id: `poll-${String(finishMs)}`,
        timestamp: finishIso,
        endpoint: queryRes.endpointUsed,
        httpStatus: 200,
        latencyMs: queryRes.latencyMs,
        incidentCount: queryRes.incidents.length,
        ok: true,
        notModified: false,
      };

      await Promise.all([
        ...(incidentsChanged ? [storage.saveIncidentsById(diff.nextIncidentsById)] : []),
        storage.saveWatchdogHot(finalWatchdog, shouldFlushToLocal),
        storage.appendPollLogHot(logEntry, shouldFlushToLocal),
        syncFastPollLifecycle(config, 0),
        ...(wasRecovering ? [alertManager.clearWatchdogNotification()] : []),
        ...(wasRecovering || (await adapters.alarms.get(POLL_ALARM_NAME)) === undefined
          ? [schedulePollAlarm(nextDelaySeconds)]
          : []),
      ]);

      if (shouldFlushToLocal) {
        lastLocalFlushMs = finishMs;
      }

      return await storage.getRuntimeState();
    } catch (err: unknown) {
      const failMs = nowFn();
      const failIso = new Date(failMs).toISOString();

      const apiErr = classifyFetchException(err, '/incidentquery/v2', false, extraSecrets);

      const consecutiveFailures = previousWatchdog.consecutiveFailures + 1;
      const errorCategory: ErrorCategory = apiErr.category;
      const isAuthFailure = errorCategory === 'auth';

      let nextStatus: WatchdogStatus = 'degraded';
      if (isAuthFailure) {
        nextStatus = 'auth_error';
      } else if (consecutiveFailures >= config.watchdogThreshold) {
        nextStatus = 'offline';
      }

      const backoffSeconds = computeNextPollDelaySeconds(
        config.pollIntervalSeconds,
        consecutiveFailures,
      );
      const nextPollAt = new Date(failMs + backoffSeconds * 1000).toISOString();
      const safeErrorMessage = redactString(apiErr.message, extraSecrets);

      const failedWatchdog: WatchdogState = {
        ...previousWatchdog,
        status: nextStatus,
        consecutiveFailures,
        lastAttemptAt: attemptIso,
        lastErrorCategory: errorCategory,
        lastErrorMessage: safeErrorMessage,
        isPolling: false,
        nextPollAt,
      };

      const logEntry: PollLogEntry = {
        id: `poll-${String(failMs)}`,
        timestamp: failIso,
        endpoint: apiErr.endpoint,
        httpStatus: apiErr.httpStatus,
        latencyMs: Math.max(0, failMs - attemptStartedMs),
        incidentCount: 0,
        ok: false,
        errorCategory,
        errorMessage: safeErrorMessage,
      };

      await Promise.all([
        storage.saveWatchdogHot(failedWatchdog, true),
        storage.appendPollLogHot(logEntry, true),
        alertManager.syncToolbarState(config, previousIncidentsById, failedWatchdog),
        schedulePollAlarm(backoffSeconds),
        syncFastPollLifecycle(config, consecutiveFailures),
      ]);
      lastLocalFlushMs = failMs;

      if (nextStatus === 'auth_error' || nextStatus === 'offline') {
        await alertManager.notifyWatchdogError(failedWatchdog);
      }

      return await storage.getRuntimeState();
    }
  };

  const pollNow = async (): Promise<ExtensionRuntimeState> => {
    if (inFlightPoll !== null) {
      return inFlightPoll;
    }
    inFlightPoll = executePollCycle();
    try {
      return await inFlightPoll;
    } finally {
      inFlightPoll = null;
    }
  };

  const initialize = async (): Promise<void> => {
    await storage.migrateLegacyStorage();
    const [config, incidentsById, watchdog] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
      storage.getWatchdogState(),
    ]);
    await ensurePollAlarm();
    await syncFastPollLifecycle(config, watchdog.consecutiveFailures);
    await alertManager.syncToolbarState(config, incidentsById, watchdog);
  };

  const handleFastPollTick = async (): Promise<void> => {
    const [config, watchdog] = await Promise.all([storage.getConfig(), storage.getWatchdogState()]);
    const effectiveDelaySeconds = computeNextPollDelaySeconds(
      config.pollIntervalSeconds,
      watchdog.consecutiveFailures,
    );
    if (!config.onDuty || effectiveDelaySeconds >= MIN_ALARM_PERIOD_SECONDS) {
      await alertManager.syncFastPollTimer(null);
      return;
    }

    const minGapMs = Math.max(1000, effectiveDelaySeconds * 1000 - 500);
    if (
      inFlightPoll !== null ||
      (lastPollStartedAtMs !== null && nowFn() - lastPollStartedAtMs < minGapMs)
    ) {
      return;
    }

    await pollNow();
  };

  const handleAlarm = async (alarmName: string): Promise<void> => {
    if (alarmName !== POLL_ALARM_NAME) {
      return;
    }
    const [config, watchdog] = await Promise.all([storage.getConfig(), storage.getWatchdogState()]);
    await syncFastPollLifecycle(config, watchdog.consecutiveFailures);

    const effectiveDelaySeconds = computeNextPollDelaySeconds(
      config.pollIntervalSeconds,
      watchdog.consecutiveFailures,
    );
    const minGapMs = Math.max(1000, effectiveDelaySeconds * 1000 - 500);
    const lastAttemptMs =
      lastPollStartedAtMs ??
      (watchdog.lastAttemptAt !== null ? Date.parse(watchdog.lastAttemptAt) : Number.NaN);
    const elapsedMs = Number.isFinite(lastAttemptMs)
      ? nowFn() - lastAttemptMs
      : Number.POSITIVE_INFINITY;

    if (effectiveDelaySeconds >= MIN_ALARM_PERIOD_SECONDS || elapsedMs >= minGapMs) {
      await pollNow();
    }
  };

  const handleIdleStateChanged = async (state: IdleStateValue): Promise<void> => {
    if (state !== 'active') {
      return;
    }
    await ensurePollAlarm();
    const [config, watchdog] = await Promise.all([storage.getConfig(), storage.getWatchdogState()]);
    await syncFastPollLifecycle(config, watchdog.consecutiveFailures);
    const lastAttemptMs =
      watchdog.lastAttemptAt !== null ? Date.parse(watchdog.lastAttemptAt) : Number.NaN;
    const elapsedMs = Number.isFinite(lastAttemptMs)
      ? nowFn() - lastAttemptMs
      : Number.POSITIVE_INFINITY;
    if (elapsedMs >= config.pollIntervalSeconds * 1000) {
      await pollNow();
    }
  };

  const updateIncidentTriage = async (
    incidentId: string,
    updater: (
      existing: LocalIncidentRecord,
      config: ExtensionConfig,
      nowIso: string,
    ) => LocalIncidentRecord,
  ): Promise<ExtensionRuntimeState> => {
    const nowMs = nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const [config, incidentsById, watchdog] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
      storage.getWatchdogState(),
    ]);

    const existing = getOwnRecordValue(incidentsById, incidentId);
    if (existing === undefined) {
      throw new Error(`Incident "${incidentId}" was not found in local state.`);
    }

    const updatedRecord = updater(existing, config, nowIso);
    const nextIncidentsById: Record<string, LocalIncidentRecord> = {
      ...incidentsById,
      [incidentId]: updatedRecord,
    };

    const summary = computeActiveAlarmSummary(nextIncidentsById, nowMs);
    const sirenPlaying = await alertManager.reconcileActiveAudio(config, nextIncidentsById, nowMs);

    const nextWatchdog: WatchdogState = {
      ...watchdog,
      activeAlarmIncidentIds: summary.activeIds,
      activeAlarmPriority: summary.highestPriority,
      sirenPlaying,
    };

    await Promise.all([
      storage.saveIncidentsById(nextIncidentsById),
      storage.saveWatchdogState(nextWatchdog),
      alertManager.clearIncidentNotification(incidentId),
      alertManager.syncToolbarState(config, nextIncidentsById, nextWatchdog),
    ]);

    return storage.getRuntimeState();
  };

  const ackIncident = async (
    incidentId: string,
  ): Promise<{
    readonly state: ExtensionRuntimeState;
    readonly ibmUpdated: boolean;
    readonly warning?: string | undefined;
  }> => {
    const nowMs = nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const [config, incidentsById] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
    ]);

    const existing = getOwnRecordValue(incidentsById, incidentId);
    if (existing === undefined) {
      throw new Error(`Incident "${incidentId}" was not found in local state.`);
    }

    const fallbackAckedBy = config.apiKeyName.trim().length > 0 ? config.apiKeyName : 'local';

    if (
      config.ackBehavior.mode === 'local_only' ||
      incidentId.startsWith(SIMULATED_INCIDENT_PREFIX)
    ) {
      const state = await updateIncidentTriage(incidentId, (rec, _cfg, iso) => ({
        ...rec,
        triageBucket: 'acknowledged',
        localAckedAt: rec.localAckedAt ?? iso,
        localAckedBy: fallbackAckedBy,
        snoozedUntil: null,
      }));
      return { state, ibmUpdated: false };
    }

    const [cachedUsers, cachedGroups, secrets] = await Promise.all([
      storage.getCachedUsers(),
      storage.getCachedGroups(),
      storage.getSecrets(config.sessionOnlySecrets),
    ]);
    const resolvedCurrentUser = resolveCurrentUserId(
      config,
      cachedUsers.users,
      cachedGroups.groups,
    );
    const built = buildIncidentUpdatePayload(config.ackBehavior, resolvedCurrentUser?.userId);
    if (!built.ok) {
      throw new Error(built.error);
    }

    const requestPayload = stripRedundantStateFromUpdatePayload(
      built.payload,
      existing.incident.state,
    );
    const extraSecrets = collectSecretValues(config, secrets);

    try {
      const apiResult = await apiClient.updateIncident(config, secrets, incidentId, requestPayload);
      const patchedIncident: Incident =
        apiResult !== null
          ? { ...existing.incident, ...apiResult }
          : {
              ...existing.incident,
              ...(requestPayload.state !== undefined ? { state: requestPayload.state } : {}),
              ...(requestPayload.team !== undefined ? { team: requestPayload.team } : {}),
              ...(requestPayload.owner !== undefined ? { owner: requestPayload.owner } : {}),
              lastChanged: nowIso,
            };

      const targetBucket =
        patchedIncident.state === 'resolved' || patchedIncident.state === 'closed'
          ? 'resolved'
          : 'acknowledged';
      const localAckedBy =
        requestPayload.owner !== undefined && requestPayload.owner !== '-'
          ? requestPayload.owner
          : fallbackAckedBy;

      await storage.clearHttpCache();
      const state = await updateIncidentTriage(incidentId, (rec) => ({
        ...rec,
        incident: patchedIncident,
        triageBucket: targetBucket,
        localAckedAt: rec.localAckedAt ?? nowIso,
        localAckedBy,
        snoozedUntil: null,
      }));
      return { state, ibmUpdated: true };
    } catch (err: unknown) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      const redacted = redactString(rawMsg, extraSecrets);
      let errMessage = redacted.startsWith('IBM OCM update failed:')
        ? redacted
        : `IBM OCM update failed: ${redacted}`;

      let latestIncident: Incident | null = null;
      if (err instanceof OcmApiError && err.httpStatus === 409) {
        try {
          latestIncident = await apiClient.fetchIncidentById(config, secrets, incidentId);
        } catch {
          latestIncident = null;
        }

        if (latestIncident !== null) {
          const latestOwner = latestIncident.owner.trim();
          const hasLatestOwner = latestOwner.length > 0 && latestOwner !== '-';
          const reconciledBy = hasLatestOwner ? latestOwner : fallbackAckedBy;

          if (latestIncident.state === 'resolved' || latestIncident.state === 'closed') {
            const syncedIncident = latestIncident;
            await storage.clearHttpCache();
            const state = await updateIncidentTriage(incidentId, (rec, _cfg, iso) => ({
              ...rec,
              incident: syncedIncident,
              triageBucket: 'resolved',
              localAckedAt: rec.localAckedAt ?? iso,
              localAckedBy: rec.localAckedBy ?? reconciledBy,
              snoozedUntil: null,
            }));
            return {
              state,
              ibmUpdated: false,
              warning: redactString(
                `Incident is already ${syncedIncident.state} on IBM OCM — synced locally.`,
                extraSecrets,
              ),
            };
          }

          if (
            latestIncident.state === 'inProgress' ||
            (requestPayload.state !== undefined && latestIncident.state === requestPayload.state)
          ) {
            const syncedIncident = latestIncident;
            const ownerNote = hasLatestOwner ? ` (owner: ${latestOwner})` : '';
            await storage.clearHttpCache();
            const state = await updateIncidentTriage(incidentId, (rec, _cfg, iso) => ({
              ...rec,
              incident: syncedIncident,
              triageBucket: 'acknowledged',
              localAckedAt: rec.localAckedAt ?? iso,
              localAckedBy: reconciledBy,
              snoozedUntil: null,
            }));
            return {
              state,
              ibmUpdated: false,
              warning: redactString(
                `Incident is already ${syncedIncident.state} on IBM OCM${ownerNote} — synced locally.`,
                extraSecrets,
              ),
            };
          }
        }

        const snapshot = latestIncident ?? existing.incident;
        const teamSummary =
          snapshot.team !== '-' || requestPayload.team !== undefined
            ? `, team=${snapshot.team}`
            : '';
        const contextSummary = `(current: state=${snapshot.state}, owner=${snapshot.owner}${teamSummary}; sent: ${JSON.stringify(requestPayload)})`;
        const hint = diagnoseIncidentTransitionConflict(requestPayload, snapshot);
        errMessage = redactString(
          hint !== null
            ? `${errMessage} ${contextSummary}. ${hint}`
            : `${errMessage} ${contextSummary}`,
          extraSecrets,
        );
      }

      if (config.ackBehavior.silenceLocallyOnApiError) {
        const syncedOnFallback = latestIncident;
        const state = await updateIncidentTriage(incidentId, (rec, _cfg, iso) => ({
          ...rec,
          ...(syncedOnFallback !== null ? { incident: syncedOnFallback } : {}),
          triageBucket: 'acknowledged',
          localAckedAt: rec.localAckedAt ?? iso,
          localAckedBy: fallbackAckedBy,
          snoozedUntil: null,
        }));
        return {
          state,
          ibmUpdated: false,
          warning: `Silenced locally, but ${errMessage}`,
        };
      }

      if (latestIncident !== null) {
        const currentMap = await storage.getIncidentsById();
        const currentRec = getOwnRecordValue(currentMap, incidentId);
        if (currentRec !== undefined) {
          await storage.saveIncidentsById({
            ...currentMap,
            [incidentId]: {
              ...currentRec,
              incident: latestIncident,
            },
          });
        }
      }

      if (err instanceof OcmApiError) {
        throw new OcmApiError({
          message: errMessage,
          category: err.category,
          httpStatus: err.httpStatus,
          endpoint: err.endpoint,
          ...(err.errorResponse !== undefined ? { errorResponse: err.errorResponse } : {}),
          ...(err.errors !== undefined ? { errors: err.errors } : {}),
          cause: err,
        });
      }
      throw new Error(errMessage, { cause: err });
    }
  };

  const resolveIncident = async (incidentId: string): Promise<ExtensionRuntimeState> =>
    updateIncidentTriage(incidentId, (existing, _config, nowIso) => ({
      ...existing,
      triageBucket: 'resolved',
      localAckedAt: existing.localAckedAt ?? nowIso,
      snoozedUntil: null,
    }));

  const snoozeIncident = async (
    incidentId: string,
    minutes: number,
  ): Promise<{ readonly snoozedUntil: string; readonly state: ExtensionRuntimeState }> => {
    const snoozedUntil = new Date(nowFn() + minutes * 60_000).toISOString();
    const state = await updateIncidentTriage(incidentId, (existing) => ({
      ...existing,
      snoozedUntil,
    }));
    return { snoozedUntil, state };
  };

  const silenceAlarm = async (incidentId?: string): Promise<ExtensionRuntimeState> => {
    const [config, incidentsById, watchdog] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
      storage.getWatchdogState(),
    ]);

    await alertManager.stopSiren();
    if (incidentId !== undefined) {
      await alertManager.clearIncidentNotification(incidentId);
    }

    const nextWatchdog: WatchdogState = {
      ...watchdog,
      sirenPlaying: false,
    };

    await Promise.all([
      storage.saveWatchdogState(nextWatchdog),
      alertManager.syncToolbarState(config, incidentsById, nextWatchdog),
    ]);

    return storage.getRuntimeState();
  };

  const updateConfig = async (
    config: ExtensionConfig,
  ): Promise<{
    readonly config: ExtensionConfig;
    readonly hasSecrets: { readonly apiKeyPassword: boolean };
  }> => {
    const [previousConfig, cachedGroups, cachedUsers] = await Promise.all([
      storage.getConfig(),
      storage.getCachedGroups(),
      storage.getCachedUsers(),
    ]);
    const prevEffectiveUrl = resolveEffectiveApiBaseUrl(previousConfig).trim();
    const prevOrigin = normalizeApiOrigin(prevEffectiveUrl);
    const nextOrigin = normalizeApiOrigin(resolveEffectiveApiBaseUrl(config));
    const apiOriginChanged = prevOrigin !== nextOrigin;

    const apiTargetOrCredsChanged =
      resolveEffectiveApiBaseUrl(previousConfig) !== resolveEffectiveApiBaseUrl(config) ||
      previousConfig.apiKeyName !== config.apiKeyName ||
      previousConfig.sessionOnlySecrets !== config.sessionOnlySecrets;
    const shouldResetForbiddenGroups =
      apiTargetOrCredsChanged && cachedGroups.status === 'forbidden';
    const shouldResetForbiddenUsers = apiTargetOrCredsChanged && cachedUsers.status === 'forbidden';

    // Clear mismatched secrets BEFORE persisting the new config so concurrent polls
    // or session->local migrations can never expose previous-origin credentials.
    if (apiOriginChanged) {
      await storage.updateSecrets(
        { apiKeyPassword: '', apiOrigin: '' },
        previousConfig.sessionOnlySecrets,
      );
    }

    await storage.saveConfig(config);

    await Promise.all([
      storage.clearHttpCache(),
      ...(shouldResetForbiddenGroups
        ? [
            storage.saveCachedGroups({
              ...cachedGroups,
              status: 'idle',
              errorMessage: null,
            }),
          ]
        : []),
      ...(shouldResetForbiddenUsers
        ? [
            storage.saveCachedUsers({
              ...cachedUsers,
              status: 'idle',
              errorMessage: null,
            }),
          ]
        : []),
    ]);
    if (apiTargetOrCredsChanged) {
      lastGroupSyncAttemptMs = null;
    }

    const [incidentsById, watchdog, currentSecrets] = await Promise.all([
      storage.getIncidentsById(),
      storage.getWatchdogState(),
      storage.getSecrets(config.sessionOnlySecrets),
    ]);

    const sirenPlaying = await alertManager.reconcileActiveAudio(config, incidentsById, nowFn());
    const nextWatchdog: WatchdogState = { ...watchdog, sirenPlaying };

    await Promise.all([
      storage.saveWatchdogState(nextWatchdog),
      schedulePollAlarm(config.pollIntervalSeconds),
      syncFastPollLifecycle(config, watchdog.consecutiveFailures),
      alertManager.syncToolbarState(config, incidentsById, nextWatchdog),
    ]);

    return {
      config,
      hasSecrets: {
        apiKeyPassword: currentSecrets.apiKeyPassword.length > 0,
      },
    };
  };

  const updateSecrets = async (patch: SecretsPatch): Promise<void> => {
    const [config, cachedGroups, cachedUsers] = await Promise.all([
      storage.getConfig(),
      storage.getCachedGroups(),
      storage.getCachedUsers(),
    ]);
    const previousSecrets = await storage.getSecrets(config.sessionOnlySecrets);

    const nextApiKeyPassword = patch.apiKeyPassword ?? previousSecrets.apiKeyPassword;
    let boundApiOrigin: string | undefined;
    if (patch.apiKeyPassword !== undefined) {
      if (nextApiKeyPassword.length > 0) {
        const currentOrigin = normalizeApiOrigin(resolveEffectiveApiBaseUrl(config));
        if (currentOrigin === null) {
          throw new Error('Configure a valid API Base URL before saving an API key password.');
        }
        boundApiOrigin = currentOrigin;
      } else {
        boundApiOrigin = '';
      }
    }

    const cleanPatch: Partial<ExtensionSecrets> = {
      ...(patch.apiKeyPassword !== undefined ? { apiKeyPassword: patch.apiKeyPassword } : {}),
      ...(boundApiOrigin !== undefined ? { apiOrigin: boundApiOrigin } : {}),
    };

    const apiKeyChanged =
      patch.apiKeyPassword !== undefined && patch.apiKeyPassword !== previousSecrets.apiKeyPassword;
    const shouldResetForbiddenGroups = apiKeyChanged && cachedGroups.status === 'forbidden';
    const shouldResetForbiddenUsers = apiKeyChanged && cachedUsers.status === 'forbidden';

    await Promise.all([
      storage.updateSecrets(cleanPatch),
      storage.clearHttpCache(),
      ...(shouldResetForbiddenGroups
        ? [
            storage.saveCachedGroups({
              ...cachedGroups,
              status: 'idle',
              errorMessage: null,
            }),
          ]
        : []),
      ...(shouldResetForbiddenUsers
        ? [
            storage.saveCachedUsers({
              ...cachedUsers,
              status: 'idle',
              errorMessage: null,
            }),
          ]
        : []),
    ]);
    if (apiKeyChanged) {
      lastGroupSyncAttemptMs = null;
    }
  };

  const testConnection = async (
    configOverride?: ExtensionConfig,
    secretsOverride?: SecretsPatch,
  ): Promise<DiagnosticsResult> => {
    const { config: effectiveConfig, secrets: effectiveSecrets } =
      await resolveEffectiveConfigAndSecrets(configOverride, secretsOverride);

    const result = await apiClient.testConnection(effectiveConfig, effectiveSecrets);

    if (result.diagnostics.ok) {
      if (result.incidentAttributes !== undefined) {
        await storage.saveCachedAttributes({
          incidentAttributes: [...result.incidentAttributes],
          eventAttributes: [...(result.eventAttributes ?? [])],
          fetchedAt: new Date(nowFn()).toISOString(),
        });
      }
      const cachedUsers = await storage.getCachedUsers();
      await Promise.all([
        syncGroups(effectiveConfig, effectiveSecrets),
        ...(cachedUsers.status !== 'forbidden'
          ? [
              syncUsersWithCredentials(effectiveConfig, effectiveSecrets, cachedUsers).catch(
                () => undefined,
              ),
            ]
          : []),
      ]);
    }

    return result.diagnostics;
  };

  const fetchIncidentDetails = async (
    incidentId: string,
    forceRefresh = false,
  ): Promise<{
    readonly incident?: Incident | undefined;
    readonly events: readonly Event[];
    readonly timeline: readonly TimelineEntry[];
  }> => {
    const [config, incidentsById] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
    ]);
    const existing = getOwnRecordValue(incidentsById, incidentId);

    if (incidentId.startsWith(SIMULATED_INCIDENT_PREFIX)) {
      return {
        incident: existing?.incident,
        events: existing?.cachedEvents ?? [],
        timeline: existing?.cachedTimeline ?? [],
      };
    }

    const existingLastChanged = existing?.incident.lastChanged;
    const eventsAreFresh =
      !forceRefresh &&
      existing !== undefined &&
      isCacheFreshForIncident(
        existing.cachedEvents !== undefined,
        existing.cachedEventsLastChanged,
        existingLastChanged,
      );
    const timelineIsFresh =
      !forceRefresh &&
      existing !== undefined &&
      isCacheFreshForIncident(
        existing.cachedTimeline !== undefined,
        existing.cachedTimelineLastChanged,
        existingLastChanged,
      );

    if (
      eventsAreFresh &&
      timelineIsFresh &&
      existing.cachedEvents !== undefined &&
      existing.cachedTimeline !== undefined
    ) {
      return {
        incident: existing.incident,
        events: existing.cachedEvents,
        timeline: existing.cachedTimeline,
      };
    }

    const secrets = await storage.getSecrets(config.sessionOnlySecrets);
    const freshIncident = await apiClient
      .fetchIncidentById(config, secrets, incidentId)
      .catch(() => existing?.incident);
    const targetLastChanged = freshIncident?.lastChanged ?? existingLastChanged;

    const cachedEvents =
      !forceRefresh &&
      existing?.cachedEvents !== undefined &&
      isCacheFreshForIncident(true, existing.cachedEventsLastChanged, targetLastChanged)
        ? existing.cachedEvents
        : undefined;
    const cachedTimeline =
      !forceRefresh &&
      existing?.cachedTimeline !== undefined &&
      isCacheFreshForIncident(true, existing.cachedTimelineLastChanged, targetLastChanged)
        ? existing.cachedTimeline
        : undefined;

    const [events, timeline] = await Promise.all([
      cachedEvents !== undefined
        ? Promise.resolve(cachedEvents)
        : apiClient.fetchIncidentEvents(config, secrets, incidentId),
      cachedTimeline !== undefined
        ? Promise.resolve(cachedTimeline)
        : apiClient.fetchIncidentTimeline(config, secrets, incidentId),
    ]);

    if (existing !== undefined) {
      const updatedRecord: LocalIncidentRecord = {
        ...existing,
        ...(freshIncident !== undefined ? { incident: freshIncident } : {}),
        cachedEvents: [...events],
        ...(targetLastChanged !== undefined ? { cachedEventsLastChanged: targetLastChanged } : {}),
        cachedTimeline: [...timeline],
        ...(targetLastChanged !== undefined
          ? { cachedTimelineLastChanged: targetLastChanged }
          : {}),
      };
      await storage.saveIncidentsById({
        ...incidentsById,
        [incidentId]: updatedRecord,
      });
    }

    return {
      incident: freshIncident ?? existing?.incident,
      events,
      timeline,
    };
  };

  const addIncidentNote = async (incidentId: string, text: string): Promise<IncidentNote> => {
    const incidentsById = await storage.getIncidentsById();
    const existing = getOwnRecordValue(incidentsById, incidentId);
    if (existing === undefined) {
      throw new Error(`Cannot add note: incident "${incidentId}" does not exist.`);
    }

    const trimmed = text.trim();
    if (trimmed.length === 0) {
      throw new Error('Incident note text cannot be empty.');
    }

    const nowMs = nowFn();
    const note: IncidentNote = {
      id: `note-${String(nowMs)}-${String(existing.notes.length + 1)}`,
      createdAt: new Date(nowMs).toISOString(),
      text: trimmed,
    };

    const updatedRecord: LocalIncidentRecord = {
      ...existing,
      notes: [...existing.notes, note],
    };

    await storage.saveIncidentsById({
      ...incidentsById,
      [incidentId]: updatedRecord,
    });

    return note;
  };

  const toggleLowUrgencyMute = async (muted?: boolean): Promise<boolean> => {
    const [config, incidentsById, watchdog] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
      storage.getWatchdogState(),
    ]);
    const nextMuted = muted ?? !config.lowUrgencyMuted;
    const nextConfig: ExtensionConfig = {
      ...config,
      lowUrgencyMuted: nextMuted,
    };

    await storage.saveConfig(nextConfig);
    const sirenPlaying = await alertManager.reconcileActiveAudio(
      nextConfig,
      incidentsById,
      nowFn(),
    );
    const nextWatchdog: WatchdogState = { ...watchdog, sirenPlaying };
    await Promise.all([
      storage.saveWatchdogState(nextWatchdog),
      alertManager.syncToolbarState(nextConfig, incidentsById, nextWatchdog),
    ]);

    return nextMuted;
  };

  const toggleShiftStatus = async (onDuty?: boolean): Promise<boolean> => {
    const [config, incidentsById, watchdog] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
      storage.getWatchdogState(),
    ]);
    const nextOnDuty = onDuty ?? !config.onDuty;
    const nextConfig: ExtensionConfig = {
      ...config,
      onDuty: nextOnDuty,
    };

    await storage.saveConfig(nextConfig);
    const sirenPlaying = await alertManager.reconcileActiveAudio(
      nextConfig,
      incidentsById,
      nowFn(),
    );
    const nextWatchdog: WatchdogState = { ...watchdog, sirenPlaying };
    await Promise.all([
      storage.saveWatchdogState(nextWatchdog),
      syncFastPollLifecycle(nextConfig, watchdog.consecutiveFailures),
      alertManager.syncToolbarState(nextConfig, incidentsById, nextWatchdog),
    ]);

    return nextOnDuty;
  };

  const validateFilter = async (filterParams: {
    readonly incidentFilter: string;
    readonly eventCombiner?: EventCombiner | undefined;
    readonly eventFilters?: readonly string[] | undefined;
    readonly lookbackHours?: number | undefined;
  }): Promise<{
    readonly valid: boolean;
    readonly matchedCount: number;
    readonly hasMore?: boolean | undefined;
    readonly latencyMs: number;
    readonly httpStatus?: number | undefined;
    readonly message: string;
  }> => {
    const [config, cachedAttributes] = await Promise.all([
      storage.getConfig(),
      storage.getCachedAttributes(),
    ]);
    const incAttrs =
      cachedAttributes.incidentAttributes.length > 0
        ? cachedAttributes.incidentAttributes
        : undefined;
    const evAttrs =
      cachedAttributes.eventAttributes.length > 0 ? cachedAttributes.eventAttributes : undefined;

    const incValidation = validateFilterExpression(filterParams.incidentFilter, {
      allowEmpty: true,
      ...(incAttrs !== undefined ? { attributes: incAttrs } : {}),
    });

    const trimmedEventFilters = (filterParams.eventFilters ?? [])
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
    const effectiveCombiner = filterParams.eventCombiner ?? config.eventCombiner;
    const evValidation =
      trimmedEventFilters.length > 0
        ? validateEventFilters(trimmedEventFilters, effectiveCombiner, {
            ...(evAttrs !== undefined ? { attributes: evAttrs } : {}),
          })
        : { valid: true, errors: [] };

    const allErrors = [...incValidation.errors, ...evValidation.errors];
    if (allErrors.length > 0) {
      return {
        valid: false,
        matchedCount: 0,
        latencyMs: 0,
        message: allErrors.map((errItem) => errItem.message).join(' '),
      };
    }

    if (resolveEffectiveApiBaseUrl(config).length === 0) {
      return {
        valid: false,
        matchedCount: 0,
        latencyMs: 0,
        message: MISSING_API_BASE_URL_MESSAGE,
      };
    }

    const secrets = await storage.getSecrets(config.sessionOnlySecrets);
    const startedAt = nowFn();
    const probeConfig: ExtensionConfig = {
      ...config,
      serverIncidentFilter: filterParams.incidentFilter.trim(),
      eventCombiner: effectiveCombiner,
      ...(filterParams.eventFilters !== undefined
        ? { eventFilters: [...trimmedEventFilters] }
        : {}),
      ...(filterParams.lookbackHours !== undefined
        ? { lookbackHours: filterParams.lookbackHours }
        : {}),
    };

    try {
      const result = await apiClient.queryIncidents(probeConfig, secrets, {
        now: startedAt,
        lookbackHours: probeConfig.lookbackHours,
        ...(incAttrs !== undefined ? { incidentAttributes: incAttrs } : {}),
        ...(evAttrs !== undefined ? { eventAttributes: evAttrs } : {}),
        maxPages: 1,
      });
      const latencyMs = Math.max(0, nowFn() - startedAt);
      return {
        valid: true,
        matchedCount: result.incidents.length,
        ...(result.hasMore !== undefined ? { hasMore: result.hasMore } : {}),
        latencyMs,
        httpStatus: 200,
        message: `IBM 200 OK · ${String(result.incidents.length)}${result.hasMore === true ? '+' : ''} matched · ${String(latencyMs)}ms`,
      };
    } catch (err: unknown) {
      const latencyMs = Math.max(0, nowFn() - startedAt);
      const httpStatus =
        err instanceof OcmApiError && err.httpStatus !== null ? err.httpStatus : undefined;
      const rawMessage = err instanceof Error ? err.message : String(err);
      return {
        valid: false,
        matchedCount: 0,
        latencyMs,
        ...(httpStatus !== undefined ? { httpStatus } : {}),
        message: redactString(rawMessage, collectSecretValues(config, secrets)),
      };
    }
  };

  const resolveGroup = async (
    query: string,
    byId?: boolean,
  ): Promise<{
    readonly found: boolean;
    readonly group?: OcmGroup | undefined;
    readonly latencyMs: number;
    readonly httpStatus: number;
    readonly message: string;
  }> => {
    const trimmed = query.trim();
    if (trimmed.length === 0) {
      return {
        found: false,
        latencyMs: 0,
        httpStatus: 400,
        message: 'Group ID or exact name is required.',
      };
    }

    const [config, previousCachedGroups] = await Promise.all([
      storage.getConfig(),
      storage.getCachedGroups(),
    ]);
    if (resolveEffectiveApiBaseUrl(config).length === 0) {
      return {
        found: false,
        latencyMs: 0,
        httpStatus: 0,
        message: MISSING_API_BASE_URL_MESSAGE,
      };
    }
    const secrets = await storage.getSecrets(config.sessionOnlySecrets);
    const extraSecrets = collectSecretValues(config, secrets);
    const preferId = byId ?? UUID_GROUP_QUERY_REGEX.test(trimmed);
    const startedAt = nowFn();

    try {
      let resolved = await apiClient.fetchGroupByIdentifier(config, secrets, trimmed, preferId);
      if (resolved === null && byId === undefined) {
        resolved = await apiClient.fetchGroupByIdentifier(config, secrets, trimmed, !preferId);
      }
      const latencyMs = Math.max(0, nowFn() - startedAt);
      if (resolved === null) {
        return {
          found: false,
          latencyMs,
          httpStatus: 404,
          message: 'Group not found in IBM On-Call Manager (404).',
        };
      }

      const mergedGroups = upsertCachedGroup(previousCachedGroups.groups, resolved);
      await storage.saveCachedGroups({
        groups: mergedGroups,
        syncedAt: previousCachedGroups.syncedAt,
        status: previousCachedGroups.status,
        ...(previousCachedGroups.errorMessage !== undefined
          ? { errorMessage: previousCachedGroups.errorMessage }
          : {}),
      });

      const displayLabel =
        resolved.label !== undefined && resolved.label.trim().length > 0
          ? `${resolved.label.trim()} (${resolved.name})`
          : resolved.name;
      return {
        found: true,
        group: resolved,
        latencyMs,
        httpStatus: 200,
        message: `Resolved group ${displayLabel} · ${String(latencyMs)}ms`,
      };
    } catch (err: unknown) {
      const latencyMs = Math.max(0, nowFn() - startedAt);
      const httpStatus = err instanceof OcmApiError && err.httpStatus !== null ? err.httpStatus : 0;
      const message =
        httpStatus === 401 || httpStatus === 403
          ? GROUPS_FORBIDDEN_MESSAGE
          : redactString(err instanceof Error ? err.message : String(err), extraSecrets);
      return {
        found: false,
        latencyMs,
        httpStatus,
        message,
      };
    }
  };

  const syncUsers = async (): Promise<{
    readonly cachedUsers: CachedUsers;
    readonly latencyMs: number;
  }> => {
    const [{ config, secrets }, previousCachedUsers] = await Promise.all([
      resolveEffectiveConfigAndSecrets(),
      storage.getCachedUsers(),
    ]);
    return syncUsersWithCredentials(config, secrets, previousCachedUsers);
  };

  return {
    initialize,
    ensurePollAlarm,
    schedulePollAlarm,
    pollNow,
    handleAlarm,
    handleFastPollTick,
    handleIdleStateChanged,
    ackIncident,
    resolveIncident,
    snoozeIncident,
    silenceAlarm,
    updateConfig,
    updateSecrets,
    testConnection,
    fetchIncidentDetails,
    addIncidentNote,
    toggleLowUrgencyMute,
    toggleShiftStatus,
    validateFilter,
    syncGroups,
    resolveGroup,
    syncUsers,
  };
}
