import { z } from 'zod';
import type { ChromeStorageAdapter, ChromeStorageAreaAdapter } from './chrome-adapters.js';
import {
  CachedAttributesSchema,
  CachedGroupsSchema,
  CachedUsersSchema,
  createDefaultCachedGroups,
  createDefaultCachedUsers,
  createDefaultConfig,
  createDefaultNotificationHealth,
  createDefaultSecrets,
  createDefaultWatchdogState,
  ExtensionConfigSchema,
  ExtensionSecretsSchema,
  HttpCacheEntrySchema,
  LocalIncidentRecordSchema,
  normalizeApiOrigin,
  NotificationHealthSchema,
  PollLogEntrySchema,
  SafeIncidentIdSchema,
  WatchdogStateSchema,
} from './schemas.js';
import type {
  CachedAttributes,
  CachedGroups,
  CachedUsers,
  DeepReadonly,
  ExtensionConfig,
  ExtensionRuntimeState,
  ExtensionSecrets,
  HttpCacheEntry,
  LocalIncidentRecord,
  NotificationHealth,
  PollLogEntry,
  WatchdogState,
} from './types.js';

export const CONFIG_STORAGE_KEY = 'ibm_ocm_config_v1';
export const SECRETS_STORAGE_KEY = 'ibm_ocm_secrets_v1';
export const INCIDENTS_STORAGE_KEY = 'ibm_ocm_incidents_v1';
export const POLL_LOGS_STORAGE_KEY = 'ibm_ocm_poll_logs_v1';
export const WATCHDOG_STORAGE_KEY = 'ibm_ocm_watchdog_v1';
export const ATTRIBUTES_CACHE_STORAGE_KEY = 'ibm_ocm_attributes_v1';
export const NOTIFICATION_HEALTH_STORAGE_KEY = 'ibm_ocm_notification_health_v1';
export const HTTP_CACHE_STORAGE_KEY = 'ibm_ocm_http_cache_v1';
export const GROUPS_CACHE_STORAGE_KEY = 'ibm_ocm_groups_cache_v1';
export const USERS_CACHE_STORAGE_KEY = 'ocm_cached_users_v1';

export const DEFAULT_POLL_LOG_LIMIT = 100;

const IncidentsMapSchema = z.record(SafeIncidentIdSchema, LocalIncidentRecordSchema);
const PollLogsArraySchema = z.array(PollLogEntrySchema);

export interface StorageRepository {
  migrateLegacyStorage(): Promise<void>;
  getConfig(): Promise<ExtensionConfig>;
  saveConfig(config: ExtensionConfig): Promise<void>;
  getSecrets(sessionOnlyOverride?: boolean): Promise<ExtensionSecrets>;
  saveSecrets(
    secrets: DeepReadonly<z.input<typeof ExtensionSecretsSchema>>,
    sessionOnlyOverride?: boolean,
  ): Promise<void>;
  updateSecrets(
    patch: Partial<ExtensionSecrets>,
    sessionOnlyOverride?: boolean,
  ): Promise<ExtensionSecrets>;
  clearSecrets(): Promise<void>;
  getIncidentsById(): Promise<Record<string, LocalIncidentRecord>>;
  saveIncidentsById(incidents: Readonly<Record<string, LocalIncidentRecord>>): Promise<void>;
  getPollLogs(): Promise<readonly PollLogEntry[]>;
  appendPollLog(entry: PollLogEntry, maxEntries?: number): Promise<readonly PollLogEntry[]>;
  appendPollLogHot(
    entry: PollLogEntry,
    flushToLocal: boolean,
    maxEntries?: number,
  ): Promise<readonly PollLogEntry[]>;
  clearPollLogs(): Promise<void>;
  getWatchdogState(): Promise<WatchdogState>;
  getWatchdog(): Promise<WatchdogState>;
  saveWatchdogState(watchdog: WatchdogState): Promise<void>;
  saveWatchdogHot(watchdog: WatchdogState, flushToLocal: boolean): Promise<void>;
  getCachedAttributes(): Promise<CachedAttributes>;
  saveCachedAttributes(attributes: CachedAttributes): Promise<void>;
  getCachedGroups(): Promise<CachedGroups>;
  saveCachedGroups(cachedGroups: CachedGroups): Promise<void>;
  getCachedUsers(): Promise<CachedUsers>;
  saveCachedUsers(cachedUsers: CachedUsers): Promise<void>;
  getNotificationHealth(): Promise<NotificationHealth>;
  saveNotificationHealth(health: NotificationHealth): Promise<void>;
  getHttpCache(): Promise<HttpCacheEntry | null>;
  setHttpCache(entry: HttpCacheEntry): Promise<void>;
  clearHttpCache(): Promise<void>;
  invalidateCache(): void;
  getRuntimeState(): Promise<ExtensionRuntimeState>;
}

async function readOptionalValidated<T>(
  area: ChromeStorageAreaAdapter,
  key: string,
  schema: z.ZodType<T>,
): Promise<T | undefined> {
  const result = await area.get(key);
  const raw = result[key];
  if (raw === undefined) {
    return undefined;
  }
  const parsed = schema.safeParse(raw);
  return parsed.success ? parsed.data : undefined;
}

async function readValidated<T>(
  area: ChromeStorageAreaAdapter,
  key: string,
  schema: z.ZodType<T>,
  fallback: () => T,
): Promise<T> {
  const parsed = await readOptionalValidated(area, key, schema);
  return parsed !== undefined ? parsed : fallback();
}

/**
 * Creates a Zod-validated persistence repository backed by `chrome.storage.local`
 * and `chrome.storage.session`, with a hot in-memory read-through cache to eliminate
 * redundant storage reads and Zod parses during 5-second fast polling.
 * Never writes credentials to `chrome.storage.sync`.
 */
export function createStorageRepository(storage: ChromeStorageAdapter): StorageRepository {
  let configCache: ExtensionConfig | undefined;
  let secretsCache: { readonly sessionOnly: boolean; readonly value: ExtensionSecrets } | undefined;
  let incidentsCache: Record<string, LocalIncidentRecord> | undefined;
  let watchdogCache: WatchdogState | undefined;
  let pollLogsCache: readonly PollLogEntry[] | undefined;
  let attributesCache: CachedAttributes | undefined;
  let groupsCache: CachedGroups | undefined;
  let usersCache: CachedUsers | undefined;
  let notificationHealthCache: NotificationHealth | undefined;
  let httpCacheMemory: HttpCacheEntry | null | undefined;

  const invalidateCache = (): void => {
    configCache = undefined;
    secretsCache = undefined;
    incidentsCache = undefined;
    watchdogCache = undefined;
    pollLogsCache = undefined;
    attributesCache = undefined;
    groupsCache = undefined;
    usersCache = undefined;
    notificationHealthCache = undefined;
    httpCacheMemory = undefined;
  };

  const getConfig = async (): Promise<ExtensionConfig> => {
    if (configCache !== undefined) {
      return configCache;
    }
    const loaded = await readValidated(
      storage.local,
      CONFIG_STORAGE_KEY,
      ExtensionConfigSchema,
      createDefaultConfig,
    );
    configCache = loaded;
    return loaded;
  };

  const getSecretsFromArea = async (area: ChromeStorageAreaAdapter): Promise<ExtensionSecrets> =>
    readValidated(area, SECRETS_STORAGE_KEY, ExtensionSecretsSchema, createDefaultSecrets);

  const writeSecretsToTarget = async (
    secrets: DeepReadonly<z.input<typeof ExtensionSecretsSchema>>,
    sessionOnly: boolean,
  ): Promise<void> => {
    const validated = ExtensionSecretsSchema.parse(secrets);
    secretsCache = { sessionOnly, value: validated };
    if (sessionOnly) {
      await storage.session.set({ [SECRETS_STORAGE_KEY]: validated });
      await storage.local.remove(SECRETS_STORAGE_KEY);
      return;
    }
    await storage.local.set({ [SECRETS_STORAGE_KEY]: validated });
    await storage.session.remove(SECRETS_STORAGE_KEY);
  };

  const getSecrets = async (sessionOnlyOverride?: boolean): Promise<ExtensionSecrets> => {
    const sessionOnly = sessionOnlyOverride ?? (await getConfig()).sessionOnlySecrets;
    if (secretsCache?.sessionOnly === sessionOnly) {
      return secretsCache.value;
    }
    const loaded = await getSecretsFromArea(sessionOnly ? storage.session : storage.local);
    secretsCache = { sessionOnly, value: loaded };
    return loaded;
  };

  const saveSecrets = async (
    secrets: DeepReadonly<z.input<typeof ExtensionSecretsSchema>>,
    sessionOnlyOverride?: boolean,
  ): Promise<void> => {
    const sessionOnly = sessionOnlyOverride ?? (await getConfig()).sessionOnlySecrets;
    await writeSecretsToTarget(secrets, sessionOnly);
  };

  const updateSecrets = async (
    patch: Partial<ExtensionSecrets>,
    sessionOnlyOverride?: boolean,
  ): Promise<ExtensionSecrets> => {
    const sessionOnly = sessionOnlyOverride ?? (await getConfig()).sessionOnlySecrets;
    const current = await getSecrets(sessionOnly);
    const merged: ExtensionSecrets = ExtensionSecretsSchema.parse({
      apiKeyPassword: patch.apiKeyPassword ?? current.apiKeyPassword,
      apiOrigin: patch.apiOrigin ?? current.apiOrigin,
    });
    await writeSecretsToTarget(merged, sessionOnly);
    return merged;
  };

  const migrateLegacyStorage = async (): Promise<void> => {
    const rawConfigMap = await storage.local.get(CONFIG_STORAGE_KEY);
    const rawConfig = rawConfigMap[CONFIG_STORAGE_KEY];
    if (
      typeof rawConfig === 'object' &&
      rawConfig !== null &&
      !Array.isArray(rawConfig) &&
      Object.hasOwn(rawConfig, 'proxyConfig')
    ) {
      const parsedCfg = ExtensionConfigSchema.safeParse(rawConfig);
      if (parsedCfg.success) {
        configCache = parsedCfg.data;
        await storage.local.set({ [CONFIG_STORAGE_KEY]: parsedCfg.data });
      }
    }

    const config = await getConfig();
    const activeArea = config.sessionOnlySecrets ? storage.session : storage.local;
    const inactiveArea = config.sessionOnlySecrets ? storage.local : storage.session;

    const rawSecretsMap = await activeArea.get(SECRETS_STORAGE_KEY);
    const rawSecrets = rawSecretsMap[SECRETS_STORAGE_KEY];
    if (typeof rawSecrets === 'object' && rawSecrets !== null && !Array.isArray(rawSecrets)) {
      const hasLegacyProxySecretKeys =
        Object.hasOwn(rawSecrets, 'proxyPassword') ||
        Object.hasOwn(rawSecrets, 'reverseProxyHeaders') ||
        Object.hasOwn(rawSecrets, 'proxyTarget');
      const parsedSecrets = ExtensionSecretsSchema.safeParse(rawSecrets);
      const baseSecrets = parsedSecrets.success ? parsedSecrets.data : createDefaultSecrets();
      let nextPassword = baseSecrets.apiKeyPassword;
      let nextOrigin = baseSecrets.apiOrigin.trim();
      let originUpdated = false;

      if (nextPassword.length > 0 && nextOrigin.length === 0) {
        const configuredOrigin = normalizeApiOrigin(config.apiBaseUrl);
        if (configuredOrigin !== null) {
          nextOrigin = configuredOrigin;
        } else {
          nextPassword = '';
          nextOrigin = '';
        }
        originUpdated = true;
      } else if (nextPassword.length === 0 && nextOrigin.length > 0) {
        nextOrigin = '';
        originUpdated = true;
      }

      if (hasLegacyProxySecretKeys || originUpdated || !parsedSecrets.success) {
        await writeSecretsToTarget(
          { apiKeyPassword: nextPassword, apiOrigin: nextOrigin },
          config.sessionOnlySecrets,
        );
      }
    }

    const staleMap = await inactiveArea.get(SECRETS_STORAGE_KEY);
    if (staleMap[SECRETS_STORAGE_KEY] !== undefined) {
      await inactiveArea.remove(SECRETS_STORAGE_KEY);
    }
  };

  const clearSecrets = async (): Promise<void> => {
    secretsCache = undefined;
    await Promise.all([
      storage.local.remove(SECRETS_STORAGE_KEY),
      storage.session.remove(SECRETS_STORAGE_KEY),
    ]);
  };

  const saveConfig = async (config: ExtensionConfig): Promise<void> => {
    const previous = await getConfig();
    const validated = ExtensionConfigSchema.parse(config);
    configCache = validated;
    await storage.local.set({ [CONFIG_STORAGE_KEY]: validated });

    if (previous.sessionOnlySecrets !== validated.sessionOnlySecrets) {
      const sourceArea = previous.sessionOnlySecrets ? storage.session : storage.local;
      const rawMap = await sourceArea.get(SECRETS_STORAGE_KEY);
      if (rawMap[SECRETS_STORAGE_KEY] !== undefined) {
        const existingSecrets = await getSecretsFromArea(sourceArea);
        await writeSecretsToTarget(existingSecrets, validated.sessionOnlySecrets);
      } else {
        secretsCache = undefined;
        const staleArea = validated.sessionOnlySecrets ? storage.local : storage.session;
        await staleArea.remove(SECRETS_STORAGE_KEY);
      }
    }
  };

  const getIncidentsById = async (): Promise<Record<string, LocalIncidentRecord>> => {
    if (incidentsCache !== undefined) {
      return { ...incidentsCache };
    }
    const loaded = await readValidated(
      storage.local,
      INCIDENTS_STORAGE_KEY,
      IncidentsMapSchema,
      () => ({}),
    );
    incidentsCache = { ...loaded };
    return loaded;
  };

  const saveIncidentsById = async (
    incidents: Readonly<Record<string, LocalIncidentRecord>>,
  ): Promise<void> => {
    const validated = IncidentsMapSchema.parse(incidents);
    incidentsCache = { ...validated };
    await storage.local.set({ [INCIDENTS_STORAGE_KEY]: validated });
  };

  const getPollLogs = async (): Promise<readonly PollLogEntry[]> => {
    if (pollLogsCache !== undefined) {
      return pollLogsCache;
    }
    const fromSession = await readOptionalValidated(
      storage.session,
      POLL_LOGS_STORAGE_KEY,
      PollLogsArraySchema,
    );
    if (fromSession !== undefined) {
      pollLogsCache = fromSession;
      return fromSession;
    }
    const fromLocal = await readValidated(
      storage.local,
      POLL_LOGS_STORAGE_KEY,
      PollLogsArraySchema,
      () => [],
    );
    pollLogsCache = fromLocal;
    return fromLocal;
  };

  const appendPollLogHot = async (
    entry: PollLogEntry,
    flushToLocal: boolean,
    maxEntries = DEFAULT_POLL_LOG_LIMIT,
  ): Promise<readonly PollLogEntry[]> => {
    const validatedEntry = PollLogEntrySchema.parse(entry);
    const cap = Math.max(1, Math.floor(maxEntries));
    const current = await getPollLogs();
    const next = [validatedEntry, ...current].slice(0, cap);
    pollLogsCache = next;
    await storage.session.set({ [POLL_LOGS_STORAGE_KEY]: next });
    if (flushToLocal) {
      await storage.local.set({ [POLL_LOGS_STORAGE_KEY]: next });
    }
    return next;
  };

  const appendPollLog = async (
    entry: PollLogEntry,
    maxEntries = DEFAULT_POLL_LOG_LIMIT,
  ): Promise<readonly PollLogEntry[]> => appendPollLogHot(entry, true, maxEntries);

  const clearPollLogs = async (): Promise<void> => {
    pollLogsCache = [];
    await Promise.all([
      storage.session.remove(POLL_LOGS_STORAGE_KEY),
      storage.local.remove(POLL_LOGS_STORAGE_KEY),
    ]);
  };

  const getWatchdogState = async (): Promise<WatchdogState> => {
    if (watchdogCache !== undefined) {
      return watchdogCache;
    }
    const fromSession = await readOptionalValidated(
      storage.session,
      WATCHDOG_STORAGE_KEY,
      WatchdogStateSchema,
    );
    if (fromSession !== undefined) {
      watchdogCache = fromSession;
      return fromSession;
    }
    const fromLocal = await readValidated(
      storage.local,
      WATCHDOG_STORAGE_KEY,
      WatchdogStateSchema,
      createDefaultWatchdogState,
    );
    watchdogCache = fromLocal;
    return fromLocal;
  };

  const saveWatchdogHot = async (watchdog: WatchdogState, flushToLocal: boolean): Promise<void> => {
    const validated = WatchdogStateSchema.parse(watchdog);
    watchdogCache = validated;
    await storage.session.set({ [WATCHDOG_STORAGE_KEY]: validated });
    if (flushToLocal) {
      await storage.local.set({ [WATCHDOG_STORAGE_KEY]: validated });
    }
  };

  const saveWatchdogState = async (watchdog: WatchdogState): Promise<void> =>
    saveWatchdogHot(watchdog, true);

  const getCachedAttributes = async (): Promise<CachedAttributes> => {
    if (attributesCache !== undefined) {
      return attributesCache;
    }
    const loaded = await readValidated(
      storage.local,
      ATTRIBUTES_CACHE_STORAGE_KEY,
      CachedAttributesSchema,
      () => CachedAttributesSchema.parse({}),
    );
    attributesCache = loaded;
    return loaded;
  };

  const saveCachedAttributes = async (attributes: CachedAttributes): Promise<void> => {
    const validated = CachedAttributesSchema.parse(attributes);
    attributesCache = validated;
    await storage.local.set({ [ATTRIBUTES_CACHE_STORAGE_KEY]: validated });
  };

  const getCachedGroups = async (): Promise<CachedGroups> => {
    if (groupsCache !== undefined) {
      return groupsCache;
    }
    const loaded = await readValidated(
      storage.local,
      GROUPS_CACHE_STORAGE_KEY,
      CachedGroupsSchema,
      createDefaultCachedGroups,
    );
    groupsCache = loaded;
    return loaded;
  };

  const saveCachedGroups = async (cachedGroups: CachedGroups): Promise<void> => {
    const validated = CachedGroupsSchema.parse(cachedGroups);
    groupsCache = validated;
    await storage.local.set({ [GROUPS_CACHE_STORAGE_KEY]: validated });
  };

  const getCachedUsers = async (): Promise<CachedUsers> => {
    if (usersCache !== undefined) {
      return usersCache;
    }
    const loaded = await readValidated(
      storage.local,
      USERS_CACHE_STORAGE_KEY,
      CachedUsersSchema,
      createDefaultCachedUsers,
    );
    usersCache = loaded;
    return loaded;
  };

  const saveCachedUsers = async (cachedUsers: CachedUsers): Promise<void> => {
    const validated = CachedUsersSchema.parse(cachedUsers);
    usersCache = validated;
    await storage.local.set({ [USERS_CACHE_STORAGE_KEY]: validated });
  };

  const getNotificationHealth = async (): Promise<NotificationHealth> => {
    if (notificationHealthCache !== undefined) {
      return notificationHealthCache;
    }
    const loaded = await readValidated(
      storage.local,
      NOTIFICATION_HEALTH_STORAGE_KEY,
      NotificationHealthSchema,
      createDefaultNotificationHealth,
    );
    notificationHealthCache = loaded;
    return loaded;
  };

  const saveNotificationHealth = async (health: NotificationHealth): Promise<void> => {
    const validated = NotificationHealthSchema.parse(health);
    notificationHealthCache = validated;
    await storage.local.set({ [NOTIFICATION_HEALTH_STORAGE_KEY]: validated });
  };

  const getHttpCache = async (): Promise<HttpCacheEntry | null> => {
    if (httpCacheMemory !== undefined) {
      return httpCacheMemory;
    }
    const fromSession = await readOptionalValidated(
      storage.session,
      HTTP_CACHE_STORAGE_KEY,
      HttpCacheEntrySchema,
    );
    httpCacheMemory = fromSession ?? null;
    return httpCacheMemory;
  };

  const setHttpCache = async (entry: HttpCacheEntry): Promise<void> => {
    const validated = HttpCacheEntrySchema.parse(entry);
    httpCacheMemory = validated;
    await storage.session.set({ [HTTP_CACHE_STORAGE_KEY]: validated });
  };

  const clearHttpCache = async (): Promise<void> => {
    httpCacheMemory = null;
    await storage.session.remove(HTTP_CACHE_STORAGE_KEY);
  };

  const getRuntimeState = async (): Promise<ExtensionRuntimeState> => {
    const config = await getConfig();
    const [
      secrets,
      incidentsById,
      watchdog,
      notificationHealth,
      pollLogs,
      cachedAttributes,
      cachedGroups,
      cachedUsers,
    ] = await Promise.all([
      getSecrets(config.sessionOnlySecrets),
      getIncidentsById(),
      getWatchdogState(),
      getNotificationHealth(),
      getPollLogs(),
      getCachedAttributes(),
      getCachedGroups(),
      getCachedUsers(),
    ]);

    return {
      config,
      hasSecrets: {
        apiKeyPassword: secrets.apiKeyPassword.length > 0,
      },
      incidentsById,
      watchdog,
      notificationHealth,
      pollLogs,
      cachedIncidentAttributes: cachedAttributes.incidentAttributes,
      cachedEventAttributes: cachedAttributes.eventAttributes,
      cachedGroups,
      cachedUsers,
    };
  };

  return {
    migrateLegacyStorage,
    getConfig,
    saveConfig,
    getSecrets,
    saveSecrets,
    updateSecrets,
    clearSecrets,
    getIncidentsById,
    saveIncidentsById,
    getPollLogs,
    appendPollLog,
    appendPollLogHot,
    clearPollLogs,
    getWatchdogState,
    getWatchdog: getWatchdogState,
    saveWatchdogState,
    saveWatchdogHot,
    getCachedAttributes,
    saveCachedAttributes,
    getCachedGroups,
    saveCachedGroups,
    getCachedUsers,
    saveCachedUsers,
    getNotificationHealth,
    saveNotificationHealth,
    getHttpCache,
    setHttpCache,
    clearHttpCache,
    invalidateCache,
    getRuntimeState,
  };
}
