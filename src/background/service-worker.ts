import { createDefaultChromeAdapters, type ChromeAdapters } from '../shared/chrome-adapters.js';
import { buildRedactedDiagnosticsExport } from '../shared/redact.js';
import { ExtensionRequestSchema, getOwnRecordValue } from '../shared/schemas.js';
import { createStorageRepository, type StorageRepository } from '../shared/storage.js';
import { assertNever, type ErrorCategory, type ExtensionResponse } from '../shared/types.js';
import {
  createAlertManager,
  parseIncidentIdFromNotificationId,
  WATCHDOG_NOTIFICATION_ID,
  type AlertManager,
} from './alert-manager.js';
import {
  createOcmApiClient,
  OcmApiError,
  resolveEffectiveApiBaseUrl,
  type OcmApiClient,
} from './api-client.js';
import {
  createNotificationHealthMonitor,
  type NotificationHealthMonitor,
} from './notification-health.js';
import { createPollerController, type PollerController } from './poller.js';

export interface ServiceWorkerDependencies {
  readonly adapters?: ChromeAdapters | undefined;
  readonly storage?: StorageRepository | undefined;
  readonly apiClient?: OcmApiClient | undefined;
  readonly alertManager?: AlertManager | undefined;
  readonly notificationHealthMonitor?: NotificationHealthMonitor | undefined;
  readonly poller?: PollerController | undefined;
  readonly now?: (() => number) | undefined;
}

export interface ServiceWorkerApp {
  readonly adapters: ChromeAdapters;
  readonly storage: StorageRepository;
  readonly apiClient: OcmApiClient;
  readonly alertManager: AlertManager;
  readonly notificationHealthMonitor: NotificationHealthMonitor;
  readonly poller: PollerController;
  initializeOnLifecycleEvent(runInitialPoll?: boolean): Promise<void>;
  handleRequest(rawMessage: unknown): Promise<ExtensionResponse>;
  handleNotificationClick(notificationId: string): Promise<void>;
  handleNotificationButtonClick(notificationId: string, buttonIndex: number): Promise<void>;
}

/**
 * Verifies that a `chrome.runtime.onMessage` sender belongs exclusively to this extension's
 * own internal pages/workers (failing closed on missing `sender.id`, foreign extensions, or
 * non-extension origins/tabs).
 */
export function isTrustedExtensionSender(
  sender: chrome.runtime.MessageSender | undefined,
  expectedRuntimeId: string | undefined,
  extensionBaseUrl?: string,
): boolean {
  const runtimeId = expectedRuntimeId?.trim() ?? '';
  if (runtimeId.length === 0 || sender?.id !== runtimeId) {
    return false;
  }

  const baseUrl = extensionBaseUrl?.trim() ?? '';
  if (baseUrl.length > 0) {
    if (typeof sender.url !== 'string' || !sender.url.startsWith(baseUrl)) {
      return false;
    }
    if (sender.tab?.url !== undefined && !sender.tab.url.startsWith(baseUrl)) {
      return false;
    }
  } else if (sender.tab !== undefined) {
    return false;
  }

  return true;
}

/**
 * Composes all background service worker subsystems using injected Chrome adapters and storage.
 */
export function createServiceWorkerApp(deps: ServiceWorkerDependencies = {}): ServiceWorkerApp {
  const nowFn = deps.now ?? ((): number => Date.now());
  const adapters = deps.adapters ?? createDefaultChromeAdapters();
  const storage = deps.storage ?? createStorageRepository(adapters.storage);
  const apiClient =
    deps.apiClient ??
    createOcmApiClient(adapters.http, {
      now: nowFn,
      hasHostPermission: (originPattern) =>
        adapters.permissions.contains({ origins: [originPattern] }),
    });
  const alertManager = deps.alertManager ?? createAlertManager(adapters, storage, nowFn);
  const notificationHealthMonitor =
    deps.notificationHealthMonitor ?? createNotificationHealthMonitor(adapters, storage, nowFn);
  const poller =
    deps.poller ??
    createPollerController({
      adapters,
      storage,
      apiClient,
      alertManager,
      now: nowFn,
    });

  const initializeOnLifecycleEvent = async (runInitialPoll = true): Promise<void> => {
    await poller.initialize();
    await notificationHealthMonitor.checkNotificationHealth();
    if (runInitialPoll) {
      const config = await storage.getConfig();
      if (config.apiKeyName.trim().length > 0 && resolveEffectiveApiBaseUrl(config).length > 0) {
        await poller.pollNow();
      }
    }
  };

  const handleRequest = async (rawMessage: unknown): Promise<ExtensionResponse> => {
    const parsed = ExtensionRequestSchema.safeParse(rawMessage);
    if (!parsed.success) {
      return {
        ok: false,
        error: `Invalid extension request: ${parsed.error.issues[0]?.message ?? 'schema error'}`,
        code: 'schema',
      };
    }

    const req = parsed.data;
    try {
      switch (req.type) {
        case 'GET_STATE': {
          const state = await storage.getRuntimeState();
          return { ok: true, type: 'GET_STATE', state };
        }
        case 'POLL_NOW': {
          const state = await poller.pollNow();
          return { ok: true, type: 'POLL_NOW', state };
        }
        case 'ACK_INCIDENT': {
          const result = await poller.ackIncident(req.incidentId);
          return {
            ok: true,
            type: 'ACK_INCIDENT',
            incidentId: req.incidentId,
            state: result.state,
            ibmUpdated: result.ibmUpdated,
            ...(result.warning !== undefined ? { warning: result.warning } : {}),
          };
        }
        case 'RESOLVE_INCIDENT': {
          const state = await poller.resolveIncident(req.incidentId);
          return { ok: true, type: 'RESOLVE_INCIDENT', incidentId: req.incidentId, state };
        }
        case 'SNOOZE_INCIDENT': {
          const res = await poller.snoozeIncident(req.incidentId, req.minutes);
          return {
            ok: true,
            type: 'SNOOZE_INCIDENT',
            incidentId: req.incidentId,
            snoozedUntil: res.snoozedUntil,
            state: res.state,
          };
        }
        case 'SILENCE_ALARM': {
          const state = await poller.silenceAlarm(req.incidentId);
          return { ok: true, type: 'SILENCE_ALARM', state };
        }
        case 'UPDATE_CONFIG': {
          const res = await poller.updateConfig(req.config);
          return {
            ok: true,
            type: 'UPDATE_CONFIG',
            config: res.config,
            hasSecrets: res.hasSecrets,
          };
        }
        case 'UPDATE_SECRETS': {
          await poller.updateSecrets(req.secrets);
          return { ok: true, type: 'UPDATE_SECRETS' };
        }
        case 'TEST_CONNECTION': {
          const diagnostics = await poller.testConnection(req.configOverride, req.secretsOverride);
          return { ok: true, type: 'TEST_CONNECTION', diagnostics };
        }
        case 'FETCH_INCIDENT_DETAILS': {
          const details = await poller.fetchIncidentDetails(req.incidentId, req.forceRefresh);
          return {
            ok: true,
            type: 'FETCH_INCIDENT_DETAILS',
            incidentId: req.incidentId,
            ...(details.incident !== undefined ? { incident: details.incident } : {}),
            events: details.events,
            timeline: details.timeline,
          };
        }
        case 'ADD_INCIDENT_NOTE': {
          const note = await poller.addIncidentNote(req.incidentId, req.text);
          return {
            ok: true,
            type: 'ADD_INCIDENT_NOTE',
            incidentId: req.incidentId,
            note,
          };
        }
        case 'TOGGLE_LOW_URGENCY_MUTE': {
          const lowUrgencyMuted = await poller.toggleLowUrgencyMute(req.muted);
          return { ok: true, type: 'TOGGLE_LOW_URGENCY_MUTE', lowUrgencyMuted };
        }
        case 'TOGGLE_SHIFT_STATUS': {
          const onDuty = await poller.toggleShiftStatus(req.onDuty);
          return { ok: true, type: 'TOGGLE_SHIFT_STATUS', onDuty };
        }
        case 'SIMULATE_ALERT': {
          const res = await alertManager.simulateAlert(req.priority);
          return { ok: true, type: 'SIMULATE_ALERT', incidentId: res.incidentId };
        }
        case 'PLAY_SIREN': {
          await alertManager.playSiren(req.priority, req.volume, req.loop, req.soundProfile);
          return { ok: true, type: 'PLAY_SIREN' };
        }
        case 'STOP_SIREN': {
          await alertManager.stopSiren();
          return { ok: true, type: 'STOP_SIREN' };
        }
        case 'CHECK_NOTIFICATION_HEALTH': {
          const notificationHealth = await notificationHealthMonitor.checkNotificationHealth();
          return { ok: true, type: 'CHECK_NOTIFICATION_HEALTH', notificationHealth };
        }
        case 'RUN_DELIVERY_TEST': {
          const testRes = await notificationHealthMonitor.runDeliveryTest();
          return {
            ok: true,
            type: 'RUN_DELIVERY_TEST',
            notificationId: testRes.notificationId,
            notificationHealth: testRes.notificationHealth,
          };
        }
        case 'RECORD_DELIVERY_RESULT': {
          const notificationHealth = await notificationHealthMonitor.recordDeliveryResult(req.seen);
          return { ok: true, type: 'RECORD_DELIVERY_RESULT', notificationHealth };
        }
        case 'OPEN_CHROME_NOTIFICATION_SETTINGS': {
          await notificationHealthMonitor.openChromeNotificationSettings();
          return { ok: true, type: 'OPEN_CHROME_NOTIFICATION_SETTINGS' };
        }
        case 'FAST_POLL_TICK': {
          await poller.handleFastPollTick();
          return { ok: true, type: 'FAST_POLL_TICK' };
        }
        case 'SET_FAST_POLL': {
          await alertManager.syncFastPollTimer(req.intervalMs);
          return { ok: true, type: 'SET_FAST_POLL', intervalMs: req.intervalMs };
        }
        case 'VALIDATE_FILTER': {
          const result = await poller.validateFilter({
            incidentFilter: req.incidentFilter,
            eventCombiner: req.eventCombiner,
            eventFilters: req.eventFilters,
            lookbackHours: req.lookbackHours,
          });
          return {
            ok: true,
            type: 'VALIDATE_FILTER',
            ...result,
          };
        }
        case 'SYNC_GROUPS': {
          const result = await poller.syncGroups();
          return {
            ok: true,
            type: 'SYNC_GROUPS',
            ...result,
          };
        }
        case 'RESOLVE_GROUP': {
          const result = await poller.resolveGroup(req.query, req.byId);
          return {
            ok: true,
            type: 'RESOLVE_GROUP',
            ...result,
          };
        }
        case 'SYNC_USERS': {
          const result = await poller.syncUsers();
          return {
            ok: true,
            type: 'SYNC_USERS',
            ...result,
          };
        }
        case 'EXPORT_DIAGNOSTICS': {
          const [storedConfig, incidentsById, watchdog, notificationHealth, pollLogs] =
            await Promise.all([
              storage.getConfig(),
              storage.getIncidentsById(),
              storage.getWatchdogState(),
              storage.getNotificationHealth(),
              storage.getPollLogs(),
            ]);
          const secrets = await storage.getSecrets(storedConfig.sessionOnlySecrets);
          const effectiveConfig = req.configOverride ?? storedConfig;
          const extraSecrets: string[] = [];
          if (storedConfig.apiKeyName.trim().length > 0) {
            extraSecrets.push(storedConfig.apiKeyName.trim());
          }
          if (req.draftApiKeyPassword !== undefined && req.draftApiKeyPassword.length > 0) {
            extraSecrets.push(req.draftApiKeyPassword);
          }

          const records = Object.values(incidentsById);
          const payload = buildRedactedDiagnosticsExport(
            {
              config: effectiveConfig,
              secrets,
              extraSecrets,
              watchdog,
              notificationHealth,
              pollLogs,
              incidentCounts: {
                total: records.length,
                triggered: records.filter((r) => r.triageBucket === 'triggered').length,
                acknowledged: records.filter((r) => r.triageBucket === 'acknowledged').length,
                resolved: records.filter((r) => r.triageBucket === 'resolved').length,
              },
            },
            new Date(nowFn()),
          );

          return {
            ok: true,
            type: 'EXPORT_DIAGNOSTICS',
            diagnosticsJson: JSON.stringify(payload, null, 2),
          };
        }
        default:
          return assertNever(req);
      }
    } catch (err: unknown) {
      const code: ErrorCategory = err instanceof OcmApiError ? err.category : 'unknown';
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        code,
      };
    }
  };

  const openOptionsSettingsTab = async (hash: string): Promise<void> => {
    const url = `${adapters.runtime.getURL('src/ui/options/options.html')}${hash}`;
    await adapters.tabs.createTab(url);
  };

  const handleNotificationClick = async (notificationId: string): Promise<void> => {
    if (notificationId === WATCHDOG_NOTIFICATION_ID) {
      await openOptionsSettingsTab('#connection');
      await alertManager.clearWatchdogNotification();
      return;
    }

    const incidentId = parseIncidentIdFromNotificationId(notificationId);
    if (incidentId === null) {
      return;
    }
    const [config, incidentsById] = await Promise.all([
      storage.getConfig(),
      storage.getIncidentsById(),
    ]);
    const record = getOwnRecordValue(incidentsById, incidentId);
    if (record !== undefined) {
      await alertManager.openIncidentInTab(config, record.incident);
    }
    await alertManager.clearIncidentNotification(incidentId);
  };

  const handleNotificationButtonClick = async (
    notificationId: string,
    buttonIndex: number,
  ): Promise<void> => {
    if (notificationId === WATCHDOG_NOTIFICATION_ID) {
      if (buttonIndex === 0) {
        await openOptionsSettingsTab('#connection');
      } else {
        await poller.pollNow();
      }
      await alertManager.clearWatchdogNotification();
      return;
    }

    const incidentId = parseIncidentIdFromNotificationId(notificationId);
    if (incidentId === null) {
      return;
    }

    if (buttonIndex === 0) {
      try {
        await poller.ackIncident(incidentId);
      } catch {
        // Keep alarm & notification visible when strict IBM update fails
      }
      return;
    }

    if (buttonIndex === 1) {
      const [config, incidentsById] = await Promise.all([
        storage.getConfig(),
        storage.getIncidentsById(),
      ]);
      const record = getOwnRecordValue(incidentsById, incidentId);
      if (record !== undefined) {
        await alertManager.openIncidentInTab(config, record.incident);
      }
      await alertManager.clearIncidentNotification(incidentId);
    }
  };

  return {
    adapters,
    storage,
    apiClient,
    alertManager,
    notificationHealthMonitor,
    poller,
    initializeOnLifecycleEvent,
    handleRequest,
    handleNotificationClick,
    handleNotificationButtonClick,
  };
}

/**
 * Synchronously registers all Chrome MV3 event listeners at service worker top level.
 */
export function registerServiceWorkerListeners(
  chromeApi: typeof chrome,
  app: ServiceWorkerApp,
): void {
  chromeApi.runtime.onInstalled.addListener(() => {
    void app.initializeOnLifecycleEvent(true);
  });

  chromeApi.runtime.onStartup.addListener(() => {
    void app.initializeOnLifecycleEvent(true);
  });

  chromeApi.alarms.onAlarm.addListener((alarm) => {
    void app.poller.handleAlarm(alarm.name);
  });

  chromeApi.notifications.onClicked.addListener((notificationId) => {
    void app.handleNotificationClick(notificationId);
  });

  chromeApi.notifications.onButtonClicked.addListener((notificationId, buttonIndex) => {
    void app.handleNotificationButtonClick(notificationId, buttonIndex);
  });

  chromeApi.notifications.onClosed.addListener((notificationId) => {
    if (notificationId === WATCHDOG_NOTIFICATION_ID) {
      void app.alertManager.clearWatchdogNotification();
    }
  });

  chromeApi.notifications.onPermissionLevelChanged.addListener((level) => {
    const normalized = level === 'denied' ? 'denied' : 'granted';
    void app.notificationHealthMonitor.handlePermissionLevelChanged(normalized);
  });

  chromeApi.idle.onStateChanged.addListener((newState) => {
    void app.poller.handleIdleStateChanged(newState);
  });

  const extensionBaseUrl =
    typeof chromeApi.runtime.getURL === 'function' ? chromeApi.runtime.getURL('') : '';

  chromeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!isTrustedExtensionSender(sender, chromeApi.runtime.id, extensionBaseUrl)) {
      return false;
    }

    const precheck = ExtensionRequestSchema.safeParse(message);
    // Let offscreen.ts handle PLAY_SIREN / STOP_SIREN / SET_FAST_POLL exclusively when sent to runtime.
    if (
      precheck.success &&
      (precheck.data.type === 'PLAY_SIREN' ||
        precheck.data.type === 'STOP_SIREN' ||
        precheck.data.type === 'SET_FAST_POLL')
    ) {
      return false;
    }

    void app
      .handleRequest(message)
      .then((res) => {
        sendResponse(res);
      })
      .catch((err: unknown) => {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
          code: 'unknown',
        });
      });

    return true;
  });

  if (typeof globalThis.addEventListener === 'function') {
    globalThis.addEventListener('online', () => {
      void app.poller.handleIdleStateChanged('active');
    });
  }
}

const maybeChrome = globalThis.chrome as typeof chrome | undefined;
if (
  maybeChrome?.runtime !== undefined &&
  'onInstalled' in maybeChrome.runtime &&
  'alarms' in maybeChrome
) {
  const defaultApp = createServiceWorkerApp();
  registerServiceWorkerListeners(maybeChrome, defaultApp);
}
