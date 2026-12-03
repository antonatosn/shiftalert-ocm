import { createDefaultChromeAdapters, type ChromeAdapters } from '../shared/chrome-adapters.js';
import { ExtensionRequestSchema } from '../shared/schemas.js';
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
import { createProxyManager, type ProxyManager } from './proxy-manager.js';

export interface ServiceWorkerDependencies {
  readonly adapters?: ChromeAdapters | undefined;
  readonly storage?: StorageRepository | undefined;
  readonly apiClient?: OcmApiClient | undefined;
  readonly proxyManager?: ProxyManager | undefined;
  readonly alertManager?: AlertManager | undefined;
  readonly notificationHealthMonitor?: NotificationHealthMonitor | undefined;
  readonly poller?: PollerController | undefined;
  readonly now?: (() => number) | undefined;
}

export interface ServiceWorkerApp {
  readonly adapters: ChromeAdapters;
  readonly storage: StorageRepository;
  readonly apiClient: OcmApiClient;
  readonly proxyManager: ProxyManager;
  readonly alertManager: AlertManager;
  readonly notificationHealthMonitor: NotificationHealthMonitor;
  readonly poller: PollerController;
  initializeOnLifecycleEvent(runInitialPoll?: boolean): Promise<void>;
  handleRequest(rawMessage: unknown): Promise<ExtensionResponse>;
  handleNotificationClick(notificationId: string): Promise<void>;
  handleNotificationButtonClick(notificationId: string, buttonIndex: number): Promise<void>;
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
  const proxyManager = deps.proxyManager ?? createProxyManager(adapters, storage, nowFn);
  const alertManager = deps.alertManager ?? createAlertManager(adapters, storage, nowFn);
  const notificationHealthMonitor =
    deps.notificationHealthMonitor ?? createNotificationHealthMonitor(adapters, storage, nowFn);
  const poller =
    deps.poller ??
    createPollerController({
      adapters,
      storage,
      apiClient,
      proxyManager,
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
            ...(res.proxyConflict !== undefined ? { proxyConflict: res.proxyConflict } : {}),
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
        case 'TEST_PROXY': {
          const diagnostics = await poller.testProxy(
            req.proxyConfigOverride,
            req.proxyPasswordOverride,
          );
          return { ok: true, type: 'TEST_PROXY', diagnostics };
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
    const record = incidentsById[incidentId];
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
      const record = incidentsById[incidentId];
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
    proxyManager,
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
  const permsApi = chromeApi.permissions as typeof chrome.permissions | undefined;
  const webReqApi = chromeApi.webRequest as typeof chrome.webRequest | undefined;

  const handleAuthRequired = (
    details: chrome.webRequest.OnAuthRequiredDetails,
    callback?: (response: chrome.webRequest.BlockingResponse) => void,
  ): chrome.webRequest.BlockingResponse | undefined => {
    if (callback === undefined) {
      return {};
    }
    void app.proxyManager
      .handleAuthRequired({
        requestId: details.requestId,
        isProxy: details.isProxy,
        challenger: details.challenger,
        url: details.url,
        statusCode: details.statusCode,
      })
      .then((res) => {
        callback(res);
      })
      .catch(() => {
        callback({});
      });
    return undefined;
  };

  const handleCompleted = (details: { readonly requestId: string }): void => {
    app.proxyManager.clearAuthAttempt(details.requestId);
  };

  const handleErrorOccurred = (details: { readonly requestId: string }): void => {
    app.proxyManager.clearAuthAttempt(details.requestId);
  };

  const detachWebRequestListeners = (): void => {
    if (webReqApi === undefined) {
      return;
    }
    if (webReqApi.onAuthRequired.hasListener(handleAuthRequired)) {
      webReqApi.onAuthRequired.removeListener(handleAuthRequired);
    }
    if (webReqApi.onCompleted.hasListener(handleCompleted)) {
      webReqApi.onCompleted.removeListener(handleCompleted);
    }
    if (webReqApi.onErrorOccurred.hasListener(handleErrorOccurred)) {
      webReqApi.onErrorOccurred.removeListener(handleErrorOccurred);
    }
  };

  let webRequestSyncQueue: Promise<void> = Promise.resolve();

  const runWebRequestSync = async (): Promise<void> => {
    if (webReqApi === undefined) {
      return;
    }
    if (permsApi === undefined || typeof (permsApi as { getAll?: unknown }).getAll !== 'function') {
      detachWebRequestListeners();
      return;
    }

    let grantedOrigins: string[];
    try {
      const current = await permsApi.getAll();
      grantedOrigins = (current.origins ?? [])
        .map((origin) => origin.trim())
        .filter((origin) => origin.length > 0);
    } catch {
      return;
    }

    detachWebRequestListeners();
    if (grantedOrigins.length === 0) {
      return;
    }

    const filter: chrome.webRequest.RequestFilter = { urls: grantedOrigins };
    try {
      webReqApi.onAuthRequired.addListener(handleAuthRequired, filter, ['asyncBlocking']);
      webReqApi.onCompleted.addListener(handleCompleted, filter);
      webReqApi.onErrorOccurred.addListener(handleErrorOccurred, filter);
    } catch {
      detachWebRequestListeners();
    }
  };

  const syncWebRequestListeners = (): Promise<void> => {
    webRequestSyncQueue = webRequestSyncQueue.then(runWebRequestSync, runWebRequestSync);
    return webRequestSyncQueue;
  };

  chromeApi.runtime.onInstalled.addListener(() => {
    void syncWebRequestListeners();
    void app.initializeOnLifecycleEvent(true);
  });

  chromeApi.runtime.onStartup.addListener(() => {
    void syncWebRequestListeners();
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

  if (permsApi !== undefined) {
    const rawPerms = permsApi as { readonly onAdded?: unknown; readonly onRemoved?: unknown };
    if (typeof rawPerms.onAdded === 'object' && rawPerms.onAdded !== null) {
      permsApi.onAdded.addListener(() => {
        void syncWebRequestListeners();
      });
    }
    if (typeof rawPerms.onRemoved === 'object' && rawPerms.onRemoved !== null) {
      permsApi.onRemoved.addListener(() => {
        void syncWebRequestListeners();
      });
    }
  }

  void syncWebRequestListeners();

  chromeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    const senderId = (sender as chrome.runtime.MessageSender | undefined)?.id;
    if (senderId !== undefined && senderId !== chromeApi.runtime.id) {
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
