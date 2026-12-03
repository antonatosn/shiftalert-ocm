import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { describeImportNetworkDiff } from '../../shared/config-transfer.js';
import { ExtensionConfigSchema } from '../../shared/schemas.js';
import type {
  CachedGroups,
  CachedUsers,
  ExtensionConfig,
  ExtensionRuntimeState,
  NotificationHealth,
  ProxyControlLevel,
  ThemePreference,
} from '../../shared/types.js';
import {
  applyThemePreference,
  sendExtensionRequest,
  subscribeStateUpdates,
} from '../runtime-client.js';
import { AlertsTab } from './AlertsTab.js';
import { ConnectionTab } from './ConnectionTab.js';
import { DiagnosticsTab } from './DiagnosticsTab.js';
import { FiltersTab } from './FiltersTab.js';
import { ProxyTab } from './ProxyTab.js';

export type OptionsTabKey = 'filters' | 'proxy' | 'connection' | 'alerts' | 'diagnostics';

export interface DraftSecretsState {
  readonly apiKeyPassword: string;
  readonly apiKeyPasswordTouched: boolean;
  readonly proxyPassword: string;
  readonly proxyPasswordTouched: boolean;
  readonly reverseProxyHeaders: Readonly<Record<string, string>>;
  readonly reverseProxyHeadersTouched: boolean;
}

export interface OptionsAppProps {
  readonly initialState?: ExtensionRuntimeState | undefined;
}

interface NavItem {
  readonly key: OptionsTabKey;
  readonly label: string;
  readonly tag?: string | undefined;
}

const NAV_ITEMS: readonly NavItem[] = [
  { key: 'filters', label: 'Alert Filters (Mix & Match)', tag: 'AND/OR' },
  { key: 'proxy', label: 'Proxy Manager', tag: 'PAC' },
  { key: 'connection', label: 'Connection & Shift' },
  { key: 'alerts', label: 'Alerts & Audio' },
  { key: 'diagnostics', label: 'Diagnostics' },
];

const THEME_OPTIONS: readonly { readonly value: ThemePreference; readonly label: string }[] = [
  { value: 'system', label: 'System' },
  { value: 'dark', label: 'Dark' },
  { value: 'light', label: 'Light' },
];

function createEmptySecretsDraft(customHeaderNames: readonly string[] = []): DraftSecretsState {
  const reverseProxyHeaders: Record<string, string> = {};
  for (const name of customHeaderNames) {
    if (name.trim().length > 0) {
      reverseProxyHeaders[name] = '';
    }
  }
  return {
    apiKeyPassword: '',
    apiKeyPasswordTouched: false,
    proxyPassword: '',
    proxyPasswordTouched: false,
    reverseProxyHeaders,
    reverseProxyHeadersTouched: false,
  };
}

export function parseTabFromHash(hash: string): OptionsTabKey {
  const cleaned = hash.replace(/^#\/?/, '').trim().toLowerCase();
  if (cleaned === 'proxy' || cleaned.startsWith('proxy-')) {
    return 'proxy';
  }
  if (cleaned === 'connection' || cleaned.startsWith('connection-')) {
    return 'connection';
  }
  if (cleaned === 'alerts' || cleaned.startsWith('alerts-') || cleaned === 'dnd') {
    return 'alerts';
  }
  if (cleaned === 'diagnostics' || cleaned.startsWith('diagnostics-')) {
    return 'diagnostics';
  }
  return 'filters';
}

function formatWatchdogStatus(status: ExtensionRuntimeState['watchdog']['status']): string {
  switch (status) {
    case 'healthy':
      return 'Healthy';
    case 'degraded':
      return 'Degraded';
    case 'offline':
      return 'Offline';
    case 'auth_error':
      return 'Auth Error';
  }
}

/**
 * Full-Tab Utilitarian SRE Options Studio (`options.html`).
 */
export function OptionsApp({ initialState }: OptionsAppProps) {
  const [activeTab, setActiveTab] = useState<OptionsTabKey>(() =>
    typeof window !== 'undefined' ? parseTabFromHash(window.location.hash) : 'filters',
  );
  const [runtimeState, setRuntimeState] = useState<ExtensionRuntimeState | null>(
    initialState ?? null,
  );
  const [draftConfig, setDraftConfig] = useState<ExtensionConfig | null>(
    initialState?.config ?? null,
  );
  const [savedConfig, setSavedConfig] = useState<ExtensionConfig | null>(
    initialState?.config ?? null,
  );
  const [draftSecrets, setDraftSecrets] = useState<DraftSecretsState>(() =>
    createEmptySecretsDraft(
      initialState?.config.proxyConfig.mode === 'reverse'
        ? (initialState.config.proxyConfig.customHeaderNames ?? [])
        : [],
    ),
  );
  const [proxyControlLevel, setProxyControlLevel] = useState<ProxyControlLevel | undefined>(
    undefined,
  );
  const [isLoading, setIsLoading] = useState<boolean>(initialState === undefined);
  const [isSaving, setIsSaving] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveFeedback, setSaveFeedback] = useState<{
    readonly ok: boolean;
    readonly message: string;
  } | null>(null);

  const hasUnsavedRef = useRef<boolean>(false);

  const secretsDirty =
    draftSecrets.apiKeyPasswordTouched ||
    draftSecrets.proxyPasswordTouched ||
    draftSecrets.reverseProxyHeadersTouched;

  const hasUnsavedChanges = useMemo(() => {
    if (draftConfig === null || savedConfig === null) {
      return false;
    }
    return secretsDirty || JSON.stringify(draftConfig) !== JSON.stringify(savedConfig);
  }, [draftConfig, savedConfig, secretsDirty]);

  useEffect(() => {
    hasUnsavedRef.current = hasUnsavedChanges;
  }, [hasUnsavedChanges]);

  useEffect(() => {
    if (draftConfig !== null) {
      applyThemePreference(draftConfig.theme);
    }
  }, [draftConfig]);

  const applyFetchedState = useCallback(
    (res: Awaited<ReturnType<typeof sendExtensionRequest>>, preserveDraft: boolean): void => {
      if (!res.ok) {
        setLoadError(res.error);
        setIsLoading(false);
        return;
      }
      if (res.type === 'GET_STATE') {
        setLoadError(null);
        setRuntimeState(res.state);
        setSavedConfig(res.state.config);
        if (!preserveDraft || !hasUnsavedRef.current) {
          setDraftConfig(res.state.config);
          setDraftSecrets(
            createEmptySecretsDraft(
              res.state.config.proxyConfig.mode === 'reverse'
                ? (res.state.config.proxyConfig.customHeaderNames ?? [])
                : [],
            ),
          );
        }
        setIsLoading(false);
      }
    },
    [],
  );

  const refreshState = useCallback(
    async (preserveDraft: boolean): Promise<void> => {
      const res = await sendExtensionRequest({ type: 'GET_STATE' });
      applyFetchedState(res, preserveDraft);
    },
    [applyFetchedState],
  );

  useEffect(() => {
    if (initialState !== undefined) {
      applyThemePreference(initialState.config.theme);
      return;
    }
    let cancelled = false;
    void sendExtensionRequest({ type: 'GET_STATE' }).then((res) => {
      if (!cancelled) {
        applyFetchedState(res, false);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [initialState, applyFetchedState]);

  useEffect(() => {
    const unsubscribe = subscribeStateUpdates(() => {
      void refreshState(true);
    });
    return unsubscribe;
  }, [refreshState]);

  useEffect(() => {
    if (typeof window === 'undefined') {
      return undefined;
    }
    const onHashChange = (): void => {
      setActiveTab(parseTabFromHash(window.location.hash));
    };
    window.addEventListener('hashchange', onHashChange);
    return () => {
      window.removeEventListener('hashchange', onHashChange);
    };
  }, []);

  const handleSelectTab = (tab: OptionsTabKey): void => {
    setActiveTab(tab);
    if (typeof window !== 'undefined') {
      const targetHash = `#${tab}`;
      if (window.location.hash !== targetHash) {
        window.history.replaceState(null, '', targetHash);
      }
    }
  };

  const handleUpdateConfig = useCallback(
    (updater: (prev: ExtensionConfig) => ExtensionConfig): void => {
      setSaveFeedback(null);
      setDraftConfig((prev) => (prev === null ? prev : updater(prev)));
    },
    [],
  );

  const handleUpdateSecrets = useCallback(
    (updater: (prev: DraftSecretsState) => DraftSecretsState): void => {
      setSaveFeedback(null);
      setDraftSecrets((prev) => updater(prev));
    },
    [],
  );

  const handleThemeChange = (theme: ThemePreference): void => {
    applyThemePreference(theme);
    handleUpdateConfig((prev) => ({ ...prev, theme }));
  };

  const handleNotificationHealthChange = useCallback((health: NotificationHealth): void => {
    setRuntimeState((prev) => (prev === null ? prev : { ...prev, notificationHealth: health }));
  }, []);

  const handleGroupsSynced = useCallback((cachedGroups: CachedGroups): void => {
    setRuntimeState((prev) => (prev === null ? prev : { ...prev, cachedGroups }));
  }, []);

  const handleUsersSynced = useCallback((cachedUsers: CachedUsers): void => {
    setRuntimeState((prev) => (prev === null ? prev : { ...prev, cachedUsers }));
  }, []);

  const handleRuntimeStateReplaced = useCallback((nextState: ExtensionRuntimeState): void => {
    setRuntimeState(nextState);
  }, []);

  const handleDiscardChanges = (): void => {
    if (savedConfig === null) {
      return;
    }
    setDraftConfig(savedConfig);
    setDraftSecrets(
      createEmptySecretsDraft(
        savedConfig.proxyConfig.mode === 'reverse'
          ? (savedConfig.proxyConfig.customHeaderNames ?? [])
          : [],
      ),
    );
    setSaveFeedback(null);
  };

  const handleSave = async (): Promise<void> => {
    if (draftConfig === null) {
      return;
    }

    const parsed = ExtensionConfigSchema.safeParse(draftConfig);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0];
      const path = firstIssue?.path.join('.') ?? 'config';
      setSaveFeedback({
        ok: false,
        message: `Validation error (${path}): ${firstIssue?.message ?? 'Invalid configuration'}`,
      });
      return;
    }

    setIsSaving(true);
    setSaveFeedback(null);

    try {
      const configRes = await sendExtensionRequest({
        type: 'UPDATE_CONFIG',
        config: parsed.data,
      });

      if (!configRes.ok) {
        setSaveFeedback({ ok: false, message: configRes.error });
        setIsSaving(false);
        return;
      }

      if (configRes.type === 'UPDATE_CONFIG') {
        setProxyControlLevel(configRes.proxyConflict);
      }

      if (secretsDirty) {
        const secretsPatch: {
          apiKeyPassword?: string;
          proxyPassword?: string;
          reverseProxyHeaders?: Record<string, string>;
        } = {};
        if (draftSecrets.apiKeyPasswordTouched) {
          secretsPatch.apiKeyPassword = draftSecrets.apiKeyPassword;
        }
        if (draftSecrets.proxyPasswordTouched) {
          secretsPatch.proxyPassword = draftSecrets.proxyPassword;
        }
        if (draftSecrets.reverseProxyHeadersTouched) {
          secretsPatch.reverseProxyHeaders = { ...draftSecrets.reverseProxyHeaders };
        }

        const secretsRes = await sendExtensionRequest({
          type: 'UPDATE_SECRETS',
          secrets: secretsPatch,
        });
        if (!secretsRes.ok) {
          setSaveFeedback({ ok: false, message: secretsRes.error });
          setIsSaving(false);
          return;
        }
      }

      const persistedConfig = configRes.type === 'UPDATE_CONFIG' ? configRes.config : parsed.data;
      setSavedConfig(persistedConfig);
      setDraftConfig(persistedConfig);
      setDraftSecrets((prev) => ({
        apiKeyPassword: '',
        apiKeyPasswordTouched: false,
        proxyPassword: '',
        proxyPasswordTouched: false,
        reverseProxyHeaders: prev.reverseProxyHeaders,
        reverseProxyHeadersTouched: false,
      }));
      setRuntimeState((prev) => {
        if (prev === null) {
          return prev;
        }
        const nextHasApi = draftSecrets.apiKeyPasswordTouched
          ? draftSecrets.apiKeyPassword.length > 0
          : prev.hasSecrets.apiKeyPassword;
        const nextHasProxy = draftSecrets.proxyPasswordTouched
          ? draftSecrets.proxyPassword.length > 0
          : prev.hasSecrets.proxyPassword;
        return {
          ...prev,
          config: persistedConfig,
          hasSecrets: {
            apiKeyPassword: nextHasApi,
            proxyPassword: nextHasProxy,
          },
        };
      });

      setSaveFeedback({
        ok: true,
        message: 'Configuration saved locally.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  if (isLoading) {
    return (
      <div
        className="min-h-screen flex items-center justify-center p-6 text-xs font-mono-ops"
        style={{ background: 'var(--ext-bg)', color: 'var(--ext-muted)' }}
      >
        Loading Options Studio…
      </div>
    );
  }

  if (loadError !== null || runtimeState === null || draftConfig === null) {
    return (
      <div
        className="min-h-screen flex flex-col items-center justify-center gap-3 p-6 text-xs"
        style={{ background: 'var(--ext-bg)', color: 'var(--ext-fg)' }}
      >
        <h1 className="text-sm font-semibold">Unable to load Options Studio</h1>
        <p className="font-mono-ops" style={{ color: 'var(--ext-urgent)' }}>
          {loadError ?? 'Runtime state unavailable.'}
        </p>
        <button
          type="button"
          onClick={() => {
            setIsLoading(true);
            void refreshState(false);
          }}
          className="px-3 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer"
          style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div
      className="min-h-screen flex flex-col"
      style={{ background: 'var(--ext-bg)', color: 'var(--ext-fg)' }}
    >
      {/* Top Studio Header Bar */}
      <header
        className="sticky top-0 z-20 px-5 py-2.5 border-b flex flex-wrap items-center justify-between gap-3"
        style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline-strong)' }}
      >
        <div className="flex items-center gap-3 min-w-0">
          <h1 className="text-sm font-semibold tracking-tight">ShiftAlert · Options Studio</h1>
          <span className="font-mono-ops text-xs" style={{ color: 'var(--ext-muted)' }}>
            {draftConfig.onDuty ? 'On-Call' : 'Off-Shift'} ·{' '}
            {formatWatchdogStatus(runtimeState.watchdog.status)}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {/* Theme Switcher */}
          <div
            role="group"
            aria-label="Color theme"
            className="flex items-center rounded-[4px] border p-0.5 text-xs"
            style={{ background: 'var(--ext-input)', borderColor: 'var(--ext-hairline-strong)' }}
          >
            {THEME_OPTIONS.map((option) => {
              const selected = draftConfig.theme === option.value;
              return (
                <button
                  key={option.value}
                  type="button"
                  aria-pressed={selected}
                  onClick={() => {
                    handleThemeChange(option.value);
                  }}
                  className="px-2.5 py-1 rounded-[3px] text-xs font-medium cursor-pointer transition-colors"
                  style={
                    selected
                      ? { background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }
                      : { background: 'transparent', color: 'var(--ext-muted)' }
                  }
                >
                  {option.label}
                </button>
              );
            })}
          </div>

          {/* Save Status & Actions */}
          <div className="flex items-center gap-2">
            {hasUnsavedChanges ? (
              <span
                className="font-mono-ops text-xs flex items-center gap-1.5"
                style={{ color: 'var(--ext-warn)' }}
                role="status"
              >
                <span
                  className="w-1.5 h-1.5 rounded-full inline-block"
                  style={{ background: 'var(--ext-warn)' }}
                  aria-hidden="true"
                />
                Unsaved changes
              </span>
            ) : saveFeedback !== null ? (
              <span
                className="font-mono-ops text-xs"
                style={{ color: saveFeedback.ok ? 'var(--ext-ok)' : 'var(--ext-urgent)' }}
                role="status"
              >
                {saveFeedback.message}
              </span>
            ) : (
              <span className="font-mono-ops text-xs" style={{ color: 'var(--ext-muted)' }}>
                Saved
              </span>
            )}

            {hasUnsavedChanges && (
              <button
                type="button"
                onClick={handleDiscardChanges}
                className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer"
                style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
              >
                Discard
              </button>
            )}

            <button
              type="button"
              disabled={isSaving}
              onClick={() => {
                void handleSave();
              }}
              className="px-3 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer disabled:opacity-50"
              style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
            >
              {isSaving ? 'Saving…' : 'Save Changes'}
            </button>
          </div>
        </div>
      </header>

      {saveFeedback !== null && hasUnsavedChanges && (
        <div
          role={saveFeedback.ok ? 'status' : 'alert'}
          data-testid="draft-feedback-banner"
          className="px-5 py-2 border-b text-xs font-mono-ops"
          style={{
            background: saveFeedback.ok ? 'var(--ext-surface)' : 'var(--ext-urgent-wash)',
            borderColor: 'var(--ext-hairline-strong)',
            color: saveFeedback.ok ? 'var(--ext-ok)' : 'var(--ext-urgent)',
          }}
        >
          {saveFeedback.message}
        </div>
      )}

      {/* Main Split Shell: Utilitarian Left Rail + Content Workspace */}
      <div className="flex-1 grid grid-cols-1 md:grid-cols-12">
        <aside
          aria-label="Options navigation sidebar"
          className="md:col-span-3 lg:col-span-3 xl:col-span-2 border-b md:border-b-0 md:border-r p-3 flex flex-col justify-between"
          style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
        >
          <nav aria-label="Options navigation" className="space-y-0.5">
            {NAV_ITEMS.map((item) => {
              const isActive = activeTab === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => {
                    handleSelectTab(item.key);
                  }}
                  className="w-full text-left px-2.5 py-2 rounded-[4px] text-xs font-medium cursor-pointer flex items-center justify-between transition-colors"
                  style={
                    isActive
                      ? { background: 'var(--ext-surface-2)', color: 'var(--ext-fg)' }
                      : { background: 'transparent', color: 'var(--ext-muted)' }
                  }
                >
                  <span>{item.label}</span>
                  {item.tag !== undefined && (
                    <span className="font-mono-ops text-xs" style={{ color: 'var(--ext-muted)' }}>
                      {item.tag}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div
            className="mt-6 pt-3 border-t space-y-1 text-xs font-mono-ops"
            style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
          >
            <div>
              {draftConfig.sessionOnlySecrets
                ? 'Secrets: storage.session only'
                : 'Secrets: storage.local only'}
            </div>
            <div>Proxy: {draftConfig.proxyConfig.mode}</div>
          </div>

          <p
            data-testid="unofficial-disclaimer"
            className="mt-4 pt-3 border-t text-[11px] leading-relaxed"
            style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
          >
            Unofficial third-party extension for IBM On-Call Manager. Not affiliated with, endorsed
            by, or sponsored by IBM. IBM and IBM On-Call Manager are trademarks of International
            Business Machines Corporation.
          </p>
        </aside>

        <main className="md:col-span-9 lg:col-span-9 xl:col-span-10 p-5 md:p-6 overflow-y-auto ext-scroll">
          {activeTab === 'filters' && (
            <FiltersTab
              config={draftConfig}
              incidentsById={runtimeState.incidentsById}
              cachedIncidentAttributes={runtimeState.cachedIncidentAttributes}
              cachedEventAttributes={runtimeState.cachedEventAttributes}
              cachedGroups={runtimeState.cachedGroups}
              onChangeConfig={handleUpdateConfig}
              onGroupsSynced={handleGroupsSynced}
            />
          )}

          {activeTab === 'proxy' && (
            <ProxyTab
              config={draftConfig}
              draftSecrets={draftSecrets}
              hasProxyPassword={runtimeState.hasSecrets.proxyPassword}
              proxyControlLevel={proxyControlLevel}
              onChangeConfig={handleUpdateConfig}
              onChangeSecrets={handleUpdateSecrets}
              onProxyControlLevelChange={setProxyControlLevel}
            />
          )}

          {activeTab === 'connection' && (
            <ConnectionTab
              config={draftConfig}
              draftSecrets={draftSecrets}
              hasApiKeyPassword={runtimeState.hasSecrets.apiKeyPassword}
              cachedAttributeCount={
                runtimeState.cachedIncidentAttributes.length +
                runtimeState.cachedEventAttributes.length
              }
              cachedGroups={runtimeState.cachedGroups}
              cachedUsers={runtimeState.cachedUsers}
              onChangeConfig={handleUpdateConfig}
              onChangeSecrets={handleUpdateSecrets}
              onAttributesSynced={() => {
                void refreshState(true);
              }}
              onUsersSynced={handleUsersSynced}
            />
          )}

          {activeTab === 'alerts' && (
            <AlertsTab
              config={draftConfig}
              notificationHealth={runtimeState.notificationHealth}
              cachedGroups={runtimeState.cachedGroups}
              cachedUsers={runtimeState.cachedUsers}
              onChangeConfig={handleUpdateConfig}
              onNotificationHealthChange={handleNotificationHealthChange}
              onGroupsSynced={handleGroupsSynced}
              onUsersSynced={handleUsersSynced}
            />
          )}

          {activeTab === 'diagnostics' && (
            <DiagnosticsTab
              config={draftConfig}
              draftSecrets={draftSecrets}
              runtimeState={runtimeState}
              onStateUpdated={handleRuntimeStateReplaced}
              onImportConfig={(nextConfig) => {
                const diff = describeImportNetworkDiff(draftConfig, nextConfig);
                const targetChanged = diff.apiBaseUrlChanged || diff.proxyConfigChanged;
                setSaveFeedback({
                  ok: true,
                  message: targetChanged
                    ? 'Imported configuration loaded into draft (API/proxy target changed — re-enter credentials after saving). Click Save Changes to persist.'
                    : 'Imported configuration loaded into draft (network & local credentials untouched). Click Save Changes to persist.',
                });
                setDraftConfig(nextConfig);
              }}
            />
          )}
        </main>
      </div>
    </div>
  );
}
