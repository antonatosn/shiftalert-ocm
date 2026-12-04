import { useEffect, useMemo, useRef, useState } from 'react';
import {
  deriveIncidentWebUrlTemplate,
  inferUserFromApiKey,
  isAllowedApiUrl,
  isAllowedIncidentWebUrlTemplate,
  toChromeOriginPattern,
} from '../../shared/schemas.js';
import type {
  CachedGroups,
  CachedUsers,
  DiagnosticsResult,
  ExtensionConfig,
} from '../../shared/types.js';
import { sendExtensionRequest } from '../runtime-client.js';
import type { DraftSecretsState } from './OptionsApp.js';

export interface ConnectionTabProps {
  readonly config: ExtensionConfig;
  readonly draftSecrets: DraftSecretsState;
  readonly hasApiKeyPassword: boolean;
  readonly cachedAttributeCount: number;
  readonly cachedGroups: CachedGroups;
  readonly cachedUsers: CachedUsers;
  readonly onChangeConfig: (updater: (prev: ExtensionConfig) => ExtensionConfig) => void;
  readonly onChangeSecrets: (updater: (prev: DraftSecretsState) => DraftSecretsState) => void;
  readonly onAttributesSynced: () => void;
  readonly onUsersSynced: (cachedUsers: CachedUsers) => void;
}

const POLL_INTERVAL_OPTIONS: readonly { readonly seconds: number; readonly label: string }[] = [
  { seconds: 5, label: '5s (Fast Poll)' },
  { seconds: 10, label: '10s' },
  { seconds: 15, label: '15s' },
  { seconds: 30, label: '30s (Default · chrome.alarms minimum)' },
  { seconds: 60, label: '60s (1m)' },
  { seconds: 120, label: '120s (2m)' },
  { seconds: 300, label: '300s (5m)' },
];

const LOOKBACK_WINDOW_OPTIONS: readonly { readonly hours: number; readonly label: string }[] = [
  { hours: 24, label: '24h (1 day)' },
  { hours: 72, label: '72h (3 days)' },
  { hours: 168, label: '168h (7 days, default)' },
  { hours: 336, label: '336h (14 days)' },
  { hours: 720, label: '720h (30 days, max)' },
];

function getChromePermissions(): typeof chrome.permissions | undefined {
  const maybeChrome = (globalThis as { readonly chrome?: Partial<typeof chrome> }).chrome;
  return maybeChrome?.permissions;
}

/**
 * Connection, Authentication & Shift Metadata Tab.
 */
export function ConnectionTab({
  config,
  draftSecrets,
  hasApiKeyPassword,
  cachedAttributeCount,
  cachedGroups,
  cachedUsers,
  onChangeConfig,
  onChangeSecrets,
  onAttributesSynced,
  onUsersSynced,
}: ConnectionTabProps) {
  const [showApiPassword, setShowApiPassword] = useState<boolean>(false);
  const [isTestingConnection, setIsTestingConnection] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<DiagnosticsResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const [isSyncingUsers, setIsSyncingUsers] = useState<boolean>(false);
  const [connUsersFeedback, setConnUsersFeedback] = useState<{
    readonly ok: boolean;
    readonly warn?: boolean;
    readonly message: string;
  } | null>(null);
  const [isWebUrlLinked, setIsWebUrlLinked] = useState<boolean>(() => {
    const tpl = config.incidentWebUrlTemplate.trim();
    return tpl.length === 0 || tpl === deriveIncidentWebUrlTemplate(config.apiBaseUrl);
  });
  const isWebUrlLinkedRef = useRef<boolean>(isWebUrlLinked);
  const [apiPermissionRecord, setApiPermissionRecord] = useState<{
    readonly origin: string;
    readonly state: 'granted' | 'missing' | 'denied' | 'unavailable';
  } | null>(null);

  const updateWebUrlLinked = (next: boolean): void => {
    isWebUrlLinkedRef.current = next;
    setIsWebUrlLinked(next);
  };

  const apiUrlBlank = config.apiBaseUrl.trim().length === 0;
  const apiUrlValid = !apiUrlBlank && isAllowedApiUrl(config.apiBaseUrl);
  const webUrlTemplateValid = isAllowedIncidentWebUrlTemplate(config.incidentWebUrlTemplate);
  const apiOriginPattern = useMemo(
    () => toChromeOriginPattern(config.apiBaseUrl),
    [config.apiBaseUrl],
  );

  useEffect(() => {
    if (apiOriginPattern === null) {
      return;
    }
    const permissions = getChromePermissions();
    if (permissions === undefined || typeof permissions.contains !== 'function') {
      return;
    }
    let cancelled = false;
    void permissions
      .contains({ origins: [apiOriginPattern] })
      .then((granted) => {
        if (!cancelled) {
          setApiPermissionRecord({
            origin: apiOriginPattern,
            state: granted ? 'granted' : 'missing',
          });
        }
      })
      .catch(() => {
        if (!cancelled) {
          setApiPermissionRecord({
            origin: apiOriginPattern,
            state: 'unavailable',
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [apiOriginPattern]);

  const apiPermissionState: 'unknown' | 'granted' | 'missing' | 'denied' | 'unavailable' =
    apiOriginPattern === null
      ? 'unknown'
      : apiPermissionRecord?.origin === apiOriginPattern
        ? apiPermissionRecord.state
        : getChromePermissions()?.contains === undefined
          ? 'unavailable'
          : 'unknown';

  const handleRequestApiPermission = async (): Promise<void> => {
    if (apiOriginPattern === null) {
      return;
    }
    const permissions = getChromePermissions();
    if (permissions === undefined || typeof permissions.request !== 'function') {
      setApiPermissionRecord({ origin: apiOriginPattern, state: 'unavailable' });
      return;
    }
    try {
      const granted = await permissions.request({ origins: [apiOriginPattern] });
      setApiPermissionRecord({
        origin: apiOriginPattern,
        state: granted ? 'granted' : 'denied',
      });
    } catch {
      setApiPermissionRecord({ origin: apiOriginPattern, state: 'denied' });
    }
  };

  const pollOptions = useMemo(() => {
    const hasCurrent = POLL_INTERVAL_OPTIONS.some((o) => o.seconds === config.pollIntervalSeconds);
    if (hasCurrent) {
      return POLL_INTERVAL_OPTIONS;
    }
    return [
      ...POLL_INTERVAL_OPTIONS,
      {
        seconds: config.pollIntervalSeconds,
        label: `${String(config.pollIntervalSeconds)}s (custom)`,
      },
    ];
  }, [config.pollIntervalSeconds]);

  const lookbackOptions = useMemo(() => {
    const hasCurrent = LOOKBACK_WINDOW_OPTIONS.some((o) => o.hours === config.lookbackHours);
    if (hasCurrent) {
      return LOOKBACK_WINDOW_OPTIONS;
    }
    return [
      ...LOOKBACK_WINDOW_OPTIONS,
      {
        hours: config.lookbackHours,
        label: `${String(config.lookbackHours)}h (custom)`,
      },
    ];
  }, [config.lookbackHours]);

  const inferredUser = useMemo(
    () => inferUserFromApiKey(config.apiKeyName, cachedUsers.users, cachedGroups.groups),
    [config.apiKeyName, cachedUsers.users, cachedGroups.groups],
  );

  const handleSyncUsers = async (): Promise<void> => {
    setIsSyncingUsers(true);
    setConnUsersFeedback(null);
    try {
      const res = await sendExtensionRequest({ type: 'SYNC_USERS' });
      if (!res.ok) {
        setConnUsersFeedback({ ok: false, message: `Error: ${res.error}` });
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
            prev.currentUserId.trim() === ''
              ? { ...prev, currentUserId: nextInferred.userId }
              : prev,
          );
        }

        if (res.cachedUsers.status === 'ok') {
          setConnUsersFeedback({
            ok: true,
            message: `Synced ${String(res.cachedUsers.users.length)} users (${String(res.latencyMs)}ms)`,
          });
        } else if (res.cachedUsers.status === 'forbidden') {
          const detail = res.cachedUsers.errorMessage;
          setConnUsersFeedback({
            ok: false,
            warn: true,
            message:
              detail !== undefined && detail !== null && detail.length > 0
                ? detail
                : '403: API key lacks public.users / an.all scope.',
          });
        } else {
          const detail = res.cachedUsers.errorMessage;
          setConnUsersFeedback({
            ok: false,
            message: `Error: ${detail !== undefined && detail !== null && detail.length > 0 ? detail : 'User sync failed'}`,
          });
        }
      }
    } finally {
      setIsSyncingUsers(false);
    }
  };

  const handleTestConnection = async (): Promise<void> => {
    setIsTestingConnection(true);
    setTestResult(null);
    setTestError(null);

    try {
      const hasSecretOverrides = draftSecrets.apiKeyPasswordTouched;
      const secretsOverride = hasSecretOverrides
        ? { apiKeyPassword: draftSecrets.apiKeyPassword }
        : undefined;

      const res = await sendExtensionRequest({
        type: 'TEST_CONNECTION',
        configOverride: config,
        ...(secretsOverride !== undefined ? { secretsOverride } : {}),
      });

      if (!res.ok) {
        setTestError(res.error);
        return;
      }

      if (res.type === 'TEST_CONNECTION') {
        setTestResult(res.diagnostics);
        if (res.diagnostics.ok) {
          onAttributesSynced();
        }
      }
    } finally {
      setIsTestingConnection(false);
    }
  };

  return (
    <section aria-labelledby="connection-heading" className="space-y-5 max-w-3xl">
      <div className="pb-3 border-b" style={{ borderColor: 'var(--ext-hairline)' }}>
        <h2 id="connection-heading" className="text-sm font-semibold">
          Connection, Auth &amp; Shift Metadata
        </h2>
        <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
          HTTP Basic Auth (<code className="font-mono-ops">cem.incidents.list_incidents</code>)
          using <code className="font-mono-ops">credentials: &quot;omit&quot;</code>.
        </p>
      </div>

      {/* API Base URL & Linked Incident Web UI URL Template */}
      <div className="space-y-3">
        <div className="space-y-1">
          <label htmlFor="conn-api-base-url" className="block text-xs font-medium">
            API Base URL
          </label>
          <input
            id="conn-api-base-url"
            type="url"
            value={config.apiBaseUrl}
            aria-invalid={!apiUrlBlank && !apiUrlValid}
            aria-describedby={!apiUrlBlank && !apiUrlValid ? 'conn-api-url-error' : undefined}
            onChange={(e) => {
              const apiBaseUrl = e.target.value;
              const linked = isWebUrlLinkedRef.current;
              onChangeConfig((prev) => ({
                ...prev,
                apiBaseUrl,
                ...(linked
                  ? { incidentWebUrlTemplate: deriveIncidentWebUrlTemplate(apiBaseUrl) }
                  : {}),
              }));
            }}
            placeholder="https://your-ocm-host.example.com/api"
            className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
            style={{
              background: 'var(--ext-input)',
              borderColor:
                !apiUrlBlank && !apiUrlValid ? 'var(--ext-urgent)' : 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          />
          {apiUrlBlank ? (
            <p className="text-xs font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
              Enter your IBM On-Call Manager API Base URL to connect.
            </p>
          ) : (
            !apiUrlValid && (
              <p
                id="conn-api-url-error"
                data-testid="conn-api-url-error"
                className="text-xs font-mono-ops"
                style={{ color: 'var(--ext-urgent)' }}
              >
                Enter an https:// API Base URL (http:// is allowed only for localhost / 127.0.0.1).
              </p>
            )
          )}
        </div>

        {/* Dynamic Host Permission Strip */}
        {apiOriginPattern !== null && (
          <div
            data-testid="conn-host-permission-status"
            className="px-3 py-2 rounded-[4px] border flex flex-wrap items-center justify-between gap-2 text-xs"
            style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
          >
            <span
              className="font-mono-ops"
              style={{
                color:
                  apiPermissionState === 'granted'
                    ? 'var(--ext-ok)'
                    : apiPermissionState === 'denied'
                      ? 'var(--ext-urgent)'
                      : 'var(--ext-warn)',
              }}
            >
              {apiPermissionState === 'granted'
                ? `Host access granted (${apiOriginPattern})`
                : apiPermissionState === 'denied'
                  ? `Host access denied for ${apiOriginPattern}`
                  : apiPermissionState === 'unavailable'
                    ? `Host access check unavailable for ${apiOriginPattern}`
                    : `Host access required for ${apiOriginPattern}`}
            </span>

            {apiPermissionState !== 'granted' && (
              <button
                type="button"
                data-testid="conn-grant-host-permission"
                onClick={() => {
                  void handleRequestApiPermission();
                }}
                className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer"
                style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
              >
                Grant Host Access
              </button>
            )}
          </div>
        )}

        {/* Incident Web UI Template */}
        <div className="space-y-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="conn-incident-url-template" className="block text-xs font-medium">
              Incident Web UI URL Template (<code className="font-mono-ops">{'{id}'}</code>{' '}
              placeholder)
            </label>
            <div className="flex items-center gap-2">
              <span
                data-testid="web-url-link-badge"
                className="px-1.5 py-0.5 rounded-[4px] border text-[11px] font-mono-ops"
                style={{
                  borderColor: 'var(--ext-hairline-strong)',
                  color: isWebUrlLinked ? 'var(--ext-ok)' : 'var(--ext-muted)',
                }}
              >
                {isWebUrlLinked ? 'Linked to API Base URL' : 'Unlinked (custom)'}
              </span>
              <button
                type="button"
                data-testid="toggle-web-url-link"
                onClick={() => {
                  if (isWebUrlLinked) {
                    updateWebUrlLinked(false);
                    return;
                  }
                  updateWebUrlLinked(true);
                  onChangeConfig((prev) => ({
                    ...prev,
                    incidentWebUrlTemplate: deriveIncidentWebUrlTemplate(prev.apiBaseUrl),
                  }));
                }}
                className="px-2 py-0.5 rounded-[4px] border text-xs cursor-pointer"
                style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
              >
                {isWebUrlLinked ? 'Unlink' : 'Link to API Base URL'}
              </button>
            </div>
          </div>
          <input
            id="conn-incident-url-template"
            type="text"
            value={config.incidentWebUrlTemplate}
            aria-invalid={!webUrlTemplateValid}
            aria-describedby={!webUrlTemplateValid ? 'conn-web-url-error' : undefined}
            onChange={(e) => {
              const incidentWebUrlTemplate = e.target.value;
              updateWebUrlLinked(false);
              onChangeConfig((prev) => ({ ...prev, incidentWebUrlTemplate }));
            }}
            placeholder="https://your-ocm-host.example.com/incidents/{id}"
            className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
            style={{
              background: 'var(--ext-input)',
              borderColor: !webUrlTemplateValid
                ? 'var(--ext-urgent)'
                : 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          />
          {!webUrlTemplateValid && (
            <p
              id="conn-web-url-error"
              data-testid="conn-web-url-error"
              className="text-xs font-mono-ops"
              style={{ color: 'var(--ext-urgent)' }}
            >
              Incident Web UI URL template must use https:// (http:// is allowed only for localhost
              / 127.0.0.1) with no embedded credentials.
            </p>
          )}
        </div>
      </div>

      {/* API Credentials */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div className="space-y-1">
          <label htmlFor="conn-api-key-name" className="block text-xs font-medium">
            API Key Name
          </label>
          <input
            id="conn-api-key-name"
            type="text"
            value={config.apiKeyName}
            placeholder="sre-oncall-watcher-prod"
            onChange={(e) => {
              const apiKeyName = e.target.value;
              onChangeConfig((prev) => ({ ...prev, apiKeyName }));
            }}
            className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
            style={{
              background: 'var(--ext-input)',
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="conn-api-key-password" className="block text-xs font-medium">
            API Key Password
          </label>
          <div className="flex items-center gap-1.5">
            <input
              id="conn-api-key-password"
              type={showApiPassword ? 'text' : 'password'}
              value={draftSecrets.apiKeyPassword}
              placeholder={
                hasApiKeyPassword && !draftSecrets.apiKeyPasswordTouched
                  ? '•••••••• (saved locally)'
                  : 'Enter API key password'
              }
              onChange={(e) => {
                const val = e.target.value;
                onChangeSecrets((prev) => ({
                  ...prev,
                  apiKeyPassword: val,
                  apiKeyPasswordTouched: true,
                }));
              }}
              className="flex-1 px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
              style={{
                background: 'var(--ext-input)',
                borderColor: 'var(--ext-hairline-strong)',
                color: 'var(--ext-fg)',
              }}
            />
            <button
              type="button"
              aria-pressed={showApiPassword}
              aria-label={showApiPassword ? 'Hide API key password' : 'Show API key password'}
              onClick={() => {
                setShowApiPassword((prev) => !prev);
              }}
              className="px-2.5 py-1.5 rounded-[4px] border text-xs cursor-pointer"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
            >
              {showApiPassword ? 'Hide' : 'Show'}
            </button>
          </div>
          {hasApiKeyPassword && !draftSecrets.apiKeyPasswordTouched && (
            <div className="flex items-center justify-between text-xs pt-0.5">
              <span className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                Secret stored ({config.sessionOnlySecrets ? 'session' : 'local'})
              </span>
              <button
                type="button"
                onClick={() => {
                  onChangeSecrets((prev) => ({
                    ...prev,
                    apiKeyPassword: '',
                    apiKeyPasswordTouched: true,
                  }));
                }}
                className="underline cursor-pointer"
                style={{ color: 'var(--ext-muted)' }}
              >
                Clear saved password
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Current User (My IBM User) */}
      <div
        data-testid="conn-current-user-section"
        className="p-3 rounded-[4px] border space-y-2.5 text-xs"
        style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline-strong)' }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold">Current User (My IBM User)</h3>
            <p className="text-[11px] mt-0.5" style={{ color: 'var(--ext-muted)' }}>
              Used by &quot;Assign to current user&quot; in Alerts &amp; Audio -&gt; Acknowledge
              Button Behavior.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {config.currentUserId.trim() === '' && inferredUser !== null && (
              <button
                type="button"
                data-testid="conn-use-inferred-user"
                onClick={() => {
                  onChangeConfig((prev) => ({ ...prev, currentUserId: inferredUser.userId }));
                }}
                className="px-2.5 py-1 rounded-[4px] border text-xs font-mono-ops cursor-pointer"
                style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-ok)' }}
              >
                Use {inferredUser.userId}
              </button>
            )}
            <button
              type="button"
              data-testid="conn-sync-users"
              disabled={isSyncingUsers || !apiUrlValid}
              onClick={() => {
                void handleSyncUsers();
              }}
              className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-50"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              {isSyncingUsers ? 'Syncing…' : 'Sync Users'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <label htmlFor="conn-current-user-select" className="block font-medium">
              Synced IBM user
            </label>
            <select
              id="conn-current-user-select"
              data-testid="conn-current-user-select"
              value={
                cachedUsers.users.some((u) => u.id === config.currentUserId)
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
              <option value="">Select a synced user…</option>
              {cachedUsers.users.map((u) => {
                const cleanName = u.fullName.trim();
                const label =
                  cleanName.length > 0 && cleanName !== u.id ? `${cleanName} (${u.id})` : u.id;
                return (
                  <option key={u.id} value={u.id}>
                    {label}
                  </option>
                );
              })}
            </select>
          </div>

          <div className="space-y-1">
            <label htmlFor="conn-current-user" className="block font-medium">
              Current user ID
            </label>
            <input
              id="conn-current-user"
              type="text"
              data-testid="conn-current-user-input"
              value={config.currentUserId}
              placeholder="john.doe@example.com"
              onChange={(e) => {
                const currentUserId = e.target.value;
                onChangeConfig((prev) => ({ ...prev, currentUserId }));
              }}
              className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
              style={{
                background: 'var(--ext-input)',
                borderColor: 'var(--ext-hairline-strong)',
                color: 'var(--ext-fg)',
              }}
            />
          </div>
        </div>

        {connUsersFeedback !== null && (
          <div
            data-testid="conn-sync-users-status"
            role="status"
            className="text-xs font-mono-ops"
            style={{
              color: connUsersFeedback.ok
                ? 'var(--ext-ok)'
                : connUsersFeedback.warn === true
                  ? 'var(--ext-warn)'
                  : 'var(--ext-urgent)',
            }}
          >
            {connUsersFeedback.message}
          </div>
        )}
      </div>

      {/* Session-Only Secrets Toggle */}
      <div
        className="p-3 rounded-[4px] border flex items-start gap-2.5 text-xs"
        style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
      >
        <input
          id="conn-session-only-secrets"
          type="checkbox"
          checked={config.sessionOnlySecrets}
          onChange={(e) => {
            const sessionOnlySecrets = e.target.checked;
            onChangeConfig((prev) => ({ ...prev, sessionOnlySecrets }));
          }}
          className="mt-0.5 cursor-pointer"
        />
        <label htmlFor="conn-session-only-secrets" className="cursor-pointer space-y-0.5">
          <div className="font-medium">
            Session-Only Secrets (<code className="font-mono-ops">chrome.storage.session</code>)
          </div>
          <div style={{ color: 'var(--ext-muted)' }}>
            Keep your API key password in browser session memory only (cleared when Chrome closes).
            Credentials are never written to <code className="font-mono-ops">storage.sync</code>.
          </div>
        </label>
      </div>

      {/* Polling & Lookback */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div className="space-y-1">
          <label htmlFor="conn-poll-interval" className="block text-xs font-medium">
            Poll Interval
          </label>
          <select
            id="conn-poll-interval"
            value={config.pollIntervalSeconds}
            onChange={(e) => {
              const pollIntervalSeconds = Number(e.target.value);
              onChangeConfig((prev) => ({ ...prev, pollIntervalSeconds }));
            }}
            className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
            style={{
              background: 'var(--ext-input)',
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          >
            {pollOptions.map((opt) => (
              <option key={opt.seconds} value={opt.seconds}>
                {opt.label}
              </option>
            ))}
          </select>
          {config.pollIntervalSeconds < 30 && (
            <p
              data-testid="fast-poll-note"
              className="text-xs font-mono-ops"
              style={{ color: 'var(--ext-muted)' }}
            >
              Fast poll ({String(config.pollIntervalSeconds)}s): offscreen timer + 30s MV3 alarm
              watchdog · session cache &amp; 304 ETag · auto-backs off on 429.
            </p>
          )}
        </div>

        <div className="space-y-1">
          <label htmlFor="conn-lookback-hours" className="block text-xs font-medium">
            Lookback Window (<code className="font-mono-ops">starttime</code>)
          </label>
          <select
            id="conn-lookback-hours"
            value={config.lookbackHours}
            onChange={(e) => {
              const lookbackHours = Number(e.target.value);
              onChangeConfig((prev) => ({ ...prev, lookbackHours }));
            }}
            className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
            style={{
              background: 'var(--ext-input)',
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          >
            {lookbackOptions.map((opt) => (
              <option key={opt.hours} value={opt.hours}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Shift Label & On-Call Status */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
        <div className="space-y-1">
          <label htmlFor="conn-shift-label" className="block text-xs font-medium">
            Shift Label
          </label>
          <input
            id="conn-shift-label"
            type="text"
            value={config.shiftLabel}
            placeholder="Primary until Tue 09:00 UTC"
            onChange={(e) => {
              const shiftLabel = e.target.value;
              onChangeConfig((prev) => ({ ...prev, shiftLabel }));
            }}
            className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
            style={{
              background: 'var(--ext-input)',
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          />
        </div>

        <div
          className="px-3 py-2 rounded-[4px] border flex items-center justify-between text-xs"
          style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
        >
          <label htmlFor="conn-on-duty" className="cursor-pointer font-medium">
            On-Call Status ({config.onDuty ? 'On-Call Active' : 'Off-Shift Muted'})
          </label>
          <input
            id="conn-on-duty"
            type="checkbox"
            checked={config.onDuty}
            onChange={(e) => {
              const onDuty = e.target.checked;
              onChangeConfig((prev) => ({ ...prev, onDuty }));
            }}
            className="cursor-pointer"
          />
        </div>
      </div>

      {/* Test Connection & Sync Attributes */}
      <div
        className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t"
        style={{ borderColor: 'var(--ext-hairline)' }}
      >
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={isTestingConnection || !apiUrlValid}
            onClick={() => {
              void handleTestConnection();
            }}
            className="px-3 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer disabled:opacity-50"
            style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
          >
            {isTestingConnection
              ? 'Testing & Syncing Attributes…'
              : 'Test Connection & Sync Attributes'}
          </button>

          {testResult !== null && (
            <span
              data-testid="connection-test-result"
              role="status"
              className="text-xs font-mono-ops"
              style={{ color: testResult.ok ? 'var(--ext-ok)' : 'var(--ext-urgent)' }}
            >
              {testResult.ok
                ? `${String(testResult.httpStatus ?? 200)} OK · ${String(testResult.latencyMs)}ms · ${String(testResult.attributeCount ?? 0)} attributes synced`
                : `${testResult.errorCategory !== undefined ? `[${testResult.errorCategory}] ` : ''}${testResult.httpStatus !== null ? `HTTP ${String(testResult.httpStatus)} · ` : ''}${testResult.message}`}
            </span>
          )}

          {testError !== null && (
            <span
              data-testid="connection-test-result"
              role="alert"
              className="text-xs font-mono-ops"
              style={{ color: 'var(--ext-urgent)' }}
            >
              {testError}
            </span>
          )}
        </div>

        <span className="font-mono-ops text-xs" style={{ color: 'var(--ext-muted)' }}>
          Cached attributes: {String(cachedAttributeCount)}
        </span>
      </div>

      {testResult !== null &&
        !testResult.ok &&
        (apiPermissionState === 'missing' || apiPermissionState === 'denied') && (
          <p
            data-testid="conn-host-permission-tip"
            className="text-xs font-mono-ops"
            style={{ color: 'var(--ext-warn)' }}
          >
            Tip: Click Grant Host Access above to authorize requests to {apiOriginPattern}.
          </p>
        )}
    </section>
  );
}
