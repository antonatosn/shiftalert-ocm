import { useMemo, useState } from 'react';
import type { DiagnosticsResult, ExtensionConfig } from '../../shared/types.js';
import { sendExtensionRequest } from '../runtime-client.js';
import type { DraftSecretsState } from './OptionsApp.js';

export interface ConnectionTabProps {
  readonly config: ExtensionConfig;
  readonly draftSecrets: DraftSecretsState;
  readonly hasApiKeyPassword: boolean;
  readonly cachedAttributeCount: number;
  readonly onChangeConfig: (updater: (prev: ExtensionConfig) => ExtensionConfig) => void;
  readonly onChangeSecrets: (updater: (prev: DraftSecretsState) => DraftSecretsState) => void;
  readonly onAttributesSynced: () => void;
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

function isValidHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value.trim());
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Connection, Authentication & Shift Metadata Tab.
 */
export function ConnectionTab({
  config,
  draftSecrets,
  hasApiKeyPassword,
  cachedAttributeCount,
  onChangeConfig,
  onChangeSecrets,
  onAttributesSynced,
}: ConnectionTabProps) {
  const [showApiPassword, setShowApiPassword] = useState<boolean>(false);
  const [isTestingConnection, setIsTestingConnection] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<DiagnosticsResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const apiUrlValid = useMemo(() => isValidHttpUrl(config.apiBaseUrl), [config.apiBaseUrl]);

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

  const handleTestConnection = async (): Promise<void> => {
    setIsTestingConnection(true);
    setTestResult(null);
    setTestError(null);

    try {
      const hasSecretOverrides =
        draftSecrets.apiKeyPasswordTouched ||
        draftSecrets.proxyPasswordTouched ||
        draftSecrets.reverseProxyHeadersTouched;

      const secretsOverride: {
        apiKeyPassword?: string;
        proxyPassword?: string;
        reverseProxyHeaders?: Record<string, string>;
      } = {};
      if (draftSecrets.apiKeyPasswordTouched) {
        secretsOverride.apiKeyPassword = draftSecrets.apiKeyPassword;
      }
      if (draftSecrets.proxyPasswordTouched) {
        secretsOverride.proxyPassword = draftSecrets.proxyPassword;
      }
      if (draftSecrets.reverseProxyHeadersTouched) {
        secretsOverride.reverseProxyHeaders = { ...draftSecrets.reverseProxyHeaders };
      }

      const res = await sendExtensionRequest({
        type: 'TEST_CONNECTION',
        configOverride: config,
        ...(hasSecretOverrides ? { secretsOverride } : {}),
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

      {/* API Base URL */}
      <div className="space-y-1">
        <label htmlFor="conn-api-base-url" className="block text-xs font-medium">
          API Base URL
        </label>
        <input
          id="conn-api-base-url"
          type="url"
          value={config.apiBaseUrl}
          onChange={(e) => {
            const apiBaseUrl = e.target.value;
            onChangeConfig((prev) => ({ ...prev, apiBaseUrl }));
          }}
          placeholder="https://oncallmanager.ibm.com/api"
          className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
          style={{
            background: 'var(--ext-input)',
            borderColor: apiUrlValid ? 'var(--ext-hairline-strong)' : 'var(--ext-urgent)',
            color: 'var(--ext-fg)',
          }}
        />
        {!apiUrlValid && (
          <p className="text-xs font-mono-ops" style={{ color: 'var(--ext-urgent)' }}>
            Enter a valid http:// or https:// API base URL.
          </p>
        )}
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
            Keep API key and proxy passwords in browser session memory only (cleared when Chrome
            closes). Credentials are never written to{' '}
            <code className="font-mono-ops">storage.sync</code>.
          </div>
        </label>
      </div>

      {/* Incident Web UI Template */}
      <div className="space-y-1">
        <label htmlFor="conn-incident-url-template" className="block text-xs font-medium">
          Incident Web UI URL Template (<code className="font-mono-ops">{'{id}'}</code> placeholder)
        </label>
        <input
          id="conn-incident-url-template"
          type="text"
          value={config.incidentWebUrlTemplate}
          onChange={(e) => {
            const incidentWebUrlTemplate = e.target.value;
            onChangeConfig((prev) => ({ ...prev, incidentWebUrlTemplate }));
          }}
          placeholder="https://oncallmanager.ibm.com/incidents/{id}"
          className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
          style={{
            background: 'var(--ext-input)',
            borderColor: 'var(--ext-hairline-strong)',
            color: 'var(--ext-fg)',
          }}
        />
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
            disabled={isTestingConnection}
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
    </section>
  );
}
