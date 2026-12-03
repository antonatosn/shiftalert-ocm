import { useEffect, useMemo, useState } from 'react';
import {
  extractTargetHostFromUrl,
  generateScopedPacScript,
  PacValidationError,
} from '../../shared/pac-generator.js';
import { HttpsPacUrlSchema, isAllowedApiUrl, toChromeOriginPattern } from '../../shared/schemas.js';
import type {
  DiagnosticsResult,
  ExtensionConfig,
  ProxyConfig,
  ProxyControlLevel,
  ProxyMode,
  ProxyScheme,
} from '../../shared/types.js';
import { sendExtensionRequest } from '../runtime-client.js';
import type { DraftSecretsState } from './OptionsApp.js';

export interface ProxyTabProps {
  readonly config: ExtensionConfig;
  readonly draftSecrets: DraftSecretsState;
  readonly hasProxyPassword: boolean;
  readonly proxyControlLevel: ProxyControlLevel | undefined;
  readonly onChangeConfig: (updater: (prev: ExtensionConfig) => ExtensionConfig) => void;
  readonly onChangeSecrets: (updater: (prev: DraftSecretsState) => DraftSecretsState) => void;
  readonly onProxyControlLevelChange: (level: ProxyControlLevel | undefined) => void;
}

const PROXY_MODES: readonly {
  readonly mode: ProxyMode;
  readonly title: string;
  readonly subtitle: string;
}[] = [
  { mode: 'system', title: 'System Default', subtitle: 'Inherit Chrome / OS' },
  { mode: 'scoped', title: 'Scoped PAC', subtitle: 'HTTP / SOCKS4 / SOCKS5' },
  { mode: 'pac_url', title: 'PAC URL', subtitle: 'Corporate .pac URL' },
  { mode: 'reverse', title: 'Reverse Proxy', subtitle: 'Custom Base URL' },
];

const PROXY_SCHEMES: readonly ProxyScheme[] = ['SOCKS5', 'SOCKS4', 'HTTP', 'HTTPS'];

function getChromePermissions(): typeof chrome.permissions | undefined {
  const maybeChrome = (globalThis as { readonly chrome?: Partial<typeof chrome> }).chrome;
  return maybeChrome?.permissions;
}

function formatProxyErrorHint(diag: DiagnosticsResult): string {
  if (diag.ok) {
    return `${diag.proxyMode.toUpperCase()} · ${String(diag.httpStatus ?? 200)} OK · ${String(diag.latencyMs)}ms · ${diag.message}`;
  }
  const statusPart = diag.httpStatus !== null ? `HTTP ${String(diag.httpStatus)} · ` : '';
  const catPart = diag.errorCategory !== undefined ? `[${diag.errorCategory}] ` : '';
  return `${catPart}${statusPart}${String(diag.latencyMs)}ms · ${diag.message}`;
}

interface HeaderRow {
  readonly name: string;
  readonly value: string;
}

/**
 * Proxy Manager Tab: System Default, Scoped PAC (HTTP/HTTPS/SOCKS4/SOCKS5),
 * PAC URL, Reverse Proxy with custom headers & dynamic host permission prompt,
 * conflict detection banner, and Test Proxy Route diagnostics.
 */
export function ProxyTab({
  config,
  draftSecrets,
  hasProxyPassword,
  proxyControlLevel,
  onChangeConfig,
  onChangeSecrets,
  onProxyControlLevelChange,
}: ProxyTabProps) {
  const [showProxyPassword, setShowProxyPassword] = useState<boolean>(false);
  const [showHeaderValues, setShowHeaderValues] = useState<boolean>(false);
  const [newHeaderName, setNewHeaderName] = useState<string>('');
  const [newHeaderValue, setNewHeaderValue] = useState<string>('');
  const [bypassDraft, setBypassDraft] = useState<string>(() =>
    config.proxyConfig.mode === 'scoped' ? (config.proxyConfig.bypassList ?? []).join(', ') : '',
  );
  const [isTestingProxy, setIsTestingProxy] = useState<boolean>(false);
  const [proxyTestResult, setProxyTestResult] = useState<DiagnosticsResult | null>(null);
  const [proxyTestError, setProxyTestError] = useState<string | null>(null);
  const [originPermissionRecord, setOriginPermissionRecord] = useState<{
    readonly origin: string;
    readonly state: 'granted' | 'missing' | 'denied' | 'unavailable';
  } | null>(null);

  const proxy = config.proxyConfig;

  const reverseOriginPattern = useMemo(() => {
    if (proxy.mode !== 'reverse') {
      return null;
    }
    const candidate =
      proxy.customBaseUrl !== undefined && proxy.customBaseUrl.trim().length > 0
        ? proxy.customBaseUrl
        : config.apiBaseUrl;
    return toChromeOriginPattern(candidate);
  }, [proxy, config.apiBaseUrl]);

  const pacUrlError = useMemo(() => {
    if (proxy.mode !== 'pac_url') {
      return null;
    }
    return HttpsPacUrlSchema.safeParse(proxy.pacUrl).success
      ? null
      : 'PAC URL must use https:// (data:, http:, and file: URLs are blocked).';
  }, [proxy]);

  const reverseUrlInvalid = useMemo(() => {
    if (
      proxy.mode !== 'reverse' ||
      proxy.customBaseUrl === undefined ||
      proxy.customBaseUrl.trim().length === 0
    ) {
      return false;
    }
    return !isAllowedApiUrl(proxy.customBaseUrl);
  }, [proxy]);

  const setOriginPermissionState = (
    state: 'unknown' | 'granted' | 'missing' | 'denied' | 'unavailable',
  ): void => {
    if (state === 'unknown' || reverseOriginPattern === null) {
      setOriginPermissionRecord(null);
      return;
    }
    setOriginPermissionRecord({ origin: reverseOriginPattern, state });
  };

  useEffect(() => {
    if (proxy.mode !== 'reverse' || reverseOriginPattern === null) {
      return;
    }
    const permissions = getChromePermissions();
    if (permissions === undefined || typeof permissions.contains !== 'function') {
      return;
    }
    let cancelled = false;
    void permissions
      .contains({ origins: [reverseOriginPattern] })
      .then((granted) => {
        if (!cancelled) {
          setOriginPermissionRecord({
            origin: reverseOriginPattern,
            state: granted ? 'granted' : 'missing',
          });
        }
      })
      .catch(() => {
        if (!cancelled) {
          setOriginPermissionRecord({
            origin: reverseOriginPattern,
            state: 'unavailable',
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [proxy.mode, reverseOriginPattern]);

  const originPermissionState: 'unknown' | 'granted' | 'missing' | 'denied' | 'unavailable' =
    proxy.mode !== 'reverse' || reverseOriginPattern === null
      ? 'unknown'
      : originPermissionRecord?.origin === reverseOriginPattern
        ? originPermissionRecord.state
        : getChromePermissions()?.contains === undefined
          ? 'unavailable'
          : 'unknown';

  const pacPreview = useMemo(() => {
    if (proxy.mode !== 'scoped') {
      return null;
    }
    if (config.apiBaseUrl.trim().length === 0) {
      return {
        ok: false as const,
        error: 'Set API Base URL in Connection & Shift to generate a host-scoped PAC script.',
      };
    }
    try {
      const targetHost = extractTargetHostFromUrl(config.apiBaseUrl);
      const generated = generateScopedPacScript({
        scheme: proxy.scheme,
        proxyHost: proxy.host,
        proxyPort: proxy.port,
        targetHosts: [targetHost],
        ...(proxy.bypassList !== undefined && proxy.bypassList.length > 0
          ? { bypassHosts: proxy.bypassList }
          : {}),
        fallbackDirect: true,
      });
      return { ok: true as const, script: generated.script };
    } catch (err: unknown) {
      const msg =
        err instanceof PacValidationError || err instanceof Error
          ? err.message
          : 'Invalid scoped PAC configuration.';
      return { ok: false as const, error: msg };
    }
  }, [proxy, config.apiBaseUrl]);

  const headerRows: readonly HeaderRow[] = useMemo(() => {
    if (proxy.mode !== 'reverse') {
      return [];
    }
    const names = new Set<string>([
      ...(proxy.customHeaderNames ?? []),
      ...Object.keys(draftSecrets.reverseProxyHeaders),
    ]);
    return Array.from(names).map((name) => ({
      name,
      value: draftSecrets.reverseProxyHeaders[name] ?? '',
    }));
  }, [proxy, draftSecrets.reverseProxyHeaders]);

  const handleSelectMode = (mode: ProxyMode): void => {
    setProxyTestResult(null);
    setProxyTestError(null);
    onChangeConfig((prev) => {
      if (prev.proxyConfig.mode === mode) {
        return prev;
      }
      let nextProxy: ProxyConfig;
      switch (mode) {
        case 'system':
          nextProxy = { mode: 'system' };
          break;
        case 'scoped':
          nextProxy = {
            mode: 'scoped',
            scheme: 'SOCKS5',
            host: 'proxy.corp.internal',
            port: 1080,
          };
          setBypassDraft('');
          break;
        case 'pac_url':
          nextProxy = {
            mode: 'pac_url',
            pacUrl: 'https://pac.corp.internal/proxy.pac',
          };
          break;
        case 'reverse':
          nextProxy = {
            mode: 'reverse',
            ...(prev.apiBaseUrl.trim().length > 0 ? { customBaseUrl: prev.apiBaseUrl } : {}),
            customHeaderNames: [],
          };
          break;
      }
      return { ...prev, proxyConfig: nextProxy };
    });
  };

  const syncReverseHeaders = (nextRows: readonly HeaderRow[]): void => {
    const nextMap: Record<string, string> = {};
    const nextNames: string[] = [];
    for (const row of nextRows) {
      const trimmedName = row.name.trim();
      if (trimmedName.length > 0) {
        nextMap[trimmedName] = row.value;
        nextNames.push(trimmedName);
      }
    }
    onChangeSecrets((prev) => ({
      ...prev,
      reverseProxyHeaders: nextMap,
      reverseProxyHeadersTouched: true,
    }));
    onChangeConfig((prev) => {
      if (prev.proxyConfig.mode !== 'reverse') {
        return prev;
      }
      return {
        ...prev,
        proxyConfig: {
          mode: 'reverse',
          ...(prev.proxyConfig.customBaseUrl !== undefined
            ? { customBaseUrl: prev.proxyConfig.customBaseUrl }
            : {}),
          customHeaderNames: nextNames,
        },
      };
    });
  };

  const handleAddHeader = (): void => {
    const trimmed = newHeaderName.trim();
    if (trimmed.length === 0) {
      return;
    }
    const existing = headerRows.filter((row) => row.name !== trimmed);
    syncReverseHeaders([...existing, { name: trimmed, value: newHeaderValue }]);
    setNewHeaderName('');
    setNewHeaderValue('');
  };

  const handleRequestOriginPermission = async (): Promise<void> => {
    if (reverseOriginPattern === null) {
      return;
    }
    const permissions = getChromePermissions();
    if (permissions === undefined || typeof permissions.request !== 'function') {
      setOriginPermissionState('unavailable');
      return;
    }
    try {
      const granted = await permissions.request({ origins: [reverseOriginPattern] });
      setOriginPermissionState(granted ? 'granted' : 'denied');
    } catch {
      setOriginPermissionState('denied');
    }
  };

  const handleTestProxy = async (): Promise<void> => {
    setIsTestingProxy(true);
    setProxyTestResult(null);
    setProxyTestError(null);
    try {
      const res = await sendExtensionRequest({
        type: 'TEST_PROXY',
        proxyConfigOverride: proxy,
        ...(draftSecrets.proxyPasswordTouched
          ? { proxyPasswordOverride: draftSecrets.proxyPassword }
          : {}),
      });
      if (!res.ok) {
        setProxyTestError(res.error);
        return;
      }
      if (res.type === 'TEST_PROXY') {
        setProxyTestResult(res.diagnostics);
        if (res.diagnostics.proxyControlStatus !== undefined) {
          onProxyControlLevelChange(res.diagnostics.proxyControlStatus);
        }
      }
    } finally {
      setIsTestingProxy(false);
    }
  };

  return (
    <section aria-labelledby="proxy-heading" className="space-y-5 max-w-3xl">
      <div className="pb-3 border-b" style={{ borderColor: 'var(--ext-hairline)' }}>
        <h2 id="proxy-heading" className="text-sm font-semibold">
          Proxy Manager
        </h2>
        <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
          Route your configured IBM On-Call Manager host via System Default, host-scoped PAC proxy,
          corporate PAC URL, or Reverse Proxy relay.
        </p>
      </div>

      {/* Proxy Conflict Banner */}
      {proxyControlLevel === 'controlled_by_other_extensions' && (
        <div
          role="alert"
          data-testid="proxy-conflict-banner"
          className="px-3 py-2.5 rounded-[4px] border text-xs"
          style={{
            background: 'var(--ext-warn-wash)',
            borderColor: 'var(--ext-warn)',
            color: 'var(--ext-warn)',
          }}
        >
          <strong className="font-mono-ops">controlled_by_other_extensions:</strong> Another browser
          extension controls Chrome&apos;s proxy settings. Disable the conflicting proxy extension
          or switch to Reverse Proxy mode.
        </div>
      )}

      {/* 4-Mode Selector */}
      <div
        role="radiogroup"
        aria-label="Proxy routing mode"
        className="grid grid-cols-2 sm:grid-cols-4 gap-2"
      >
        {PROXY_MODES.map((item) => {
          const selected = proxy.mode === item.mode;
          return (
            <button
              key={item.mode}
              type="button"
              role="radio"
              aria-checked={selected}
              onClick={() => {
                handleSelectMode(item.mode);
              }}
              className="px-3 py-2 rounded-[4px] border text-left text-xs cursor-pointer transition-colors"
              style={{
                background: selected ? 'var(--ext-surface-2)' : 'transparent',
                borderColor: selected ? 'var(--ext-fg)' : 'var(--ext-hairline-strong)',
                color: 'var(--ext-fg)',
              }}
            >
              <div className="font-medium">{item.title}</div>
              <div className="mt-0.5" style={{ color: 'var(--ext-muted)' }}>
                {item.subtitle}
              </div>
            </button>
          );
        })}
      </div>

      {/* Mode-Specific Controls */}
      {proxy.mode === 'system' && (
        <div
          className="p-3.5 rounded-[4px] border text-xs"
          style={{
            background: 'var(--ext-surface)',
            borderColor: 'var(--ext-hairline)',
            color: 'var(--ext-fg-2)',
          }}
        >
          Inherits OS / Chrome active proxy settings and clears extension-managed{' '}
          <code className="font-mono-ops">chrome.proxy.settings</code>.
        </div>
      )}

      {proxy.mode === 'scoped' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1">
              <label htmlFor="proxy-scheme" className="block text-xs font-medium">
                Proxy Scheme
              </label>
              <select
                id="proxy-scheme"
                value={proxy.scheme}
                onChange={(e) => {
                  const scheme = e.target.value as ProxyScheme;
                  onChangeConfig((prev) =>
                    prev.proxyConfig.mode === 'scoped'
                      ? { ...prev, proxyConfig: { ...prev.proxyConfig, scheme } }
                      : prev,
                  );
                }}
                className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
                style={{
                  background: 'var(--ext-input)',
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg)',
                }}
              >
                {PROXY_SCHEMES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="proxy-host" className="block text-xs font-medium">
                Proxy Host
              </label>
              <input
                id="proxy-host"
                type="text"
                value={proxy.host}
                placeholder="proxy.corp.internal"
                onChange={(e) => {
                  const host = e.target.value;
                  onChangeConfig((prev) =>
                    prev.proxyConfig.mode === 'scoped'
                      ? { ...prev, proxyConfig: { ...prev.proxyConfig, host } }
                      : prev,
                  );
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
              <label htmlFor="proxy-port" className="block text-xs font-medium">
                Proxy Port
              </label>
              <input
                id="proxy-port"
                type="number"
                min={1}
                max={65535}
                value={proxy.port === 0 ? '' : proxy.port}
                placeholder="1080"
                onChange={(e) => {
                  const parsedPort = Number.parseInt(e.target.value, 10);
                  const port = Number.isFinite(parsedPort) ? parsedPort : 0;
                  onChangeConfig((prev) =>
                    prev.proxyConfig.mode === 'scoped'
                      ? { ...prev, proxyConfig: { ...prev.proxyConfig, port } }
                      : prev,
                  );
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

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="proxy-username" className="block text-xs font-medium">
                407 Proxy Username (optional)
              </label>
              <input
                id="proxy-username"
                type="text"
                value={proxy.username ?? ''}
                placeholder="corp\john.doe"
                onChange={(e) => {
                  const val = e.target.value;
                  onChangeConfig((prev) => {
                    if (prev.proxyConfig.mode !== 'scoped') {
                      return prev;
                    }
                    const nextScoped: Extract<ProxyConfig, { mode: 'scoped' }> = {
                      mode: 'scoped',
                      scheme: prev.proxyConfig.scheme,
                      host: prev.proxyConfig.host,
                      port: prev.proxyConfig.port,
                      ...(val.trim().length > 0 ? { username: val } : {}),
                      ...(prev.proxyConfig.bypassList !== undefined
                        ? { bypassList: prev.proxyConfig.bypassList }
                        : {}),
                    };
                    return { ...prev, proxyConfig: nextScoped };
                  });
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
              <label htmlFor="proxy-password" className="block text-xs font-medium">
                407 Proxy Password (optional)
              </label>
              <div className="flex items-center gap-1.5">
                <input
                  id="proxy-password"
                  type={showProxyPassword ? 'text' : 'password'}
                  value={draftSecrets.proxyPassword}
                  placeholder={
                    hasProxyPassword && !draftSecrets.proxyPasswordTouched
                      ? '•••••••• (saved locally)'
                      : 'Enter proxy password'
                  }
                  onChange={(e) => {
                    const val = e.target.value;
                    onChangeSecrets((prev) => ({
                      ...prev,
                      proxyPassword: val,
                      proxyPasswordTouched: true,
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
                  aria-pressed={showProxyPassword}
                  aria-label={showProxyPassword ? 'Hide proxy password' : 'Show proxy password'}
                  onClick={() => {
                    setShowProxyPassword((prev) => !prev);
                  }}
                  className="px-2 py-1.5 rounded-[4px] border text-xs cursor-pointer"
                  style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
                >
                  {showProxyPassword ? 'Hide' : 'Show'}
                </button>
              </div>
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="proxy-bypass" className="block text-xs font-medium">
              Bypass List (comma-separated hostnames or IP patterns)
            </label>
            <input
              id="proxy-bypass"
              type="text"
              value={bypassDraft}
              placeholder="localhost, 127.0.0.1"
              onChange={(e) => {
                const raw = e.target.value;
                setBypassDraft(raw);
                const parsed = raw
                  .split(',')
                  .map((s) => s.trim())
                  .filter((s) => s.length > 0);
                onChangeConfig((prev) => {
                  if (prev.proxyConfig.mode !== 'scoped') {
                    return prev;
                  }
                  const nextScoped: Extract<ProxyConfig, { mode: 'scoped' }> = {
                    mode: 'scoped',
                    scheme: prev.proxyConfig.scheme,
                    host: prev.proxyConfig.host,
                    port: prev.proxyConfig.port,
                    ...(prev.proxyConfig.username !== undefined
                      ? { username: prev.proxyConfig.username }
                      : {}),
                    ...(parsed.length > 0 ? { bypassList: parsed } : {}),
                  };
                  return { ...prev, proxyConfig: nextScoped };
                });
              }}
              className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
              style={{
                background: 'var(--ext-input)',
                borderColor: 'var(--ext-hairline-strong)',
                color: 'var(--ext-fg)',
              }}
            />
          </div>

          {/* Live Generated PAC Script Preview */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium">Generated Host-Scoped PAC Script Preview</span>
              <span className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                Non-OCM traffic → DIRECT
              </span>
            </div>
            {pacPreview?.ok === true ? (
              <pre
                data-testid="pac-script-preview"
                className="p-3 rounded-[4px] border text-xs font-mono-ops overflow-x-auto"
                style={{
                  background: 'var(--ext-surface)',
                  borderColor: 'var(--ext-hairline)',
                  color: 'var(--ext-fg-2)',
                }}
              >
                {pacPreview.script}
              </pre>
            ) : (
              <div
                role="alert"
                data-testid="pac-validation-error"
                className="p-2.5 rounded-[4px] border text-xs font-mono-ops"
                style={{
                  background: 'var(--ext-urgent-wash)',
                  borderColor: 'var(--ext-urgent)',
                  color: 'var(--ext-urgent)',
                }}
              >
                {pacPreview?.error ?? 'Invalid PAC configuration.'}
              </div>
            )}
          </div>
        </div>
      )}

      {proxy.mode === 'pac_url' && (
        <div className="space-y-1.5">
          <label htmlFor="proxy-pac-url" className="block text-xs font-medium">
            Corporate PAC File URL
          </label>
          <input
            id="proxy-pac-url"
            type="url"
            value={proxy.pacUrl}
            aria-invalid={pacUrlError !== null}
            aria-describedby={pacUrlError !== null ? 'pac-url-error' : 'pac-url-helper'}
            placeholder="https://pac.corp.internal/proxy.pac"
            onChange={(e) => {
              const pacUrl = e.target.value;
              onChangeConfig((prev) =>
                prev.proxyConfig.mode === 'pac_url'
                  ? { ...prev, proxyConfig: { mode: 'pac_url', pacUrl } }
                  : prev,
              );
            }}
            className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
            style={{
              background: 'var(--ext-input)',
              borderColor:
                pacUrlError !== null ? 'var(--ext-urgent)' : 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          />
          {pacUrlError !== null && (
            <p
              id="pac-url-error"
              data-testid="pac-url-error"
              className="text-xs font-mono-ops"
              style={{ color: 'var(--ext-urgent)' }}
            >
              {pacUrlError}
            </p>
          )}
          <p
            id="pac-url-helper"
            data-testid="pac-url-helper"
            className="text-xs"
            style={{ color: 'var(--ext-muted)' }}
          >
            Browser-wide PAC URL (https:// only): Chrome applies PAC URLs to all browser traffic
            (fail-open: mandatory=false).
          </p>
        </div>
      )}

      {proxy.mode === 'reverse' && (
        <div className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="reverse-base-url" className="block text-xs font-medium">
              Reverse Proxy / Gateway API Base URL
            </label>
            <input
              id="reverse-base-url"
              type="url"
              value={proxy.customBaseUrl ?? ''}
              aria-invalid={reverseUrlInvalid}
              aria-describedby={reverseUrlInvalid ? 'reverse-url-error' : undefined}
              placeholder="https://ocm-relay.corp.internal/api"
              onChange={(e) => {
                const raw = e.target.value;
                onChangeConfig((prev) => {
                  if (prev.proxyConfig.mode !== 'reverse') {
                    return prev;
                  }
                  const nextReverse: Extract<ProxyConfig, { mode: 'reverse' }> = {
                    mode: 'reverse',
                    ...(raw.trim().length > 0 ? { customBaseUrl: raw } : {}),
                    ...(prev.proxyConfig.customHeaderNames !== undefined
                      ? { customHeaderNames: prev.proxyConfig.customHeaderNames }
                      : {}),
                  };
                  return { ...prev, proxyConfig: nextReverse };
                });
              }}
              className="w-full px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
              style={{
                background: 'var(--ext-input)',
                borderColor: reverseUrlInvalid ? 'var(--ext-urgent)' : 'var(--ext-hairline-strong)',
                color: 'var(--ext-fg)',
              }}
            />
            {reverseUrlInvalid && (
              <p
                id="reverse-url-error"
                data-testid="reverse-url-error"
                className="text-xs font-mono-ops"
                style={{ color: 'var(--ext-urgent)' }}
              >
                Reverse proxy URL must use https:// (http:// allowed only for localhost /
                127.0.0.1).
              </p>
            )}
          </div>

          {/* Dynamic Host Permission Request Prompt */}
          <div
            className="p-3 rounded-[4px] border flex flex-wrap items-center justify-between gap-2 text-xs"
            style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
          >
            <div className="space-y-0.5 min-w-0">
              <div className="font-medium">Dynamic Host Permission</div>
              <div className="font-mono-ops truncate" style={{ color: 'var(--ext-muted)' }}>
                {reverseOriginPattern ??
                  'Enter a valid https:// (or localhost http://) relay URL above'}
                {originPermissionState === 'granted' && ' · Granted'}
                {originPermissionState === 'missing' && ' · Permission required'}
                {originPermissionState === 'denied' && ' · Permission denied'}
              </div>
            </div>
            <button
              type="button"
              disabled={reverseOriginPattern === null}
              onClick={() => {
                void handleRequestOriginPermission();
              }}
              className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-40"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              Request Host Permission
            </button>
          </div>

          {/* Custom Relay Headers Editor */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium">
                Custom Relay Headers (stored locally, never synced)
              </span>
              <button
                type="button"
                onClick={() => {
                  setShowHeaderValues((prev) => !prev);
                }}
                className="underline cursor-pointer"
                style={{ color: 'var(--ext-fg-2)' }}
              >
                {showHeaderValues ? 'Mask Values' : 'Reveal Values'}
              </button>
            </div>

            {headerRows.length > 0 && (
              <div className="space-y-1.5">
                {headerRows.map((row, idx) => (
                  <div key={idx} className="flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      aria-label={`Custom header name ${String(idx + 1)}`}
                      value={row.name}
                      onChange={(e) => {
                        const updated = headerRows.map((item, i) =>
                          i === idx ? { ...item, name: e.target.value } : item,
                        );
                        syncReverseHeaders(updated);
                      }}
                      className="w-48 px-2 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                      style={{
                        background: 'var(--ext-input)',
                        borderColor: 'var(--ext-hairline-strong)',
                        color: 'var(--ext-fg)',
                      }}
                    />
                    <input
                      type={showHeaderValues ? 'text' : 'password'}
                      aria-label={`Custom header value ${String(idx + 1)}`}
                      value={row.value}
                      placeholder="Header value"
                      onChange={(e) => {
                        const updated = headerRows.map((item, i) =>
                          i === idx ? { ...item, value: e.target.value } : item,
                        );
                        syncReverseHeaders(updated);
                      }}
                      className="flex-1 min-w-[160px] px-2 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                      style={{
                        background: 'var(--ext-input)',
                        borderColor: 'var(--ext-hairline-strong)',
                        color: 'var(--ext-fg)',
                      }}
                    />
                    <button
                      type="button"
                      onClick={() => {
                        syncReverseHeaders(headerRows.filter((_, i) => i !== idx));
                      }}
                      className="px-2 py-1 rounded-[4px] border text-xs cursor-pointer"
                      style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                aria-label="New custom header name"
                value={newHeaderName}
                onChange={(e) => {
                  setNewHeaderName(e.target.value);
                }}
                placeholder="Header name (e.g. X-Proxy-Auth)"
                className="w-48 px-2 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                style={{
                  background: 'var(--ext-input)',
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg)',
                }}
              />
              <input
                type={showHeaderValues ? 'text' : 'password'}
                aria-label="New custom header value"
                value={newHeaderValue}
                onChange={(e) => {
                  setNewHeaderValue(e.target.value);
                }}
                placeholder="Header value"
                className="flex-1 min-w-[160px] px-2 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                style={{
                  background: 'var(--ext-input)',
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg)',
                }}
              />
              <button
                type="button"
                onClick={handleAddHeader}
                className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer"
                style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
              >
                + Add Header
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Test Proxy Route Action */}
      <div
        className="flex flex-wrap items-center gap-3 pt-3 border-t"
        style={{ borderColor: 'var(--ext-hairline)' }}
      >
        <button
          type="button"
          disabled={isTestingProxy}
          onClick={() => {
            void handleTestProxy();
          }}
          className="px-3 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer disabled:opacity-50"
          style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
        >
          {isTestingProxy ? 'Testing Proxy Route…' : 'Test Proxy Route'}
        </button>

        {proxyTestResult !== null && (
          <span
            data-testid="proxy-test-result"
            role="status"
            className="text-xs font-mono-ops"
            style={{ color: proxyTestResult.ok ? 'var(--ext-ok)' : 'var(--ext-urgent)' }}
          >
            {formatProxyErrorHint(proxyTestResult)}
          </span>
        )}

        {proxyTestError !== null && (
          <span
            data-testid="proxy-test-result"
            role="alert"
            className="text-xs font-mono-ops"
            style={{ color: 'var(--ext-urgent)' }}
          >
            {proxyTestError}
          </span>
        )}
      </div>
    </section>
  );
}
