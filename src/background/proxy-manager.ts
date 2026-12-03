import type { ChromeAdapters } from '../shared/chrome-adapters.js';
import {
  extractTargetHostFromUrl,
  generateScopedPacScript,
  PacValidationError,
} from '../shared/pac-generator.js';
import type { StorageRepository } from '../shared/storage.js';
import type {
  DiagnosticsResult,
  ExtensionConfig,
  ExtensionSecrets,
  ProxyConfig,
  ProxyControlLevel,
} from '../shared/types.js';
import { OcmApiError, resolveEffectiveApiBaseUrl, type OcmApiClient } from './api-client.js';

export const MAX_PROXY_AUTH_ATTEMPTS_PER_REQUEST = 1;
const MAX_TRACKED_AUTH_REQUESTS = 500;

export interface ProxyApplyResult {
  readonly applied: boolean;
  readonly conflict: boolean;
  readonly levelOfControl: ProxyControlLevel;
  readonly message: string;
  readonly pacScript?: string | undefined;
  readonly originPattern?: string | undefined;
  readonly permissionGranted?: boolean | undefined;
}

export interface ApplyProxyOptions {
  readonly requestReversePermission?: boolean | undefined;
}

export interface ProxyTestOptions {
  readonly proxyConfigOverride?: ProxyConfig | undefined;
  readonly proxyPasswordOverride?: string | undefined;
  readonly requestReversePermission?: boolean | undefined;
  readonly signal?: AbortSignal | undefined;
}

export interface AuthRequiredChallengerLike {
  readonly host: string;
  readonly port: number;
}

export interface AuthRequiredDetailsLike {
  readonly requestId: string;
  readonly isProxy: boolean;
  readonly challenger?: AuthRequiredChallengerLike | undefined;
  readonly url?: string | undefined;
  readonly statusCode?: number | undefined;
}

export interface ProxyManager {
  detectConflict(): Promise<ProxyControlLevel>;
  applyProxyConfig(config: ExtensionConfig, options?: ApplyProxyOptions): Promise<ProxyApplyResult>;
  ensureReverseProxyPermission(
    baseUrl: string,
    requestIfMissing: boolean,
  ): Promise<{ readonly originPattern: string | null; readonly granted: boolean }>;
  handleAuthRequired(details: AuthRequiredDetailsLike): Promise<chrome.webRequest.BlockingResponse>;
  clearAuthAttempt(requestId: string): void;
  consumeRecentProxyAuthFailure(sinceMs: number): boolean;
  testProxy(apiClient: OcmApiClient, options?: ProxyTestOptions): Promise<DiagnosticsResult>;
}

/**
 * Converts a URL into a Chrome MV3 host match pattern (`scheme://hostname/*`, without port).
 */
export function toChromeOriginPattern(urlString: string): string | null {
  try {
    const parsed = new URL(urlString.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (parsed.hostname.length === 0) {
      return null;
    }
    return `${parsed.protocol}//${parsed.hostname}/*`;
  } catch {
    return null;
  }
}

/**
 * Resolves the list of target hostnames that a scoped PAC script should route via proxy.
 */
export function resolveScopedTargetHosts(config: ExtensionConfig): readonly string[] {
  if (config.apiBaseUrl.trim().length === 0) {
    throw new PacValidationError(
      'Configure API Base URL in Connection & Shift before enabling Scoped PAC.',
    );
  }
  const hosts: string[] = [];
  const primary = extractTargetHostFromUrl(config.apiBaseUrl);
  hosts.push(primary);

  if (config.incidentWebUrlTemplate.trim().length > 0) {
    try {
      const sampleWebUrl = config.incidentWebUrlTemplate.replace('{id}', 'test');
      const webHost = extractTargetHostFromUrl(sampleWebUrl);
      if (!hosts.includes(webHost)) {
        hosts.push(webHost);
      }
    } catch {
      // Ignore invalid web template when scoping API proxy route.
    }
  }

  return hosts;
}

/**
 * Creates a strict MV3 Proxy Manager handling System, Scoped PAC, PAC URL, Reverse Proxy,
 * `levelOfControl` conflict detection, and 407 `onAuthRequired` loop breaking.
 */
export function createProxyManager(
  adapters: Pick<ChromeAdapters, 'proxy' | 'permissions'>,
  storage: Pick<StorageRepository, 'getConfig' | 'getSecrets'>,
  nowFn: () => number = (): number => Date.now(),
): ProxyManager {
  const authAttemptsByRequest = new Map<string, number>();
  let lastProxyAuthFailureMs: number | null = null;
  let activeTestOverride:
    | {
        readonly config: ExtensionConfig;
        readonly secrets: ExtensionSecrets;
      }
    | undefined;

  const trackAttempt = (requestId: string, nextCount: number): void => {
    if (authAttemptsByRequest.size >= MAX_TRACKED_AUTH_REQUESTS) {
      const oldestKey = authAttemptsByRequest.keys().next().value;
      if (oldestKey !== undefined) {
        authAttemptsByRequest.delete(oldestKey);
      }
    }
    authAttemptsByRequest.set(requestId, nextCount);
  };

  const detectConflict = async (): Promise<ProxyControlLevel> => {
    const settings = await adapters.proxy.getSettings();
    return settings.levelOfControl;
  };

  const ensureReverseProxyPermission = async (
    baseUrl: string,
    requestIfMissing: boolean,
  ): Promise<{ readonly originPattern: string | null; readonly granted: boolean }> => {
    const originPattern = toChromeOriginPattern(baseUrl);
    if (originPattern === null) {
      return { originPattern: null, granted: false };
    }
    const alreadyGranted = await adapters.permissions.contains({ origins: [originPattern] });
    if (alreadyGranted) {
      return { originPattern, granted: true };
    }
    if (!requestIfMissing) {
      return { originPattern, granted: false };
    }
    const requested = await adapters.permissions.request({ origins: [originPattern] });
    return { originPattern, granted: requested };
  };

  const applyProxyConfig = async (
    config: ExtensionConfig,
    options?: ApplyProxyOptions,
  ): Promise<ProxyApplyResult> => {
    const proxyCfg = config.proxyConfig;
    const beforeLevel = await detectConflict();

    if (proxyCfg.mode === 'system') {
      if (beforeLevel === 'controlled_by_other_extensions') {
        return {
          applied: false,
          conflict: true,
          levelOfControl: beforeLevel,
          message:
            'Another browser extension controls Chrome proxy settings; system mode cannot clear external proxy rules.',
        };
      }
      await adapters.proxy.clear();
      const afterLevel = await detectConflict();
      return {
        applied: true,
        conflict: afterLevel === 'controlled_by_other_extensions',
        levelOfControl: afterLevel,
        message: 'Using system / Chrome default proxy configuration.',
      };
    }

    if (proxyCfg.mode === 'reverse') {
      if (beforeLevel === 'controlled_by_this_extension') {
        await adapters.proxy.clear();
      }
      const effectiveBaseUrl = resolveEffectiveApiBaseUrl(config);
      const perm = await ensureReverseProxyPermission(
        effectiveBaseUrl,
        options?.requestReversePermission ?? false,
      );
      const afterLevel = await detectConflict();
      if (perm.originPattern === null) {
        return {
          applied: false,
          conflict: afterLevel === 'controlled_by_other_extensions',
          levelOfControl: afterLevel,
          permissionGranted: false,
          message:
            effectiveBaseUrl.trim().length === 0
              ? 'Configure API Base URL or Custom Reverse Proxy URL before enabling Reverse Proxy mode.'
              : `Invalid reverse proxy base URL "${effectiveBaseUrl}".`,
        };
      }
      return {
        applied: perm.granted,
        conflict: afterLevel === 'controlled_by_other_extensions',
        levelOfControl: afterLevel,
        originPattern: perm.originPattern,
        permissionGranted: perm.granted,
        message: perm.granted
          ? `Reverse proxy route active for ${perm.originPattern}.`
          : `Host permission required for ${perm.originPattern}.`,
      };
    }

    if (beforeLevel === 'controlled_by_other_extensions') {
      return {
        applied: false,
        conflict: true,
        levelOfControl: beforeLevel,
        message:
          'Proxy conflict detected: another Chrome extension currently controls proxy settings.',
      };
    }

    if (beforeLevel === 'not_controllable') {
      return {
        applied: false,
        conflict: false,
        levelOfControl: beforeLevel,
        message: 'Chrome proxy settings are locked by enterprise policy or browser restrictions.',
      };
    }

    if (proxyCfg.mode === 'pac_url') {
      await adapters.proxy.setPacUrl(proxyCfg.pacUrl);
      const afterLevel = await detectConflict();
      const conflict = afterLevel === 'controlled_by_other_extensions';
      return {
        applied: !conflict,
        conflict,
        levelOfControl: afterLevel,
        message: conflict
          ? 'Proxy conflict detected after applying PAC URL.'
          : `PAC URL applied (${proxyCfg.pacUrl}).`,
      };
    }

    // Scoped PAC mode (HTTP / HTTPS / SOCKS4 / SOCKS5)
    let targetHosts: readonly string[];
    try {
      targetHosts = resolveScopedTargetHosts(config);
    } catch (err: unknown) {
      return {
        applied: false,
        conflict: false,
        levelOfControl: beforeLevel,
        message: err instanceof Error ? err.message : 'Invalid IBM API base URL for PAC scoping.',
      };
    }

    const generated = generateScopedPacScript({
      scheme: proxyCfg.scheme,
      proxyHost: proxyCfg.host,
      proxyPort: proxyCfg.port,
      targetHosts,
      bypassHosts: proxyCfg.bypassList,
    });

    await adapters.proxy.setPacScript(generated.script);
    const afterLevel = await detectConflict();
    const conflict = afterLevel === 'controlled_by_other_extensions';
    return {
      applied: !conflict,
      conflict,
      levelOfControl: afterLevel,
      pacScript: generated.script,
      message: conflict
        ? 'Proxy conflict detected after applying scoped PAC script.'
        : `Scoped ${proxyCfg.scheme} proxy active (${proxyCfg.host}:${String(proxyCfg.port)} -> ${generated.targetHosts.join(', ')}).`,
    };
  };

  const handleAuthRequired = async (
    details: AuthRequiredDetailsLike,
  ): Promise<chrome.webRequest.BlockingResponse> => {
    if (!details.isProxy) {
      return {};
    }

    const currentConfig = activeTestOverride?.config ?? (await storage.getConfig());
    const currentSecrets =
      activeTestOverride?.secrets ?? (await storage.getSecrets(currentConfig.sessionOnlySecrets));

    if (currentConfig.proxyConfig.mode !== 'scoped') {
      return {};
    }

    const scopedCfg = currentConfig.proxyConfig;
    if (details.challenger !== undefined) {
      const challengerHost = details.challenger.host.trim().toLowerCase();
      const configuredHost = scopedCfg.host.trim().toLowerCase();
      if (challengerHost !== configuredHost || details.challenger.port !== scopedCfg.port) {
        return {};
      }
    }

    const username = scopedCfg.username ?? '';
    const password = currentSecrets.proxyPassword;
    if (username.length === 0 && password.length === 0) {
      return {};
    }

    const attempts = authAttemptsByRequest.get(details.requestId) ?? 0;
    if (attempts >= MAX_PROXY_AUTH_ATTEMPTS_PER_REQUEST) {
      lastProxyAuthFailureMs = nowFn();
      return { cancel: true };
    }

    trackAttempt(details.requestId, attempts + 1);
    return {
      authCredentials: {
        username,
        password,
      },
    };
  };

  const clearAuthAttempt = (requestId: string): void => {
    authAttemptsByRequest.delete(requestId);
  };

  const consumeRecentProxyAuthFailure = (sinceMs: number): boolean => {
    if (lastProxyAuthFailureMs !== null && lastProxyAuthFailureMs >= sinceMs) {
      lastProxyAuthFailureMs = null;
      return true;
    }
    return false;
  };

  const testProxy = async (
    apiClient: OcmApiClient,
    options?: ProxyTestOptions,
  ): Promise<DiagnosticsResult> => {
    const startedAt = nowFn();
    const baseConfig = await storage.getConfig();
    const baseSecrets = await storage.getSecrets(baseConfig.sessionOnlySecrets);

    const effectiveConfig: ExtensionConfig =
      options?.proxyConfigOverride !== undefined
        ? { ...baseConfig, proxyConfig: options.proxyConfigOverride }
        : baseConfig;
    const effectiveSecrets: ExtensionSecrets =
      options?.proxyPasswordOverride !== undefined
        ? { ...baseSecrets, proxyPassword: options.proxyPasswordOverride }
        : baseSecrets;

    const proxyMode = effectiveConfig.proxyConfig.mode;
    const hasOverride =
      options?.proxyConfigOverride !== undefined || options?.proxyPasswordOverride !== undefined;

    if (hasOverride) {
      activeTestOverride = { config: effectiveConfig, secrets: effectiveSecrets };
    }

    let appliedTemporarily = false;
    try {
      const applyResult = await applyProxyConfig(effectiveConfig, {
        requestReversePermission: options?.requestReversePermission ?? false,
      });

      if (applyResult.conflict) {
        return {
          ok: false,
          latencyMs: Math.max(0, nowFn() - startedAt),
          httpStatus: null,
          endpoint: '/incidentquery/v1/incidentattributes',
          proxyMode,
          errorCategory: 'proxy_unreachable',
          message: applyResult.message,
          proxyControlStatus: applyResult.levelOfControl,
        };
      }

      if (!applyResult.applied) {
        return {
          ok: false,
          latencyMs: Math.max(0, nowFn() - startedAt),
          httpStatus: null,
          endpoint: '/incidentquery/v1/incidentattributes',
          proxyMode,
          errorCategory: 'proxy_unreachable',
          message: applyResult.message,
          proxyControlStatus: applyResult.levelOfControl,
        };
      }

      appliedTemporarily = hasOverride && (proxyMode === 'scoped' || proxyMode === 'pac_url');

      const connResult = await apiClient.testConnection(effectiveConfig, effectiveSecrets, {
        signal: options?.signal,
        proxyControlStatus: applyResult.levelOfControl,
      });

      if (connResult.diagnostics.ok) {
        return {
          ...connResult.diagnostics,
          message: `${applyResult.message} ${connResult.diagnostics.message}`,
        };
      }

      if (consumeRecentProxyAuthFailure(startedAt)) {
        return {
          ...connResult.diagnostics,
          httpStatus: 407,
          errorCategory: 'proxy_auth',
          message: 'Proxy authentication failed (HTTP 407): verify proxy username and password.',
        };
      }

      return connResult.diagnostics;
    } catch (err: unknown) {
      const latencyMs = Math.max(0, nowFn() - startedAt);
      if (consumeRecentProxyAuthFailure(startedAt)) {
        return {
          ok: false,
          latencyMs,
          httpStatus: 407,
          endpoint: '/incidentquery/v1/incidentattributes',
          proxyMode,
          errorCategory: 'proxy_auth',
          message: 'Proxy authentication failed (HTTP 407): verify proxy username and password.',
        };
      }
      if (err instanceof PacValidationError) {
        return {
          ok: false,
          latencyMs,
          httpStatus: null,
          endpoint: '/incidentquery/v1/incidentattributes',
          proxyMode,
          errorCategory: 'proxy_unreachable',
          message: err.message,
        };
      }
      if (err instanceof OcmApiError) {
        return {
          ok: false,
          latencyMs,
          httpStatus: err.httpStatus,
          endpoint: err.endpoint,
          proxyMode,
          errorCategory: err.category,
          message: err.message,
        };
      }
      return {
        ok: false,
        latencyMs,
        httpStatus: null,
        endpoint: '/incidentquery/v1/incidentattributes',
        proxyMode,
        errorCategory: 'proxy_unreachable',
        message: err instanceof Error ? err.message : String(err),
      };
    } finally {
      activeTestOverride = undefined;
      if (appliedTemporarily) {
        try {
          await applyProxyConfig(baseConfig);
        } catch {
          // Best-effort restore of previous proxy configuration.
        }
      }
    }
  };

  return {
    detectConflict,
    applyProxyConfig,
    ensureReverseProxyPermission,
    handleAuthRequired,
    clearAuthAttempt,
    consumeRecentProxyAuthFailure,
    testProxy,
  };
}
