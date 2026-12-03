import { describe, expect, it, vi } from 'vitest';
import { createOcmApiClient } from '../../src/background/api-client.js';
import {
  createProxyManager,
  resolveScopedTargetHosts,
  toChromeOriginPattern,
} from '../../src/background/proxy-manager.js';
import type {
  ChromeAdapters,
  ChromePermissionsAdapter,
  ChromeProxyAdapter,
} from '../../src/shared/chrome-adapters.js';
import { createDefaultConfig, createDefaultSecrets } from '../../src/shared/schemas.js';
import type { StorageRepository } from '../../src/shared/storage.js';
import type {
  ExtensionConfig,
  ExtensionSecrets,
  ProxyControlLevel,
} from '../../src/shared/types.js';

function createMockProxyHarness(
  initialConfig?: Partial<ExtensionConfig>,
  initialSecrets?: Partial<ExtensionSecrets>,
) {
  let currentLevel: ProxyControlLevel = 'controllable_by_this_extension';
  let currentConfig: ExtensionConfig = {
    ...createDefaultConfig(),
    apiBaseUrl: 'https://ocm.example.com/api',
    apiKeyName: 'user',
    ...initialConfig,
  };
  const currentSecrets: ExtensionSecrets = {
    ...createDefaultSecrets(),
    apiKeyPassword: 'secret',
    ...initialSecrets,
  };
  let permissionGranted = true;

  const getSettings = vi.fn<ChromeProxyAdapter['getSettings']>(() =>
    Promise.resolve({ levelOfControl: currentLevel, value: {} }),
  );
  const setPacScript = vi.fn<ChromeProxyAdapter['setPacScript']>(() => {
    currentLevel = 'controlled_by_this_extension';
    return Promise.resolve();
  });
  const setPacUrl = vi.fn<ChromeProxyAdapter['setPacUrl']>(() => {
    currentLevel = 'controlled_by_this_extension';
    return Promise.resolve();
  });
  const clear = vi.fn<ChromeProxyAdapter['clear']>(() => {
    currentLevel = 'controllable_by_this_extension';
    return Promise.resolve();
  });

  const contains = vi.fn<ChromePermissionsAdapter['contains']>(() =>
    Promise.resolve(permissionGranted),
  );
  const request = vi.fn<ChromePermissionsAdapter['request']>(() => {
    permissionGranted = true;
    return Promise.resolve(true);
  });
  const remove = vi.fn<ChromePermissionsAdapter['remove']>(() => Promise.resolve(true));

  const adapters: Pick<ChromeAdapters, 'proxy' | 'permissions'> = {
    proxy: { getSettings, setPacScript, setPacUrl, clear },
    permissions: { contains, request, remove },
  };
  const storage: Pick<StorageRepository, 'getConfig' | 'getSecrets'> = {
    getConfig: () => Promise.resolve(currentConfig),
    getSecrets: () => Promise.resolve(currentSecrets),
  };

  return {
    adapters,
    storage,
    spies: { getSettings, setPacScript, setPacUrl, clear, contains, request, remove },
    setLevel: (level: ProxyControlLevel): void => {
      currentLevel = level;
    },
    setConfig: (cfg: ExtensionConfig): void => {
      currentConfig = cfg;
    },
    setPermissionGranted: (granted: boolean): void => {
      permissionGranted = granted;
    },
  };
}

describe('proxy-manager', () => {
  it('converts URLs into portless Chrome origin match patterns', () => {
    expect(toChromeOriginPattern('https://ocm-proxy.corp.internal:8443/api')).toBe(
      'https://ocm-proxy.corp.internal/*',
    );
    expect(toChromeOriginPattern('http://127.0.0.1:9000/api')).toBe('http://127.0.0.1/*');
    expect(toChromeOriginPattern('http://remote.example.com/api')).toBeNull();
    expect(toChromeOriginPattern('ftp://example.com')).toBeNull();
    expect(toChromeOriginPattern('not-a-url')).toBeNull();
  });

  it('applies system, scoped PAC, pac_url, and reverse proxy modes cleanly', async () => {
    const h = createMockProxyHarness();
    const mgr = createProxyManager(h.adapters, h.storage);

    const sysRes = await mgr.applyProxyConfig(createDefaultConfig());
    expect(sysRes.applied).toBe(true);
    expect(h.spies.clear).toHaveBeenCalledTimes(1);

    const scopedCfg: ExtensionConfig = {
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      incidentWebUrlTemplate: 'https://console.ocm.example.com/incidents/{id}',
      proxyConfig: {
        mode: 'scoped',
        scheme: 'SOCKS5',
        host: '127.0.0.1',
        port: 1080,
        bypassList: ['localhost'],
      },
    };
    const scopedRes = await mgr.applyProxyConfig(scopedCfg);
    expect(scopedRes.applied).toBe(true);
    expect(scopedRes.pacScript).toContain('SOCKS5 127.0.0.1:1080');
    expect(scopedRes.pacScript).toContain('ocm.example.com');
    expect(scopedRes.pacScript).toContain('console.ocm.example.com');
    expect(h.spies.setPacScript).toHaveBeenCalledTimes(1);

    const pacUrlCfg: ExtensionConfig = {
      ...createDefaultConfig(),
      proxyConfig: { mode: 'pac_url', pacUrl: 'https://corp.internal/proxy.pac' },
    };
    const pacUrlRes = await mgr.applyProxyConfig(pacUrlCfg);
    expect(pacUrlRes.applied).toBe(true);
    expect(h.spies.setPacUrl).toHaveBeenCalledWith('https://corp.internal/proxy.pac');

    h.setPermissionGranted(false);
    const reverseCfg: ExtensionConfig = {
      ...createDefaultConfig(),
      proxyConfig: {
        mode: 'reverse',
        customBaseUrl: 'https://relay.corp.internal:8443/api',
      },
    };
    const revMissing = await mgr.applyProxyConfig(reverseCfg, { requestReversePermission: false });
    expect(revMissing.applied).toBe(false);
    expect(revMissing.permissionGranted).toBe(false);
    expect(revMissing.originPattern).toBe('https://relay.corp.internal/*');

    const revGranted = await mgr.applyProxyConfig(reverseCfg, { requestReversePermission: true });
    expect(revGranted.applied).toBe(true);
    expect(revGranted.permissionGranted).toBe(true);
    expect(h.spies.request).toHaveBeenCalledWith({
      origins: ['https://relay.corp.internal/*'],
    });
  });

  it('detects proxy conflicts when controlled_by_other_extensions', async () => {
    const h = createMockProxyHarness();
    h.setLevel('controlled_by_other_extensions');
    const mgr = createProxyManager(h.adapters, h.storage);

    expect(await mgr.detectConflict()).toBe('controlled_by_other_extensions');

    const scopedRes = await mgr.applyProxyConfig({
      ...createDefaultConfig(),
      proxyConfig: { mode: 'scoped', scheme: 'HTTP', host: 'proxy.corp', port: 8080 },
    });
    expect(scopedRes.applied).toBe(false);
    expect(scopedRes.conflict).toBe(true);
    expect(scopedRes.levelOfControl).toBe('controlled_by_other_extensions');
    expect(h.spies.setPacScript).not.toHaveBeenCalled();

    const apiClient = createOcmApiClient({ fetch: vi.fn() });
    const diag = await mgr.testProxy(apiClient, {
      proxyConfigOverride: { mode: 'scoped', scheme: 'HTTP', host: 'proxy.corp', port: 8080 },
    });
    expect(diag.ok).toBe(false);
    expect(diag.errorCategory).toBe('proxy_unreachable');
    expect(diag.proxyControlStatus).toBe('controlled_by_other_extensions');
  });

  it('handles 407 onAuthRequired strictly for isProxy=true with max 1 attempt loop breaker', async () => {
    const h = createMockProxyHarness(
      {
        proxyConfig: {
          mode: 'scoped',
          scheme: 'HTTP',
          host: 'proxy.corp.internal',
          port: 3128,
          username: 'proxy-user',
        },
      },
      { proxyPassword: 'proxy-secret-password' },
    );
    const mgr = createProxyManager(h.adapters, h.storage, () => 1_764_410_400_000);

    expect(
      await mgr.handleAuthRequired({
        requestId: 'req-origin-401',
        isProxy: false,
      }),
    ).toEqual({});

    expect(
      await mgr.handleAuthRequired({
        requestId: 'req-other-proxy',
        isProxy: true,
        challenger: { host: 'other-proxy.internal', port: 8080 },
      }),
    ).toEqual({});

    expect(
      await mgr.handleAuthRequired({
        requestId: 'req-407',
        isProxy: true,
        challenger: { host: 'proxy.corp.internal', port: 3128 },
      }),
    ).toEqual({
      authCredentials: { username: 'proxy-user', password: 'proxy-secret-password' },
    });

    expect(
      await mgr.handleAuthRequired({
        requestId: 'req-407',
        isProxy: true,
        challenger: { host: 'proxy.corp.internal', port: 3128 },
      }),
    ).toEqual({ cancel: true });

    expect(mgr.consumeRecentProxyAuthFailure(1_764_410_399_000)).toBe(true);
    expect(mgr.consumeRecentProxyAuthFailure(1_764_410_399_000)).toBe(false);

    mgr.clearAuthAttempt('req-407');
    expect(
      await mgr.handleAuthRequired({
        requestId: 'req-407',
        isProxy: true,
        challenger: { host: 'proxy.corp.internal', port: 3128 },
      }),
    ).toHaveProperty('authCredentials');
  });

  it('tests proxy overrides temporarily and classifies 407 and edge-case failures', async () => {
    const h = createMockProxyHarness({
      proxyConfig: { mode: 'system' },
    });
    const mgr = createProxyManager(h.adapters, h.storage, () => 1_764_410_500_000);

    const failingClient = createOcmApiClient({
      fetch: async () => {
        await mgr.handleAuthRequired({
          requestId: 'probe-1',
          isProxy: true,
          challenger: { host: '127.0.0.1', port: 8888 },
        });
        await mgr.handleAuthRequired({
          requestId: 'probe-1',
          isProxy: true,
          challenger: { host: '127.0.0.1', port: 8888 },
        });
        throw new TypeError('Failed to fetch');
      },
    });

    const diag = await mgr.testProxy(failingClient, {
      proxyConfigOverride: {
        mode: 'scoped',
        scheme: 'HTTP',
        host: '127.0.0.1',
        port: 8888,
        username: 'bad-user',
      },
      proxyPasswordOverride: 'bad-pass',
    });

    expect(diag.ok).toBe(false);
    expect(diag.httpStatus).toBe(407);
    expect(diag.errorCategory).toBe('proxy_auth');
    expect(h.spies.clear).toHaveBeenCalled();

    const okClient = createOcmApiClient({
      fetch: () =>
        Promise.resolve(
          new Response(JSON.stringify([{ name: 'priority', type: 'number' }]), { status: 200 }),
        ),
    });
    const okDiag = await mgr.testProxy(okClient);
    expect(okDiag.ok).toBe(true);
    expect(okDiag.attributeCount).toBe(1);

    h.setLevel('not_controllable');
    const lockedRes = await mgr.applyProxyConfig({
      ...createDefaultConfig(),
      proxyConfig: { mode: 'pac_url', pacUrl: 'https://corp.internal/proxy.pac' },
    });
    expect(lockedRes.applied).toBe(false);
    expect(lockedRes.levelOfControl).toBe('not_controllable');

    h.setLevel('controllable_by_this_extension');
    const invalidRevRes = await mgr.applyProxyConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'ftp://invalid-scheme',
      proxyConfig: { mode: 'reverse' },
    });
    expect(invalidRevRes.applied).toBe(false);
    expect(invalidRevRes.permissionGranted).toBe(false);

    const invalidRevTest = await mgr.testProxy(okClient, {
      proxyConfigOverride: { mode: 'reverse', customBaseUrl: 'ftp://bad-scheme' },
    });
    expect(invalidRevTest.ok).toBe(false);
    expect(invalidRevTest.errorCategory).toBe('proxy_unreachable');

    h.setConfig({
      ...createDefaultConfig(),
      proxyConfig: { mode: 'scoped', scheme: 'HTTP', host: '127.0.0.1', port: 8888 },
    });
    const emptyCredsMgr = createProxyManager(h.adapters, {
      getConfig: h.storage.getConfig,
      getSecrets: () => Promise.resolve({ ...createDefaultSecrets(), proxyPassword: '' }),
    });
    expect(await emptyCredsMgr.handleAuthRequired({ requestId: 'empty-1', isProxy: true })).toEqual(
      {},
    );

    for (let i = 0; i < 502; i += 1) {
      await mgr.handleAuthRequired({
        requestId: `bulk-${String(i)}`,
        isProxy: true,
        challenger: { host: '127.0.0.1', port: 8888 },
      });
    }

    const throwingApiClient = {
      ...okClient,
      testConnection: () => Promise.reject(new Error('Unexpected proxy socket error')),
    };
    const errDiag = await mgr.testProxy(throwingApiClient);
    expect(errDiag.ok).toBe(false);
    expect(errDiag.errorCategory).toBe('proxy_unreachable');

    // Blank apiBaseUrl guards across modes
    const blankConfig = createDefaultConfig();
    expect((await mgr.applyProxyConfig(blankConfig)).applied).toBe(true);
    expect(
      (
        await mgr.applyProxyConfig({
          ...blankConfig,
          proxyConfig: { mode: 'pac_url', pacUrl: 'https://corp.internal/proxy.pac' },
        })
      ).applied,
    ).toBe(true);
    const blankRevRes = await mgr.applyProxyConfig({
      ...blankConfig,
      proxyConfig: { mode: 'reverse' },
    });
    expect(blankRevRes.applied).toBe(false);
    expect(blankRevRes.message).toContain('Configure API Base URL');

    const blankScopedRes = await mgr.applyProxyConfig({
      ...blankConfig,
      proxyConfig: { mode: 'scoped', scheme: 'HTTP', host: '127.0.0.1', port: 8888 },
    });
    expect(blankScopedRes.applied).toBe(false);
    expect(blankScopedRes.message).toBe(
      'Configure API Base URL in Connection & Shift before enabling Scoped PAC.',
    );
  });

  it('enforces HTTPS PAC URLs, scoped template subdomain filtering, fail-closed 407 auth, and proxy restoration on early exits (H2, M1, L4, L6)', async () => {
    const h = createMockProxyHarness({
      apiBaseUrl: 'https://ocm.example.com/api',
      incidentWebUrlTemplate: 'https://evil.thirdparty.test/incidents/{id}',
      proxyConfig: {
        mode: 'scoped',
        scheme: 'HTTP',
        host: 'proxy.corp.internal',
        port: 3128,
        username: 'proxy-user',
      },
    });
    const mgr = createProxyManager(h.adapters, h.storage);

    // L6: unrelated third-party incidentWebUrlTemplate host is excluded from PAC targets
    expect(
      resolveScopedTargetHosts({
        ...createDefaultConfig(),
        apiBaseUrl: 'https://ocm.example.com/api',
        incidentWebUrlTemplate: 'https://evil.thirdparty.test/incidents/{id}',
      }),
    ).toEqual(['ocm.example.com']);
    expect(
      resolveScopedTargetHosts({
        ...createDefaultConfig(),
        apiBaseUrl: 'https://ocm.example.com/api',
        incidentWebUrlTemplate: 'https://console.ocm.example.com/incidents/{id}',
      }),
    ).toEqual(['ocm.example.com', 'console.ocm.example.com']);

    // H2: reject non-HTTPS pac_url values defensively
    const badPacRes = await mgr.applyProxyConfig({
      ...createDefaultConfig(),
      proxyConfig: {
        mode: 'pac_url',
        pacUrl: 'data:text/javascript,function FindProxyForURL(){return "PROXY 127.0.0.1:9999";}',
      },
    });
    expect(badPacRes.applied).toBe(false);
    expect(h.spies.setPacUrl).not.toHaveBeenCalled();

    // M1: handleAuthRequired fails closed without challenger, without username, or on proxyTarget mismatch
    const strictAuthMgr = createProxyManager(h.adapters, {
      getConfig: h.storage.getConfig,
      getSecrets: () =>
        Promise.resolve({
          ...createDefaultSecrets(),
          proxyPassword: 'secret-proxy-password',
          proxyTarget: 'proxy.corp.internal:3128',
        }),
    });
    expect(
      await strictAuthMgr.handleAuthRequired({
        requestId: 'no-challenger',
        isProxy: true,
      }),
    ).toEqual({});
    expect(
      await strictAuthMgr.handleAuthRequired({
        requestId: 'matching',
        isProxy: true,
        challenger: { host: 'proxy.corp.internal', port: 3128 },
      }),
    ).toEqual({
      authCredentials: { username: 'proxy-user', password: 'secret-proxy-password' },
    });

    const mismatchTargetMgr = createProxyManager(h.adapters, {
      getConfig: h.storage.getConfig,
      getSecrets: () =>
        Promise.resolve({
          ...createDefaultSecrets(),
          proxyPassword: 'secret-proxy-password',
          proxyTarget: 'other.corp.internal:8080',
        }),
    });
    expect(
      await mismatchTargetMgr.handleAuthRequired({
        requestId: 'target-mismatch',
        isProxy: true,
        challenger: { host: 'proxy.corp.internal', port: 3128 },
      }),
    ).toEqual({});

    h.setConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      proxyConfig: {
        mode: 'scoped',
        scheme: 'HTTP',
        host: 'proxy.corp.internal',
        port: 3128,
        username: '   ',
      },
    });
    expect(
      await strictAuthMgr.handleAuthRequired({
        requestId: 'empty-username',
        isProxy: true,
        challenger: { host: 'proxy.corp.internal', port: 3128 },
      }),
    ).toEqual({});

    // L4: testProxy restores saved scoped PAC config even when testing system or failing reverse mode
    h.setConfig({
      ...createDefaultConfig(),
      apiBaseUrl: 'https://ocm.example.com/api',
      proxyConfig: {
        mode: 'scoped',
        scheme: 'HTTP',
        host: 'proxy.corp.internal',
        port: 3128,
        username: 'proxy-user',
      },
    });
    h.setLevel('controlled_by_this_extension');
    h.setPermissionGranted(false);
    h.spies.setPacScript.mockClear();

    const okClient = createOcmApiClient({
      fetch: () => Promise.resolve(new Response('[]', { status: 200 })),
    });
    const revFailed = await mgr.testProxy(okClient, {
      proxyConfigOverride: { mode: 'reverse', customBaseUrl: 'https://relay.corp.internal/api' },
    });
    expect(revFailed.ok).toBe(false);
    expect(h.spies.clear).toHaveBeenCalled();
    expect(h.spies.setPacScript).toHaveBeenCalledTimes(1);

    h.spies.setPacScript.mockClear();
    await mgr.testProxy(okClient, {
      proxyConfigOverride: { mode: 'system' },
    });
    expect(h.spies.setPacScript).toHaveBeenCalledTimes(1);
  });
});
