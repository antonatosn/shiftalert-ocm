import { describe, expect, it } from 'vitest';
import {
  applyImportedConfig,
  CONFIG_EXPORT_APP_ID,
  CONFIG_EXPORT_SCHEMA_VERSION,
  describeImportNetworkDiff,
  formatProxyConfigSummary,
  parseImportedConfigJson,
  serializeConfigExport,
  stripCredentialsFromConfig,
  type ConfigExportEnvelope,
} from '../../src/shared/config-transfer.js';
import { createDefaultConfig } from '../../src/shared/schemas.js';
import type { AlertRule, ExtensionConfig } from '../../src/shared/types.js';

function makeRule(id: string, name: string, serviceTerm: string): AlertRule {
  return {
    id,
    name,
    enabled: true,
    action: { type: 'alert', profile: 'p1_siren', focusWindow: true },
    rootGroup: {
      combinator: 'ALL',
      conditions: [{ field: 'service', operator: 'contains', value: serviceTerm }],
    },
  };
}

describe('config-transfer', () => {
  it('strips all credentials when cloning and serializing ConfigExportEnvelope', () => {
    const base = createDefaultConfig();
    const sensitiveConfig: ExtensionConfig = {
      ...base,
      apiKeyName: 'prod-ibm-api-key-name',
      shiftLabel: 'EU Primary until Mon 09:00 UTC',
      proxyConfig: {
        mode: 'scoped',
        scheme: 'SOCKS5',
        host: 'proxy.corp.internal',
        port: 1080,
        username: 'corp\\secret-proxy-user',
        bypassList: ['localhost'],
      },
      teamAliases: { 'a4f98e10-771b-11ef-9c21-0242ac12c210': 'Payments SRE' },
      alertRules: [makeRule('r1', 'Payments P1', 'checkout')],
    };

    const stripped = stripCredentialsFromConfig(sensitiveConfig);
    expect(stripped.apiKeyName).toBe('');
    expect(stripped.proxyConfig.mode).toBe('scoped');
    if (stripped.proxyConfig.mode === 'scoped') {
      expect('username' in stripped.proxyConfig).toBe(false);
      expect(stripped.proxyConfig.bypassList).toEqual(['localhost']);
    }

    const withExtraRuntimeCreds = {
      ...sensitiveConfig,
      apiKeyPassword: 'super-secret-api-password',
      proxyPassword: 'super-secret-proxy-password',
      reverseProxyHeaders: { 'X-Gateway-Secret': 'gw-secret-value' },
    } as ExtensionConfig;

    const fixedNow = new Date('2026-12-03T13:30:00.000Z');
    const json = serializeConfigExport(withExtraRuntimeCreds, fixedNow);

    expect(json).not.toContain('prod-ibm-api-key-name');
    expect(json).not.toContain('secret-proxy-user');
    expect(json).not.toContain('super-secret-api-password');
    expect(json).not.toContain('super-secret-proxy-password');
    expect(json).not.toContain('gw-secret-value');

    const envelope = JSON.parse(json) as ConfigExportEnvelope;
    expect(envelope.schemaVersion).toBe(CONFIG_EXPORT_SCHEMA_VERSION);
    expect(envelope.app).toBe(CONFIG_EXPORT_APP_ID);
    expect(envelope.exportedAt).toBe('2026-12-03T13:30:00.000Z');
    expect(envelope.credentialsExcluded).toBe(true);
    expect(envelope.config.apiKeyName).toBe('');
    expect(envelope.config.teamAliases).toEqual({
      'a4f98e10-771b-11ef-9c21-0242ac12c210': 'Payments SRE',
    });
  });

  it('parses versioned envelopes, bare ExtensionConfig, and diagnostics wrappers while stripping leaked credentials', () => {
    const exported = serializeConfigExport({
      ...createDefaultConfig(),
      shiftLabel: 'Shared SRE Config',
      teamAliases: { devops: 'Core Platform' },
    });

    const parsedEnvelope = parseImportedConfigJson(exported);
    expect(parsedEnvelope.ok).toBe(true);
    if (parsedEnvelope.ok) {
      expect(parsedEnvelope.config.apiBaseUrl).toBe('');
      expect(parsedEnvelope.config.incidentWebUrlTemplate).toBe('');
      expect(parsedEnvelope.config.shiftLabel).toBe('Shared SRE Config');
      expect(parsedEnvelope.warnings).toEqual([]);
    }

    // Bare ExtensionConfig with accidental credential fields
    const bareWithCreds = JSON.stringify({
      ...createDefaultConfig(),
      apiKeyName: 'leaked-user',
      apiKeyPassword: 'leaked-password',
      proxyPassword: 'leaked-proxy-password',
      reverseProxyHeaders: { 'X-Auth': 'leaked' },
      proxyConfig: {
        mode: 'scoped',
        scheme: 'HTTP',
        host: '127.0.0.1',
        port: 8888,
        username: 'proxy-user',
        password: 'leaked-nested-password',
      },
    });
    const parsedBare = parseImportedConfigJson(bareWithCreds);
    expect(parsedBare.ok).toBe(true);
    if (parsedBare.ok) {
      expect(parsedBare.config.apiKeyName).toBe('');
      if (parsedBare.config.proxyConfig.mode === 'scoped') {
        expect('username' in parsedBare.config.proxyConfig).toBe(false);
      }
      expect(parsedBare.warnings).toEqual([
        'Stripped apiKeyName from imported configuration.',
        'Ignored and stripped apiKeyPassword credential field.',
        'Ignored and stripped proxyPassword credential field.',
        'Ignored and stripped reverseProxyHeaders credential field.',
        'Stripped proxyConfig.username from imported configuration.',
        'Ignored and stripped proxy password from imported proxyConfig.',
      ]);
    }

    // Diagnostics wrapper containing { config, secrets }
    const diagnosticsLike = JSON.stringify({
      exportedAt: '2026-12-03T13:30:00.000Z',
      secrets: { apiKeyPassword: '[REDACTED]' },
      config: {
        ...createDefaultConfig(),
        apiKeyName: '[REDACTED]',
        lookbackHours: 72,
      },
    });
    const parsedDiag = parseImportedConfigJson(diagnosticsLike);
    expect(parsedDiag.ok).toBe(true);
    if (parsedDiag.ok) {
      expect(parsedDiag.config.apiKeyName).toBe('');
      expect(parsedDiag.config.lookbackHours).toBe(72);
      expect(parsedDiag.warnings).toContain('Ignored top-level secrets section.');
      expect(parsedDiag.warnings).toContain('Stripped apiKeyName from imported configuration.');
    }
  });

  it('rejects empty input, malformed JSON, non-objects, unsupported schemaVersion, and invalid config schemas', () => {
    expect(parseImportedConfigJson('   ')).toEqual({
      ok: false,
      error: 'Configuration JSON is empty.',
    });
    expect(parseImportedConfigJson('{broken')).toEqual({
      ok: false,
      error: 'Invalid JSON syntax.',
    });
    expect(parseImportedConfigJson('[]')).toEqual({
      ok: false,
      error: 'Imported configuration must be a JSON object.',
    });
    expect(parseImportedConfigJson(JSON.stringify({ schemaVersion: '1', config: {} }))).toEqual({
      ok: false,
      error: 'Invalid configuration schemaVersion.',
    });
    expect(parseImportedConfigJson(JSON.stringify({ schemaVersion: 2, config: {} }))).toEqual({
      ok: false,
      error: 'Unsupported schemaVersion 2 (max supported: 1).',
    });
    expect(
      parseImportedConfigJson(JSON.stringify({ schemaVersion: 1, config: 'not-an-object' })),
    ).toEqual({
      ok: false,
      error: 'Invalid "config" object in imported JSON.',
    });

    const invalidPoll = parseImportedConfigJson(
      JSON.stringify({
        schemaVersion: 1,
        config: { pollIntervalSeconds: 2 },
      }),
    );
    expect(invalidPoll.ok).toBe(false);
    if (!invalidPoll.ok) {
      expect(invalidPoll.error).toContain('pollIntervalSeconds');
    }
  });

  it('applies imported config safely by preserving network/proxy by default and gating credential retention on origin/target match', () => {
    const base = createDefaultConfig();
    const current: ExtensionConfig = {
      ...base,
      apiBaseUrl: 'https://ocm-a.example.com/api',
      incidentWebUrlTemplate: 'https://ocm-a.example.com/incidents/{id}',
      apiKeyName: 'local-api-key',
      pollIntervalSeconds: 15,
      shiftLabel: 'Local Shift',
      proxyConfig: {
        mode: 'scoped',
        scheme: 'SOCKS5',
        host: 'proxy.corp.internal',
        port: 1080,
        username: 'local-proxy-user',
      },
      teamAliases: { g1: 'Local Team 1', g2: 'Local Team 2' },
      alertRules: [makeRule('r1', 'Local Rule 1', 'auth'), makeRule('r2', 'Local Rule 2', 'db')],
    };

    const importedSameOriginSameProxy: ExtensionConfig = {
      ...base,
      apiBaseUrl: 'https://OCM-A.EXAMPLE.COM/v2/api',
      incidentWebUrlTemplate: 'https://ocm-a.example.com/v2/incidents/{id}',
      apiKeyName: '',
      pollIntervalSeconds: 60,
      shiftLabel: 'Team Standard Shift',
      proxyConfig: {
        mode: 'scoped',
        scheme: 'SOCKS5',
        host: 'PROXY.CORP.INTERNAL',
        port: 1080,
      },
      teamAliases: { g2: 'Imported Team 2 Updated', g3: 'Imported Team 3' },
      alertRules: [
        makeRule('r2', 'Imported Rule 2 Updated', 'checkout-db'),
        makeRule('r3', 'Imported Rule 3', 'kafka'),
      ],
    };

    const importedDifferentNetwork: ExtensionConfig = {
      ...importedSameOriginSameProxy,
      apiBaseUrl: 'https://ocm-evil.example.com/api',
      incidentWebUrlTemplate: 'https://ocm-evil.example.com/incidents/{id}',
      proxyConfig: {
        mode: 'pac_url',
        pacUrl: 'https://pac.example.com/proxy.pac',
      },
    };

    // Network summaries & diff helper
    expect(formatProxyConfigSummary({ mode: 'system' })).toBe('System Default');
    expect(
      formatProxyConfigSummary({
        mode: 'scoped',
        scheme: 'SOCKS5',
        host: 'proxy.example.com',
        port: 1080,
      }),
    ).toBe('Scoped PAC (SOCKS5 proxy.example.com:1080)');
    expect(
      formatProxyConfigSummary({ mode: 'pac_url', pacUrl: 'https://pac.example.com/proxy.pac' }),
    ).toBe('PAC URL (https://pac.example.com/proxy.pac)');
    expect(
      formatProxyConfigSummary({ mode: 'reverse', customBaseUrl: 'https://relay.example.com/api' }),
    ).toBe('Reverse Proxy (https://relay.example.com/api)');
    expect(formatProxyConfigSummary({ mode: 'reverse' })).toBe('Reverse Proxy');

    const diffNone = describeImportNetworkDiff(current, {
      ...current,
      proxyConfig: {
        mode: 'scoped',
        scheme: 'SOCKS5',
        host: 'proxy.corp.internal',
        port: 1080,
      },
    });
    expect(diffNone.hasNetworkChanges).toBe(false);
    expect(diffNone.proxyConfigChanged).toBe(false);
    expect(
      describeImportNetworkDiff(
        { ...current, proxyConfig: { mode: 'system' } },
        { ...current, proxyConfig: { mode: 'system' } },
      ).proxyConfigChanged,
    ).toBe(false);
    expect(
      describeImportNetworkDiff(
        { ...current, proxyConfig: { mode: 'pac_url', pacUrl: 'https://pac.example.com/a.pac' } },
        { ...current, proxyConfig: { mode: 'pac_url', pacUrl: 'https://pac.example.com/b.pac' } },
      ).proxyConfigChanged,
    ).toBe(true);
    expect(
      describeImportNetworkDiff(
        {
          ...current,
          proxyConfig: {
            mode: 'reverse',
            customBaseUrl: 'https://relay.example.com/api',
            customHeaderNames: ['X-A'],
          },
        },
        {
          ...current,
          proxyConfig: {
            mode: 'reverse',
            customBaseUrl: 'https://relay.example.com/api',
            customHeaderNames: ['X-B'],
          },
        },
      ).proxyConfigChanged,
    ).toBe(true);

    const diffChanged = describeImportNetworkDiff(current, importedDifferentNetwork);
    expect(diffChanged).toEqual({
      hasNetworkChanges: true,
      apiBaseUrlChanged: true,
      incidentWebUrlChanged: true,
      proxyConfigChanged: true,
      currentApiBaseUrl: 'https://ocm-a.example.com/api',
      importedApiBaseUrl: 'https://ocm-evil.example.com/api',
      currentIncidentWebUrlTemplate: 'https://ocm-a.example.com/incidents/{id}',
      importedIncidentWebUrlTemplate: 'https://ocm-evil.example.com/incidents/{id}',
      currentProxySummary: 'Scoped PAC (SOCKS5 proxy.corp.internal:1080)',
      importedProxySummary: 'PAC URL (https://pac.example.com/proxy.pac)',
    });

    // Default replace (includeNetworkAndProxy = false) preserves current URLs, proxy, and apiKeyName
    const defaultReplaced = applyImportedConfig(current, importedDifferentNetwork, 'replace');
    expect(defaultReplaced.apiBaseUrl).toBe('https://ocm-a.example.com/api');
    expect(defaultReplaced.incidentWebUrlTemplate).toBe('https://ocm-a.example.com/incidents/{id}');
    expect(defaultReplaced.proxyConfig).toEqual(current.proxyConfig);
    expect(defaultReplaced.apiKeyName).toBe('local-api-key');
    expect(defaultReplaced.pollIntervalSeconds).toBe(60);
    expect(defaultReplaced.shiftLabel).toBe('Team Standard Shift');

    // Opt-in includeNetworkAndProxy = true with matching origin & proxy target preserves credentials
    const optInSameOrigin = applyImportedConfig(current, importedSameOriginSameProxy, 'replace', {
      includeNetworkAndProxy: true,
    });
    expect(optInSameOrigin.apiBaseUrl).toBe('https://OCM-A.EXAMPLE.COM/v2/api');
    expect(optInSameOrigin.apiKeyName).toBe('local-api-key');
    expect(optInSameOrigin.proxyConfig.mode).toBe('scoped');
    if (optInSameOrigin.proxyConfig.mode === 'scoped') {
      expect(optInSameOrigin.proxyConfig.username).toBe('local-proxy-user');
    }

    // Opt-in includeNetworkAndProxy = true with changed origin clears apiKeyName & replaces proxy
    const optInDifferentOrigin = applyImportedConfig(current, importedDifferentNetwork, 'replace', {
      includeNetworkAndProxy: true,
    });
    expect(optInDifferentOrigin.apiBaseUrl).toBe('https://ocm-evil.example.com/api');
    expect(optInDifferentOrigin.apiKeyName).toBe('');
    expect(optInDifferentOrigin.proxyConfig).toEqual({
      mode: 'pac_url',
      pacUrl: 'https://pac.example.com/proxy.pac',
    });

    // Opt-in reverse proxy customBaseUrl changes effective API origin -> clears apiKeyName
    const optInReverseDifferentOrigin = applyImportedConfig(
      current,
      {
        ...importedSameOriginSameProxy,
        proxyConfig: { mode: 'reverse', customBaseUrl: 'https://relay.example.com/api' },
      },
      'replace',
      { includeNetworkAndProxy: true },
    );
    expect(optInReverseDifferentOrigin.apiKeyName).toBe('');

    const merged = applyImportedConfig(current, importedSameOriginSameProxy, 'merge_rules_aliases');
    expect(merged.apiKeyName).toBe('local-api-key');
    expect(merged.pollIntervalSeconds).toBe(15);
    expect(merged.shiftLabel).toBe('Local Shift');
    expect(merged.proxyConfig).toEqual(current.proxyConfig);
    expect(merged.teamAliases).toEqual({
      g1: 'Local Team 1',
      g2: 'Imported Team 2 Updated',
      g3: 'Imported Team 3',
    });
    expect(merged.alertRules.map((r) => `${r.id}:${r.name}`)).toEqual([
      'r1:Local Rule 1',
      'r2:Imported Rule 2 Updated',
      'r3:Imported Rule 3',
    ]);
  });
});
