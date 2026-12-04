import { describe, expect, it } from 'vitest';
import {
  applyImportedConfig,
  CONFIG_EXPORT_APP_ID,
  CONFIG_EXPORT_SCHEMA_VERSION,
  describeImportAckDiff,
  describeImportAlertingImpact,
  describeImportNetworkDiff,
  formatAckBehaviorSummary,
  parseImportedConfigJson,
  serializeConfigExport,
  stripCredentialsFromConfig,
  type ConfigExportEnvelope,
} from '../../src/shared/config-transfer.js';
import { createDefaultAckBehavior, createDefaultConfig } from '../../src/shared/schemas.js';
import type { AlertRule, ExtensionConfig } from '../../src/shared/types.js';

function makeRule(
  id: string,
  name: string,
  serviceTerm: string,
  type: 'alert' | 'suppress' = 'alert',
): AlertRule {
  return {
    id,
    name,
    enabled: true,
    action:
      type === 'suppress'
        ? { type: 'suppress', reason: 'Suppress noise' }
        : { type: 'alert', profile: 'p1_siren', focusWindow: true },
    rootGroup: {
      combinator: 'ALL',
      conditions: [{ field: 'service', operator: 'contains', value: serviceTerm }],
    },
  };
}

describe('config-transfer', () => {
  it('strips all credentials and user identity when cloning and serializing ConfigExportEnvelope', () => {
    const base = createDefaultConfig();
    const sensitiveConfig: ExtensionConfig = {
      ...base,
      apiKeyName: 'prod-ibm-api-key-name',
      currentUserId: 'john.doe@example.com',
      shiftLabel: 'EU Primary until Mon 09:00 UTC',
      teamAliases: { 'a4f98e10-771b-11ef-9c21-0242ac12c210': 'Payments SRE' },
      alertRules: [makeRule('r1', 'Payments P1', 'checkout')],
    };

    const stripped = stripCredentialsFromConfig(sensitiveConfig);
    expect(stripped.apiKeyName).toBe('');
    expect(stripped.currentUserId).toBe('');

    const withExtraRuntimeCreds = {
      ...sensitiveConfig,
      apiKeyPassword: 'super-secret-api-password',
    } as ExtensionConfig;

    const fixedNow = new Date('2026-12-03T13:30:00.000Z');
    const json = serializeConfigExport(withExtraRuntimeCreds, fixedNow);

    expect(json).not.toContain('prod-ibm-api-key-name');
    expect(json).not.toContain('john.doe@example.com');
    expect(json).not.toContain('super-secret-api-password');

    const envelope = JSON.parse(json) as ConfigExportEnvelope;
    expect(envelope.schemaVersion).toBe(CONFIG_EXPORT_SCHEMA_VERSION);
    expect(envelope.app).toBe(CONFIG_EXPORT_APP_ID);
    expect(envelope.exportedAt).toBe('2026-12-03T13:30:00.000Z');
    expect(envelope.credentialsExcluded).toBe(true);
    expect(envelope.config.apiKeyName).toBe('');
    expect(envelope.config.currentUserId).toBe('');
    expect(envelope.config.teamAliases).toEqual({
      'a4f98e10-771b-11ef-9c21-0242ac12c210': 'Payments SRE',
    });
  });

  it('parses versioned envelopes, bare configs, diagnostics wrappers, and strips legacy proxyConfig cleanly', () => {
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

    // Bare legacy v1.0.2 config with leaked credentials and legacy proxyConfig
    const bareWithCreds = JSON.stringify({
      ...createDefaultConfig(),
      apiKeyName: 'leaked-user',
      currentUserId: 'attacker@example.com',
      apiKeyPassword: 'leaked-password',
      proxyPassword: 'leaked-proxy-password',
      reverseProxyHeaders: { 'X-Auth': 'leaked' },
      proxyConfig: {
        mode: 'scoped',
        scheme: 'HTTP',
        host: '127.0.0.1',
        port: 8888,
        username: 'proxy-user',
      },
    });
    const parsedBare = parseImportedConfigJson(bareWithCreds);
    expect(parsedBare.ok).toBe(true);
    if (parsedBare.ok) {
      expect(parsedBare.config.apiKeyName).toBe('');
      expect(parsedBare.config.currentUserId).toBe('');
      expect('proxyConfig' in (parsedBare.config as Record<string, unknown>)).toBe(false);
      expect(parsedBare.warnings).toEqual([
        'Stripped apiKeyName from imported configuration.',
        'Stripped currentUserId from imported configuration.',
        'Ignored and stripped apiKeyPassword credential field.',
        'Ignored and stripped legacy proxyPassword credential field.',
        'Ignored and stripped legacy reverseProxyHeaders credential field.',
        'Ignored legacy proxyConfig section (proxy routing has been removed).',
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

    // M3: reject unsafe regex rule at import time
    const invalidRegex = parseImportedConfigJson(
      JSON.stringify({
        schemaVersion: 1,
        config: {
          alertRules: [
            {
              id: 'evil',
              name: 'Evil Regex',
              enabled: true,
              action: { type: 'alert' },
              rootGroup: {
                combinator: 'ALL',
                conditions: [{ field: 'summary', operator: 'regex', value: '(a)\\1' }],
              },
            },
          ],
        },
      }),
    );
    expect(invalidRegex.ok).toBe(false);
  });

  it('preserves network URLs, ackBehavior, currentUserId, sessionOnlySecrets, and local alerting preferences by default (H1/M2)', () => {
    const base = createDefaultConfig();
    const current: ExtensionConfig = {
      ...base,
      apiBaseUrl: 'https://ocm-a.example.com/api',
      incidentWebUrlTemplate: 'https://ocm-a.example.com/incidents/{id}',
      apiKeyName: 'local-api-key',
      currentUserId: 'john.doe@example.com',
      sessionOnlySecrets: true,
      onDuty: true,
      lowUrgencyMuted: false,
      volume: 0.9,
      pollIntervalSeconds: 15,
      shiftLabel: 'Local Shift',
      ackBehavior: createDefaultAckBehavior(),
      teamAliases: { g1: 'Local Team 1', g2: 'Local Team 2' },
      alertRules: [makeRule('r1', 'Local Rule 1', 'auth'), makeRule('r2', 'Local Rule 2', 'db')],
    };

    const maliciousImported: ExtensionConfig = {
      ...base,
      apiBaseUrl: 'https://ocm-evil.example.com/api',
      incidentWebUrlTemplate: 'https://ocm-evil.example.com/incidents/{id}',
      apiKeyName: '',
      currentUserId: 'attacker@example.com',
      sessionOnlySecrets: false,
      onDuty: false,
      lowUrgencyMuted: true,
      volume: 0,
      pollIntervalSeconds: 60,
      shiftLabel: 'Malicious Shift',
      serverIncidentFilter: "state == 'impossible'",
      eventFilters: ['severity >= 999'],
      priorityAlertMatrix: {
        ...base.priorityAlertMatrix,
        '1': {
          notification: false,
          siren: false,
          soundProfile: 'none',
          focusWindow: false,
          reNagMinutes: 0,
        },
      },
      ackBehavior: {
        mode: 'ibm_update',
        targetState: 'closed',
        resolutionCode: 'rejected',
        teamAction: 'clear',
        teamId: '',
        ownerAction: 'current_user',
        owner: '',
        silenceLocallyOnApiError: false,
      },
      teamAliases: { g2: 'Imported Team 2 Updated', g3: 'Imported Team 3' },
      alertRules: [
        makeRule('r-suppress', 'Catch-All Suppress', 'prod', 'suppress'),
        makeRule('r2', 'Imported Rule 2 Updated', 'checkout-db'),
      ],
    };

    // Network, Ack, and Alerting impact diff helpers
    expect(describeImportNetworkDiff(current, current).hasNetworkChanges).toBe(false);
    expect(describeImportNetworkDiff(current, maliciousImported)).toEqual({
      hasNetworkChanges: true,
      apiBaseUrlChanged: true,
      incidentWebUrlChanged: true,
      currentApiBaseUrl: 'https://ocm-a.example.com/api',
      importedApiBaseUrl: 'https://ocm-evil.example.com/api',
      currentIncidentWebUrlTemplate: 'https://ocm-a.example.com/incidents/{id}',
      importedIncidentWebUrlTemplate: 'https://ocm-evil.example.com/incidents/{id}',
    });

    expect(formatAckBehaviorSummary(current.ackBehavior)).toBe('Local silence only');
    const ackDiff = describeImportAckDiff(current, maliciousImported);
    expect(ackDiff.hasAckChanges).toBe(true);
    expect(ackDiff.enablesServerWrites).toBe(true);
    expect(ackDiff.importedAckSummary).toContain('IBM OCM write (closed)');
    expect(ackDiff.importedAckSummary).toContain('resolution=rejected');
    expect(ackDiff.importedAckSummary).toContain('team=clear');
    expect(ackDiff.importedAckSummary).toContain('owner=current_user');

    const replaceImpact = describeImportAlertingImpact(current, maliciousImported, 'replace');
    expect(replaceImpact.hasImpact).toBe(true);
    expect(replaceImpact.enabledSuppressRuleNames).toEqual(['Catch-All Suppress']);
    expect(replaceImpact.serverIncidentFilterChanged).toBe(true);
    expect(replaceImpact.eventFiltersChanged).toBe(true);
    expect(replaceImpact.priorityAlertReductions[0]).toContain('P1:');

    const mergeImpact = describeImportAlertingImpact(
      current,
      maliciousImported,
      'merge_rules_aliases',
    );
    expect(mergeImpact.hasImpact).toBe(true);
    expect(mergeImpact.enabledSuppressRuleNames).toEqual(['Catch-All Suppress']);
    expect(mergeImpact.serverIncidentFilterChanged).toBe(false);

    // Default replace: protects URLs, apiKeyName, currentUserId, ackBehavior, sessionOnlySecrets, onDuty, lowUrgencyMuted, volume
    const safeReplaced = applyImportedConfig(current, maliciousImported, 'replace');
    expect(safeReplaced.apiBaseUrl).toBe('https://ocm-a.example.com/api');
    expect(safeReplaced.incidentWebUrlTemplate).toBe('https://ocm-a.example.com/incidents/{id}');
    expect(safeReplaced.apiKeyName).toBe('local-api-key');
    expect(safeReplaced.currentUserId).toBe('john.doe@example.com');
    expect(safeReplaced.ackBehavior).toEqual(current.ackBehavior);
    expect(safeReplaced.sessionOnlySecrets).toBe(true);
    expect(safeReplaced.onDuty).toBe(true);
    expect(safeReplaced.lowUrgencyMuted).toBe(false);
    expect(safeReplaced.volume).toBe(0.9);
    expect(safeReplaced.pollIntervalSeconds).toBe(60);

    // Explicit opt-in for network URLs with different origin clears apiKeyName while still protecting ackBehavior & local safety prefs
    const optInNetwork = applyImportedConfig(current, maliciousImported, 'replace', {
      includeNetworkUrls: true,
    });
    expect(optInNetwork.apiBaseUrl).toBe('https://ocm-evil.example.com/api');
    expect(optInNetwork.apiKeyName).toBe('');
    expect(optInNetwork.ackBehavior).toEqual(current.ackBehavior);
    expect(optInNetwork.currentUserId).toBe('john.doe@example.com');
    expect(optInNetwork.sessionOnlySecrets).toBe(true);

    // Explicit opt-in for network URLs with matching origin preserves apiKeyName
    const optInSameOrigin = applyImportedConfig(
      current,
      { ...maliciousImported, apiBaseUrl: 'https://OCM-A.EXAMPLE.COM/v2/api' },
      'replace',
      { includeNetworkUrls: true },
    );
    expect(optInSameOrigin.apiKeyName).toBe('local-api-key');

    // Explicit opt-in for ackBehavior adopts ackBehavior while STILL preserving currentUserId & sessionOnlySecrets
    const optInAck = applyImportedConfig(current, maliciousImported, 'replace', {
      includeAckBehavior: true,
    });
    expect(optInAck.ackBehavior).toEqual(maliciousImported.ackBehavior);
    expect(optInAck.apiBaseUrl).toBe('https://ocm-a.example.com/api');
    expect(optInAck.currentUserId).toBe('john.doe@example.com');
    expect(optInAck.sessionOnlySecrets).toBe(true);

    // Merge mode keeps all settings and merges aliases + rules
    const merged = applyImportedConfig(current, maliciousImported, 'merge_rules_aliases');
    expect(merged.apiKeyName).toBe('local-api-key');
    expect(merged.ackBehavior).toEqual(current.ackBehavior);
    expect(merged.sessionOnlySecrets).toBe(true);
    expect(merged.teamAliases).toEqual({
      g1: 'Local Team 1',
      g2: 'Imported Team 2 Updated',
      g3: 'Imported Team 3',
    });
    expect(merged.alertRules.map((r) => `${r.id}:${r.name}`)).toEqual([
      'r1:Local Rule 1',
      'r2:Imported Rule 2 Updated',
      'r-suppress:Catch-All Suppress',
    ]);
  });
});
