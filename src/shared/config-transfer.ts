import { ExtensionConfigSchema } from './schemas.js';
import type { AlertRule, ExtensionConfig, ProxyConfig } from './types.js';

export const CONFIG_EXPORT_SCHEMA_VERSION = 1 as const;
export const CONFIG_EXPORT_APP_ID = 'shiftalert-ocm' as const;

export type ConfigImportMode = 'replace' | 'merge_rules_aliases';

export interface ConfigExportEnvelope {
  readonly schemaVersion: typeof CONFIG_EXPORT_SCHEMA_VERSION;
  readonly app: typeof CONFIG_EXPORT_APP_ID;
  readonly exportedAt: string;
  readonly credentialsExcluded: true;
  readonly config: ExtensionConfig;
}

export interface ConfigImportParseSuccess {
  readonly ok: true;
  readonly config: ExtensionConfig;
  readonly warnings: readonly string[];
}

export interface ConfigImportParseFailure {
  readonly ok: false;
  readonly error: string;
}

export type ConfigImportParseResult = ConfigImportParseSuccess | ConfigImportParseFailure;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stripProxyCredentials(proxyConfig: ProxyConfig): ProxyConfig {
  if (proxyConfig.mode === 'scoped') {
    return {
      mode: 'scoped',
      scheme: proxyConfig.scheme,
      host: proxyConfig.host,
      port: proxyConfig.port,
      ...(proxyConfig.bypassList !== undefined ? { bypassList: [...proxyConfig.bypassList] } : {}),
    };
  }
  return structuredClone(proxyConfig);
}

/**
 * Returns a clean, validated deep clone of `config` with all credential/account fields stripped
 * (`apiKeyName` cleared to `''` and `proxyConfig.username` omitted).
 */
export function stripCredentialsFromConfig(config: ExtensionConfig): ExtensionConfig {
  const validated = ExtensionConfigSchema.parse(structuredClone(config));
  return {
    ...validated,
    apiKeyName: '',
    proxyConfig: stripProxyCredentials(validated.proxyConfig),
  };
}

/**
 * Serializes a shareable `ConfigExportEnvelope` JSON string that strictly excludes
 * all credentials, API keys, proxy usernames, passwords, and custom secret headers.
 */
export function serializeConfigExport(config: ExtensionConfig, now = new Date()): string {
  const envelope: ConfigExportEnvelope = {
    schemaVersion: CONFIG_EXPORT_SCHEMA_VERSION,
    app: CONFIG_EXPORT_APP_ID,
    exportedAt: now.toISOString(),
    credentialsExcluded: true,
    config: stripCredentialsFromConfig(config),
  };
  return JSON.stringify(envelope, null, 2);
}

function collectStrippedCredentialWarnings(
  rawEnvelope: Record<string, unknown>,
  candidateConfig: Record<string, unknown>,
): readonly string[] {
  const warnings: string[] = [];

  if (rawEnvelope !== candidateConfig && 'secrets' in rawEnvelope) {
    warnings.push('Ignored top-level secrets section.');
  }
  if (
    typeof candidateConfig['apiKeyName'] === 'string' &&
    candidateConfig['apiKeyName'].length > 0
  ) {
    warnings.push('Stripped apiKeyName from imported configuration.');
  }
  if (candidateConfig['apiKeyPassword'] !== undefined) {
    warnings.push('Ignored and stripped apiKeyPassword credential field.');
  }
  if (candidateConfig['proxyPassword'] !== undefined) {
    warnings.push('Ignored and stripped proxyPassword credential field.');
  }
  if (candidateConfig['reverseProxyHeaders'] !== undefined) {
    warnings.push('Ignored and stripped reverseProxyHeaders credential field.');
  }

  const rawProxy = candidateConfig['proxyConfig'];
  if (isPlainRecord(rawProxy)) {
    if (typeof rawProxy['username'] === 'string' && rawProxy['username'].length > 0) {
      warnings.push('Stripped proxyConfig.username from imported configuration.');
    }
    if (rawProxy['password'] !== undefined || rawProxy['proxyPassword'] !== undefined) {
      warnings.push('Ignored and stripped proxy password from imported proxyConfig.');
    }
  }

  return warnings;
}

/**
 * Parses and validates an imported configuration JSON string (supporting versioned
 * `ConfigExportEnvelope`, diagnostics `{ config }` wrappers, or bare `ExtensionConfig`),
 * stripping any credential fields before returning.
 */
export function parseImportedConfigJson(rawJson: string): ConfigImportParseResult {
  if (rawJson.trim().length === 0) {
    return { ok: false, error: 'Configuration JSON is empty.' };
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: 'Invalid JSON syntax.' };
  }

  if (!isPlainRecord(parsedRaw)) {
    return { ok: false, error: 'Imported configuration must be a JSON object.' };
  }

  if ('schemaVersion' in parsedRaw) {
    const version = parsedRaw['schemaVersion'];
    if (typeof version !== 'number' || !Number.isInteger(version) || version < 1) {
      return { ok: false, error: 'Invalid configuration schemaVersion.' };
    }
    if (version > CONFIG_EXPORT_SCHEMA_VERSION) {
      return {
        ok: false,
        error: `Unsupported schemaVersion ${String(version)} (max supported: ${String(CONFIG_EXPORT_SCHEMA_VERSION)}).`,
      };
    }
  }

  let candidate: Record<string, unknown>;
  if ('config' in parsedRaw) {
    const innerConfig = parsedRaw['config'];
    if (!isPlainRecord(innerConfig)) {
      return { ok: false, error: 'Invalid "config" object in imported JSON.' };
    }
    candidate = innerConfig;
  } else {
    candidate = parsedRaw;
  }

  const warnings = collectStrippedCredentialWarnings(parsedRaw, candidate);
  const validated = ExtensionConfigSchema.safeParse(candidate);
  if (!validated.success) {
    const firstIssue = validated.error.issues[0];
    const path = firstIssue && firstIssue.path.length > 0 ? `${firstIssue.path.join('.')}: ` : '';
    const detail = firstIssue?.message ?? 'Configuration schema validation failed.';
    return { ok: false, error: `${path}${detail}` };
  }

  return {
    ok: true,
    config: stripCredentialsFromConfig(validated.data),
    warnings,
  };
}

/**
 * Applies a sanitized imported configuration onto `current` according to `mode`:
 * - `'replace'`: adopts imported settings while preserving `current.apiKeyName` and
 *   matching scoped `proxyConfig.username`.
 * - `'merge_rules_aliases'`: keeps `current` connection/proxy/shift/alert settings and merges
 *   `teamAliases` and `alertRules` (updating matching rule IDs and appending new ones).
 */
export function applyImportedConfig(
  current: ExtensionConfig,
  imported: ExtensionConfig,
  mode: ConfigImportMode,
): ExtensionConfig {
  if (mode === 'replace') {
    const preservedProxyConfig: ProxyConfig =
      current.proxyConfig.mode === 'scoped' &&
      imported.proxyConfig.mode === 'scoped' &&
      current.proxyConfig.host === imported.proxyConfig.host &&
      current.proxyConfig.port === imported.proxyConfig.port &&
      current.proxyConfig.username !== undefined
        ? {
            ...imported.proxyConfig,
            username: current.proxyConfig.username,
          }
        : imported.proxyConfig;

    return ExtensionConfigSchema.parse({
      ...imported,
      apiKeyName: current.apiKeyName,
      proxyConfig: preservedProxyConfig,
    });
  }

  const mergedAliases: Record<string, string> = {
    ...current.teamAliases,
    ...imported.teamAliases,
  };

  const importedById = new Map<string, AlertRule>();
  for (const rule of imported.alertRules) {
    importedById.set(rule.id, rule);
  }
  const existingIds = new Set<string>(current.alertRules.map((rule) => rule.id));
  const updatedRules = current.alertRules.map((rule) => importedById.get(rule.id) ?? rule);
  const appendedRules = imported.alertRules.filter((rule) => !existingIds.has(rule.id));

  return ExtensionConfigSchema.parse({
    ...current,
    teamAliases: mergedAliases,
    alertRules: [...updatedRules, ...appendedRules],
  });
}
