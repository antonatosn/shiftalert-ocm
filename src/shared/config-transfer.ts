import { ExtensionConfigSchema, normalizeApiOrigin } from './schemas.js';
import {
  getPriorityAlertSetting,
  type AckBehaviorConfig,
  type AlertRule,
  type ExtensionConfig,
  type Priority,
} from './types.js';

export const CONFIG_EXPORT_SCHEMA_VERSION = 1 as const;
export const CONFIG_EXPORT_APP_ID = 'shiftalert-ocm' as const;

export type ConfigImportMode = 'replace' | 'merge_rules_aliases';

export interface ImportNetworkDiff {
  readonly hasNetworkChanges: boolean;
  readonly apiBaseUrlChanged: boolean;
  readonly incidentWebUrlChanged: boolean;
  readonly currentApiBaseUrl: string;
  readonly importedApiBaseUrl: string;
  readonly currentIncidentWebUrlTemplate: string;
  readonly importedIncidentWebUrlTemplate: string;
}

export interface ImportAckBehaviorDiff {
  readonly hasAckChanges: boolean;
  readonly enablesServerWrites: boolean;
  readonly currentAckSummary: string;
  readonly importedAckSummary: string;
}

export interface ImportAlertingImpact {
  readonly hasImpact: boolean;
  readonly enabledSuppressRuleNames: readonly string[];
  readonly serverIncidentFilterChanged: boolean;
  readonly currentServerIncidentFilter: string;
  readonly importedServerIncidentFilter: string;
  readonly eventFiltersChanged: boolean;
  readonly currentEventFilters: readonly string[];
  readonly importedEventFilters: readonly string[];
  readonly priorityAlertReductions: readonly string[];
}

export interface ApplyImportedConfigOptions {
  readonly includeNetworkUrls?: boolean | undefined;
  readonly includeAckBehavior?: boolean | undefined;
}

/**
 * Formats a concise human-readable summary of an `AckBehaviorConfig`.
 */
export function formatAckBehaviorSummary(ack: AckBehaviorConfig): string {
  if (ack.mode === 'local_only') {
    return 'Local silence only';
  }
  const parts: string[] = [`IBM OCM write (${ack.targetState})`];
  if (ack.resolutionCode.length > 0) {
    parts.push(`resolution=${ack.resolutionCode}`);
  }
  if (ack.teamAction === 'assign') {
    parts.push(`team=${ack.teamId.trim() || '(unset)'}`);
  } else if (ack.teamAction === 'clear') {
    parts.push('team=clear');
  }
  if (ack.ownerAction === 'current_user') {
    parts.push('owner=current_user');
  } else if (ack.ownerAction === 'assign') {
    parts.push(`owner=${ack.owner.trim() || '(unset)'}`);
  } else if (ack.ownerAction === 'clear') {
    parts.push('owner=clear');
  }
  if (ack.silenceLocallyOnApiError) {
    parts.push('fallback=local_silence');
  }
  return parts.join(', ');
}

function areStringArraysEqual(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined,
): boolean {
  const left = a ?? [];
  const right = b ?? [];
  return left.length === right.length && left.every((val, idx) => val === right[idx]);
}

function areAckBehaviorsEqual(a: AckBehaviorConfig, b: AckBehaviorConfig): boolean {
  return (
    a.mode === b.mode &&
    a.targetState === b.targetState &&
    a.resolutionCode === b.resolutionCode &&
    a.teamAction === b.teamAction &&
    a.teamId === b.teamId &&
    a.ownerAction === b.ownerAction &&
    a.owner === b.owner &&
    a.silenceLocallyOnApiError === b.silenceLocallyOnApiError
  );
}

/**
 * Compares API and Incident Web URL fields between the current and imported configs.
 */
export function describeImportNetworkDiff(
  current: ExtensionConfig,
  imported: ExtensionConfig,
): ImportNetworkDiff {
  const apiBaseUrlChanged = current.apiBaseUrl !== imported.apiBaseUrl;
  const incidentWebUrlChanged = current.incidentWebUrlTemplate !== imported.incidentWebUrlTemplate;

  return {
    hasNetworkChanges: apiBaseUrlChanged || incidentWebUrlChanged,
    apiBaseUrlChanged,
    incidentWebUrlChanged,
    currentApiBaseUrl: current.apiBaseUrl,
    importedApiBaseUrl: imported.apiBaseUrl,
    currentIncidentWebUrlTemplate: current.incidentWebUrlTemplate,
    importedIncidentWebUrlTemplate: imported.incidentWebUrlTemplate,
  };
}

/**
 * Compares server-side Acknowledge behavior (`ackBehavior`) between the current and imported configs.
 */
export function describeImportAckDiff(
  current: ExtensionConfig,
  imported: ExtensionConfig,
): ImportAckBehaviorDiff {
  const hasAckChanges = !areAckBehaviorsEqual(current.ackBehavior, imported.ackBehavior);
  return {
    hasAckChanges,
    enablesServerWrites: imported.ackBehavior.mode === 'ibm_update',
    currentAckSummary: formatAckBehaviorSummary(current.ackBehavior),
    importedAckSummary: formatAckBehaviorSummary(imported.ackBehavior),
  };
}

const ALL_PRIORITIES: readonly Priority[] = [1, 2, 3, 4, 5];

/**
 * Summarizes alerting and filtering reductions introduced by an imported configuration:
 * enabled `suppress` rules, `serverIncidentFilter` / `eventFilters` changes, and
 * `priorityAlertMatrix` alerting reductions.
 */
export function describeImportAlertingImpact(
  current: ExtensionConfig,
  imported: ExtensionConfig,
  mode: ConfigImportMode = 'replace',
): ImportAlertingImpact {
  const enabledSuppressRuleNames = imported.alertRules
    .filter((rule) => rule.enabled && rule.action.type === 'suppress')
    .map((rule) => rule.name);

  if (mode === 'merge_rules_aliases') {
    return {
      hasImpact: enabledSuppressRuleNames.length > 0,
      enabledSuppressRuleNames,
      serverIncidentFilterChanged: false,
      currentServerIncidentFilter: current.serverIncidentFilter,
      importedServerIncidentFilter: current.serverIncidentFilter,
      eventFiltersChanged: false,
      currentEventFilters: current.eventFilters,
      importedEventFilters: current.eventFilters,
      priorityAlertReductions: [],
    };
  }

  const serverIncidentFilterChanged =
    current.serverIncidentFilter.trim() !== imported.serverIncidentFilter.trim();
  const eventFiltersChanged =
    current.eventCombiner !== imported.eventCombiner ||
    !areStringArraysEqual(current.eventFilters, imported.eventFilters);

  const priorityAlertReductions: string[] = [];
  for (const prio of ALL_PRIORITIES) {
    const cur = getPriorityAlertSetting(current.priorityAlertMatrix, prio);
    const imp = getPriorityAlertSetting(imported.priorityAlertMatrix, prio);
    const lost: string[] = [];
    if (cur.notification && !imp.notification) {
      lost.push('notification off');
    }
    if (cur.siren && !imp.siren) {
      lost.push('siren off');
    }
    if (cur.focusWindow && !imp.focusWindow) {
      lost.push('focus window off');
    }
    if (cur.soundProfile !== 'none' && imp.soundProfile === 'none') {
      lost.push('sound muted');
    }
    if (lost.length > 0) {
      priorityAlertReductions.push(`P${String(prio)}: ${lost.join(', ')}`);
    }
  }

  return {
    hasImpact:
      enabledSuppressRuleNames.length > 0 ||
      serverIncidentFilterChanged ||
      eventFiltersChanged ||
      priorityAlertReductions.length > 0,
    enabledSuppressRuleNames,
    serverIncidentFilterChanged,
    currentServerIncidentFilter: current.serverIncidentFilter,
    importedServerIncidentFilter: imported.serverIncidentFilter,
    eventFiltersChanged,
    currentEventFilters: current.eventFilters,
    importedEventFilters: imported.eventFilters,
    priorityAlertReductions,
  };
}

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

/**
 * Returns a clean, validated deep clone of `config` with all credential/account fields stripped
 * (`apiKeyName` and `currentUserId` cleared to `''`).
 */
export function stripCredentialsFromConfig(config: ExtensionConfig): ExtensionConfig {
  const validated = ExtensionConfigSchema.parse(structuredClone(config));
  return {
    ...validated,
    apiKeyName: '',
    currentUserId: '',
  };
}

/**
 * Serializes a shareable `ConfigExportEnvelope` JSON string that strictly excludes
 * all credentials, API keys, user IDs, and passwords.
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

  if (rawEnvelope !== candidateConfig && Object.hasOwn(rawEnvelope, 'secrets')) {
    warnings.push('Ignored top-level secrets section.');
  }
  if (
    typeof candidateConfig['apiKeyName'] === 'string' &&
    candidateConfig['apiKeyName'].length > 0
  ) {
    warnings.push('Stripped apiKeyName from imported configuration.');
  }
  if (
    typeof candidateConfig['currentUserId'] === 'string' &&
    candidateConfig['currentUserId'].trim().length > 0
  ) {
    warnings.push('Stripped currentUserId from imported configuration.');
  }
  if (candidateConfig['apiKeyPassword'] !== undefined) {
    warnings.push('Ignored and stripped apiKeyPassword credential field.');
  }
  if (candidateConfig['proxyPassword'] !== undefined) {
    warnings.push('Ignored and stripped legacy proxyPassword credential field.');
  }
  if (candidateConfig['reverseProxyHeaders'] !== undefined) {
    warnings.push('Ignored and stripped legacy reverseProxyHeaders credential field.');
  }
  if (Object.hasOwn(candidateConfig, 'proxyConfig')) {
    warnings.push('Ignored legacy proxyConfig section (proxy routing has been removed).');
  }

  return warnings;
}

/**
 * Parses and validates an imported configuration JSON string (supporting versioned
 * `ConfigExportEnvelope`, diagnostics `{ config }` wrappers, or bare `ExtensionConfig`),
 * stripping any credential/identity fields before returning.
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

  if (Object.hasOwn(parsedRaw, 'schemaVersion')) {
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
  if (Object.hasOwn(parsedRaw, 'config')) {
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
 * - `'replace'`:
 *   - ALWAYS preserves local safety/identity preferences: `current.sessionOnlySecrets`,
 *     `current.onDuty`, `current.lowUrgencyMuted`, `current.volume`, and `current.currentUserId`.
 *   - Preserves `current.apiBaseUrl`, `current.incidentWebUrlTemplate`, and `current.apiKeyName`
 *     by default (`includeNetworkUrls = false`). When `includeNetworkUrls` is explicitly `true`,
 *     adopts imported URLs and clears `apiKeyName` if the normalized API origin changed.
 *   - Preserves `current.ackBehavior` by default (`includeAckBehavior = false`). When
 *     `includeAckBehavior` is explicitly `true`, adopts imported `ackBehavior`.
 * - `'merge_rules_aliases'`: keeps `current` settings and merges `teamAliases` and `alertRules`
 *   (updating matching rule IDs and appending new ones).
 */
export function applyImportedConfig(
  current: ExtensionConfig,
  imported: ExtensionConfig,
  mode: ConfigImportMode,
  options?: ApplyImportedConfigOptions,
): ExtensionConfig {
  if (mode === 'replace') {
    const includeNetworkUrls = options?.includeNetworkUrls ?? false;
    const includeAckBehavior = options?.includeAckBehavior ?? false;

    const currentOrigin = normalizeApiOrigin(current.apiBaseUrl);
    const importedOrigin = normalizeApiOrigin(imported.apiBaseUrl);
    const nextApiBaseUrl = includeNetworkUrls ? imported.apiBaseUrl : current.apiBaseUrl;
    const nextWebUrlTemplate = includeNetworkUrls
      ? imported.incidentWebUrlTemplate
      : current.incidentWebUrlTemplate;
    const nextApiKeyName = includeNetworkUrls
      ? currentOrigin === importedOrigin
        ? current.apiKeyName
        : ''
      : current.apiKeyName;

    return ExtensionConfigSchema.parse({
      ...imported,
      apiBaseUrl: nextApiBaseUrl,
      incidentWebUrlTemplate: nextWebUrlTemplate,
      apiKeyName: nextApiKeyName,
      currentUserId: current.currentUserId,
      ackBehavior: includeAckBehavior ? imported.ackBehavior : current.ackBehavior,
      sessionOnlySecrets: current.sessionOnlySecrets,
      onDuty: current.onDuty,
      lowUrgencyMuted: current.lowUrgencyMuted,
      volume: current.volume,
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
