import type {
  ExtensionConfig,
  ExtensionSecrets,
  NotificationHealth,
  PollLogEntry,
  WatchdogState,
} from './types.js';

export const REDACTED_VALUE = '[REDACTED]';

const SENSITIVE_KEY_PATTERNS: readonly RegExp[] = [
  /password/i,
  /passwd/i,
  /secret/i,
  /private[-_]?key/i,
  /^authorization$/i,
  /^proxy[-_]?authorization$/i,
  /^x[-_]?api[-_]?key$/i,
  /^x[-_]?auth[-_]?token$/i,
  /^(access|refresh|id|auth|bearer)[-_]?token$/i,
  /^cookie$/i,
  /^set[-_]?cookie$/i,
];

const HEADER_MAP_KEY_NAMES = new Set<string>(['reverseproxyheaders', 'headers', 'customheaders']);

function isSensitiveKey(key: string): boolean {
  const normalized = key.trim();
  if (normalized === 'apiKeyName' || normalized === 'sessionOnlySecrets') {
    return false;
  }
  return SENSITIVE_KEY_PATTERNS.some((pattern) => pattern.test(normalized));
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Redacts HTTP Basic/Bearer auth tokens, URL embedded credentials, and known secret values
 * from arbitrary strings before logging or exporting diagnostics.
 */
export function redactString(input: string, extraSecrets: readonly string[] = []): string {
  let output = input
    .replace(/\b(Basic)\s+[A-Za-z0-9+/=]{4,}/gi, `$1 ${REDACTED_VALUE}`)
    .replace(/\b(Bearer)\s+[A-Za-z0-9._~+/-]+=*/gi, `$1 ${REDACTED_VALUE}`)
    .replace(/(https?:\/\/[^/\s:@]+):([^/\s@]+)@/gi, `$1:${REDACTED_VALUE}@`);

  for (const secret of extraSecrets) {
    if (secret.length >= 3) {
      output = output.replace(new RegExp(escapeRegExp(secret), 'g'), REDACTED_VALUE);
    }
  }

  return output;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function redactNode(
  value: unknown,
  extraSecrets: readonly string[],
  seen: WeakSet<object>,
  redactAllChildren: boolean,
): unknown {
  if (typeof value === 'string') {
    return redactAllChildren ? REDACTED_VALUE : redactString(value, extraSecrets);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    return '[CIRCULAR]';
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactNode(item, extraSecrets, seen, redactAllChildren));
  }

  if (!isPlainRecord(value)) {
    return value;
  }

  const result: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (redactAllChildren || isSensitiveKey(key)) {
      if (typeof entry === 'string') {
        result[key] = entry.length > 0 ? REDACTED_VALUE : '';
      } else if (entry === null || entry === undefined) {
        result[key] = entry;
      } else {
        result[key] = REDACTED_VALUE;
      }
      continue;
    }

    if (HEADER_MAP_KEY_NAMES.has(key.toLowerCase()) && isPlainRecord(entry)) {
      result[key] = redactNode(entry, extraSecrets, seen, true);
      continue;
    }

    result[key] = redactNode(entry, extraSecrets, seen, false);
  }
  return result;
}

/**
 * Recursively deep-clones and redacts secrets from arbitrary diagnostic structures.
 */
export function redactObject(value: unknown, extraSecrets: readonly string[] = []): unknown {
  return redactNode(value, extraSecrets, new WeakSet<object>(), false);
}

export interface DiagnosticsExportInput {
  readonly config: ExtensionConfig;
  readonly secrets?: ExtensionSecrets | undefined;
  readonly watchdog: WatchdogState;
  readonly notificationHealth?: NotificationHealth | undefined;
  readonly pollLogs: readonly PollLogEntry[];
  readonly incidentCounts?: {
    readonly total: number;
    readonly triggered: number;
    readonly acknowledged: number;
    readonly resolved: number;
  };
}

export interface RedactedDiagnosticsExport {
  readonly exportedAt: string;
  readonly config: unknown;
  readonly secretsSummary: {
    readonly apiKeyPasswordConfigured: boolean;
    readonly proxyPasswordConfigured: boolean;
    readonly reverseProxyHeaderNames: readonly string[];
  };
  readonly watchdog: unknown;
  readonly notificationHealth?: unknown;
  readonly pollLogs: unknown;
  readonly incidentCounts?: {
    readonly total: number;
    readonly triggered: number;
    readonly acknowledged: number;
    readonly resolved: number;
  };
}

/**
 * Builds a sanitized, JSON-safe diagnostic payload suitable for user download or clipboard export.
 */
export function buildRedactedDiagnosticsExport(
  input: DiagnosticsExportInput,
  now = new Date(),
): RedactedDiagnosticsExport {
  const extraSecrets: string[] = [];
  if (input.secrets !== undefined) {
    if (input.secrets.apiKeyPassword.length > 0) {
      extraSecrets.push(input.secrets.apiKeyPassword);
    }
    if (input.secrets.proxyPassword.length > 0) {
      extraSecrets.push(input.secrets.proxyPassword);
    }
    for (const headerVal of Object.values(input.secrets.reverseProxyHeaders)) {
      if (headerVal.length > 0) {
        extraSecrets.push(headerVal);
      }
    }
  }

  return {
    exportedAt: now.toISOString(),
    config: redactObject(input.config, extraSecrets),
    secretsSummary: {
      apiKeyPasswordConfigured: (input.secrets?.apiKeyPassword.length ?? 0) > 0,
      proxyPasswordConfigured: (input.secrets?.proxyPassword.length ?? 0) > 0,
      reverseProxyHeaderNames: Object.keys(input.secrets?.reverseProxyHeaders ?? {}),
    },
    watchdog: redactObject(input.watchdog, extraSecrets),
    ...(input.notificationHealth !== undefined
      ? { notificationHealth: redactObject(input.notificationHealth, extraSecrets) }
      : {}),
    pollLogs: redactObject(input.pollLogs, extraSecrets),
    ...(input.incidentCounts !== undefined ? { incidentCounts: input.incidentCounts } : {}),
  };
}
