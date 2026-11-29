/**
 * Safe host-scoped PAC (Proxy Auto-Config) script generator for Chrome MV3 `chrome.proxy`.
 *
 * Guarantees:
 * - Strict validation of proxy scheme (`HTTP`, `HTTPS`, `SOCKS4`, `SOCKS5`), host, and port (`1..65535`)
 * - Strict validation of target IBM OCM hostname(s) and optional bypass patterns (rejects wildcards like `*`)
 * - Defense-in-depth JS string-literal sanitization preventing PAC script injection
 * - Only configured IBM OCM hostname(s) route via the proxy; all other browsing returns `DIRECT`
 */

export type PacProxyScheme = 'HTTP' | 'HTTPS' | 'SOCKS4' | 'SOCKS5';

export interface PacGeneratorConfig {
  readonly scheme: PacProxyScheme;
  readonly proxyHost: string;
  readonly proxyPort: number;
  readonly targetHosts: readonly string[];
  readonly bypassHosts?: readonly string[] | undefined;
  readonly fallbackDirect?: boolean | undefined;
}

export interface GeneratedPacResult {
  readonly script: string;
  readonly proxyDirective: string;
  readonly targetHosts: readonly string[];
  readonly bypassHosts: readonly string[];
}

/** Thrown when PAC configuration fails host, port, scheme, or target validation. */
export class PacValidationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'PacValidationError';
  }
}

const VALID_SCHEMES: Readonly<Record<string, PacProxyScheme>> = {
  HTTP: 'HTTP',
  HTTPS: 'HTTPS',
  SOCKS4: 'SOCKS4',
  SOCKS5: 'SOCKS5',
};

const PAC_DIRECTIVE_PREFIX: Readonly<Record<PacProxyScheme, string>> = {
  HTTP: 'PROXY',
  HTTPS: 'HTTPS',
  SOCKS4: 'SOCKS4',
  SOCKS5: 'SOCKS5',
};

const HOSTNAME_REGEX =
  /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isValidIpv4(value: string): boolean {
  const match = IPV4_REGEX.exec(value);
  if (match === null) {
    return false;
  }
  for (let i = 1; i <= 4; i += 1) {
    const part = match[i];
    if (part === undefined) {
      return false;
    }
    if (part.length > 1 && part.startsWith('0')) {
      return false;
    }
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) {
      return false;
    }
  }
  return true;
}

function stripIpv6Brackets(value: string): string {
  if (value.startsWith('[') && value.endsWith(']')) {
    return value.slice(1, -1);
  }
  return value;
}

function isValidIpv6(raw: string): boolean {
  const value = stripIpv6Brackets(raw);
  if (value.length === 0 || value.length > 45 || !value.includes(':')) {
    return false;
  }
  if (!/^[0-9a-fA-F:]+$/.test(value)) {
    return false;
  }
  const doubleColonParts = value.split('::');
  if (doubleColonParts.length > 2) {
    return false;
  }
  const groups = value.split(':').filter((seg) => seg.length > 0);
  if (doubleColonParts.length === 1 && groups.length !== 8) {
    return false;
  }
  if (doubleColonParts.length === 2 && groups.length > 7) {
    return false;
  }
  return groups.every((group) => group.length >= 1 && group.length <= 4);
}

function containsUnsafeControlOrSyntaxChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return /['"\\;(){}/<>`]/.test(value);
}

function isValidDnsHostname(value: string): boolean {
  if (!HOSTNAME_REGEX.test(value)) {
    return false;
  }
  if (/^[\d.]+$/.test(value)) {
    return false;
  }
  const lastDot = value.lastIndexOf('.');
  const tld = lastDot === -1 ? value : value.slice(lastDot + 1);
  return !/^\d+$/.test(tld);
}

/**
 * Validates and normalizes a proxy server hostname or IP literal.
 */
export function validateProxyHost(rawHost: string): string {
  const trimmed = rawHost.trim();
  if (trimmed.length === 0 || trimmed.length > 253) {
    throw new PacValidationError('Proxy host must be a non-empty hostname or IP address.');
  }
  if (containsUnsafeControlOrSyntaxChars(trimmed)) {
    throw new PacValidationError(`Proxy host "${trimmed}" contains invalid or unsafe characters.`);
  }
  if (isValidIpv4(trimmed)) {
    return trimmed;
  }
  if (isValidIpv6(trimmed)) {
    return stripIpv6Brackets(trimmed).toLowerCase();
  }
  if (!isValidDnsHostname(trimmed)) {
    throw new PacValidationError(`Invalid proxy host "${trimmed}".`);
  }
  return trimmed.toLowerCase();
}

/**
 * Validates a TCP port number (`1..65535`).
 */
export function validateProxyPort(port: number): number {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new PacValidationError(
      `Proxy port must be an integer between 1 and 65535 (received ${String(port)}).`,
    );
  }
  return port;
}

/**
 * Validates a target or bypass host pattern (`example.com`, `*.example.com`, IPv4, or IPv6).
 * Rejects overly broad patterns like `*` or `*.*` and rejects unsafe characters.
 */
export function validateHostPattern(rawPattern: string, label = 'host pattern'): string {
  const trimmed = rawPattern.trim();
  if (trimmed.length === 0 || trimmed.length > 255) {
    throw new PacValidationError(`PAC ${label} cannot be empty.`);
  }
  if (containsUnsafeControlOrSyntaxChars(trimmed)) {
    throw new PacValidationError(
      `PAC ${label} "${trimmed}" contains invalid or unsafe characters.`,
    );
  }

  if (trimmed.startsWith('*.')) {
    const suffix = trimmed.slice(2);
    if (suffix.length === 0 || suffix.includes('*') || !isValidDnsHostname(suffix)) {
      throw new PacValidationError(`Invalid wildcard ${label} "${trimmed}".`);
    }
    return `*.${suffix.toLowerCase()}`;
  }

  if (trimmed.includes('*')) {
    throw new PacValidationError(
      `Wildcard "${trimmed}" is only permitted as a leading "*." subdomain prefix.`,
    );
  }

  if (isValidIpv4(trimmed)) {
    return trimmed;
  }
  if (isValidIpv6(trimmed)) {
    return stripIpv6Brackets(trimmed).toLowerCase();
  }
  if (!isValidDnsHostname(trimmed)) {
    throw new PacValidationError(`Invalid ${label} "${trimmed}".`);
  }
  return trimmed.toLowerCase();
}

/**
 * Extracts and validates a target hostname from a full HTTP/HTTPS base URL.
 */
export function extractTargetHostFromUrl(baseUrl: string): string {
  const trimmed = baseUrl.trim();
  if (trimmed.length === 0) {
    throw new PacValidationError('Base URL cannot be empty.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new PacValidationError(`Invalid base URL "${trimmed}".`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new PacValidationError(`Unsupported URL protocol "${parsed.protocol}" for PAC scoping.`);
  }
  return validateHostPattern(parsed.hostname, 'target host');
}

/**
 * Escapes any arbitrary string into a safe double-quoted JavaScript string literal
 * immune to string-breakout, line-terminator, and HTML/script-tag injection.
 */
export function sanitizePacJsString(value: string): string {
  let out = '"';
  for (const ch of value) {
    const code = ch.charCodeAt(0);
    switch (ch) {
      case '\\':
        out += '\\\\';
        break;
      case '"':
        out += '\\"';
        break;
      case "'":
        out += "\\'";
        break;
      case '\n':
        out += '\\n';
        break;
      case '\r':
        out += '\\r';
        break;
      case '\t':
        out += '\\t';
        break;
      case '<':
        out += '\\u003c';
        break;
      case '>':
        out += '\\u003e';
        break;
      case '/':
        out += '\\/';
        break;
      default:
        if (code < 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029) {
          out += `\\u${code.toString(16).padStart(4, '0')}`;
        } else {
          out += ch;
        }
        break;
    }
  }
  out += '"';
  return out;
}

function buildHostMatchCondition(pattern: string): string {
  const literal = sanitizePacJsString(pattern);
  if (pattern.startsWith('*.')) {
    return `shExpMatch(h, ${literal})`;
  }
  return `h === ${literal}`;
}

/**
 * Generates a host-scoped PAC script routing ONLY `targetHosts` (excluding `bypassHosts`)
 * through the configured proxy, returning `'DIRECT'` for all other traffic.
 */
export function generateScopedPacScript(config: PacGeneratorConfig): GeneratedPacResult {
  const normalizedSchemeKey = config.scheme.trim().toUpperCase();
  const scheme = VALID_SCHEMES[normalizedSchemeKey];
  if (scheme === undefined) {
    throw new PacValidationError(`Unsupported proxy scheme "${config.scheme}".`);
  }

  const host = validateProxyHost(config.proxyHost);
  const port = validateProxyPort(config.proxyPort);

  if (config.targetHosts.length === 0) {
    throw new PacValidationError(
      'At least one target hostname is required for scoped PAC generation.',
    );
  }

  const normalizedTargets: string[] = [];
  for (const rawTarget of config.targetHosts) {
    const validated = validateHostPattern(rawTarget, 'target host');
    if (!normalizedTargets.includes(validated)) {
      normalizedTargets.push(validated);
    }
  }

  const normalizedBypasses: string[] = [];
  for (const rawBypass of config.bypassHosts ?? []) {
    const trimmed = rawBypass.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const validated = validateHostPattern(trimmed, 'bypass host');
    if (!normalizedBypasses.includes(validated)) {
      normalizedBypasses.push(validated);
    }
  }

  const formattedHost = isValidIpv6(host) ? `[${host}]` : host;
  const baseDirective = `${PAC_DIRECTIVE_PREFIX[scheme]} ${formattedHost}:${String(port)}`;
  const proxyDirective =
    config.fallbackDirect === true ? `${baseDirective}; DIRECT` : baseDirective;

  const lines: string[] = [
    'function FindProxyForURL(url, host) {',
    '  var h = String(host || "").toLowerCase();',
    '  if (h.charAt(0) === "[" && h.charAt(h.length - 1) === "]") {',
    '    h = h.slice(1, -1);',
    '  }',
  ];

  if (normalizedBypasses.length > 0) {
    const bypassCond = normalizedBypasses.map(buildHostMatchCondition).join(' || ');
    lines.push(`  if (${bypassCond}) {`, '    return "DIRECT";', '  }');
  }

  const targetCond = normalizedTargets.map(buildHostMatchCondition).join(' || ');
  lines.push(
    `  if (${targetCond}) {`,
    `    return ${sanitizePacJsString(proxyDirective)};`,
    '  }',
    '  return "DIRECT";',
    '}',
  );

  return {
    script: lines.join('\n'),
    proxyDirective,
    targetHosts: normalizedTargets,
    bypassHosts: normalizedBypasses,
  };
}

/** Alias for `generateScopedPacScript`. */
export const generatePacScript = generateScopedPacScript;
