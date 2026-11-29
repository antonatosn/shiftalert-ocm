import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  extractTargetHostFromUrl,
  generatePacScript,
  generateScopedPacScript,
  PacValidationError,
  sanitizePacJsString,
  validateHostPattern,
  validateProxyHost,
  validateProxyPort,
} from '../../src/shared/pac-generator.js';

function createPacEvaluator(script: string): (url: string, host: string) => string {
  const shExpMatch = (str: string, pattern: string): boolean => {
    const escaped = pattern
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*')
      .replace(/\?/g, '.');
    return new RegExp(`^${escaped}$`).test(str);
  };
  const sandbox: Record<string, unknown> = { shExpMatch };
  vm.runInNewContext(script, sandbox);
  const fn = sandbox['FindProxyForURL'];
  if (typeof fn !== 'function') {
    throw new Error('PAC script did not define FindProxyForURL');
  }
  return fn as (url: string, host: string) => string;
}

describe('pac-generator validation & sanitization', () => {
  it('validates proxy hosts (hostname, IPv4, IPv6) and rejects invalid/injection inputs', () => {
    expect(validateProxyHost('Proxy.Corp.Internal')).toBe('proxy.corp.internal');
    expect(validateProxyHost('127.0.0.1')).toBe('127.0.0.1');
    expect(validateProxyHost('[::1]')).toBe('::1');
    expect(validateProxyHost('2001:db8::1')).toBe('2001:db8::1');

    expect(() => validateProxyHost('')).toThrow(PacValidationError);
    expect(() => validateProxyHost('http://proxy.local')).toThrow(PacValidationError);
    expect(() => validateProxyHost('999.1.1.1')).toThrow(PacValidationError);
    expect(() => validateProxyHost('01.2.3.4')).toThrow(PacValidationError);
    expect(() => validateProxyHost("evil.com'; return 'PROXY x:1")).toThrow(PacValidationError);
    expect(() => validateProxyHost('proxy.local\nreturn "PROXY x:1";')).toThrow(PacValidationError);
  });

  it('validates TCP port boundaries', () => {
    expect(validateProxyPort(1)).toBe(1);
    expect(validateProxyPort(8080)).toBe(8080);
    expect(validateProxyPort(65535)).toBe(65535);

    expect(() => validateProxyPort(0)).toThrow(PacValidationError);
    expect(() => validateProxyPort(-1)).toThrow(PacValidationError);
    expect(() => validateProxyPort(65536)).toThrow(PacValidationError);
    expect(() => validateProxyPort(80.5)).toThrow(PacValidationError);
    expect(() => validateProxyPort(Number.NaN)).toThrow(PacValidationError);
  });

  it('validates target host patterns and rejects overly broad wildcards', () => {
    expect(validateHostPattern('oncallmanager.ibm.com')).toBe('oncallmanager.ibm.com');
    expect(validateHostPattern('*.OnCallManager.IBM.com')).toBe('*.oncallmanager.ibm.com');
    expect(validateHostPattern('[::1]')).toBe('::1');

    expect(() => validateHostPattern('*')).toThrow(PacValidationError);
    expect(() => validateHostPattern('*.*')).toThrow(PacValidationError);
    expect(() => validateHostPattern('foo.*.ibm.com')).toThrow(PacValidationError);
    expect(() => validateHostPattern('999.1.1.1')).toThrow(PacValidationError);
    expect(() => validateHostPattern('bad host!')).toThrow(PacValidationError);
    expect(() => validateHostPattern('')).toThrow(PacValidationError);
  });

  it('extracts and validates target hostname from HTTP/HTTPS URLs', () => {
    expect(extractTargetHostFromUrl('https://OncallManager.IBM.com/api')).toBe(
      'oncallmanager.ibm.com',
    );
    expect(() => extractTargetHostFromUrl('')).toThrow(PacValidationError);
    expect(() => extractTargetHostFromUrl('not-a-url')).toThrow(PacValidationError);
    expect(() => extractTargetHostFromUrl('ftp://oncallmanager.ibm.com')).toThrow(
      PacValidationError,
    );
  });

  it('escapes quotes, line terminators, HTML chars, and control bytes in JS string literals', () => {
    const escaped = sanitizePacJsString('a"b\'c\\d\ne\rf\tg</script>\u2028\u2029\x01');
    expect(escaped).toBe(
      '"a\\"b\\\'c\\\\d\\ne\\rf\\tg\\u003c\\/script\\u003e\\u2028\\u2029\\u0001"',
    );
  });
});

describe('generateScopedPacScript', () => {
  it('generates correct PAC directives for HTTP, HTTPS, SOCKS4, and SOCKS5 and routes strictly', () => {
    const schemes = [
      ['HTTP', 'PROXY proxy.corp.internal:8080'],
      ['HTTPS', 'HTTPS proxy.corp.internal:8080'],
      ['SOCKS4', 'SOCKS4 proxy.corp.internal:8080'],
      ['SOCKS5', 'SOCKS5 proxy.corp.internal:8080'],
    ] as const;

    for (const [scheme, expectedDirective] of schemes) {
      const generated = generateScopedPacScript({
        scheme,
        proxyHost: 'proxy.corp.internal',
        proxyPort: 8080,
        targetHosts: ['oncallmanager.ibm.com', '*.ocm.ibm.com'],
        bypassHosts: ['bypass.ocm.ibm.com'],
      });

      expect(generated.proxyDirective).toBe(expectedDirective);
      const findProxy = createPacEvaluator(generated.script);

      expect(findProxy('https://oncallmanager.ibm.com/api/v2', 'oncallmanager.ibm.com')).toBe(
        expectedDirective,
      );
      expect(findProxy('https://eu.ocm.ibm.com/api', 'eu.ocm.ibm.com')).toBe(expectedDirective);
      expect(findProxy('https://bypass.ocm.ibm.com/', 'bypass.ocm.ibm.com')).toBe('DIRECT');
      expect(findProxy('https://www.google.com/', 'www.google.com')).toBe('DIRECT');
      expect(findProxy('https://evil-oncallmanager.ibm.com/', 'evil-oncallmanager.ibm.com')).toBe(
        'DIRECT',
      );
      expect(
        findProxy('https://oncallmanager.ibm.com.evil.com/', 'oncallmanager.ibm.com.evil.com'),
      ).toBe('DIRECT');
    }
  });

  it('supports IPv6 proxy host brackets and optional DIRECT fallback', () => {
    const generated = generateScopedPacScript({
      scheme: 'SOCKS5',
      proxyHost: '::1',
      proxyPort: 1080,
      targetHosts: ['127.0.0.1'],
      fallbackDirect: true,
    });

    expect(generated.proxyDirective).toBe('SOCKS5 [::1]:1080; DIRECT');
    const findProxy = createPacEvaluator(generated.script);
    expect(findProxy('http://127.0.0.1:8443/api', '127.0.0.1')).toBe('SOCKS5 [::1]:1080; DIRECT');
    expect(findProxy('http://[::1]:8080/', '[::1]')).toBe('DIRECT');

    // Deduplicates targets & bypasses, skips empty bypass entries, and exposes generatePacScript alias.
    const aliased = generatePacScript({
      scheme: 'HTTP',
      proxyHost: 'proxy.local',
      proxyPort: 3128,
      targetHosts: ['oncallmanager.ibm.com', 'OnCallManager.IBM.com'],
      bypassHosts: ['  ', 'localhost', 'localhost'],
    });
    expect(aliased.targetHosts).toEqual(['oncallmanager.ibm.com']);
    expect(aliased.bypassHosts).toEqual(['localhost']);
  });

  it('rejects empty targetHosts and unsupported schemes', () => {
    expect(() =>
      generateScopedPacScript({
        scheme: 'HTTP',
        proxyHost: '127.0.0.1',
        proxyPort: 8080,
        targetHosts: [],
      }),
    ).toThrow(PacValidationError);

    expect(() =>
      generateScopedPacScript({
        scheme: 'FTP' as 'HTTP',
        proxyHost: '127.0.0.1',
        proxyPort: 8080,
        targetHosts: ['oncallmanager.ibm.com'],
      }),
    ).toThrow(PacValidationError);
  });
});
