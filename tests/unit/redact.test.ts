import { describe, expect, it } from 'vitest';
import {
  buildRedactedDiagnosticsExport,
  REDACTED_VALUE,
  redactObject,
  redactString,
} from '../../src/shared/redact.js';
import {
  createDefaultConfig,
  createDefaultNotificationHealth,
  createDefaultWatchdogState,
} from '../../src/shared/schemas.js';

describe('Secret redaction utilities', () => {
  it('redacts Basic/Bearer auth headers, URL credentials, and literal secrets in strings', () => {
    const raw =
      'Authorization: Basic dXNlcjpzZWNyZXQxMjM= Proxy-Authorization: Bearer tok.abc.def url=https://svc:mySecretPass@proxy.internal:8443';
    const cleaned = redactString(raw, ['mySecretPass', 'extraApiSecret']);

    expect(cleaned).not.toContain('dXNlcjpzZWNyZXQxMjM=');
    expect(cleaned).not.toContain('tok.abc.def');
    expect(cleaned).not.toContain('mySecretPass');
    expect(cleaned).toContain(`Basic ${REDACTED_VALUE}`);
    expect(cleaned).toContain(`Bearer ${REDACTED_VALUE}`);
    expect(cleaned).toContain(`https://svc:${REDACTED_VALUE}@proxy.internal:8443`);
  });

  it('recursively redacts sensitive keys and header maps while keeping non-secret fields intact', () => {
    const payload = {
      apiKeyName: 'sre-oncall-watcher',
      apikey: 'inline-apikey',
      'x-api-key': 'header-api-key',
      authToken: 'tok-123',
      sessionCookie: 'sid=xyz',
      proxyCredential: 'cred-1',
      signing_key: 'sig-123',
      private_key: 'pem-body',
      apiKeyPassword: 'super-secret-password',
      proxyPassword: '',
      reverseProxyHeaders: {
        'X-Relay-Token': 'secret-relay-token',
        'X-Gateway-Auth': 'secret-gw-auth',
      },
      nested: [
        {
          authorization: 'Basic YWRtaW46cGFzcw==',
          sessionOnlySecrets: false,
          note: 'contains super-secret-password in message',
        },
      ],
    };

    const redacted = redactObject(payload, ['super-secret-password']) as Record<string, unknown>;
    expect(redacted['apiKeyName']).toBe(REDACTED_VALUE);
    expect(redacted['apikey']).toBe(REDACTED_VALUE);
    expect(redacted['x-api-key']).toBe(REDACTED_VALUE);
    expect(redacted['authToken']).toBe(REDACTED_VALUE);
    expect(redacted['sessionCookie']).toBe(REDACTED_VALUE);
    expect(redacted['proxyCredential']).toBe(REDACTED_VALUE);
    expect(redacted['signing_key']).toBe(REDACTED_VALUE);
    expect(redacted['private_key']).toBe(REDACTED_VALUE);
    expect(redacted['apiKeyPassword']).toBe(REDACTED_VALUE);
    expect(redacted['proxyPassword']).toBe('');
    expect(redacted['reverseProxyHeaders']).toEqual({
      'X-Relay-Token': REDACTED_VALUE,
      'X-Gateway-Auth': REDACTED_VALUE,
    });

    const nestedArr = redacted['nested'] as Record<string, unknown>[];
    expect(nestedArr[0]?.['authorization']).toBe(REDACTED_VALUE);
    expect(nestedArr[0]?.['sessionOnlySecrets']).toBe(false);
    expect(nestedArr[0]?.['note']).toBe(`contains ${REDACTED_VALUE} in message`);
  });

  it('handles circular references safely', () => {
    const circular: Record<string, unknown> = { ok: true };
    circular['self'] = circular;
    const redacted = redactObject(circular) as Record<string, unknown>;
    expect(redacted['ok']).toBe(true);
    expect(redacted['self']).toBe('[CIRCULAR]');
  });

  it('builds redacted diagnostics export with zero secret leakage and skips prototype keys', () => {
    const config = {
      ...createDefaultConfig(),
      apiKeyName: 'oncall-reader-prod',
    };
    const secrets = {
      apiKeyPassword: 'prod-api-secret-xyz',
      apiOrigin: 'https://ocm.example.com',
    };

    const protoObj = JSON.parse('{"__proto__":{"polluted":true},"ok":"yes"}') as Record<
      string,
      unknown
    >;
    const cleanedProto = redactObject(protoObj) as Record<string, unknown>;
    expect(Object.hasOwn(cleanedProto, '__proto__')).toBe(false);
    expect(cleanedProto['ok']).toBe('yes');

    const report = buildRedactedDiagnosticsExport(
      {
        config,
        secrets,
        extraSecrets: ['extra-draft-token-777'],
        watchdog: {
          ...createDefaultWatchdogState(),
          lastErrorMessage:
            'Failed using Basic cHJvZC1hcGk= and extra-draft-token-777 against https://user:prod-api-secret-xyz@ocm.example.com',
        },
        notificationHealth: createDefaultNotificationHealth(),
        pollLogs: [
          {
            id: 'log-1',
            timestamp: '2026-11-29T16:40:00.000Z',
            endpoint: '/incidentquery/v2',
            httpStatus: 401,
            latencyMs: 120,
            incidentCount: 0,
            ok: false,
            errorCategory: 'auth',
            errorMessage: 'Rejected secret prod-api-secret-xyz for oncall-reader-prod',
          },
        ],
        incidentCounts: { total: 3, triggered: 2, acknowledged: 1, resolved: 0 },
      },
      new Date('2026-11-29T16:45:00.000Z'),
    );

    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain('prod-api-secret-xyz');
    expect(serialized).not.toContain('extra-draft-token-777');
    expect(serialized).not.toContain('oncall-reader-prod');
    expect((report.config as Record<string, unknown>)['apiKeyName']).toBe(REDACTED_VALUE);
    expect(report.exportedAt).toBe('2026-11-29T16:45:00.000Z');
    expect(report.secretsSummary).toEqual({
      apiKeyPasswordConfigured: true,
    });
  });

  it('handles non-plain objects, null/object sensitive values, 2-char secrets, and minimal diagnostics export', () => {
    const timestamp = new Date('2026-11-29T16:45:00.000Z');
    const redacted = redactObject(
      {
        when: timestamp,
        password: null,
        token: undefined,
        secret: { raw: 123 },
        shortTwo: 'ab',
        shortOne: 'x',
        'short-key': 'k',
      },
      ['ab', 'x'],
    ) as Record<string, unknown>;

    expect(redacted['when']).toBe(timestamp);
    expect(redacted['password']).toBeNull();
    expect(redacted['token']).toBeUndefined();
    expect(redacted['secret']).toBe(REDACTED_VALUE);
    expect(redacted['shortTwo']).toBe(REDACTED_VALUE);
    expect(redacted['shortOne']).toBe('x');
    expect(redacted['short-key']).toBe(REDACTED_VALUE);

    const minimalExport = buildRedactedDiagnosticsExport({
      config: createDefaultConfig(),
      watchdog: createDefaultWatchdogState(),
      pollLogs: [],
    });
    expect(minimalExport.secretsSummary).toEqual({
      apiKeyPasswordConfigured: false,
    });
    expect(minimalExport.notificationHealth).toBeUndefined();
    expect(minimalExport.incidentCounts).toBeUndefined();
  });
});
