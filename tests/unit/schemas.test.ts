import { describe, expect, it } from 'vitest';
import {
  AlertRuleSchema,
  AttributeListResponseSchema,
  AttributeSpecSchema,
  createDefaultConfig,
  createDefaultNotificationHealth,
  createDefaultSecrets,
  createDefaultWatchdogState,
  ErrorResponseSchema,
  EventSchema,
  EventsResponseSchema,
  ExtensionConfigSchema,
  ExtensionRequestSchema,
  ExtensionResponseSchema,
  HttpCacheEntrySchema,
  INCIDENT_UUID_V1_REGEX,
  IncidentIdSchema,
  IncidentSchema,
  IncidentV1ResponseSchema,
  IncidentV2ResponseSchema,
  LocalIncidentRecordSchema,
  normalizeIncidentV2Response,
  NotificationHealthSchema,
  OptionalCoercedBooleanSchema,
  OptionalCoercedNumberSchema,
  OsPlatformSchema,
  parseIncidentV1Response,
  parseIncidentV2Response,
  PollLogEntrySchema,
  PrioritySchema,
  ProxyConfigSchema,
  TimelineEntrySchema,
  TimelineResponseSchema,
} from '../../src/shared/schemas.js';
import { assertNever, getPriorityAlertSetting, type Priority } from '../../src/shared/types.js';

const SAMPLE_UUID = 'a8f12e40-771b-11ef-9c21-0242ac120001';

const SAMPLE_INCIDENT = {
  id: SAMPLE_UUID,
  displayId: 'INC-94821',
  summary: 'Checkout DB connection pool exhausted',
  priority: 1,
  state: 'unassigned',
  owner: '-',
  team: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
  createdTime: '2026-11-29T16:30:15.000Z',
  eventSources: ['Prometheus', 'Envoy'],
};

describe('IBM Swagger 2.0 schemas', () => {
  it('validates UUID v1 pattern for single-incident lookups', () => {
    expect(INCIDENT_UUID_V1_REGEX.test(SAMPLE_UUID)).toBe(true);
    expect(IncidentIdSchema.safeParse(SAMPLE_UUID).success).toBe(true);
    expect(IncidentIdSchema.safeParse('not-a-uuid').success).toBe(false);
    expect(IncidentIdSchema.safeParse('a8f12e40-771b-41ef-9c21-0242ac120001').success).toBe(false);
  });

  it('validates Priority 1-5 from numbers and numeric strings', () => {
    expect(PrioritySchema.parse(1)).toBe(1);
    expect(PrioritySchema.parse('3')).toBe(3);
    expect(PrioritySchema.safeParse(0).success).toBe(false);
    expect(PrioritySchema.safeParse(6).success).toBe(false);
    expect(PrioritySchema.safeParse('9').success).toBe(false);
  });

  it('parses Incident and applies safe defaults for owner, team, displayId, eventSources', () => {
    const minimal = IncidentSchema.parse({
      id: SAMPLE_UUID,
      summary: 'Minimal incident',
      priority: 2,
      state: 'assignedToTeam',
      createdTime: '2026-11-29T16:00:00.000Z',
    });
    expect(minimal.owner).toBe('-');
    expect(minimal.team).toBe('-');
    expect(minimal.displayId).toBe('');
    expect(minimal.eventSources).toEqual([]);
  });

  it('accepts both `incidents` and `matchedIncidents` on IncidentV2Response and normalizes', () => {
    const withIncidents = parseIncidentV2Response({
      incidents: [SAMPLE_INCIDENT],
      hasMore: true,
      nextPageToken: 'page-2',
      totalIncidents: 12,
    });
    expect(withIncidents.incidents).toHaveLength(1);
    expect(withIncidents.hasMore).toBe(true);
    expect(withIncidents.nextPageToken).toBe('page-2');
    expect(withIncidents.totalIncidents).toBe(12);

    const withMatched = parseIncidentV2Response({
      matchedIncidents: [SAMPLE_INCIDENT],
      hasMore: false,
      nextPageToken: null,
      totalMatches: 1,
    });
    expect(withMatched.incidents).toHaveLength(1);
    expect(withMatched.incidents[0]?.displayId).toBe('INC-94821');
    expect(withMatched.hasMore).toBe(false);
    expect(withMatched.nextPageToken).toBeUndefined();
    expect(withMatched.totalIncidents).toBe(1);

    const empty = normalizeIncidentV2Response(
      IncidentV2ResponseSchema.parse({ hasMore: false, nextPageToken: '' }),
    );
    expect(empty.incidents).toEqual([]);
    expect(empty.nextPageToken).toBeUndefined();
  });

  it('parses IncidentV1Response as array or wrapped object', () => {
    expect(parseIncidentV1Response([SAMPLE_INCIDENT])).toHaveLength(1);
    expect(parseIncidentV1Response({ matchedIncidents: [SAMPLE_INCIDENT] })).toHaveLength(1);
    expect(IncidentV1ResponseSchema.safeParse({ incidents: [SAMPLE_INCIDENT] }).success).toBe(true);
  });

  it('parses Event, TimelineEntry, AttributeSpec, and ErrorResponse payloads', () => {
    const event = EventSchema.parse({
      instanceUuid: 'evt-1',
      summary: 'pgbouncer_pool_waiting_clients > 250',
      severity: 100,
      eventState: 'open',
      flapping: true,
      resource: {
        name: 'checkout-db',
        displayName: 'Checkout PostgreSQL',
        type: 'postgres',
        application: 'checkout',
      },
      type: { eventType: 'threshold', statusOrThreshold: '> 250' },
      runbook: [{ name: 'Failover', url: 'https://runbooks.internal/db' }],
      urls: [{ url: 'https://grafana.internal/d/1', description: 'Dashboard' }],
    });
    expect(event.flapping).toBe(true);
    expect(EventsResponseSchema.parse([event])).toHaveLength(1);
    expect(EventsResponseSchema.parse({ events: [event] })).toHaveLength(1);

    const tl = TimelineEntrySchema.parse({
      timelineUuid: 'tl-1',
      type: 'ownerchange',
      timestamp: '2026-11-29T16:32:18.000Z',
      team: 'payments-sre',
      owner: 'anton.k',
    });
    expect(TimelineResponseSchema.parse([tl])).toHaveLength(1);
    expect(TimelineResponseSchema.parse({ timeline: [tl] })).toHaveLength(1);

    const attrFromSwagger = AttributeSpecSchema.parse({
      attribute: 'priority',
      operators: ['==', '<='],
      type: 'integer',
      values: [1, 2, 3],
    });
    expect(attrFromSwagger.name).toBe('priority');
    expect(attrFromSwagger.attribute).toBe('priority');
    expect(attrFromSwagger.values).toEqual(['1', '2', '3']);

    expect(AttributeSpecSchema.safeParse({ type: 'string' }).success).toBe(false);
    expect(AttributeListResponseSchema.parse([attrFromSwagger])).toHaveLength(1);
    expect(AttributeListResponseSchema.parse({ attributes: [attrFromSwagger] })).toHaveLength(1);

    const errResp = ErrorResponseSchema.parse({
      message: 'Bad filter syntax',
      errors: [{ code: 'BAD_FILTER', message: 'Parentheses are not allowed' }],
    });
    expect(errResp.errors).toHaveLength(1);
  });

  it('coerces real-world IBM OCM wire quirks (string/dash numbers, null strings, string booleans, unknown timeline types)', () => {
    expect(OptionalCoercedNumberSchema.parse('12345')).toBe(12345);
    expect(OptionalCoercedNumberSchema.parse(' 42 ')).toBe(42);
    expect(OptionalCoercedNumberSchema.parse('-')).toBeUndefined();
    expect(OptionalCoercedNumberSchema.parse('')).toBeUndefined();
    expect(OptionalCoercedNumberSchema.parse(null)).toBeUndefined();
    expect(OptionalCoercedNumberSchema.parse('N/A')).toBeUndefined();
    expect(OptionalCoercedNumberSchema.parse(Number.NaN)).toBeUndefined();

    expect(OptionalCoercedBooleanSchema.parse('true')).toBe(true);
    expect(OptionalCoercedBooleanSchema.parse(' FALSE ')).toBe(false);
    expect(OptionalCoercedBooleanSchema.parse(null)).toBeUndefined();
    expect(OptionalCoercedBooleanSchema.parse('unknown')).toBeUndefined();

    const realWorldResponse = parseIncidentV2Response({
      incidents: [
        {
          id: SAMPLE_UUID,
          displayId: null,
          summary: null,
          description: null,
          priority: '2',
          state: 'assignedToTeam',
          owner: null,
          team: null,
          closedOwner: null,
          closedTeam: null,
          createdTime: null,
          lastChanged: null,
          lastStateChange: null,
          firstInProgressTime: null,
          timeToAcknowledge: '-',
          resolvedTime: null,
          timeToResolve: '',
          lastResolvedTime: null,
          escalationTime: null,
          eventSources: null,
          totalEvents: '7',
          incidentURL: null,
          eventsURL: null,
          timelineURL: null,
          assignedBy: null,
          resource: null,
          urls: null,
        },
        {
          id: 'b8f12e40-771b-11ef-9c21-0242ac120002',
          summary: 'Real numeric string fields',
          priority: 1,
          state: 'inProgress',
          timeToAcknowledge: '12345',
          timeToResolve: '67890',
          totalEvents: '-',
          eventSources: ['Prometheus'],
        },
      ],
    });

    expect(realWorldResponse.incidents).toHaveLength(2);
    const first = realWorldResponse.incidents[0];
    expect(first?.displayId).toBe('');
    expect(first?.summary).toBe('');
    expect(first?.owner).toBe('-');
    expect(first?.team).toBe('-');
    expect(first?.createdTime).toBe('');
    expect(first?.timeToAcknowledge).toBeUndefined();
    expect(first?.timeToResolve).toBeUndefined();
    expect(first?.totalEvents).toBe(7);
    expect(first?.eventSources).toEqual([]);

    const second = realWorldResponse.incidents[1];
    expect(second?.timeToAcknowledge).toBe(12345);
    expect(second?.timeToResolve).toBe(67890);
    expect(second?.totalEvents).toBeUndefined();

    const quirkyEvent = EventSchema.parse({
      summary: null,
      severity: '100',
      flapping: 'true',
      acknowledged: 'false',
      occurrenceCount: '4',
      priority: '-',
      resource: { name: null, application: null },
      urls: null,
      runbook: null,
    });
    expect(quirkyEvent.summary).toBe('');
    expect(quirkyEvent.severity).toBe(100);
    expect(quirkyEvent.flapping).toBe(true);
    expect(quirkyEvent.acknowledged).toBe(false);
    expect(quirkyEvent.occurrenceCount).toBe(4);
    expect(quirkyEvent.priority).toBeUndefined();

    const nullSeverityEvent = EventSchema.parse({ summary: 'Missing sev', severity: null });
    expect(nullSeverityEvent.severity).toBe(0);
    const dashSeverityEvent = EventSchema.parse({ summary: 'Dash sev', severity: '-' });
    expect(dashSeverityEvent.severity).toBe(0);

    const undocumentedTimeline = TimelineEntrySchema.parse({
      type: 'policy_escalation',
      description: 'Escalated to L2 primary',
      comment: null,
      commentBy: null,
    });
    expect(undocumentedTimeline.type).toBe('instance');
    expect(undocumentedTimeline.description).toBe('Escalated to L2 primary');
  });
});

describe('Extension config, rules, notification health, and IPC schemas', () => {
  it('builds valid defaults for config, secrets, watchdog, and notificationHealth', () => {
    const cfg = createDefaultConfig();
    expect(cfg.apiBaseUrl).toBe('https://oncallmanager.ibm.com/api');
    expect(cfg.pollIntervalSeconds).toBe(30);
    expect(cfg.lookbackHours).toBe(168);
    expect(cfg.proxyConfig.mode).toBe('system');
    expect(cfg.sessionOnlySecrets).toBe(false);
    expect(cfg.priorityAlertMatrix['1'].focusWindow).toBe(true);

    const secrets = createDefaultSecrets();
    expect(secrets.apiKeyPassword).toBe('');
    expect(secrets.proxyPassword).toBe('');
    expect(secrets.reverseProxyHeaders).toEqual({});

    const wd = createDefaultWatchdogState();
    expect(wd.status).toBe('healthy');
    expect(wd.consecutiveFailures).toBe(0);

    const health = createDefaultNotificationHealth();
    expect(health.chromePermissionLevel).toBe('granted');
    expect(health.desktopDeliveryStatus).toBe('untested');
    expect(health.platform).toBe('other');
  });

  it('validates nested Mix-and-Match AlertRule groups and all ProxyConfig modes', () => {
    const rule = AlertRuleSchema.parse({
      id: 'rule-1',
      name: 'Critical Checkout',
      enabled: true,
      action: { type: 'alert', profile: 'p1_siren', focusWindow: true },
      rootGroup: {
        combinator: 'ALL',
        conditions: [{ field: 'priority', operator: '<=', value: 2 }],
        groups: [
          {
            combinator: 'ANY',
            conditions: [
              { field: 'service', operator: 'contains', value: 'checkout' },
              { field: 'team', operator: 'is', value: 'Payments SRE' },
            ],
          },
        ],
      },
    });
    expect(rule.rootGroup?.groups).toHaveLength(1);

    expect(
      ProxyConfigSchema.parse({
        mode: 'scoped',
        scheme: 'SOCKS5',
        host: '127.0.0.1',
        port: 1080,
      }).mode,
    ).toBe('scoped');
    expect(
      ProxyConfigSchema.parse({ mode: 'pac_url', pacUrl: 'https://pac.corp.internal/proxy.pac' })
        .mode,
    ).toBe('pac_url');
    expect(
      ProxyConfigSchema.parse({
        mode: 'reverse',
        customBaseUrl: 'https://relay.corp.internal/api',
        customHeaderNames: ['X-Relay-Token'],
      }).mode,
    ).toBe('reverse');

    expect(
      ExtensionConfigSchema.safeParse({
        pollIntervalSeconds: 5,
      }).success,
    ).toBe(true);
    expect(
      ExtensionConfigSchema.safeParse({
        pollIntervalSeconds: 4, // below 5s fast-polling minimum
      }).success,
    ).toBe(false);
    expect(
      ExtensionConfigSchema.safeParse({
        pollIntervalSeconds: 301, // above 300s ceiling
      }).success,
    ).toBe(false);
  });

  it('validates LocalIncidentRecord, NotificationHealth, and ExtensionRequest/Response unions', () => {
    const record = LocalIncidentRecordSchema.parse({
      incident: SAMPLE_INCIDENT,
      triageBucket: 'triggered',
      firstSeenAt: '2026-11-29T16:30:15.000Z',
      cachedEventsLastChanged: '2026-11-29T16:30:20.000Z',
      cachedTimelineLastChanged: '2026-11-29T16:30:20.000Z',
      notes: [{ id: 'n-1', createdAt: '2026-11-29T16:31:00.000Z', text: 'Investigating' }],
    });
    expect(record.localAckedAt).toBeNull();
    expect(record.snoozedUntil).toBeNull();
    expect(record.cachedEventsLastChanged).toBe('2026-11-29T16:30:20.000Z');
    expect(record.cachedTimelineLastChanged).toBe('2026-11-29T16:30:20.000Z');

    const logEntry = PollLogEntrySchema.parse({
      id: 'log-304',
      timestamp: '2026-11-29T18:30:00.000Z',
      endpoint: '/incidentquery/v2',
      proxyMode: 'system',
      httpStatus: 304,
      latencyMs: 12,
      incidentCount: 2,
      ok: true,
      notModified: true,
    });
    expect(logEntry.notModified).toBe(true);

    const httpCache = HttpCacheEntrySchema.parse({
      queryKey: 'v2:default',
      etag: 'W/"rev-42"',
      lastModified: 'Sun, 29 Nov 2026 18:30:00 GMT',
      cachedAt: '2026-11-29T18:30:00.000Z',
    });
    expect(httpCache.etag).toBe('W/"rev-42"');

    expect(OsPlatformSchema.parse('win')).toBe('win');
    expect(OsPlatformSchema.parse('mac')).toBe('mac');
    expect(OsPlatformSchema.parse('cros')).toBe('cros');

    const health = NotificationHealthSchema.parse({
      chromePermissionLevel: 'denied',
      hasNotificationsPermission: true,
      hasHostPermission: true,
      platform: 'win',
      desktopDeliveryStatus: 'blocked_suspected',
      lastVerifiedAt: null,
      checkedAt: '2026-11-29T16:50:00.000Z',
      issues: ['Windows Focus Assist may suppress toast popups'],
    });
    expect(health.issues).toHaveLength(1);

    expect(ExtensionRequestSchema.parse({ type: 'GET_STATE' }).type).toBe('GET_STATE');
    expect(ExtensionRequestSchema.parse({ type: 'CHECK_NOTIFICATION_HEALTH' }).type).toBe(
      'CHECK_NOTIFICATION_HEALTH',
    );
    expect(ExtensionRequestSchema.parse({ type: 'RUN_DELIVERY_TEST' }).type).toBe(
      'RUN_DELIVERY_TEST',
    );
    const deliveryReq = ExtensionRequestSchema.parse({
      type: 'RECORD_DELIVERY_RESULT',
      seen: true,
    });
    expect(deliveryReq).toEqual({ type: 'RECORD_DELIVERY_RESULT', seen: true });
    expect(ExtensionRequestSchema.parse({ type: 'OPEN_CHROME_NOTIFICATION_SETTINGS' }).type).toBe(
      'OPEN_CHROME_NOTIFICATION_SETTINGS',
    );
    expect(ExtensionRequestSchema.parse({ type: 'FAST_POLL_TICK' }).type).toBe('FAST_POLL_TICK');
    expect(
      ExtensionRequestSchema.parse({
        type: 'VALIDATE_FILTER',
        incidentFilter: "state != 'closed'",
        eventCombiner: 'and',
        eventFilters: ['severity >= "major"'],
        lookbackHours: 24,
      }).type,
    ).toBe('VALIDATE_FILTER');
    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'VALIDATE_FILTER',
        valid: true,
        matchedCount: 4,
        hasMore: false,
        latencyMs: 38,
        httpStatus: 200,
        message: 'Filter accepted by IBM OCM',
      }).ok,
    ).toBe(true);
    expect(ExtensionRequestSchema.parse({ type: 'SET_FAST_POLL', intervalMs: 5000 })).toEqual({
      type: 'SET_FAST_POLL',
      intervalMs: 5000,
    });
    expect(ExtensionRequestSchema.parse({ type: 'SET_FAST_POLL', intervalMs: null })).toEqual({
      type: 'SET_FAST_POLL',
      intervalMs: null,
    });
    expect(
      ExtensionRequestSchema.parse({
        type: 'UPDATE_SECRETS',
        secrets: { proxyPassword: 'proxy-only-secret' },
      }),
    ).toEqual({
      type: 'UPDATE_SECRETS',
      secrets: { proxyPassword: 'proxy-only-secret' },
    });

    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'FAST_POLL_TICK',
      }).ok,
    ).toBe(true);
    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'SET_FAST_POLL',
        intervalMs: 5000,
      }).ok,
    ).toBe(true);

    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'CHECK_NOTIFICATION_HEALTH',
        notificationHealth: health,
      }).ok,
    ).toBe(true);
    expect(
      ExtensionResponseSchema.parse({
        ok: false,
        error: 'Unauthorized',
        code: 'auth',
      }).ok,
    ).toBe(false);
  });

  it('handles priority matrix lookup and assertNever', () => {
    const matrix = createDefaultConfig().priorityAlertMatrix;
    for (const p of [1, 2, 3, 4, 5] as const satisfies readonly Priority[]) {
      expect(getPriorityAlertSetting(matrix, p)).toBeDefined();
    }
    expect(() => getPriorityAlertSetting(matrix, 99 as Priority)).toThrow(
      'Unexpected discriminated union member',
    );
    expect(() => assertNever('oops' as never, 'custom fail')).toThrow('custom fail');
  });
});
