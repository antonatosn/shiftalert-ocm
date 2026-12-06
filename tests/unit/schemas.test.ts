import { describe, expect, it } from 'vitest';
import {
  AckBehaviorConfigSchema,
  AckOwnerActionSchema,
  AlertProfileSchema,
  AlertRuleSchema,
  AttributeListResponseSchema,
  AttributeSpecSchema,
  buildEffectiveTeamAliases,
  buildIncidentUpdatePayload,
  CachedGroupsSchema,
  CachedUsersSchema,
  createDefaultAckBehavior,
  createDefaultCachedGroups,
  createDefaultCachedUsers,
  createDefaultConfig,
  createDefaultNotificationHealth,
  createDefaultSecrets,
  createDefaultWatchdogState,
  defaultSoundProfileForPriority,
  deriveIncidentWebUrlTemplate,
  diagnoseIncidentTransitionConflict,
  ErrorResponseSchema,
  EventSchema,
  EventsResponseSchema,
  ExtensionConfigSchema,
  ExtensionRequestSchema,
  ExtensionResponseSchema,
  ExtensionRuntimeStateSchema,
  ExtensionSecretsPatchSchema,
  ExtensionSecretsSchema,
  getAckBehaviorTransitionWarnings,
  GroupsListResponseSchema,
  GroupsSyncStatusSchema,
  HttpCacheEntrySchema,
  INCIDENT_UUID_V1_REGEX,
  IncidentIdSchema,
  IncidentSchema,
  IncidentUpdatePayloadSchema,
  IncidentV1ResponseSchema,
  IncidentV2ResponseSchema,
  inferUserFromApiKey,
  isAllowedApiUrl,
  isAllowedIncidentWebUrlTemplate,
  isLoopbackHostname,
  isLoopingSoundProfile,
  isSafeRecordKey,
  LocalIncidentRecordSchema,
  normalizeApiOrigin,
  normalizeIncidentV2Response,
  NotificationHealthSchema,
  OcmGroupSchema,
  OcmUserSummarySchema,
  OptionalCoercedBooleanSchema,
  OptionalCoercedNumberSchema,
  OptionalSecureApiUrlSchema,
  OsPlatformSchema,
  parseIncidentV1Response,
  parseIncidentV2Response,
  PollLogEntrySchema,
  PriorityAlertSettingSchema,
  PrioritySchema,
  resolveCurrentUserId,
  resolveIncidentWebUrl,
  RuleConditionSchema,
  RuleGroupSchema,
  SecureApiUrlSchema,
  stripRedundantStateFromUpdatePayload,
  SOUND_PROFILE_CATALOG,
  TimelineEntrySchema,
  TimelineResponseSchema,
  toChromeOriginPattern,
  UsersListResponseSchema,
  UsersSyncStatusSchema,
} from '../../src/shared/schemas.js';
import {
  assertNever,
  defaultSoundProfileForPriority as defaultSoundProfileFromTypes,
  getPriorityAlertSetting,
  isLoopingSoundProfile as isLoopingFromTypes,
  SOUND_PROFILE_CATALOG as catalogFromTypes,
  type PlayableAlertProfile,
  type Priority,
  type SoundProfileMetadata,
} from '../../src/shared/types.js';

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
      owner: 'john.doe',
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
    expect(cfg.apiBaseUrl).toBe('');
    expect(cfg.currentUserId).toBe('');
    expect(cfg.incidentWebUrlTemplate).toBe('');
    expect(cfg.pollIntervalSeconds).toBe(30);
    expect(cfg.lookbackHours).toBe(168);
    expect(cfg.sessionOnlySecrets).toBe(false);
    expect(cfg.priorityAlertMatrix['1'].focusWindow).toBe(true);

    const secrets = createDefaultSecrets();
    expect(secrets.apiKeyPassword).toBe('');
    expect(secrets.apiOrigin).toBe('');

    const wd = createDefaultWatchdogState();
    expect(wd.status).toBe('healthy');
    expect(wd.consecutiveFailures).toBe(0);

    const health = createDefaultNotificationHealth();
    expect(health.chromePermissionLevel).toBe('granted');
    expect(health.desktopDeliveryStatus).toBe('untested');
    expect(health.platform).toBe('other');
  });

  it('validates nested Mix-and-Match AlertRule groups, regex conditions, recursion limits, and poll interval bounds', () => {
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

    // M3: regex conditions validated against linear-time RE2 rules at schema parse time
    expect(
      RuleConditionSchema.safeParse({
        field: 'summary',
        operator: 'regex',
        value: '^checkout-db-[0-9]+$',
      }).success,
    ).toBe(true);
    expect(
      RuleConditionSchema.safeParse({
        field: 'summary',
        operator: 'regex',
        value: '(a)\\1',
      }).success,
    ).toBe(false);
    expect(
      RuleConditionSchema.safeParse({
        field: 'summary',
        operator: 'regex',
        value: 'a{1000}',
      }).success,
    ).toBe(false);

    // L4: deep nested RuleGroup recursion rejected
    let deepGroup: Record<string, unknown> = {
      combinator: 'ALL',
      conditions: [{ field: 'priority', operator: 'is', value: 1 }],
    };
    for (let i = 0; i < 15; i += 1) {
      deepGroup = { combinator: 'ALL', groups: [deepGroup] };
    }
    expect(RuleGroupSchema.safeParse(deepGroup).success).toBe(false);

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
        secrets: { apiKeyPassword: 'api-only-secret' },
      }),
    ).toEqual({
      type: 'UPDATE_SECRETS',
      secrets: { apiKeyPassword: 'api-only-secret' },
    });
    expect(
      ExtensionRequestSchema.parse({
        type: 'EXPORT_DIAGNOSTICS',
      }),
    ).toEqual({
      type: 'EXPORT_DIAGNOSTICS',
    });
    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'EXPORT_DIAGNOSTICS',
        diagnosticsJson: '{}',
      }).ok,
    ).toBe(true);
    // M4: reject prototype-property incidentIds in IPC requests
    expect(
      ExtensionRequestSchema.safeParse({ type: 'ACK_INCIDENT', incidentId: 'toString' }).success,
    ).toBe(false);
    expect(
      ExtensionRequestSchema.safeParse({ type: 'FETCH_INCIDENT_DETAILS', incidentId: 'valueOf' })
        .success,
    ).toBe(false);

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

    expect(ExtensionRequestSchema.parse({ type: 'SYNC_GROUPS' })).toEqual({ type: 'SYNC_GROUPS' });
    expect(
      ExtensionRequestSchema.parse({
        type: 'RESOLVE_GROUP',
        query: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
        byId: true,
      }),
    ).toEqual({
      type: 'RESOLVE_GROUP',
      query: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
      byId: true,
    });
    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'SYNC_GROUPS',
        cachedGroups: createDefaultCachedGroups(),
        latencyMs: 25,
      }).ok,
    ).toBe(true);
    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'RESOLVE_GROUP',
        found: true,
        group: { id: 'g1', name: 'payments-sre', label: 'Payments SRE' },
        latencyMs: 18,
        httpStatus: 200,
        message: 'Resolved',
      }).ok,
    ).toBe(true);
  });

  it('parses Groups API payloads, normalizes users, defaults cachedGroups, and builds effective team aliases', () => {
    const groupFromUsersObj = OcmGroupSchema.parse({
      id: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
      name: 'payments-sre',
      label: 'Payments SRE',
      notifyUnassignedShifts: 'true',
      users: { 'john.doe': {}, 'jane.doe': {} },
    });
    expect(groupFromUsersObj.users).toEqual(['john.doe', 'jane.doe']);
    expect(groupFromUsersObj.notifyUnassignedShifts).toBe(true);

    const groupWithNulls = OcmGroupSchema.parse({
      id: null,
      name: 'devops',
      label: null,
      notifyUnassignedShifts: null,
      users: null,
    });
    expect(groupWithNulls.id).toBeUndefined();
    expect(groupWithNulls.label).toBeUndefined();
    expect(groupWithNulls.notifyUnassignedShifts).toBeUndefined();
    expect(groupWithNulls.users).toEqual([]);

    const groupArrayUsers = OcmGroupSchema.parse({
      name: 'network',
      users: ['oncall-lead', 42],
    });
    expect(groupArrayUsers.users).toEqual(['oncall-lead']);

    expect(GroupsListResponseSchema.parse([groupFromUsersObj])).toHaveLength(1);
    expect(GroupsListResponseSchema.parse({ groups: [groupWithNulls] })).toHaveLength(1);

    expect(GroupsSyncStatusSchema.parse('forbidden')).toBe('forbidden');
    const defaultCached = createDefaultCachedGroups();
    expect(defaultCached).toEqual({ groups: [], syncedAt: null, status: 'idle' });
    expect(
      CachedGroupsSchema.parse({ status: 'ok', groups: [groupFromUsersObj] }).groups,
    ).toHaveLength(1);

    const aliases = buildEffectiveTeamAliases(
      [groupFromUsersObj, { id: 'grp-empty-label', name: 'fallback-team', label: '   ' }],
      {
        'a4f98e10-771b-11ef-9c21-0242ac12c210': 'Checkout & Payments (Manual)',
        'custom-uuid': 'Custom Team',
      },
    );
    expect(aliases['payments-sre']).toBe('Payments SRE');
    expect(aliases['a4f98e10-771b-11ef-9c21-0242ac12c210']).toBe('Checkout & Payments (Manual)');
    expect(aliases['grp-empty-label']).toBe('fallback-team');
    expect(aliases['fallback-team']).toBe('fallback-team');
    expect(aliases['custom-uuid']).toBe('Custom Team');

    const runtimeParsed = ExtensionRuntimeStateSchema.parse({
      config: createDefaultConfig(),
      hasSecrets: { apiKeyPassword: false },
      incidentsById: {},
      watchdog: createDefaultWatchdogState(),
      pollLogs: [],
      cachedIncidentAttributes: [],
      cachedEventAttributes: [],
    });
    expect(runtimeParsed.cachedGroups).toEqual(defaultCached);
    expect(runtimeParsed.cachedUsers).toEqual(createDefaultCachedUsers());
  });

  it('validates ACK behavior defaults, IncidentUpdatePayload rules, and buildIncidentUpdatePayload', () => {
    const defaultAck = createDefaultAckBehavior();
    expect(defaultAck).toEqual({
      mode: 'local_only',
      targetState: 'inProgress',
      resolutionCode: '',
      teamAction: 'keep',
      teamId: '',
      ownerAction: 'keep',
      owner: '',
      silenceLocallyOnApiError: false,
    });
    expect(createDefaultConfig().ackBehavior).toEqual(defaultAck);
    expect(AckBehaviorConfigSchema.parse({}).mode).toBe('local_only');

    expect(
      buildIncidentUpdatePayload({
        ...defaultAck,
        mode: 'ibm_update',
        targetState: 'inProgress',
        teamAction: 'assign',
        teamId: ' a4f98e10-771b-11ef-9c21-0242ac12c210 ',
        ownerAction: 'assign',
        owner: ' john.doe@example.com ',
      }),
    ).toEqual({
      ok: true,
      payload: {
        state: 'inProgress',
        team: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
        owner: 'john.doe@example.com',
      },
    });

    expect(
      buildIncidentUpdatePayload({
        ...defaultAck,
        mode: 'ibm_update',
        targetState: 'resolved',
        resolutionCode: 'rejected',
        teamAction: 'clear',
        ownerAction: 'clear',
      }),
    ).toEqual({
      ok: true,
      payload: {
        state: 'resolved',
        resolutionCode: 'rejected',
        team: '-',
        owner: '-',
      },
    });

    // resolutionCode is omitted when targetState is not resolved/closed
    expect(
      buildIncidentUpdatePayload({
        ...defaultAck,
        targetState: 'inProgress',
        resolutionCode: 'rejected',
      }),
    ).toEqual({
      ok: true,
      payload: { state: 'inProgress' },
    });

    expect(
      buildIncidentUpdatePayload({ ...defaultAck, teamAction: 'assign', teamId: '   ' }).ok,
    ).toBe(false);
    expect(
      buildIncidentUpdatePayload({ ...defaultAck, ownerAction: 'assign', owner: '  ' }).ok,
    ).toBe(false);
    expect(
      buildIncidentUpdatePayload({
        ...defaultAck,
        targetState: 'keep',
        teamAction: 'keep',
        ownerAction: 'keep',
      }).ok,
    ).toBe(false);

    // Direct schema strictness & refinements
    expect(IncidentUpdatePayloadSchema.safeParse({}).success).toBe(false);
    expect(
      IncidentUpdatePayloadSchema.safeParse({ state: 'inProgress', resolutionCode: 'rejected' })
        .success,
    ).toBe(false);
    expect(
      IncidentUpdatePayloadSchema.safeParse({ state: 'inProgress', unknownProp: true }).success,
    ).toBe(false);
  });

  it('parses Users API payloads, infers API-key user safely, and validates SYNC_USERS / ACK_INCIDENT contracts', () => {
    const user = OcmUserSummarySchema.parse({
      id: 'john.doe@example.com',
      fullName: 'John Doe',
      emailAddress: 'john.doe@example.com',
      altEmailAddress: null,
      groups: ['a4f98e10-771b-11ef-9c21-0242ac12c210', 123],
      roles: ['Responder', null],
      deletionRequested: 'false',
    });
    expect(user.groups).toEqual(['a4f98e10-771b-11ef-9c21-0242ac12c210']);
    expect(user.roles).toEqual(['Responder']);
    expect(user.deletionRequested).toBe(false);
    expect(user.altEmailAddress).toBeUndefined();

    expect(UsersListResponseSchema.parse([user])).toHaveLength(1);
    expect(UsersListResponseSchema.parse({ users: [user] })).toHaveLength(1);
    expect(UsersSyncStatusSchema.parse('ok')).toBe('ok');
    expect(CachedUsersSchema.parse({ status: 'ok', users: [user] }).users).toHaveLength(1);

    const directory = [
      user,
      {
        id: 'oncall-1@example.com',
        fullName: 'On-Call Primary',
        emailAddress: 'oncall@example.com',
        altEmailAddress: 'oncall.alt@example.org',
      },
      {
        id: 'oncall-2@example.com',
        fullName: 'On-Call Backup',
        emailAddress: 'oncall@partner.org',
      },
    ];

    expect(inferUserFromApiKey('JOHN.DOE@EXAMPLE.COM', directory)).toEqual({
      userId: 'john.doe@example.com',
      fullName: 'John Doe',
      source: 'api_key_exact',
    });
    expect(inferUserFromApiKey('oncall.alt@example.org', directory)).toEqual({
      userId: 'oncall-1@example.com',
      fullName: 'On-Call Primary',
      source: 'api_key_exact',
    });
    expect(inferUserFromApiKey('bot:john.doe@example.com', directory)).toEqual({
      userId: 'john.doe@example.com',
      fullName: 'John Doe',
      source: 'api_key_embedded_email',
    });
    expect(inferUserFromApiKey('tenant-99/john.doe', directory)).toEqual({
      userId: 'john.doe@example.com',
      fullName: 'John Doe',
      source: 'api_key_local_part',
    });
    // Ambiguous local-part ('oncall' matches two users) -> null
    expect(inferUserFromApiKey('oncall', directory)).toBeNull();
    // Tenant/keyId with no match -> null
    expect(inferUserFromApiKey('tenant-99/key-id-abcdef', directory)).toBeNull();
    expect(inferUserFromApiKey('   ', directory)).toBeNull();

    // Group-member fallback when users directory is empty
    const groups = [{ id: 'g1', name: 'payments-sre', users: ['jane.doe@example.com'] }];
    expect(inferUserFromApiKey('jane.doe@example.com', [], groups)).toEqual({
      userId: 'jane.doe@example.com',
      source: 'api_key_exact',
    });
    expect(inferUserFromApiKey('svc:jane.doe@example.com', [], groups)).toEqual({
      userId: 'jane.doe@example.com',
      source: 'api_key_embedded_email',
    });
    expect(inferUserFromApiKey('jane.doe', [], groups)).toEqual({
      userId: 'jane.doe@example.com',
      source: 'api_key_local_part',
    });
    expect(inferUserFromApiKey('oncall-lead@example.com', [], [])).toEqual({
      userId: 'oncall-lead@example.com',
      source: 'api_key_exact',
    });

    expect(ExtensionRequestSchema.parse({ type: 'SYNC_USERS' })).toEqual({ type: 'SYNC_USERS' });
    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'SYNC_USERS',
        cachedUsers: createDefaultCachedUsers(),
        latencyMs: 14,
      }).ok,
    ).toBe(true);
    const sampleState = ExtensionRuntimeStateSchema.parse({
      config: createDefaultConfig(),
      hasSecrets: { apiKeyPassword: false },
      incidentsById: {},
      watchdog: createDefaultWatchdogState(),
      pollLogs: [],
      cachedIncidentAttributes: [],
      cachedEventAttributes: [],
    });
    expect(
      ExtensionResponseSchema.parse({
        ok: true,
        type: 'ACK_INCIDENT',
        incidentId: SAMPLE_UUID,
        state: sampleState,
        ibmUpdated: true,
        warning: 'Optional warning',
      }).ok,
    ).toBe(true);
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

  it('validates SecureApiUrlSchema, strict URLs, origin helpers, L3/L4 stripping, safe IDs, and M4 prototype key blocking', () => {
    expect(isLoopbackHostname('localhost')).toBe(true);
    expect(isLoopbackHostname('127.0.0.1')).toBe(true);
    expect(isLoopbackHostname('[::1]')).toBe(false);
    expect(isLoopbackHostname('ocm.example.com')).toBe(false);

    expect(isAllowedApiUrl('https://ocm.example.com/api')).toBe(true);
    expect(isAllowedApiUrl('http://localhost:8080/api')).toBe(true);
    expect(isAllowedApiUrl('http://127.0.0.1:8080/api')).toBe(true);
    expect(isAllowedApiUrl('http://[::1]:8080/api')).toBe(false);
    expect(isAllowedApiUrl('http://remote.example.com/api')).toBe(false);
    expect(isAllowedApiUrl('https://user:pass@ocm.example.com/api')).toBe(false);
    expect(isAllowedApiUrl('https://ocm.example.com/api?foo=1')).toBe(false);
    expect(isAllowedApiUrl('https://ocm.example.com/api#frag')).toBe(false);
    expect(isAllowedApiUrl('https://ocm.example.com/api\t')).toBe(true);
    expect(isAllowedApiUrl('https://ocm.\texample.com/api')).toBe(false);
    expect(isAllowedApiUrl('https://ocm.example.com/api\n/evil')).toBe(false);
    expect(isAllowedApiUrl('ftp://ocm.example.com/api')).toBe(false);
    expect(isAllowedApiUrl('data:text/plain,hi')).toBe(false);
    expect(isAllowedApiUrl('javascript:alert(1)')).toBe(false);
    expect(isAllowedApiUrl('file:///etc/passwd')).toBe(false);
    expect(isAllowedApiUrl('')).toBe(false);
    expect(isAllowedApiUrl('not-a-url')).toBe(false);

    expect(isAllowedIncidentWebUrlTemplate('')).toBe(true);
    expect(isAllowedIncidentWebUrlTemplate('https://ocm.example.com/incidents/{id}')).toBe(true);
    expect(isAllowedIncidentWebUrlTemplate('https://ocm.example.com/#/incidents/{id}?v=1')).toBe(
      true,
    );
    expect(isAllowedIncidentWebUrlTemplate('http://127.0.0.1:8080/incidents/{id}')).toBe(true);
    expect(isAllowedIncidentWebUrlTemplate('http://remote.example.com/incidents/{id}')).toBe(false);
    expect(isAllowedIncidentWebUrlTemplate('https://user:pass@ocm.example.com/{id}')).toBe(false);
    expect(isAllowedIncidentWebUrlTemplate('javascript:alert({id})')).toBe(false);

    expect(OptionalSecureApiUrlSchema.parse(undefined)).toBe('');
    expect(OptionalSecureApiUrlSchema.parse('')).toBe('');
    expect(OptionalSecureApiUrlSchema.parse('   ')).toBe('');
    expect(OptionalSecureApiUrlSchema.parse(' https://ocm.example.com/api ')).toBe(
      'https://ocm.example.com/api',
    );
    expect(OptionalSecureApiUrlSchema.parse('http://localhost:8080/api')).toBe(
      'http://localhost:8080/api',
    );
    expect(OptionalSecureApiUrlSchema.safeParse('http://remote.example.com/api').success).toBe(
      false,
    );
    expect(OptionalSecureApiUrlSchema.safeParse('ftp://ocm.example.com/api').success).toBe(false);
    expect(OptionalSecureApiUrlSchema.safeParse('javascript:alert(1)').success).toBe(false);
    expect(OptionalSecureApiUrlSchema.safeParse('not-a-url').success).toBe(false);

    expect(SecureApiUrlSchema.safeParse('').success).toBe(false);
    expect(SecureApiUrlSchema.safeParse('http://remote.example.com/api').success).toBe(false);
    expect(SecureApiUrlSchema.parse('https://ocm.example.com/api')).toBe(
      'https://ocm.example.com/api',
    );
    expect(
      ExtensionConfigSchema.safeParse({ apiBaseUrl: 'http://remote.example.com/api' }).success,
    ).toBe(false);
    expect(
      ExtensionConfigSchema.safeParse({
        incidentWebUrlTemplate: 'http://remote.example.com/incidents/{id}',
      }).success,
    ).toBe(false);

    // Canonical origin helpers & bound secret fields
    expect(normalizeApiOrigin('https://OCM.EXAMPLE.COM:8443/api')).toBe(
      'https://ocm.example.com:8443',
    );
    expect(normalizeApiOrigin('http://127.0.0.1:9000/api')).toBe('http://127.0.0.1:9000');
    expect(normalizeApiOrigin('http://remote.example.com/api')).toBeNull();
    expect(normalizeApiOrigin('')).toBeNull();

    expect(toChromeOriginPattern('https://ocm-api.corp.internal:8443/api')).toBe(
      'https://ocm-api.corp.internal/*',
    );
    expect(toChromeOriginPattern('http://127.0.0.1:9000/api')).toBe('http://127.0.0.1/*');
    expect(toChromeOriginPattern('http://remote.example.com/api')).toBeNull();
    expect(toChromeOriginPattern('ftp://example.com')).toBeNull();
    expect(toChromeOriginPattern('not-a-url')).toBeNull();

    expect(createDefaultSecrets()).toEqual({
      apiKeyPassword: '',
      apiOrigin: '',
    });
    expect(
      ExtensionSecretsSchema.parse({
        apiKeyPassword: 'pw',
        apiOrigin: 'https://ocm.example.com',
      }).apiOrigin,
    ).toBe('https://ocm.example.com');
    expect(
      ExtensionSecretsPatchSchema.parse({ apiOrigin: 'https://ocm.example.com' }).apiOrigin,
    ).toBe('https://ocm.example.com');

    // M4/L8: reject all Object.prototype keys on incident IDs & groups; L3/L4: strip unknown bloated server fields
    for (const badId of [
      '__proto__',
      'constructor',
      'prototype',
      ' constructor ',
      'toString',
      'valueOf',
      'hasOwnProperty',
    ]) {
      expect(isSafeRecordKey(badId)).toBe(false);
      expect(IncidentSchema.safeParse({ ...SAMPLE_INCIDENT, id: badId }).success).toBe(false);
      expect(OcmGroupSchema.safeParse({ id: badId, name: 'valid-group' }).success).toBe(false);
      expect(OcmGroupSchema.safeParse({ id: 'g-1', name: badId }).success).toBe(false);
    }

    const strippedAttr = AttributeSpecSchema.parse({
      attribute: 'priority',
      unexpectedBlob: 'strip-me',
    }) as Record<string, unknown>;
    expect('unexpectedBlob' in strippedAttr).toBe(false);

    const strippedIncident = IncidentSchema.parse({
      ...SAMPLE_INCIDENT,
      unexpectedServerBlob: 'should-be-stripped',
      resource: { name: 'db', rawSecretExtra: 'strip-me' },
    }) as Record<string, unknown>;
    expect('unexpectedServerBlob' in strippedIncident).toBe(false);
    expect('rawSecretExtra' in (strippedIncident['resource'] as Record<string, unknown>)).toBe(
      false,
    );

    const strippedEvent = EventSchema.parse({
      summary: 'CPU high',
      severity: 80,
      extraEventField: 'strip-me',
      type: { eventType: 'metric', unknownTypeField: 'strip-me' },
      urls: [{ url: 'https://example.com', extraUrlField: 'strip-me' }],
      runbook: [{ name: 'RB', extraRunbookField: 'strip-me' }],
    }) as Record<string, unknown>;
    expect('extraEventField' in strippedEvent).toBe(false);
    expect('unknownTypeField' in (strippedEvent['type'] as Record<string, unknown>)).toBe(false);

    const strippedTimeline = TimelineEntrySchema.parse({
      type: 'comment',
      extraTlField: 'strip-me',
    }) as Record<string, unknown>;
    expect('extraTlField' in strippedTimeline).toBe(false);

    const strippedGroup = OcmGroupSchema.parse({
      id: 'g-1',
      name: 'payments-sre',
      extraGroupField: 'strip-me',
    }) as Record<string, unknown>;
    expect('extraGroupField' in strippedGroup).toBe(false);

    const strippedUser = OcmUserSummarySchema.parse({
      id: 'john.doe@example.com',
      extraUserField: 'strip-me',
    }) as Record<string, unknown>;
    expect('extraUserField' in strippedUser).toBe(false);

    // M4: reject prototype-polluting & Object.prototype keys in buildEffectiveTeamAliases
    const pollutedManual = JSON.parse(
      '{"__proto__":"bad","constructor":"bad2","prototype":"bad3","toString":"bad4","safe-id":"Safe Team"}',
    ) as Record<string, string>;
    const safeAliases = buildEffectiveTeamAliases(
      [
        { id: 'constructor', name: 'prototype', label: 'Ignored Bad' },
        { id: 'toString', name: 'valueOf', label: 'Ignored Proto' },
        { id: 'g-safe', name: 'sre', label: 'SRE' },
      ],
      pollutedManual,
    );
    expect(Object.hasOwn(safeAliases, '__proto__')).toBe(false);
    expect(Object.hasOwn(safeAliases, 'constructor')).toBe(false);
    expect(Object.hasOwn(safeAliases, 'prototype')).toBe(false);
    expect(Object.hasOwn(safeAliases, 'toString')).toBe(false);
    expect(Object.hasOwn(safeAliases, 'valueOf')).toBe(false);
    expect(safeAliases['safe-id']).toBe('Safe Team');
    expect(safeAliases['g-safe']).toBe('SRE');

    expect(deriveIncidentWebUrlTemplate('https://ocm.example.com/api')).toBe(
      'https://ocm.example.com/incidents/{id}',
    );
    expect(deriveIncidentWebUrlTemplate('https://ocm.example.com/tenant/api/')).toBe(
      'https://ocm.example.com/tenant/incidents/{id}',
    );
    expect(deriveIncidentWebUrlTemplate('https://ocm.example.com/tenant/API/')).toBe(
      'https://ocm.example.com/tenant/incidents/{id}',
    );
    expect(deriveIncidentWebUrlTemplate('https://ocm.example.com')).toBe(
      'https://ocm.example.com/incidents/{id}',
    );
    expect(deriveIncidentWebUrlTemplate('http://localhost:8080/v1/')).toBe(
      'http://localhost:8080/v1/incidents/{id}',
    );
    expect(deriveIncidentWebUrlTemplate('http://remote.example.com/api')).toBe('');
    expect(deriveIncidentWebUrlTemplate('')).toBe('');
    expect(deriveIncidentWebUrlTemplate('   ')).toBe('');
    expect(deriveIncidentWebUrlTemplate('ftp://ocm.example.com/api')).toBe('');
    expect(deriveIncidentWebUrlTemplate('not-a-url')).toBe('');

    expect(
      resolveIncidentWebUrl(
        {
          id: 'id with space',
          displayId: 'INC/42',
          incidentURL: 'https://fallback.example.com/inc/1',
        },
        'https://web.example.com/view/{displayId}?uuid={id}',
        'https://ocm.example.com/api',
      ),
    ).toBe('https://web.example.com/view/INC%2F42?uuid=id%20with%20space');

    // L8: remote cleartext http:// incidentWebUrlTemplate is rejected
    expect(
      resolveIncidentWebUrl({ id: SAMPLE_UUID }, 'http://remote.example.com/incidents/{id}'),
    ).toBeNull();

    expect(
      resolveIncidentWebUrl({ id: SAMPLE_UUID }, 'https://web.example.com/view/{displayId}'),
    ).toBe(`https://web.example.com/view/${SAMPLE_UUID}`);

    expect(
      resolveIncidentWebUrl(
        { id: SAMPLE_UUID, incidentURL: 'https://direct.example.com/incidents/99' },
        '',
        'https://ocm.example.com/api',
      ),
    ).toBe('https://direct.example.com/incidents/99');

    expect(
      resolveIncidentWebUrl({ id: SAMPLE_UUID }, '', 'https://ocm.example.com/tenant/api/'),
    ).toBe(`https://ocm.example.com/tenant/incidents/${SAMPLE_UUID}`);

    expect(
      resolveIncidentWebUrl({ id: SAMPLE_UUID, incidentURL: 'javascript:alert(1)' }, ''),
    ).toBeNull();
    expect(
      resolveIncidentWebUrl({ id: SAMPLE_UUID, incidentURL: '   ' }, 'not-a-valid-url/{id}'),
    ).toBeNull();
    expect(resolveIncidentWebUrl({ id: SAMPLE_UUID }, 'javascript:alert({id})')).toBeNull();
    expect(resolveIncidentWebUrl({ id: SAMPLE_UUID }, '', '')).toBeNull();
    expect(resolveIncidentWebUrl({ id: SAMPLE_UUID }, '   ', 'not-a-url')).toBeNull();
  });

  it('validates AckOwnerActionSchema, resolveCurrentUserId, and current_user ACK payloads', () => {
    expect(AckOwnerActionSchema.parse('keep')).toBe('keep');
    expect(AckOwnerActionSchema.parse('current_user')).toBe('current_user');
    expect(AckOwnerActionSchema.parse('assign')).toBe('assign');
    expect(AckOwnerActionSchema.parse('clear')).toBe('clear');
    expect(AckOwnerActionSchema.safeParse('invalid').success).toBe(false);

    const ackConfig = AckBehaviorConfigSchema.parse({ ownerAction: 'current_user' });
    expect(ackConfig.ownerAction).toBe('current_user');

    const directory = [
      {
        id: 'john.doe@example.com',
        fullName: 'John Doe',
        emailAddress: 'john.doe@example.com',
        altEmailAddress: 'john.doe.alt@example.com',
      },
      {
        id: 'jane.doe@example.com',
        fullName: 'Jane Doe',
        emailAddress: 'jane.doe@example.com',
      },
    ];
    const groups = [{ id: 'g1', name: 'payments-sre', users: ['oncall-lead@example.com'] }];

    // Configured currentUserId matched in directory (via altEmailAddress or id) -> attaches fullName
    expect(
      resolveCurrentUserId(
        { currentUserId: ' JOHN.DOE.ALT@EXAMPLE.COM ', apiKeyName: 'tenant-99/key-id' },
        directory,
      ),
    ).toEqual({
      userId: 'JOHN.DOE.ALT@EXAMPLE.COM',
      fullName: 'John Doe',
      source: 'configured',
    });

    // Configured currentUserId without directory match -> configured source without fullName
    expect(
      resolveCurrentUserId(
        { currentUserId: 'custom.user@example.com', apiKeyName: 'jane.doe@example.com' },
        directory,
      ),
    ).toEqual({
      userId: 'custom.user@example.com',
      source: 'configured',
    });

    // Blank currentUserId falls back to inferUserFromApiKey (users directory & group fallback)
    expect(
      resolveCurrentUserId({ currentUserId: '   ', apiKeyName: 'jane.doe@example.com' }, directory),
    ).toEqual({
      userId: 'jane.doe@example.com',
      fullName: 'Jane Doe',
      source: 'api_key_exact',
    });
    expect(resolveCurrentUserId({ apiKeyName: 'oncall-lead@example.com' }, [], groups)).toEqual({
      userId: 'oncall-lead@example.com',
      source: 'api_key_exact',
    });

    // Neither configured nor inferable -> null
    expect(
      resolveCurrentUserId({ currentUserId: '', apiKeyName: 'tenant-99/key-id-abcdef' }, directory),
    ).toBeNull();

    const defaultAck = createDefaultAckBehavior();
    expect(
      buildIncidentUpdatePayload(
        { ...defaultAck, targetState: 'keep', ownerAction: 'current_user' },
        '  john.doe@example.com  ',
      ),
    ).toEqual({
      ok: true,
      payload: { owner: 'john.doe@example.com' },
    });

    expect(
      buildIncidentUpdatePayload(
        { ...defaultAck, targetState: 'inProgress', ownerAction: 'current_user' },
        null,
      ),
    ).toEqual({
      ok: false,
      error:
        'Set your Current User in Connection & Shift (or Sync Users with a matching API key) to assign to current user.',
    });
    expect(
      buildIncidentUpdatePayload(
        { ...defaultAck, targetState: 'inProgress', ownerAction: 'current_user' },
        '   ',
      ).ok,
    ).toBe(false);
  });

  it('validates expanded siren profiles, SOUND_PROFILE_CATALOG, defaults, looping, and PLAY_SIREN soundProfile', () => {
    const newSirenIds: readonly PlayableAlertProfile[] = [
      'siren_klaxon',
      'siren_european',
      'siren_wail',
      'siren_pager_beep',
      'siren_radar_pulse',
      'siren_airhorn',
    ];
    for (const id of newSirenIds) {
      expect(AlertProfileSchema.parse(id)).toBe(id);
      expect(
        PriorityAlertSettingSchema.parse({
          notification: true,
          siren: true,
          soundProfile: id,
          focusWindow: true,
          reNagMinutes: 2,
        }).soundProfile,
      ).toBe(id);
      expect(
        ExtensionRequestSchema.parse({
          type: 'PLAY_SIREN',
          priority: 1,
          soundProfile: id,
          volume: 0.75,
          loop: true,
        }),
      ).toEqual({
        type: 'PLAY_SIREN',
        priority: 1,
        soundProfile: id,
        volume: 0.75,
        loop: true,
      });
    }

    // Legacy / none values remain valid
    for (const legacy of ['p1_siren', 'p2_urgent', 'p3_chime', 'p4_ping', 'p5_subtle', 'none']) {
      expect(AlertProfileSchema.parse(legacy)).toBe(legacy);
    }
    expect(AlertProfileSchema.safeParse('unknown_siren').success).toBe(false);

    // Catalog completeness: 7 sirens first + 4 chimes/pings = 11 unique playable entries
    expect(SOUND_PROFILE_CATALOG).toHaveLength(11);
    expect(catalogFromTypes).toBe(SOUND_PROFILE_CATALOG);
    const ids = SOUND_PROFILE_CATALOG.map((entry: SoundProfileMetadata) => entry.id);
    expect(new Set(ids).size).toBe(11);

    const sirens = SOUND_PROFILE_CATALOG.slice(0, 7);
    const chimes = SOUND_PROFILE_CATALOG.slice(7);
    expect(sirens.map((s) => s.id)).toEqual(['p1_siren', ...newSirenIds]);
    expect(sirens.every((s) => s.category === 'siren' && s.defaultLoop)).toBe(true);
    expect(chimes.map((c) => c.id)).toEqual(['p2_urgent', 'p3_chime', 'p4_ping', 'p5_subtle']);
    expect(chimes.every((c) => c.category === 'chime')).toBe(true);

    // Priority defaults & looping semantics
    expect(defaultSoundProfileForPriority(1)).toBe('p1_siren');
    expect(defaultSoundProfileForPriority(2)).toBe('p2_urgent');
    expect(defaultSoundProfileForPriority(3)).toBe('p3_chime');
    expect(defaultSoundProfileForPriority(4)).toBe('p4_ping');
    expect(defaultSoundProfileForPriority(5)).toBe('p5_subtle');
    expect(defaultSoundProfileFromTypes(1)).toBe('p1_siren');

    for (const siren of sirens) {
      expect(isLoopingSoundProfile(siren.id)).toBe(true);
    }
    expect(isLoopingSoundProfile('p2_urgent')).toBe(true);
    expect(isLoopingSoundProfile('p3_chime')).toBe(false);
    expect(isLoopingSoundProfile('p4_ping')).toBe(false);
    expect(isLoopingSoundProfile('p5_subtle')).toBe(false);
    expect(isLoopingSoundProfile('none')).toBe(false);
    expect(isLoopingFromTypes('siren_klaxon')).toBe(true);
  });

  it('lints IBM OCM ACK transition warnings, strips redundant state on same-state updates, and diagnoses 409 conflicts', () => {
    const base = { ...createDefaultAckBehavior(), mode: 'ibm_update' as const };

    // local_only produces no warnings
    expect(getAckBehaviorTransitionWarnings(createDefaultAckBehavior())).toEqual([]);

    // Default ibm_update (inProgress + ownerAction: keep) warns about missing owner
    expect(getAckBehaviorTransitionWarnings(base).map((w) => w.code)).toEqual([
      'missing_owner_for_state',
    ]);
    // Assigning owner clears warning
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        ownerAction: 'current_user',
      }),
    ).toEqual([]);
    // Clearing owner on inProgress or assignedToIndividual warns
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        targetState: 'assignedToIndividual',
        ownerAction: 'clear',
      }).map((w) => w.code),
    ).toEqual(['clear_owner_for_state']);

    // assignedToTeam rules
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        targetState: 'assignedToTeam',
        ownerAction: 'current_user',
        teamAction: 'clear',
      }).map((w) => w.code),
    ).toEqual(['owner_with_team_state', 'clear_team_for_team_state']);
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        targetState: 'assignedToTeam',
        ownerAction: 'keep',
        teamAction: 'keep',
      }).map((w) => w.code),
    ).toEqual(['missing_team_for_team_state']);
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        targetState: 'assignedToTeam',
        teamAction: 'assign',
        teamId: 'team-1',
        ownerAction: 'clear',
      }),
    ).toEqual([]);

    // onHold & terminal states & unassigned & keep
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        targetState: 'onHold',
        ownerAction: 'current_user',
      }).map((w) => w.code),
    ).toEqual(['assignment_with_on_hold', 'on_hold_precondition']);
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        targetState: 'resolved',
        teamAction: 'assign',
        teamId: 'team-1',
      }).map((w) => w.code),
    ).toEqual(['assignment_with_terminal_state']);
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        targetState: 'unassigned',
        ownerAction: 'assign',
        owner: 'john.doe@example.com',
      }).map((w) => w.code),
    ).toEqual(['assignment_with_unassigned']);
    expect(
      getAckBehaviorTransitionWarnings({
        ...base,
        targetState: 'keep',
        ownerAction: 'current_user',
      }),
    ).toEqual([]);

    // stripRedundantStateFromUpdatePayload
    expect(
      stripRedundantStateFromUpdatePayload(
        { state: 'assignedToIndividual', owner: 'jane.doe@example.com' },
        'assignedToIndividual',
      ),
    ).toEqual({ owner: 'jane.doe@example.com' });
    expect(
      stripRedundantStateFromUpdatePayload(
        { state: 'assignedToTeam', team: 'team-2' },
        'assignedToTeam',
      ),
    ).toEqual({ team: 'team-2' });
    expect(
      stripRedundantStateFromUpdatePayload(
        { state: 'inProgress', owner: 'jane.doe@example.com' },
        'assignedToTeam',
      ),
    ).toEqual({ state: 'inProgress', owner: 'jane.doe@example.com' });
    expect(stripRedundantStateFromUpdatePayload({ state: 'inProgress' }, 'inProgress')).toEqual({
      state: 'inProgress',
    });
    expect(
      stripRedundantStateFromUpdatePayload(
        { state: 'resolved', resolutionCode: 'rejected', team: '-' },
        'resolved',
      ),
    ).toEqual({ state: 'resolved', resolutionCode: 'rejected', team: '-' });

    // diagnoseIncidentTransitionConflict
    expect(
      diagnoseIncidentTransitionConflict(
        { state: 'inProgress' },
        { state: 'assignedToTeam', owner: '-', team: 'payments-sre' },
      ),
    ).toContain('requires an owner to enter inProgress');
    expect(
      diagnoseIncidentTransitionConflict(
        { state: 'assignedToTeam', owner: 'john.doe@example.com' },
        { state: 'unassigned', owner: '-', team: '-' },
      ),
    ).toContain('rejects assigning an individual owner together with state assignedToTeam');
    expect(
      diagnoseIncidentTransitionConflict(
        { state: 'assignedToTeam' },
        { state: 'unassigned', owner: '-', team: '-' },
      ),
    ).toContain('requires a group (team) to enter assignedToTeam');
    expect(
      diagnoseIncidentTransitionConflict(
        { state: 'onHold', owner: 'john.doe@example.com' },
        { state: 'inProgress', owner: 'john.doe@example.com', team: 'payments-sre' },
      ),
    ).toContain('rejects owner/group changes together with state onHold');
    expect(
      diagnoseIncidentTransitionConflict(
        { state: 'onHold' },
        { state: 'assignedToTeam', owner: '-', team: 'payments-sre' },
      ),
    ).toContain('only allows transitioning to onHold from inProgress');
    expect(
      diagnoseIncidentTransitionConflict(
        { state: 'resolved', owner: 'john.doe@example.com' },
        { state: 'inProgress', owner: 'john.doe@example.com', team: 'payments-sre' },
      ),
    ).toContain('may reject owner/group changes together with state resolved');
    expect(
      diagnoseIncidentTransitionConflict(
        { state: 'unassigned', team: 'payments-sre' },
        { state: 'assignedToTeam', owner: '-', team: 'payments-sre' },
      ),
    ).toContain('rejects assigning an owner or group while transitioning to unassigned');
    expect(
      diagnoseIncidentTransitionConflict(
        { state: 'assignedToIndividual', owner: 'john.doe@example.com' },
        { state: 'assignedToIndividual', owner: 'john.doe@example.com', team: 'payments-sre' },
      ),
    ).toContain('already in state assignedToIndividual');
    expect(
      diagnoseIncidentTransitionConflict(
        { owner: 'john.doe@example.com' },
        { state: 'assignedToTeam', owner: '-', team: 'payments-sre' },
      ),
    ).toBeNull();
  });
});
