import { z } from 'zod';

/**
 * Pattern enforced by IBM On-Call Manager Swagger 2.0 for `/incidentquery/v1/{id}`.
 */
export const INCIDENT_UUID_V1_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const IncidentIdSchema = z
  .string()
  .regex(INCIDENT_UUID_V1_REGEX, 'Incident ID must match IBM OCM UUID v1 format');

export const PrioritySchema = z.preprocess(
  (val) => {
    if (typeof val === 'string' && /^[1-5]$/.test(val.trim())) {
      return Number(val.trim());
    }
    return val;
  },
  z.union([z.literal(1), z.literal(2), z.literal(3), z.literal(4), z.literal(5)]),
);

export const IncidentStateSchema = z.enum([
  'unassigned',
  'assignedToTeam',
  'assignedToIndividual',
  'inProgress',
  'onHold',
  'resolved',
  'closed',
]);

const OptionalNullableStringInnerSchema = z.preprocess(
  (val) => (val === null ? undefined : val),
  z.string().optional(),
);
const OptionalNullableStringSchema = OptionalNullableStringInnerSchema.optional();

function nullableStringWithDefault(fallback: string) {
  return z.preprocess((val) => val ?? fallback, z.string()).default(fallback);
}

/**
 * Coerces IBM OCM optional numeric fields that may arrive as `number`, numeric string
 * (`"12345"`), sentinel string (`"-"` / `""`), `null`, or `undefined`.
 */
export const OptionalCoercedNumberSchema = z
  .preprocess((val) => {
    if (val === null || val === undefined) {
      return undefined;
    }
    if (typeof val === 'number') {
      return Number.isFinite(val) ? val : undefined;
    }
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed === '' || trimmed === '-') {
        return undefined;
      }
      const parsed = Number(trimmed);
      return Number.isFinite(parsed) ? parsed : undefined;
    }
    return undefined;
  }, z.number().optional())
  .optional();

/**
 * Coerces IBM OCM event severity (`number`, numeric string `"100"`, or `null`/missing -> `0`).
 */
export const CoercedSeveritySchema = z
  .preprocess((val) => {
    if (val === null || val === undefined) {
      return 0;
    }
    if (typeof val === 'number') {
      return Number.isFinite(val) ? val : 0;
    }
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed === '' || trimmed === '-') {
        return 0;
      }
      const parsed = Number(trimmed);
      return Number.isFinite(parsed) ? parsed : 0;
    }
    return 0;
  }, z.number())
  .default(0);

/**
 * Coerces boolean flags that IBM OCM may return as `"true"`/`"false"` strings or `null`.
 */
export const OptionalCoercedBooleanSchema = z
  .preprocess((val) => {
    if (val === null || val === undefined) {
      return undefined;
    }
    if (typeof val === 'boolean') {
      return val;
    }
    if (typeof val === 'string') {
      const normalized = val.trim().toLowerCase();
      if (normalized === 'true') {
        return true;
      }
      if (normalized === 'false') {
        return false;
      }
    }
    return undefined;
  }, z.boolean().optional())
  .optional();

export const ResourceSchema = z
  .object({
    name: OptionalNullableStringSchema,
    displayName: OptionalNullableStringSchema,
    type: OptionalNullableStringSchema,
    application: OptionalNullableStringSchema,
    cluster: OptionalNullableStringSchema,
    component: OptionalNullableStringSchema,
    environment: OptionalNullableStringSchema,
    location: OptionalNullableStringSchema,
    service: OptionalNullableStringSchema,
    sourceId: OptionalNullableStringSchema,
    hostname: OptionalNullableStringSchema,
    ipAddress: OptionalNullableStringSchema,
  })
  .loose();

export const TypeSchema = z
  .object({
    eventType: OptionalNullableStringSchema,
    statusOrThreshold: OptionalNullableStringSchema,
  })
  .loose();

export const UrlAndDescriptionSchema = z
  .object({
    url: z.string(),
    description: OptionalNullableStringSchema,
  })
  .loose();

export const RunbookRefSchema = z
  .object({
    name: OptionalNullableStringSchema,
    url: OptionalNullableStringSchema,
    description: OptionalNullableStringSchema,
  })
  .loose();

export const EventSchema = z
  .object({
    id: OptionalNullableStringSchema,
    instanceUuid: OptionalNullableStringSchema,
    deduplicationKey: OptionalNullableStringSchema,
    summary: nullableStringWithDefault(''),
    severity: CoercedSeveritySchema,
    eventState: OptionalNullableStringSchema,
    flapping: OptionalCoercedBooleanSchema,
    acknowledged: OptionalCoercedBooleanSchema,
    resource: z
      .preprocess((val) => (val === null ? undefined : val), ResourceSchema.optional())
      .optional(),
    sender: z
      .preprocess((val) => (val === null ? undefined : val), ResourceSchema.optional())
      .optional(),
    type: z.preprocess((val) => (val === null ? undefined : val), TypeSchema.optional()).optional(),
    runbook: z
      .preprocess(
        (val) => (val === null ? undefined : val),
        z.union([z.string(), z.array(RunbookRefSchema)]).optional(),
      )
      .optional(),
    urls: z
      .preprocess(
        (val) => (val === null ? undefined : val),
        z.array(UrlAndDescriptionSchema).optional(),
      )
      .optional(),
    firstOccurrence: OptionalNullableStringSchema,
    lastOccurrence: OptionalNullableStringSchema,
    occurrenceCount: OptionalCoercedNumberSchema,
    priority: OptionalCoercedNumberSchema,
    incidentUuid: OptionalNullableStringSchema,
    eventsURL: OptionalNullableStringSchema,
  })
  .loose();

export const TimelineEntryTypeSchema = z.enum([
  'created',
  'instance',
  'comment',
  'ownerchange',
  'statechange',
]);

const CoercedTimelineEntryTypeSchema = z.preprocess((val) => {
  if (typeof val === 'string') {
    const parsed = TimelineEntryTypeSchema.safeParse(val);
    if (parsed.success) {
      return parsed.data;
    }
  }
  return 'instance';
}, TimelineEntryTypeSchema);

export const TimelineEntrySchema = z
  .object({
    id: OptionalNullableStringSchema,
    timelineUuid: OptionalNullableStringSchema,
    type: CoercedTimelineEntryTypeSchema,
    timestamp: OptionalNullableStringSchema,
    createdTime: OptionalNullableStringSchema,
    eventid: OptionalNullableStringSchema,
    eventId: OptionalNullableStringSchema,
    description: OptionalNullableStringSchema,
    comment: OptionalNullableStringSchema,
    commentBy: OptionalNullableStringSchema,
    team: OptionalNullableStringSchema,
    owner: OptionalNullableStringSchema,
    newState: OptionalNullableStringSchema,
    oldState: OptionalNullableStringSchema,
    policyName: OptionalNullableStringSchema,
  })
  .loose();

export const IncidentSchema = z
  .object({
    id: z.string().min(1),
    displayId: nullableStringWithDefault(''),
    summary: nullableStringWithDefault(''),
    description: OptionalNullableStringSchema,
    priority: PrioritySchema,
    state: IncidentStateSchema,
    owner: nullableStringWithDefault('-'),
    team: nullableStringWithDefault('-'),
    closedOwner: OptionalNullableStringSchema,
    closedTeam: OptionalNullableStringSchema,
    createdTime: nullableStringWithDefault(''),
    lastChanged: OptionalNullableStringSchema,
    lastStateChange: OptionalNullableStringSchema,
    firstInProgressTime: OptionalNullableStringSchema,
    timeToAcknowledge: OptionalCoercedNumberSchema,
    resolvedTime: OptionalNullableStringSchema,
    timeToResolve: OptionalCoercedNumberSchema,
    lastResolvedTime: OptionalNullableStringSchema,
    escalationTime: OptionalNullableStringSchema,
    eventSources: z
      .preprocess(
        (val) =>
          Array.isArray(val) ? val.filter((item): item is string => typeof item === 'string') : [],
        z.array(z.string()),
      )
      .default([]),
    totalEvents: OptionalCoercedNumberSchema,
    incidentURL: OptionalNullableStringSchema,
    eventsURL: OptionalNullableStringSchema,
    timelineURL: OptionalNullableStringSchema,
    assignedBy: OptionalNullableStringSchema,
    resource: z
      .preprocess((val) => (val === null ? undefined : val), ResourceSchema.optional())
      .optional(),
    urls: z
      .preprocess(
        (val) => (val === null ? undefined : val),
        z.array(UrlAndDescriptionSchema).optional(),
      )
      .optional(),
  })
  .loose();

const AttributeValueStringSchema = z.preprocess(
  (val) => (typeof val === 'number' || typeof val === 'boolean' ? String(val) : val),
  z.string(),
);

const RawAttributeSpecSchema = z
  .object({
    name: z.string().min(1).optional(),
    attribute: z.string().min(1).optional(),
    displayName: z.string().optional(),
    type: z.string().default('string'),
    operators: z.array(z.string()).optional(),
    values: z.array(AttributeValueStringSchema).optional(),
    enumValues: z.array(AttributeValueStringSchema).optional(),
    description: z.string().optional(),
  })
  .loose();

export const AttributeSpecSchema = RawAttributeSpecSchema.refine(
  (spec) => (spec.name ?? spec.attribute) !== undefined,
  { error: 'AttributeSpec must include either "name" or "attribute"' },
).transform((spec) => {
  const canonicalName = spec.name ?? spec.attribute ?? '';
  const values = spec.values ?? spec.enumValues;
  return {
    ...spec,
    name: canonicalName,
    attribute: spec.attribute ?? canonicalName,
    ...(values !== undefined ? { values } : {}),
  };
});

export const AttributeListResponseSchema = z
  .union([
    z.array(AttributeSpecSchema),
    z.object({ attributes: z.array(AttributeSpecSchema) }).loose(),
  ])
  .transform((val) => (Array.isArray(val) ? val : val.attributes));

export const ErrorDetailSchema = z
  .object({
    code: z.string().optional(),
    field: z.string().optional(),
    message: z.string().optional(),
  })
  .loose();

export const ErrorResponseSchema = z
  .object({
    message: z.string().optional(),
    error: z.string().optional(),
    statusCode: z.number().optional(),
    errors: z.array(z.union([z.string(), ErrorDetailSchema])).optional(),
    warnings: z.array(z.union([z.string(), ErrorDetailSchema])).optional(),
  })
  .loose();

export const IncidentV2ResponseSchema = z
  .object({
    incidents: z.array(IncidentSchema).optional(),
    matchedIncidents: z.array(IncidentSchema).optional(),
    totalIncidents: z.number().optional(),
    totalMatches: z.number().optional(),
    hasMore: z.boolean().optional(),
    nextPageToken: z.string().nullable().optional(),
  })
  .loose();

export const IncidentV1ResponseSchema = z.union([
  z.array(IncidentSchema),
  z
    .object({
      incidents: z.array(IncidentSchema).optional(),
      matchedIncidents: z.array(IncidentSchema).optional(),
      totalIncidents: z.number().optional(),
    })
    .loose(),
]);

export const EventsResponseSchema = z
  .union([z.array(EventSchema), z.object({ events: z.array(EventSchema) }).loose()])
  .transform((val) => (Array.isArray(val) ? val : val.events));

export const TimelineResponseSchema = z
  .union([
    z.array(TimelineEntrySchema),
    z.object({ timeline: z.array(TimelineEntrySchema) }).loose(),
  ])
  .transform((val) => (Array.isArray(val) ? val : val.timeline));

export const ThemePreferenceSchema = z.enum(['system', 'dark', 'light']);

export const ProxySchemeSchema = z.enum(['HTTP', 'HTTPS', 'SOCKS4', 'SOCKS5']);

export const ProxyModeSchema = z.enum(['system', 'scoped', 'pac_url', 'reverse']);

export const ProxyConfigSchema = z.discriminatedUnion('mode', [
  z.object({
    mode: z.literal('system'),
  }),
  z.object({
    mode: z.literal('scoped'),
    scheme: ProxySchemeSchema,
    host: z.string().min(1),
    port: z.number().int().min(1).max(65535),
    username: z.string().optional(),
    bypassList: z.array(z.string()).optional(),
  }),
  z.object({
    mode: z.literal('pac_url'),
    pacUrl: z.url(),
  }),
  z.object({
    mode: z.literal('reverse'),
    customBaseUrl: z.url().optional(),
    customHeaderNames: z.array(z.string()).optional(),
  }),
]);

export const EventCombinerSchema = z.enum(['and', 'or']);

export const RuleFieldSchema = z.enum([
  'user',
  'service',
  'priority',
  'team',
  'state',
  'summary',
  'eventSources',
  'severity',
  'flapping',
]);

export const RuleOperatorSchema = z.enum([
  'is',
  'is_not',
  'contains',
  'not_contains',
  'starts_with',
  'fuzzy',
  'regex',
  '<=',
  '>=',
  'in',
  'not_in',
]);

export const RuleCombinatorSchema = z.enum(['ALL', 'ANY', 'AND', 'OR']);

export const RuleValueSchema = z.union([
  z.string(),
  z.number(),
  z.boolean(),
  z.array(z.union([z.string(), z.number(), z.boolean()])),
]);

export type RuleField = z.infer<typeof RuleFieldSchema>;
export type RuleOperator = z.infer<typeof RuleOperatorSchema>;
export type RuleCombinator = z.infer<typeof RuleCombinatorSchema>;
export type RuleValue = string | number | boolean | readonly (string | number | boolean)[];

export interface RuleCondition {
  readonly kind?: 'condition' | undefined;
  readonly id?: string | undefined;
  readonly field: RuleField;
  readonly operator: RuleOperator;
  readonly value: RuleValue;
  readonly negate?: boolean | undefined;
  readonly caseSensitive?: boolean | undefined;
}

export interface RuleGroup {
  readonly kind?: 'group' | undefined;
  readonly id?: string | undefined;
  readonly combinator: RuleCombinator;
  readonly negate?: boolean | undefined;
  readonly items?: readonly (RuleCondition | RuleGroup)[] | undefined;
  readonly conditions?: readonly RuleCondition[] | undefined;
  readonly groups?: readonly RuleGroup[] | undefined;
}

export const RuleConditionSchema: z.ZodType<RuleCondition> = z.object({
  kind: z.literal('condition').optional(),
  id: z.string().optional(),
  field: RuleFieldSchema,
  operator: RuleOperatorSchema,
  value: RuleValueSchema,
  negate: z.boolean().optional(),
  caseSensitive: z.boolean().optional(),
});

export const RuleGroupSchema: z.ZodType<RuleGroup> = z.lazy(() =>
  z.object({
    kind: z.literal('group').optional(),
    id: z.string().optional(),
    combinator: RuleCombinatorSchema,
    negate: z.boolean().optional(),
    items: z.array(z.union([RuleConditionSchema, RuleGroupSchema])).optional(),
    conditions: z.array(RuleConditionSchema).optional(),
    groups: z.array(RuleGroupSchema).optional(),
  }),
);

export const AlertProfileSchema = z.enum([
  'p1_siren',
  'p2_urgent',
  'p3_chime',
  'p4_ping',
  'p5_subtle',
  'none',
]);

export const AlertRuleActionSchema = z.object({
  type: z.enum(['alert', 'suppress']),
  profile: z.union([AlertProfileSchema, z.string()]).optional(),
  focusWindow: z.boolean().optional(),
  notify: z.boolean().optional(),
  sound: z.boolean().optional(),
  reason: z.string().optional(),
});

export const AlertRuleSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  enabled: z.boolean(),
  rootGroup: RuleGroupSchema.optional(),
  group: RuleGroupSchema.optional(),
  action: AlertRuleActionSchema,
});

export const PriorityAlertSettingSchema = z.object({
  notification: z.boolean(),
  siren: z.boolean(),
  soundProfile: AlertProfileSchema,
  focusWindow: z.boolean(),
  reNagMinutes: z.number().int().min(0).max(1440),
});

export const PriorityAlertMatrixSchema = z.object({
  '1': PriorityAlertSettingSchema,
  '2': PriorityAlertSettingSchema,
  '3': PriorityAlertSettingSchema,
  '4': PriorityAlertSettingSchema,
  '5': PriorityAlertSettingSchema,
});

export const ExtensionConfigSchema = z.object({
  apiBaseUrl: z.url().default('https://oncallmanager.ibm.com/api'),
  apiKeyName: z.string().default(''),
  incidentWebUrlTemplate: z.string().default('https://oncallmanager.ibm.com/incidents/{id}'),
  pollIntervalSeconds: z.number().int().min(5).max(300).default(30),
  lookbackHours: z.number().int().min(1).max(720).default(168),
  shiftLabel: z.string().default('Primary until shift handoff'),
  onDuty: z.boolean().default(true),
  lowUrgencyMuted: z.boolean().default(false),
  theme: ThemePreferenceSchema.default('system'),
  proxyConfig: ProxyConfigSchema.default({ mode: 'system' }),
  serverIncidentFilter: z.string().default("state != 'closed' and state != 'resolved'"),
  eventCombiner: EventCombinerSchema.default('and'),
  eventFilters: z.array(z.string()).max(5).default([]),
  alertRules: z.array(AlertRuleSchema).default([]),
  teamAliases: z.record(z.string(), z.string()).default({}),
  priorityAlertMatrix: PriorityAlertMatrixSchema.default({
    '1': {
      notification: true,
      siren: true,
      soundProfile: 'p1_siren',
      focusWindow: true,
      reNagMinutes: 2,
    },
    '2': {
      notification: true,
      siren: true,
      soundProfile: 'p2_urgent',
      focusWindow: false,
      reNagMinutes: 5,
    },
    '3': {
      notification: true,
      siren: true,
      soundProfile: 'p3_chime',
      focusWindow: false,
      reNagMinutes: 15,
    },
    '4': {
      notification: true,
      siren: false,
      soundProfile: 'p4_ping',
      focusWindow: false,
      reNagMinutes: 0,
    },
    '5': {
      notification: false,
      siren: false,
      soundProfile: 'p5_subtle',
      focusWindow: false,
      reNagMinutes: 0,
    },
  }),
  volume: z.number().min(0).max(1).default(0.8),
  watchdogThreshold: z.number().int().min(1).max(20).default(3),
  sessionOnlySecrets: z.boolean().default(false),
});

export const ExtensionSecretsSchema = z.object({
  apiKeyPassword: z.string().default(''),
  proxyPassword: z.string().default(''),
  reverseProxyHeaders: z.record(z.string(), z.string()).default({}),
});

export const ExtensionSecretsPatchSchema = z.object({
  apiKeyPassword: z.string().optional(),
  proxyPassword: z.string().optional(),
  reverseProxyHeaders: z.record(z.string(), z.string()).optional(),
});

export const TriageBucketSchema = z.enum(['triggered', 'acknowledged', 'resolved']);

export const IncidentNoteSchema = z.object({
  id: z.string().min(1),
  createdAt: z.string(),
  text: z.string().min(1),
});

export const LocalIncidentRecordSchema = z.object({
  incident: IncidentSchema,
  triageBucket: TriageBucketSchema,
  localAckedAt: z.string().nullable().default(null),
  localAckedBy: z.string().nullable().optional(),
  snoozedUntil: z.string().nullable().default(null),
  firstSeenAt: z.string(),
  lastAlertedAt: z.string().nullable().default(null),
  lastRenagAt: z.string().nullable().optional(),
  matchedRuleId: z.string().optional(),
  matchedAction: AlertRuleActionSchema.optional(),
  cachedEvents: z.array(EventSchema).optional(),
  cachedEventsLastChanged: z.string().optional(),
  cachedTimeline: z.array(TimelineEntrySchema).optional(),
  cachedTimelineLastChanged: z.string().optional(),
  notes: z.array(IncidentNoteSchema).default([]),
});

export const HttpCacheEntrySchema = z.object({
  queryKey: z.string().min(1),
  etag: z.string().optional(),
  lastModified: z.string().optional(),
  cachedAt: z.string(),
});

export const ErrorCategorySchema = z.enum([
  'auth',
  'proxy_auth',
  'proxy_unreachable',
  'tls',
  'filter_syntax',
  'rate_limit',
  'server',
  'network',
  'schema',
  'unknown',
]);

export const ProxyControlLevelSchema = z.enum([
  'not_controllable',
  'controlled_by_other_extensions',
  'controllable_by_this_extension',
  'controlled_by_this_extension',
]);

export const PollLogEntrySchema = z.object({
  id: z.string().min(1),
  timestamp: z.string(),
  endpoint: z.string(),
  proxyMode: ProxyModeSchema,
  httpStatus: z.number().int().nullable(),
  latencyMs: z.number().nonnegative(),
  incidentCount: z.number().int().nonnegative(),
  ok: z.boolean(),
  notModified: z.boolean().optional(),
  errorCategory: ErrorCategorySchema.optional(),
  errorMessage: z.string().optional(),
});

export const WatchdogStatusSchema = z.enum(['healthy', 'degraded', 'offline', 'auth_error']);

export const OsPlatformSchema = z.enum(['win', 'mac', 'cros', 'linux', 'other']);

export const NotificationPermissionLevelSchema = z.enum(['granted', 'denied']);

export const DesktopDeliveryStatusSchema = z.enum(['untested', 'verified', 'blocked_suspected']);

export const NotificationHealthSchema = z.object({
  chromePermissionLevel: NotificationPermissionLevelSchema.default('granted'),
  hasNotificationsPermission: z.boolean().default(true),
  hasHostPermission: z.boolean().default(true),
  platform: OsPlatformSchema.default('other'),
  desktopDeliveryStatus: DesktopDeliveryStatusSchema.default('untested'),
  lastVerifiedAt: z.string().nullable().optional().default(null),
  checkedAt: z.string().default(''),
  issues: z.array(z.string()).default([]),
});

export const WatchdogStateSchema = z.object({
  status: WatchdogStatusSchema.default('healthy'),
  consecutiveFailures: z.number().int().nonnegative().default(0),
  lastAttemptAt: z.string().nullable().default(null),
  lastSuccessAt: z.string().nullable().default(null),
  lastErrorCategory: ErrorCategorySchema.nullable().default(null),
  lastErrorMessage: z.string().nullable().default(null),
  isPolling: z.boolean().default(false),
  nextPollAt: z.string().nullable().default(null),
  activeAlarmIncidentIds: z.array(z.string()).default([]),
  activeAlarmPriority: PrioritySchema.nullable().default(null),
  sirenPlaying: z.boolean().default(false),
});

export const DiagnosticsResultSchema = z.object({
  ok: z.boolean(),
  latencyMs: z.number().nonnegative(),
  httpStatus: z.number().int().nullable(),
  endpoint: z.string(),
  proxyMode: ProxyModeSchema,
  errorCategory: ErrorCategorySchema.optional(),
  message: z.string(),
  attributeCount: z.number().int().nonnegative().optional(),
  proxyControlStatus: ProxyControlLevelSchema.optional(),
  errors: z.array(z.unknown()).optional(),
});

export const CachedAttributesSchema = z.object({
  incidentAttributes: z.array(AttributeSpecSchema).default([]),
  eventAttributes: z.array(AttributeSpecSchema).default([]),
  fetchedAt: z.string().nullable().default(null),
});

export const ExtensionRuntimeStateSchema = z.object({
  config: ExtensionConfigSchema,
  hasSecrets: z.object({
    apiKeyPassword: z.boolean(),
    proxyPassword: z.boolean(),
  }),
  incidentsById: z.record(z.string(), LocalIncidentRecordSchema),
  watchdog: WatchdogStateSchema,
  notificationHealth: NotificationHealthSchema.prefault({}),
  pollLogs: z.array(PollLogEntrySchema),
  cachedIncidentAttributes: z.array(AttributeSpecSchema),
  cachedEventAttributes: z.array(AttributeSpecSchema),
});

export const ExtensionRequestSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('GET_STATE') }),
  z.object({ type: z.literal('POLL_NOW') }),
  z.object({ type: z.literal('ACK_INCIDENT'), incidentId: z.string().min(1) }),
  z.object({ type: z.literal('RESOLVE_INCIDENT'), incidentId: z.string().min(1) }),
  z.object({
    type: z.literal('SNOOZE_INCIDENT'),
    incidentId: z.string().min(1),
    minutes: z.number().int().min(1).max(1440),
  }),
  z.object({ type: z.literal('SILENCE_ALARM'), incidentId: z.string().min(1).optional() }),
  z.object({ type: z.literal('UPDATE_CONFIG'), config: ExtensionConfigSchema }),
  z.object({ type: z.literal('UPDATE_SECRETS'), secrets: ExtensionSecretsPatchSchema }),
  z.object({
    type: z.literal('TEST_CONNECTION'),
    configOverride: ExtensionConfigSchema.optional(),
    secretsOverride: ExtensionSecretsPatchSchema.optional(),
  }),
  z.object({
    type: z.literal('TEST_PROXY'),
    proxyConfigOverride: ProxyConfigSchema.optional(),
    proxyPasswordOverride: z.string().optional(),
  }),
  z.object({
    type: z.literal('FETCH_INCIDENT_DETAILS'),
    incidentId: z.string().min(1),
    forceRefresh: z.boolean().optional(),
  }),
  z.object({
    type: z.literal('ADD_INCIDENT_NOTE'),
    incidentId: z.string().min(1),
    text: z.string().min(1),
  }),
  z.object({ type: z.literal('TOGGLE_LOW_URGENCY_MUTE'), muted: z.boolean().optional() }),
  z.object({ type: z.literal('TOGGLE_SHIFT_STATUS'), onDuty: z.boolean().optional() }),
  z.object({ type: z.literal('SIMULATE_ALERT'), priority: PrioritySchema.optional() }),
  z.object({
    type: z.literal('PLAY_SIREN'),
    priority: PrioritySchema,
    volume: z.number().min(0).max(1),
    loop: z.boolean().optional(),
  }),
  z.object({ type: z.literal('STOP_SIREN') }),
  z.object({ type: z.literal('CHECK_NOTIFICATION_HEALTH') }),
  z.object({ type: z.literal('RUN_DELIVERY_TEST') }),
  z.object({ type: z.literal('RECORD_DELIVERY_RESULT'), seen: z.boolean() }),
  z.object({ type: z.literal('OPEN_CHROME_NOTIFICATION_SETTINGS') }),
  z.object({ type: z.literal('FAST_POLL_TICK') }),
  z.object({
    type: z.literal('SET_FAST_POLL'),
    intervalMs: z.number().int().positive().nullable(),
  }),
  z.object({
    type: z.literal('VALIDATE_FILTER'),
    incidentFilter: z.string(),
    eventCombiner: EventCombinerSchema.optional(),
    eventFilters: z.array(z.string()).max(5).optional(),
    lookbackHours: z.number().int().min(1).max(720).optional(),
  }),
]);

export const ExtensionResponseSchema = z.discriminatedUnion('ok', [
  z.object({
    ok: z.literal(true),
    type: z.enum([
      'GET_STATE',
      'POLL_NOW',
      'ACK_INCIDENT',
      'RESOLVE_INCIDENT',
      'SNOOZE_INCIDENT',
      'SILENCE_ALARM',
      'UPDATE_CONFIG',
      'UPDATE_SECRETS',
      'TEST_CONNECTION',
      'TEST_PROXY',
      'FETCH_INCIDENT_DETAILS',
      'ADD_INCIDENT_NOTE',
      'TOGGLE_LOW_URGENCY_MUTE',
      'TOGGLE_SHIFT_STATUS',
      'SIMULATE_ALERT',
      'PLAY_SIREN',
      'STOP_SIREN',
      'CHECK_NOTIFICATION_HEALTH',
      'RUN_DELIVERY_TEST',
      'RECORD_DELIVERY_RESULT',
      'OPEN_CHROME_NOTIFICATION_SETTINGS',
      'FAST_POLL_TICK',
      'SET_FAST_POLL',
      'VALIDATE_FILTER',
    ]),
    state: ExtensionRuntimeStateSchema.optional(),
    incidentId: z.string().optional(),
    notificationId: z.string().optional(),
    snoozedUntil: z.string().optional(),
    config: ExtensionConfigSchema.optional(),
    proxyConflict: ProxyControlLevelSchema.optional(),
    diagnostics: DiagnosticsResultSchema.optional(),
    notificationHealth: NotificationHealthSchema.optional(),
    incident: IncidentSchema.optional(),
    events: z.array(EventSchema).optional(),
    timeline: z.array(TimelineEntrySchema).optional(),
    note: IncidentNoteSchema.optional(),
    lowUrgencyMuted: z.boolean().optional(),
    onDuty: z.boolean().optional(),
    intervalMs: z.number().int().positive().nullable().optional(),
    valid: z.boolean().optional(),
    matchedCount: z.number().int().min(0).optional(),
    hasMore: z.boolean().optional(),
    latencyMs: z.number().min(0).optional(),
    httpStatus: z.number().int().optional(),
    message: z.string().optional(),
  }),
  z.object({
    ok: z.literal(false),
    error: z.string(),
    code: ErrorCategorySchema.optional(),
  }),
]);

export interface NormalizedIncidentV2Response {
  readonly incidents: readonly z.infer<typeof IncidentSchema>[];
  readonly hasMore: boolean;
  readonly nextPageToken: string | undefined;
  readonly totalIncidents: number | undefined;
}

/**
 * Normalizes an IBM OCM `/incidentquery/v2` payload, guarding against the Swagger 2.0
 * `incidents` vs. `matchedIncidents` key discrepancy.
 */
export function normalizeIncidentV2Response(
  raw: z.infer<typeof IncidentV2ResponseSchema>,
): NormalizedIncidentV2Response {
  const list = raw.incidents ?? raw.matchedIncidents ?? [];
  const token = raw.nextPageToken ?? undefined;
  const total = raw.totalIncidents ?? raw.totalMatches;
  return {
    incidents: list,
    hasMore: raw.hasMore ?? false,
    nextPageToken: token !== undefined && token.length > 0 ? token : undefined,
    totalIncidents: total,
  };
}

/**
 * Parses and normalizes an untrusted `/incidentquery/v2` JSON payload.
 */
export function parseIncidentV2Response(payload: unknown): NormalizedIncidentV2Response {
  const parsed = IncidentV2ResponseSchema.parse(payload);
  return normalizeIncidentV2Response(parsed);
}

/**
 * Parses and normalizes an untrusted `/incidentquery/v1` JSON payload into a readonly incident list.
 */
export function parseIncidentV1Response(
  payload: unknown,
): readonly z.infer<typeof IncidentSchema>[] {
  const parsed = IncidentV1ResponseSchema.parse(payload);
  if (Array.isArray(parsed)) {
    return parsed;
  }
  return parsed.incidents ?? parsed.matchedIncidents ?? [];
}

/**
 * Builds a fresh default `ExtensionConfig` instance validated by `ExtensionConfigSchema`.
 */
export function createDefaultConfig(): z.infer<typeof ExtensionConfigSchema> {
  return ExtensionConfigSchema.parse({});
}

/**
 * Builds a fresh default `ExtensionSecrets` instance validated by `ExtensionSecretsSchema`.
 */
export function createDefaultSecrets(): z.infer<typeof ExtensionSecretsSchema> {
  return ExtensionSecretsSchema.parse({});
}

/**
 * Builds a fresh default `WatchdogState` instance validated by `WatchdogStateSchema`.
 */
export function createDefaultWatchdogState(): z.infer<typeof WatchdogStateSchema> {
  return WatchdogStateSchema.parse({});
}

/**
 * Builds a fresh default `NotificationHealth` instance validated by `NotificationHealthSchema`.
 */
export function createDefaultNotificationHealth(): z.infer<typeof NotificationHealthSchema> {
  return NotificationHealthSchema.parse({});
}
