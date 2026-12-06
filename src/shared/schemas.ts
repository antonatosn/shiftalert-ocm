import { z } from 'zod';
import { isSafeRegexPattern } from './rule-engine.js';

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

export const MAX_URL_LENGTH = 2048;
export const MAX_RULE_GROUP_DEPTH = 12;
export const MAX_RULE_GROUP_NODES = 200;

// eslint-disable-next-line no-control-regex
const ASCII_CONTROL_CHAR_REGEX = /[\u0000-\u001F\u007F]/;

export const FORBIDDEN_RECORD_KEYS: ReadonlySet<string> = new Set<string>([
  '__proto__',
  'constructor',
  'prototype',
  ...Object.getOwnPropertyNames(Object.prototype),
]);

/**
 * Returns `true` when `key` is non-empty and not an `Object.prototype` / prototype-polluting key.
 */
export function isSafeRecordKey(key: string): boolean {
  const trimmed = key.trim();
  return (
    trimmed.length > 0 && !FORBIDDEN_RECORD_KEYS.has(key) && !FORBIDDEN_RECORD_KEYS.has(trimmed)
  );
}

/**
 * Safely reads an own property from a dictionary, returning `undefined` for missing or
 * prototype-inherited keys (`__proto__`, `constructor`, `prototype`, `toString`, `valueOf`, etc.).
 */
export function getOwnRecordValue<T>(
  record: Readonly<Record<string, T>> | undefined,
  key: string,
): T | undefined {
  if (record === undefined || !isSafeRecordKey(key) || !Object.hasOwn(record, key)) {
    return undefined;
  }
  return record[key];
}

export const SafeIncidentIdSchema = z
  .string()
  .min(1)
  .max(256)
  .refine(isSafeRecordKey, { error: 'Invalid incident ID.' });

/**
 * Returns `true` for loopback hostnames where local HTTP test harnesses may run
 * (aligned 1:1 with `manifest.json` `optional_host_permissions`).
 */
export function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return normalized === 'localhost' || normalized === '127.0.0.1';
}

/**
 * Returns `true` when `raw` parses as an `https:` URL on any host, or an `http:` URL
 * strictly targeting a loopback host (`localhost`, `127.0.0.1`), with no embedded credentials,
 * query string, fragment, or ASCII control characters.
 */
export function isAllowedApiUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_URL_LENGTH ||
    ASCII_CONTROL_CHAR_REGEX.test(trimmed)
  ) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    if (
      parsed.username.length > 0 ||
      parsed.password.length > 0 ||
      parsed.search.length > 0 ||
      parsed.hash.length > 0
    ) {
      return false;
    }
    if (parsed.protocol === 'https:') {
      return true;
    }
    if (parsed.protocol === 'http:') {
      return isLoopbackHostname(parsed.hostname);
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Returns `true` when `raw` is empty or expands to a valid `https:` (or loopback `http:`)
 * incident web UI URL without embedded credentials or ASCII control characters.
 */
export function isAllowedIncidentWebUrlTemplate(raw: string): boolean {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return true;
  }
  if (trimmed.length > MAX_URL_LENGTH || ASCII_CONTROL_CHAR_REGEX.test(trimmed)) {
    return false;
  }
  try {
    const candidate = trimmed
      .replaceAll('{id}', 'placeholder-id')
      .replaceAll('{displayId}', 'INC-1');
    const parsed = new URL(candidate);
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      return false;
    }
    if (parsed.protocol === 'https:') {
      return true;
    }
    if (parsed.protocol === 'http:') {
      return isLoopbackHostname(parsed.hostname);
    }
    return false;
  } catch {
    return false;
  }
}

export const SecureApiUrlSchema = z.string().trim().max(MAX_URL_LENGTH).refine(isAllowedApiUrl, {
  error: 'Must use https:// (or http://localhost / http://127.0.0.1 for local testing).',
});

export const OptionalSecureApiUrlSchema = z
  .string()
  .trim()
  .max(MAX_URL_LENGTH)
  .refine((val) => val.length === 0 || isAllowedApiUrl(val), {
    error: 'Must use https:// (or http://localhost / http://127.0.0.1 for local testing).',
  })
  .default('');

export const OptionalIncidentWebUrlTemplateSchema = z
  .string()
  .trim()
  .max(MAX_URL_LENGTH)
  .refine(isAllowedIncidentWebUrlTemplate, {
    error:
      'Incident Web UI URL template must use https:// (or http://localhost / http://127.0.0.1) with no embedded credentials.',
  })
  .default('');

/**
 * Normalizes an allowed API URL to its `origin`, returning `null` if blank, malformed, or disallowed.
 */
export function normalizeApiOrigin(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!isAllowedApiUrl(trimmed)) {
    return null;
  }
  return new URL(trimmed).origin;
}

/**
 * Converts an allowed API URL into a Chrome MV3 host match pattern (`scheme://hostname/*`, without port),
 * returning `null` if blank, malformed, or using a disallowed scheme/origin.
 */
export function toChromeOriginPattern(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!isAllowedApiUrl(trimmed)) {
    return null;
  }
  const parsed = new URL(trimmed);
  return `${parsed.protocol}//${parsed.hostname}/*`;
}

export const ResourceSchema = z.object({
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
});

export const TypeSchema = z.object({
  eventType: OptionalNullableStringSchema,
  statusOrThreshold: OptionalNullableStringSchema,
});

export const UrlAndDescriptionSchema = z.object({
  url: z.string(),
  description: OptionalNullableStringSchema,
});

export const RunbookRefSchema = z.object({
  name: OptionalNullableStringSchema,
  url: OptionalNullableStringSchema,
  description: OptionalNullableStringSchema,
});

export const EventSchema = z.object({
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
});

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

export const TimelineEntrySchema = z.object({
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
});

export const IncidentSchema = z.object({
  id: SafeIncidentIdSchema,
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
});

const AttributeValueStringSchema = z.preprocess(
  (val) => (typeof val === 'number' || typeof val === 'boolean' ? String(val) : val),
  z.string(),
);

const RawAttributeSpecSchema = z.object({
  name: z.string().min(1).optional(),
  attribute: z.string().min(1).optional(),
  displayName: z.string().optional(),
  type: z.string().default('string'),
  operators: z.array(z.string()).optional(),
  values: z.array(AttributeValueStringSchema).optional(),
  enumValues: z.array(AttributeValueStringSchema).optional(),
  description: z.string().optional(),
});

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

export const ErrorDetailSchema = z.object({
  code: z.string().optional(),
  field: z.string().optional(),
  message: z.string().optional(),
});

export const ErrorResponseSchema = z.object({
  message: z.string().optional(),
  error: z.string().optional(),
  statusCode: z.number().optional(),
  errors: z.array(z.union([z.string(), ErrorDetailSchema])).optional(),
  warnings: z.array(z.union([z.string(), ErrorDetailSchema])).optional(),
});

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
  z.string().max(1000),
  z.number(),
  z.boolean(),
  z.array(z.union([z.string().max(1000), z.number(), z.boolean()])).max(200),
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

export const RuleConditionSchema: z.ZodType<RuleCondition> = z
  .object({
    kind: z.literal('condition').optional(),
    id: z.string().max(128).optional(),
    field: RuleFieldSchema,
    operator: RuleOperatorSchema,
    value: RuleValueSchema,
    negate: z.boolean().optional(),
    caseSensitive: z.boolean().optional(),
  })
  .refine(
    (cond) =>
      cond.operator !== 'regex' ||
      (typeof cond.value === 'string' && isSafeRegexPattern(cond.value)),
    {
      error:
        'Regex condition value must be a valid linear-time RE2 pattern (1-200 chars, no backreferences/lookarounds or excessive repeats).',
    },
  );

function isWithinRuleGroupLimits(
  group: RuleGroup,
  maxDepth = MAX_RULE_GROUP_DEPTH,
  maxNodes = MAX_RULE_GROUP_NODES,
): boolean {
  let visitedNodes = 0;
  const stack: { readonly node: RuleGroup; readonly depth: number }[] = [{ node: group, depth: 1 }];

  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) {
      break;
    }
    if (current.depth > maxDepth) {
      return false;
    }
    visitedNodes += 1;
    if (visitedNodes > maxNodes) {
      return false;
    }
    if (current.node.items !== undefined) {
      for (const item of current.node.items) {
        if ('combinator' in item) {
          stack.push({ node: item, depth: current.depth + 1 });
        } else {
          visitedNodes += 1;
          if (visitedNodes > maxNodes) {
            return false;
          }
        }
      }
    }
    if (current.node.conditions !== undefined) {
      visitedNodes += current.node.conditions.length;
      if (visitedNodes > maxNodes) {
        return false;
      }
    }
    if (current.node.groups !== undefined) {
      for (const child of current.node.groups) {
        stack.push({ node: child, depth: current.depth + 1 });
      }
    }
  }

  return true;
}

const BaseRuleGroupSchema: z.ZodType<RuleGroup> = z.lazy(() =>
  z.object({
    kind: z.literal('group').optional(),
    id: z.string().max(128).optional(),
    combinator: RuleCombinatorSchema,
    negate: z.boolean().optional(),
    items: z
      .array(z.union([RuleConditionSchema, BaseRuleGroupSchema]))
      .max(MAX_RULE_GROUP_NODES)
      .optional(),
    conditions: z.array(RuleConditionSchema).max(MAX_RULE_GROUP_NODES).optional(),
    groups: z.array(BaseRuleGroupSchema).max(MAX_RULE_GROUP_NODES).optional(),
  }),
);

export const RuleGroupSchema: z.ZodType<RuleGroup> = BaseRuleGroupSchema.refine(
  (group) => isWithinRuleGroupLimits(group),
  {
    error: `Alert rule group exceeds nesting depth (${String(MAX_RULE_GROUP_DEPTH)}) or node count (${String(MAX_RULE_GROUP_NODES)}) limits.`,
  },
);

export const AlertProfileSchema = z.enum([
  'p1_siren',
  'siren_klaxon',
  'siren_european',
  'siren_wail',
  'siren_pager_beep',
  'siren_radar_pulse',
  'siren_airhorn',
  'p2_urgent',
  'p3_chime',
  'p4_ping',
  'p5_subtle',
  'none',
]);

export type PlayableAlertProfile = Exclude<z.infer<typeof AlertProfileSchema>, 'none'>;

export interface SoundProfileMetadata {
  readonly id: PlayableAlertProfile;
  readonly label: string;
  readonly category: 'siren' | 'chime';
  readonly description: string;
  readonly defaultLoop: boolean;
}

export const SOUND_PROFILE_CATALOG: readonly SoundProfileMetadata[] = [
  {
    id: 'p1_siren',
    label: 'Classic Two-Tone Siren',
    category: 'siren',
    description: 'Alternating high/low two-tone square-wave alarm',
    defaultLoop: true,
  },
  {
    id: 'siren_klaxon',
    label: 'Submarine Klaxon',
    category: 'siren',
    description: 'Low brassy sawtooth dive-horn pulse',
    defaultLoop: true,
  },
  {
    id: 'siren_european',
    label: 'Hi-Lo European Siren',
    category: 'siren',
    description: 'Crisp alternating 660Hz / 500Hz emergency tone',
    defaultLoop: true,
  },
  {
    id: 'siren_wail',
    label: 'Rising Sweep Wail',
    category: 'siren',
    description: 'Continuous rising and falling frequency sweep',
    defaultLoop: true,
  },
  {
    id: 'siren_pager_beep',
    label: 'Classic On-Call Pager',
    category: 'siren',
    description: 'Rapid quad high-frequency pager chirp bursts',
    defaultLoop: true,
  },
  {
    id: 'siren_radar_pulse',
    label: 'Red-Alert Radar Pulse',
    category: 'siren',
    description: 'Piercing double-ping sonar pulse cadence',
    defaultLoop: true,
  },
  {
    id: 'siren_airhorn',
    label: 'Emergency Airhorn',
    category: 'siren',
    description: 'Dual detuned sawtooth stadium airhorn blast',
    defaultLoop: true,
  },
  {
    id: 'p2_urgent',
    label: 'Urgent 3-Note Chime',
    category: 'chime',
    description: 'Escalating three-note triangle urgency triad',
    defaultLoop: true,
  },
  {
    id: 'p3_chime',
    label: 'Double Chime',
    category: 'chime',
    description: 'Gentle two-note alert reminder chime',
    defaultLoop: false,
  },
  {
    id: 'p4_ping',
    label: 'Single Crisp Ping',
    category: 'chime',
    description: 'Clean single tone ping for medium/low alerts',
    defaultLoop: false,
  },
  {
    id: 'p5_subtle',
    label: 'Subtle Low Ping',
    category: 'chime',
    description: 'Soft low-frequency ping for informational updates',
    defaultLoop: false,
  },
];

/**
 * Returns the default playable sound profile for a priority level (1–5).
 */
export function defaultSoundProfileForPriority(
  priority: z.infer<typeof PrioritySchema>,
): PlayableAlertProfile {
  switch (priority) {
    case 1:
      return 'p1_siren';
    case 2:
      return 'p2_urgent';
    case 3:
      return 'p3_chime';
    case 4:
      return 'p4_ping';
    case 5:
      return 'p5_subtle';
  }
}

/**
 * Returns `true` when the sound profile loops continuously until silenced.
 */
export function isLoopingSoundProfile(profile: z.infer<typeof AlertProfileSchema>): boolean {
  const entry = SOUND_PROFILE_CATALOG.find((item) => item.id === profile);
  return entry?.defaultLoop ?? false;
}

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

export const AckModeSchema = z.enum(['local_only', 'ibm_update']);

export const AckFieldActionSchema = z.enum(['keep', 'assign', 'clear']);

export const AckOwnerActionSchema = z.enum(['keep', 'current_user', 'assign', 'clear']);

export const AckTargetStateSchema = z.enum([
  'keep',
  'unassigned',
  'assignedToTeam',
  'assignedToIndividual',
  'inProgress',
  'onHold',
  'resolved',
  'closed',
]);

export const IncidentResolutionCodeSchema = z.enum(['', 'rejected']);

export const AckBehaviorConfigSchema = z.object({
  mode: AckModeSchema.default('local_only'),
  targetState: AckTargetStateSchema.default('inProgress'),
  resolutionCode: IncidentResolutionCodeSchema.default(''),
  teamAction: AckFieldActionSchema.default('keep'),
  teamId: z.string().default(''),
  ownerAction: AckOwnerActionSchema.default('keep'),
  owner: z.string().default(''),
  silenceLocallyOnApiError: z.boolean().default(false),
});

/**
 * Builds a fresh default `AckBehaviorConfig` instance validated by `AckBehaviorConfigSchema`.
 */
export function createDefaultAckBehavior(): z.infer<typeof AckBehaviorConfigSchema> {
  return AckBehaviorConfigSchema.parse({});
}

export const IncidentUpdatePayloadSchema = z
  .object({
    state: IncidentStateSchema.optional(),
    resolutionCode: IncidentResolutionCodeSchema.optional(),
    owner: z.string().optional(),
    team: z.string().optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.state !== undefined ||
      data.resolutionCode !== undefined ||
      data.owner !== undefined ||
      data.team !== undefined,
    { error: 'Incident update payload must specify at least one property.' },
  )
  .refine(
    (data) =>
      data.resolutionCode === undefined || data.state === 'resolved' || data.state === 'closed',
    { error: 'resolutionCode is only allowed when state is resolved or closed.' },
  );

export type IncidentUpdatePayloadBuildResult =
  | { readonly ok: true; readonly payload: z.infer<typeof IncidentUpdatePayloadSchema> }
  | { readonly ok: false; readonly error: string };

/**
 * Compiles an `AckBehaviorConfig` into a Swagger-valid `POST /api/incimgmt/v1/{id}` payload.
 */
export function buildIncidentUpdatePayload(
  ackBehavior: Readonly<z.infer<typeof AckBehaviorConfigSchema>>,
  resolvedCurrentUserId?: string | null,
): IncidentUpdatePayloadBuildResult {
  const payload: {
    state?: z.infer<typeof IncidentStateSchema>;
    resolutionCode?: z.infer<typeof IncidentResolutionCodeSchema>;
    team?: string;
    owner?: string;
  } = {};

  if (ackBehavior.targetState !== 'keep') {
    payload.state = ackBehavior.targetState;
    if (
      (ackBehavior.targetState === 'resolved' || ackBehavior.targetState === 'closed') &&
      ackBehavior.resolutionCode.length > 0
    ) {
      payload.resolutionCode = ackBehavior.resolutionCode;
    }
  }

  if (ackBehavior.teamAction === 'assign') {
    const trimmedTeam = ackBehavior.teamId.trim();
    if (trimmedTeam.length === 0) {
      return {
        ok: false,
        error: 'Select or enter a target group ID when "Assign to group" is enabled.',
      };
    }
    payload.team = trimmedTeam;
  } else if (ackBehavior.teamAction === 'clear') {
    payload.team = '-';
  }

  if (ackBehavior.ownerAction === 'current_user') {
    const trimmedCurrentUser = resolvedCurrentUserId?.trim() ?? '';
    if (trimmedCurrentUser.length === 0) {
      return {
        ok: false,
        error:
          'Set your Current User in Connection & Shift (or Sync Users with a matching API key) to assign to current user.',
      };
    }
    payload.owner = trimmedCurrentUser;
  } else if (ackBehavior.ownerAction === 'assign') {
    const trimmedOwner = ackBehavior.owner.trim();
    if (trimmedOwner.length === 0) {
      return {
        ok: false,
        error: 'Select or enter a target user ID when "Assign to user" is enabled.',
      };
    }
    payload.owner = trimmedOwner;
  } else if (ackBehavior.ownerAction === 'clear') {
    payload.owner = '-';
  }

  if (payload.state === undefined && payload.team === undefined && payload.owner === undefined) {
    return {
      ok: false,
      error: 'Choose at least one field to update in IBM On-Call Manager (state, group, or user).',
    };
  }

  return {
    ok: true,
    payload: IncidentUpdatePayloadSchema.parse(payload),
  };
}

export type AckTransitionWarningCode =
  | 'missing_owner_for_state'
  | 'clear_owner_for_state'
  | 'owner_with_team_state'
  | 'clear_team_for_team_state'
  | 'missing_team_for_team_state'
  | 'assignment_with_on_hold'
  | 'on_hold_precondition'
  | 'assignment_with_terminal_state'
  | 'assignment_with_unassigned';

export interface AckTransitionWarning {
  readonly code: AckTransitionWarningCode;
  readonly message: string;
}

/**
 * Checks an `AckBehaviorConfig` against IBM On-Call Manager's `POST /api/incimgmt/v1/{id}`
 * state-transition rules and returns actionable warnings for combinations that can fail with HTTP 409.
 */
export function getAckBehaviorTransitionWarnings(
  ackBehavior: Readonly<z.infer<typeof AckBehaviorConfigSchema>>,
): readonly AckTransitionWarning[] {
  if (ackBehavior.mode !== 'ibm_update') {
    return [];
  }

  const warnings: AckTransitionWarning[] = [];
  switch (ackBehavior.targetState) {
    case 'inProgress':
    case 'assignedToIndividual': {
      if (ackBehavior.ownerAction === 'keep') {
        warnings.push({
          code: 'missing_owner_for_state',
          message: `IBM OCM requires an owner to enter ${ackBehavior.targetState}. For unassigned or team-queue incidents (owner "-"), select "Assign to current user" or "Assign to specific user" to avoid HTTP 409 Bad state transition.`,
        });
      } else if (ackBehavior.ownerAction === 'clear') {
        warnings.push({
          code: 'clear_owner_for_state',
          message: `Clearing owner ("-") while transitioning to ${ackBehavior.targetState} is rejected by IBM OCM (HTTP 409).`,
        });
      }
      break;
    }
    case 'assignedToTeam': {
      if (ackBehavior.ownerAction === 'current_user' || ackBehavior.ownerAction === 'assign') {
        warnings.push({
          code: 'owner_with_team_state',
          message:
            'Assigning an individual owner together with state assignedToTeam can be rejected by IBM OCM (HTTP 409); leave owner unset or clear it ("-").',
        });
      }
      if (ackBehavior.teamAction === 'clear') {
        warnings.push({
          code: 'clear_team_for_team_state',
          message:
            'Clearing group ("-") while transitioning to assignedToTeam is rejected by IBM OCM (HTTP 409).',
        });
      } else if (ackBehavior.teamAction === 'keep') {
        warnings.push({
          code: 'missing_team_for_team_state',
          message:
            'Moving an unassigned incident to assignedToTeam requires a group ID; select "Assign to group" if incidents may have no team.',
        });
      }
      break;
    }
    case 'onHold': {
      if (ackBehavior.ownerAction !== 'keep' || ackBehavior.teamAction !== 'keep') {
        warnings.push({
          code: 'assignment_with_on_hold',
          message:
            'IBM OCM rejects owner/group changes in the same request as state onHold (HTTP 409). Leave group and owner unchanged.',
        });
      }
      warnings.push({
        code: 'on_hold_precondition',
        message:
          'IBM OCM only allows transitioning to onHold from an inProgress incident (otherwise returns HTTP 409).',
      });
      break;
    }
    case 'resolved':
    case 'closed': {
      if (ackBehavior.ownerAction !== 'keep' || ackBehavior.teamAction !== 'keep') {
        warnings.push({
          code: 'assignment_with_terminal_state',
          message: `IBM OCM may reject owner/group changes in the same request as state ${ackBehavior.targetState} (HTTP 409). Leave group and owner unchanged.`,
        });
      }
      break;
    }
    case 'unassigned': {
      if (
        ackBehavior.ownerAction === 'assign' ||
        ackBehavior.ownerAction === 'current_user' ||
        ackBehavior.teamAction === 'assign'
      ) {
        warnings.push({
          code: 'assignment_with_unassigned',
          message:
            'Assigning a group or owner while setting state to unassigned conflicts with IBM OCM state rules (HTTP 409).',
        });
      }
      break;
    }
    case 'keep':
      break;
  }

  return warnings;
}

/**
 * Strips a redundant `state` property when updating `owner`/`team` on an incident
 * already in that same IBM OCM state (avoids HTTP 409 no-op state transition errors).
 */
export function stripRedundantStateFromUpdatePayload(
  payload: Readonly<z.infer<typeof IncidentUpdatePayloadSchema>>,
  currentState: z.infer<typeof IncidentStateSchema>,
): z.infer<typeof IncidentUpdatePayloadSchema> {
  if (
    payload.state !== undefined &&
    payload.state === currentState &&
    payload.resolutionCode === undefined &&
    (payload.owner !== undefined || payload.team !== undefined)
  ) {
    const next: { owner?: string; team?: string } = {};
    if (payload.owner !== undefined) {
      next.owner = payload.owner;
    }
    if (payload.team !== undefined) {
      next.team = payload.team;
    }
    return IncidentUpdatePayloadSchema.parse(next);
  }
  return payload;
}

/**
 * Returns a specific remediation hint when an IBM OCM `POST /api/incimgmt/v1/{id}` request
 * fails with HTTP 409 Conflict against a known current incident state/owner/team.
 */
export function diagnoseIncidentTransitionConflict(
  payload: Readonly<z.infer<typeof IncidentUpdatePayloadSchema>>,
  current: Readonly<{
    state: z.infer<typeof IncidentStateSchema>;
    owner: string;
    team: string;
  }>,
): string | null {
  const hasCurrentOwner = current.owner.trim().length > 0 && current.owner.trim() !== '-';
  const hasCurrentTeam = current.team.trim().length > 0 && current.team.trim() !== '-';
  const targetState = payload.state;

  if (targetState === 'inProgress' || targetState === 'assignedToIndividual') {
    if (payload.owner === '-' || (payload.owner === undefined && !hasCurrentOwner)) {
      return `IBM OCM requires an owner to enter ${targetState} (current owner is "-"). Set Owner assignment in Options -> Alerts & Audio.`;
    }
  } else if (targetState === 'assignedToTeam') {
    if (payload.owner !== undefined && payload.owner !== '-') {
      return 'IBM OCM rejects assigning an individual owner together with state assignedToTeam.';
    }
    if (payload.team === '-' || (payload.team === undefined && !hasCurrentTeam)) {
      return 'IBM OCM requires a group (team) to enter assignedToTeam (current team is "-"). Set Group assignment in Options -> Alerts & Audio.';
    }
  } else if (targetState === 'onHold') {
    if (payload.owner !== undefined || payload.team !== undefined) {
      return 'IBM OCM rejects owner/group changes together with state onHold. Leave group and owner unchanged in Options -> Alerts & Audio.';
    }
    if (current.state !== 'inProgress') {
      return `IBM OCM only allows transitioning to onHold from inProgress (current state is ${current.state}).`;
    }
  } else if (targetState === 'resolved' || targetState === 'closed') {
    if (payload.owner !== undefined || payload.team !== undefined) {
      return `IBM OCM may reject owner/group changes together with state ${targetState}. Leave group and owner unchanged in Options -> Alerts & Audio.`;
    }
  } else if (targetState === 'unassigned') {
    if (
      (payload.owner !== undefined && payload.owner !== '-') ||
      (payload.team !== undefined && payload.team !== '-')
    ) {
      return 'IBM OCM rejects assigning an owner or group while transitioning to unassigned.';
    }
  }

  if (targetState !== undefined && current.state === targetState) {
    return `Incident is already in state ${current.state} on IBM OCM.`;
  }

  return null;
}

export const ExtensionConfigSchema = z.object({
  apiBaseUrl: OptionalSecureApiUrlSchema,
  apiKeyName: z.string().max(512).default(''),
  currentUserId: z.string().max(512).default(''),
  incidentWebUrlTemplate: OptionalIncidentWebUrlTemplateSchema,
  pollIntervalSeconds: z.number().int().min(5).max(300).default(30),
  lookbackHours: z.number().int().min(1).max(720).default(168),
  shiftLabel: z.string().max(256).default('Primary until shift handoff'),
  onDuty: z.boolean().default(true),
  lowUrgencyMuted: z.boolean().default(false),
  theme: ThemePreferenceSchema.default('system'),
  serverIncidentFilter: z.string().max(4000).default("state != 'closed' and state != 'resolved'"),
  eventCombiner: EventCombinerSchema.default('and'),
  eventFilters: z.array(z.string().max(2000)).max(5).default([]),
  alertRules: z.array(AlertRuleSchema).max(100).default([]),
  teamAliases: z
    .record(z.string().max(256), z.string().max(256))
    .refine(
      (aliases) => {
        const keys = Object.keys(aliases);
        return keys.length <= 500 && keys.every(isSafeRecordKey);
      },
      { error: 'teamAliases exceeds 500 entries or contains reserved/invalid keys.' },
    )
    .default({}),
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
  ackBehavior: AckBehaviorConfigSchema.default(createDefaultAckBehavior),
});

export const ExtensionSecretsSchema = z.object({
  apiKeyPassword: z.string().max(4096).default(''),
  apiOrigin: z.string().max(MAX_URL_LENGTH).default(''),
});

export const ExtensionSecretsPatchSchema = z.object({
  apiKeyPassword: z.string().max(4096).optional(),
  apiOrigin: z.string().max(MAX_URL_LENGTH).optional(),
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
  'tls',
  'filter_syntax',
  'rate_limit',
  'server',
  'network',
  'schema',
  'unknown',
]);

export const PollLogEntrySchema = z.object({
  id: z.string().min(1),
  timestamp: z.string(),
  endpoint: z.string(),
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
  errorCategory: ErrorCategorySchema.optional(),
  message: z.string(),
  attributeCount: z.number().int().nonnegative().optional(),
  errors: z.array(z.unknown()).optional(),
});

export const CachedAttributesSchema = z.object({
  incidentAttributes: z.array(AttributeSpecSchema).default([]),
  eventAttributes: z.array(AttributeSpecSchema).default([]),
  fetchedAt: z.string().nullable().default(null),
});

const OptionalNormalizedUsersSchema = z
  .preprocess((val) => {
    if (val === undefined) {
      return undefined;
    }
    if (val === null) {
      return [];
    }
    if (Array.isArray(val)) {
      return val.filter((item): item is string => typeof item === 'string');
    }
    if (typeof val === 'object') {
      return Object.keys(val);
    }
    return undefined;
  }, z.array(z.string()).optional())
  .optional();

export const OcmGroupSchema = z
  .object({
    id: OptionalNullableStringSchema,
    name: z.string().min(1).refine(isSafeRecordKey, { error: 'Invalid group name.' }),
    label: OptionalNullableStringSchema,
    notifyUnassignedShifts: OptionalCoercedBooleanSchema,
    users: OptionalNormalizedUsersSchema,
  })
  .refine(
    (group) => group.id === undefined || group.id.trim().length === 0 || isSafeRecordKey(group.id),
    { error: 'Invalid group ID.' },
  );

export const GroupsListResponseSchema = z
  .union([z.array(OcmGroupSchema), z.object({ groups: z.array(OcmGroupSchema) }).loose()])
  .transform((val) => (Array.isArray(val) ? val : val.groups));

export const GroupsSyncStatusSchema = z.enum(['idle', 'ok', 'forbidden', 'error']);

export const CachedGroupsSchema = z.object({
  groups: z.array(OcmGroupSchema).default([]),
  syncedAt: z.string().nullable().default(null),
  status: GroupsSyncStatusSchema.default('idle'),
  errorMessage: z.string().nullable().optional(),
});

/**
 * Builds a fresh default `CachedGroups` instance validated by `CachedGroupsSchema`.
 */
export function createDefaultCachedGroups(): z.infer<typeof CachedGroupsSchema> {
  return CachedGroupsSchema.parse({});
}

/**
 * Derives an effective team alias map from synced IBM OCM groups (`id` and `name` mapped
 * to `label?.trim() || name`), allowing explicit `manualAliases` to override synced defaults
 * while rejecting prototype-polluting and `Object.prototype` keys.
 */
export function buildEffectiveTeamAliases(
  cachedGroups: readonly {
    readonly id?: string | undefined;
    readonly name: string;
    readonly label?: string | undefined;
  }[],
  manualAliases: Readonly<Record<string, string>>,
): Record<string, string> {
  const effective: Record<string, string> = {};
  for (const group of cachedGroups) {
    const trimmedLabel = group.label?.trim();
    const display =
      trimmedLabel !== undefined && trimmedLabel.length > 0 ? trimmedLabel : group.name;
    if (isSafeRecordKey(group.name)) {
      effective[group.name] = display;
    }
    if (group.id !== undefined && group.id.trim().length > 0 && isSafeRecordKey(group.id)) {
      effective[group.id] = display;
    }
  }
  for (const key of Object.keys(manualAliases)) {
    if (!isSafeRecordKey(key) || !Object.hasOwn(manualAliases, key)) {
      continue;
    }
    const alias = manualAliases[key];
    if (alias !== undefined) {
      effective[key] = alias;
    }
  }
  return effective;
}

export const OcmUserSummarySchema = z.object({
  id: z.string().min(1),
  fullName: nullableStringWithDefault(''),
  emailAddress: nullableStringWithDefault(''),
  altEmailAddress: OptionalNullableStringSchema,
  groups: z
    .preprocess(
      (v) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []),
      z.array(z.string()),
    )
    .default([]),
  roles: z
    .preprocess(
      (v) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []),
      z.array(z.string()),
    )
    .default([]),
  deletionRequested: OptionalCoercedBooleanSchema,
});

export const UsersListResponseSchema = z
  .union([
    z.array(OcmUserSummarySchema),
    z.object({ users: z.array(OcmUserSummarySchema) }).loose(),
  ])
  .transform((val) => (Array.isArray(val) ? val : val.users));

export const UsersSyncStatusSchema = z.enum(['idle', 'ok', 'forbidden', 'error']);

export const CachedUsersSchema = z.object({
  users: z.array(OcmUserSummarySchema).default([]),
  syncedAt: z.string().nullable().default(null),
  status: UsersSyncStatusSchema.default('idle'),
  errorMessage: z.string().nullable().optional(),
});

/**
 * Builds a fresh default `CachedUsers` instance validated by `CachedUsersSchema`.
 */
export function createDefaultCachedUsers(): z.infer<typeof CachedUsersSchema> {
  return CachedUsersSchema.parse({});
}

export const ExtensionRuntimeStateSchema = z.object({
  config: ExtensionConfigSchema,
  hasSecrets: z.object({
    apiKeyPassword: z.boolean(),
  }),
  incidentsById: z.record(z.string(), LocalIncidentRecordSchema),
  watchdog: WatchdogStateSchema,
  notificationHealth: NotificationHealthSchema.prefault({}),
  pollLogs: z.array(PollLogEntrySchema),
  cachedIncidentAttributes: z.array(AttributeSpecSchema),
  cachedEventAttributes: z.array(AttributeSpecSchema),
  cachedGroups: CachedGroupsSchema.default(createDefaultCachedGroups),
  cachedUsers: CachedUsersSchema.default(createDefaultCachedUsers),
});

export interface InferredApiKeyUser {
  readonly userId: string;
  readonly fullName?: string | undefined;
  readonly source: 'api_key_exact' | 'api_key_embedded_email' | 'api_key_local_part';
}

const VALID_PURE_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const EMBEDDED_EMAIL_REGEX = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;

function extractEmailLocalPart(value: string | undefined): string | null {
  if (value === undefined) {
    return null;
  }
  const trimmed = value.trim();
  const atIdx = trimmed.indexOf('@');
  if (atIdx <= 0) {
    return null;
  }
  return trimmed.slice(0, atIdx).toLowerCase();
}

/**
 * Best-effort, unambiguous user inference from `apiKeyName` using cached IBM OCM users
 * (with fallback to cached group members when users are unavailable). Returns `null`
 * for tenant-scoped API key IDs or ambiguous matches.
 */
export function inferUserFromApiKey(
  apiKeyName: string,
  users: readonly {
    readonly id: string;
    readonly fullName?: string | undefined;
    readonly emailAddress?: string | undefined;
    readonly altEmailAddress?: string | undefined;
    readonly groups?: readonly string[] | undefined;
  }[],
  groups: readonly {
    readonly id?: string | undefined;
    readonly name: string;
    readonly users?: readonly string[] | undefined;
  }[] = [],
): InferredApiKeyUser | null {
  const trimmedKey = apiKeyName.trim();
  if (trimmedKey.length === 0) {
    return null;
  }
  const lowerKey = trimmedKey.toLowerCase();

  const formatUserMatch = (
    user: { readonly id: string; readonly fullName?: string | undefined },
    source: InferredApiKeyUser['source'],
  ): InferredApiKeyUser => {
    const cleanName = user.fullName?.trim();
    return {
      userId: user.id,
      ...(cleanName !== undefined && cleanName.length > 0 ? { fullName: cleanName } : {}),
      source,
    };
  };

  const uniqueGroupMembers: string[] = [];
  const seenMembers = new Set<string>();
  for (const group of groups) {
    for (const member of group.users ?? []) {
      const clean = member.trim();
      const lower = clean.toLowerCase();
      if (clean.length > 0 && !seenMembers.has(lower)) {
        seenMembers.add(lower);
        uniqueGroupMembers.push(clean);
      }
    }
  }

  // 1. Exact match against users (id, emailAddress, altEmailAddress), or group members if users empty
  for (const user of users) {
    const candidates = [user.id, user.emailAddress, user.altEmailAddress];
    if (candidates.some((c) => c?.trim().toLowerCase() === lowerKey)) {
      return formatUserMatch(user, 'api_key_exact');
    }
  }
  if (users.length === 0) {
    const exactMember = uniqueGroupMembers.find((m) => m.toLowerCase() === lowerKey);
    if (exactMember !== undefined) {
      return { userId: exactMember, source: 'api_key_exact' };
    }
  }

  // 2. Embedded email match or standalone email fallback when neither directory is populated
  const embeddedMatch = EMBEDDED_EMAIL_REGEX.exec(trimmedKey);
  if (embeddedMatch !== null) {
    const embeddedLower = embeddedMatch[0].toLowerCase();
    for (const user of users) {
      const candidates = [user.id, user.emailAddress, user.altEmailAddress];
      if (candidates.some((c) => c?.trim().toLowerCase() === embeddedLower)) {
        return formatUserMatch(user, 'api_key_embedded_email');
      }
    }
    if (users.length === 0) {
      const memberMatch = uniqueGroupMembers.find((m) => m.toLowerCase() === embeddedLower);
      if (memberMatch !== undefined) {
        return { userId: memberMatch, source: 'api_key_embedded_email' };
      }
      if (VALID_PURE_EMAIL_REGEX.test(trimmedKey)) {
        return { userId: trimmedKey, source: 'api_key_exact' };
      }
    }
    return null;
  }

  // 3. Unique local-part match (trimmedKey or segment after '/')
  const slashIdx = trimmedKey.lastIndexOf('/');
  const localCandidate = (slashIdx >= 0 ? trimmedKey.slice(slashIdx + 1) : trimmedKey).trim();
  if (localCandidate.length === 0 || localCandidate.includes('@')) {
    return null;
  }
  const lowerCandidate = localCandidate.toLowerCase();

  if (users.length > 0) {
    const localMatches = users.filter((user) => {
      const parts = [
        extractEmailLocalPart(user.id),
        extractEmailLocalPart(user.emailAddress),
        extractEmailLocalPart(user.altEmailAddress),
      ];
      return parts.some((part) => part === lowerCandidate);
    });
    if (localMatches.length === 1 && localMatches[0] !== undefined) {
      return formatUserMatch(localMatches[0], 'api_key_local_part');
    }
    return null;
  }

  const memberLocalMatches = uniqueGroupMembers.filter((member) => {
    const local = extractEmailLocalPart(member) ?? member.toLowerCase();
    return local === lowerCandidate;
  });
  if (memberLocalMatches.length === 1 && memberLocalMatches[0] !== undefined) {
    return { userId: memberLocalMatches[0], source: 'api_key_local_part' };
  }

  return null;
}

export interface ResolvedCurrentUser {
  readonly userId: string;
  readonly fullName?: string | undefined;
  readonly source: 'configured' | 'api_key_exact' | 'api_key_embedded_email' | 'api_key_local_part';
}

/**
 * Resolves the active IBM user ID for "Current User" assignment, checking explicit
 * `config.currentUserId` first (attaching `fullName` from synced users if matched)
 * and falling back to `inferUserFromApiKey(config.apiKeyName, users, groups)`.
 */
export function resolveCurrentUserId(
  config: { readonly currentUserId?: string | undefined; readonly apiKeyName: string },
  users: readonly {
    readonly id: string;
    readonly fullName?: string | undefined;
    readonly emailAddress?: string | undefined;
    readonly altEmailAddress?: string | undefined;
    readonly groups?: readonly string[] | undefined;
  }[] = [],
  groups: readonly {
    readonly id?: string | undefined;
    readonly name: string;
    readonly users?: readonly string[] | undefined;
  }[] = [],
): ResolvedCurrentUser | null {
  const configured = config.currentUserId?.trim() ?? '';
  if (configured.length > 0) {
    const lowerConfigured = configured.toLowerCase();
    const matchedUser = users.find((user) =>
      [user.id, user.emailAddress, user.altEmailAddress].some(
        (c) => c?.trim().toLowerCase() === lowerConfigured,
      ),
    );
    const cleanName = matchedUser?.fullName?.trim() ?? '';
    return {
      userId: configured,
      ...(cleanName.length > 0 ? { fullName: cleanName } : {}),
      source: 'configured',
    };
  }
  return inferUserFromApiKey(config.apiKeyName, users, groups);
}

export const ExtensionRequestSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('GET_STATE') }),
  z.object({ type: z.literal('POLL_NOW') }),
  z.object({ type: z.literal('ACK_INCIDENT'), incidentId: SafeIncidentIdSchema }),
  z.object({ type: z.literal('RESOLVE_INCIDENT'), incidentId: SafeIncidentIdSchema }),
  z.object({
    type: z.literal('SNOOZE_INCIDENT'),
    incidentId: SafeIncidentIdSchema,
    minutes: z.number().int().min(1).max(1440),
  }),
  z.object({ type: z.literal('SILENCE_ALARM'), incidentId: SafeIncidentIdSchema.optional() }),
  z.object({ type: z.literal('UPDATE_CONFIG'), config: ExtensionConfigSchema }),
  z.object({ type: z.literal('UPDATE_SECRETS'), secrets: ExtensionSecretsPatchSchema }),
  z.object({
    type: z.literal('TEST_CONNECTION'),
    configOverride: ExtensionConfigSchema.optional(),
    secretsOverride: ExtensionSecretsPatchSchema.optional(),
  }),
  z.object({
    type: z.literal('FETCH_INCIDENT_DETAILS'),
    incidentId: SafeIncidentIdSchema,
    forceRefresh: z.boolean().optional(),
  }),
  z.object({
    type: z.literal('ADD_INCIDENT_NOTE'),
    incidentId: SafeIncidentIdSchema,
    text: z.string().min(1).max(10_000),
  }),
  z.object({ type: z.literal('TOGGLE_LOW_URGENCY_MUTE'), muted: z.boolean().optional() }),
  z.object({ type: z.literal('TOGGLE_SHIFT_STATUS'), onDuty: z.boolean().optional() }),
  z.object({ type: z.literal('SIMULATE_ALERT'), priority: PrioritySchema.optional() }),
  z.object({
    type: z.literal('PLAY_SIREN'),
    priority: PrioritySchema,
    soundProfile: AlertProfileSchema.optional(),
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
    incidentFilter: z.string().max(4000),
    eventCombiner: EventCombinerSchema.optional(),
    eventFilters: z.array(z.string().max(2000)).max(5).optional(),
    lookbackHours: z.number().int().min(1).max(720).optional(),
  }),
  z.object({ type: z.literal('SYNC_GROUPS') }),
  z.object({
    type: z.literal('RESOLVE_GROUP'),
    query: z.string().min(1).max(512),
    byId: z.boolean().optional(),
  }),
  z.object({ type: z.literal('SYNC_USERS') }),
  z.object({
    type: z.literal('EXPORT_DIAGNOSTICS'),
    configOverride: ExtensionConfigSchema.optional(),
    draftApiKeyPassword: z.string().max(4096).optional(),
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
      'SYNC_GROUPS',
      'RESOLVE_GROUP',
      'SYNC_USERS',
      'EXPORT_DIAGNOSTICS',
    ]),
    state: ExtensionRuntimeStateSchema.optional(),
    incidentId: z.string().optional(),
    notificationId: z.string().optional(),
    snoozedUntil: z.string().optional(),
    config: ExtensionConfigSchema.optional(),
    hasSecrets: z.object({ apiKeyPassword: z.boolean() }).optional(),
    diagnostics: DiagnosticsResultSchema.optional(),
    diagnosticsJson: z.string().optional(),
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
    cachedGroups: CachedGroupsSchema.optional(),
    cachedUsers: CachedUsersSchema.optional(),
    found: z.boolean().optional(),
    group: OcmGroupSchema.optional(),
    ibmUpdated: z.boolean().optional(),
    warning: z.string().optional(),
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

function sanitizeHttpUrl(raw: string, requireSecureRemote = false): string | null {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_URL_LENGTH ||
    ASCII_CONTROL_CHAR_REGEX.test(trimmed)
  ) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      return null;
    }
    if (parsed.protocol === 'https:') {
      return parsed.toString();
    }
    if (parsed.protocol === 'http:') {
      if (requireSecureRemote && !isLoopbackHostname(parsed.hostname)) {
        return null;
      }
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function expandIncidentUrlTemplate(
  template: string,
  incident: { readonly id: string; readonly displayId?: string | undefined },
): string {
  const trimmedDisplay = incident.displayId?.trim() ?? '';
  const displayValue =
    trimmedDisplay.length > 0 ? (incident.displayId ?? incident.id) : incident.id;
  return template
    .trim()
    .replaceAll('{id}', encodeURIComponent(incident.id))
    .replaceAll('{displayId}', encodeURIComponent(displayValue));
}

/**
 * Derives an incident web UI URL template from an allowed IBM OCM API base URL by stripping
 * trailing slashes and any trailing `/api` path segment (case-insensitive).
 */
export function deriveIncidentWebUrlTemplate(apiBaseUrl: string): string {
  const trimmed = apiBaseUrl.trim();
  if (!isAllowedApiUrl(trimmed)) {
    return '';
  }
  const parsed = new URL(trimmed);
  let basePath = parsed.pathname.replace(/\/+$/, '');
  if (/\/api$/i.test(basePath)) {
    basePath = basePath.slice(0, -4);
  }
  return `${parsed.origin}${basePath}/incidents/{id}`;
}

/**
 * Resolves a validated incident web URL using precedence:
 * explicit `incidentWebUrlTemplate` (https:// or loopback http:// only) ->
 * `incident.incidentURL` -> derived from `apiBaseUrl` -> `null`.
 */
export function resolveIncidentWebUrl(
  incident: {
    readonly id: string;
    readonly displayId?: string | undefined;
    readonly incidentURL?: string | undefined;
  },
  incidentWebUrlTemplate: string,
  apiBaseUrl?: string,
): string | null {
  const trimmedTemplate = incidentWebUrlTemplate.trim();
  if (trimmedTemplate.length > 0) {
    const expanded = sanitizeHttpUrl(expandIncidentUrlTemplate(trimmedTemplate, incident), true);
    if (expanded !== null) {
      return expanded;
    }
  }

  if (incident.incidentURL !== undefined) {
    const sanitizedIncidentUrl = sanitizeHttpUrl(incident.incidentURL, false);
    if (sanitizedIncidentUrl !== null) {
      return sanitizedIncidentUrl;
    }
  }

  if (apiBaseUrl !== undefined) {
    const derivedTemplate = deriveIncidentWebUrlTemplate(apiBaseUrl);
    if (derivedTemplate.length > 0) {
      const expandedDerived = sanitizeHttpUrl(
        expandIncidentUrlTemplate(derivedTemplate, incident),
        true,
      );
      if (expandedDerived !== null) {
        return expandedDerived;
      }
    }
  }

  return null;
}
