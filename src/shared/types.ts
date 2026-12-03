import type { z } from 'zod';
import type {
  AckBehaviorConfigSchema,
  AckFieldActionSchema,
  AckModeSchema,
  AckOwnerActionSchema,
  AckTargetStateSchema,
  AlertProfileSchema,
  AlertRuleActionSchema,
  AlertRuleSchema,
  AttributeSpecSchema,
  CachedAttributesSchema,
  CachedGroupsSchema,
  CachedUsersSchema,
  DesktopDeliveryStatusSchema,
  DiagnosticsResultSchema,
  ErrorCategorySchema,
  ErrorDetailSchema,
  ErrorResponseSchema,
  EventCombinerSchema,
  EventSchema,
  ExtensionConfigSchema,
  ExtensionRequestSchema,
  ExtensionRuntimeStateSchema,
  ExtensionSecretsSchema,
  GroupsSyncStatusSchema,
  HttpCacheEntrySchema,
  IncidentNoteSchema,
  IncidentResolutionCodeSchema,
  IncidentSchema,
  IncidentStateSchema,
  IncidentUpdatePayloadSchema,
  IncidentV1ResponseSchema,
  IncidentV2ResponseSchema,
  InferredApiKeyUser,
  LocalIncidentRecordSchema,
  NotificationHealthSchema,
  NotificationPermissionLevelSchema,
  OcmGroupSchema,
  OcmUserSummarySchema,
  OsPlatformSchema,
  PlayableAlertProfile,
  PollLogEntrySchema,
  PriorityAlertMatrixSchema,
  PriorityAlertSettingSchema,
  PrioritySchema,
  ProxyConfigSchema,
  ProxyControlLevelSchema,
  ProxyModeSchema,
  ProxySchemeSchema,
  ResolvedCurrentUser,
  ResourceSchema,
  RuleCombinator,
  RuleCondition,
  RuleField,
  RuleGroup,
  RuleOperator,
  RuleValue,
  RunbookRefSchema,
  SoundProfileMetadata,
  ThemePreferenceSchema,
  TimelineEntrySchema,
  TimelineEntryTypeSchema,
  TriageBucketSchema,
  TypeSchema,
  UrlAndDescriptionSchema,
  UsersSyncStatusSchema,
  WatchdogStateSchema,
  WatchdogStatusSchema,
} from './schemas.js';

/**
 * Recursively marks object properties and arrays as `readonly`.
 */
export type DeepReadonly<T> = T extends (...args: never[]) => unknown
  ? T
  : T extends readonly (infer U)[]
    ? readonly DeepReadonly<U>[]
    : T extends object
      ? { readonly [K in keyof T]: DeepReadonly<T[K]> }
      : T;

export type Priority = z.infer<typeof PrioritySchema>;
export type PriorityKey = '1' | '2' | '3' | '4' | '5';
export type IncidentState = z.infer<typeof IncidentStateSchema>;
export type Resource = DeepReadonly<z.infer<typeof ResourceSchema>>;
export type Type = DeepReadonly<z.infer<typeof TypeSchema>>;
export type UrlAndDescription = DeepReadonly<z.infer<typeof UrlAndDescriptionSchema>>;
export type RunbookRef = DeepReadonly<z.infer<typeof RunbookRefSchema>>;
export type Event = DeepReadonly<z.infer<typeof EventSchema>>;
export type TimelineEntryType = z.infer<typeof TimelineEntryTypeSchema>;
export type TimelineEntry = DeepReadonly<z.infer<typeof TimelineEntrySchema>>;
export type Incident = DeepReadonly<z.infer<typeof IncidentSchema>>;
export type AttributeSpec = DeepReadonly<z.infer<typeof AttributeSpecSchema>>;
export type ErrorDetail = DeepReadonly<z.infer<typeof ErrorDetailSchema>>;
export type ErrorResponse = DeepReadonly<z.infer<typeof ErrorResponseSchema>>;
export type IncidentV2Response = DeepReadonly<z.infer<typeof IncidentV2ResponseSchema>>;
export type IncidentV1Response = DeepReadonly<z.infer<typeof IncidentV1ResponseSchema>>;

export type ThemePreference = z.infer<typeof ThemePreferenceSchema>;
export type ProxyScheme = z.infer<typeof ProxySchemeSchema>;
export type ProxyMode = z.infer<typeof ProxyModeSchema>;
export type ProxyConfig = DeepReadonly<z.infer<typeof ProxyConfigSchema>>;
export type EventCombiner = z.infer<typeof EventCombinerSchema>;

export type { RuleCombinator, RuleCondition, RuleField, RuleGroup, RuleOperator, RuleValue };

export type AlertProfile = z.infer<typeof AlertProfileSchema>;
export type { PlayableAlertProfile, SoundProfileMetadata };
export {
  defaultSoundProfileForPriority,
  isAllowedApiUrl,
  isLoopbackHostname,
  isLoopingSoundProfile,
  normalizeApiOrigin,
  normalizeProxyTarget,
  SOUND_PROFILE_CATALOG,
  toChromeOriginPattern,
} from './schemas.js';
export type AlertRuleAction = DeepReadonly<z.infer<typeof AlertRuleActionSchema>>;
export type AlertRule = DeepReadonly<z.infer<typeof AlertRuleSchema>>;
export type PriorityAlertSetting = DeepReadonly<z.infer<typeof PriorityAlertSettingSchema>>;
export type PriorityAlertMatrix = DeepReadonly<z.infer<typeof PriorityAlertMatrixSchema>>;
export type AckMode = z.infer<typeof AckModeSchema>;
export type AckFieldAction = z.infer<typeof AckFieldActionSchema>;
export type AckOwnerAction = z.infer<typeof AckOwnerActionSchema>;
export type AckTargetState = z.infer<typeof AckTargetStateSchema>;
export type IncidentResolutionCode = z.infer<typeof IncidentResolutionCodeSchema>;
export type AckBehaviorConfig = DeepReadonly<z.infer<typeof AckBehaviorConfigSchema>>;
export type IncidentUpdatePayload = DeepReadonly<z.infer<typeof IncidentUpdatePayloadSchema>>;
export type ExtensionConfig = DeepReadonly<z.infer<typeof ExtensionConfigSchema>>;
export type ExtensionSecrets = DeepReadonly<z.infer<typeof ExtensionSecretsSchema>>;

export type TriageBucket = z.infer<typeof TriageBucketSchema>;
export type IncidentNote = DeepReadonly<z.infer<typeof IncidentNoteSchema>>;
export type LocalIncidentRecord = DeepReadonly<z.infer<typeof LocalIncidentRecordSchema>>;
export type HttpCacheEntry = DeepReadonly<z.infer<typeof HttpCacheEntrySchema>>;

export type ErrorCategory = z.infer<typeof ErrorCategorySchema>;
export type ProxyControlLevel = z.infer<typeof ProxyControlLevelSchema>;
export type PollLogEntry = DeepReadonly<z.infer<typeof PollLogEntrySchema>>;
export type WatchdogStatus = z.infer<typeof WatchdogStatusSchema>;
export type WatchdogState = DeepReadonly<z.infer<typeof WatchdogStateSchema>>;
export type OsPlatform = z.infer<typeof OsPlatformSchema>;
export type NotificationPermissionLevel = z.infer<typeof NotificationPermissionLevelSchema>;
export type DesktopDeliveryStatus = z.infer<typeof DesktopDeliveryStatusSchema>;
export type NotificationHealth = DeepReadonly<z.infer<typeof NotificationHealthSchema>>;
export type DiagnosticsResult = DeepReadonly<z.infer<typeof DiagnosticsResultSchema>>;
export type CachedAttributes = DeepReadonly<z.infer<typeof CachedAttributesSchema>>;
export type OcmGroup = DeepReadonly<z.infer<typeof OcmGroupSchema>>;
export type GroupsSyncStatus = z.infer<typeof GroupsSyncStatusSchema>;
export type CachedGroups = DeepReadonly<z.infer<typeof CachedGroupsSchema>>;
export type OcmUserSummary = DeepReadonly<z.infer<typeof OcmUserSummarySchema>>;
export type UsersSyncStatus = z.infer<typeof UsersSyncStatusSchema>;
export type CachedUsers = DeepReadonly<z.infer<typeof CachedUsersSchema>>;
export type { InferredApiKeyUser, ResolvedCurrentUser };
export type ExtensionRuntimeState = DeepReadonly<z.infer<typeof ExtensionRuntimeStateSchema>>;

export type ExtensionRequest = DeepReadonly<z.infer<typeof ExtensionRequestSchema>>;
export type ExtensionRequestType = ExtensionRequest['type'];

/**
 * Typed discriminated union of responses returned by the background service worker and offscreen document.
 */
export type ExtensionResponse =
  | { readonly ok: true; readonly type: 'GET_STATE'; readonly state: ExtensionRuntimeState }
  | { readonly ok: true; readonly type: 'POLL_NOW'; readonly state: ExtensionRuntimeState }
  | {
      readonly ok: true;
      readonly type: 'ACK_INCIDENT';
      readonly incidentId: string;
      readonly state: ExtensionRuntimeState;
      readonly ibmUpdated?: boolean | undefined;
      readonly warning?: string | undefined;
    }
  | {
      readonly ok: true;
      readonly type: 'RESOLVE_INCIDENT';
      readonly incidentId: string;
      readonly state: ExtensionRuntimeState;
    }
  | {
      readonly ok: true;
      readonly type: 'SNOOZE_INCIDENT';
      readonly incidentId: string;
      readonly snoozedUntil: string;
      readonly state: ExtensionRuntimeState;
    }
  | { readonly ok: true; readonly type: 'SILENCE_ALARM'; readonly state: ExtensionRuntimeState }
  | {
      readonly ok: true;
      readonly type: 'UPDATE_CONFIG';
      readonly config: ExtensionConfig;
      readonly proxyConflict?: ProxyControlLevel | undefined;
    }
  | { readonly ok: true; readonly type: 'UPDATE_SECRETS' }
  | {
      readonly ok: true;
      readonly type: 'TEST_CONNECTION';
      readonly diagnostics: DiagnosticsResult;
    }
  | { readonly ok: true; readonly type: 'TEST_PROXY'; readonly diagnostics: DiagnosticsResult }
  | {
      readonly ok: true;
      readonly type: 'FETCH_INCIDENT_DETAILS';
      readonly incidentId: string;
      readonly incident?: Incident | undefined;
      readonly events: readonly Event[];
      readonly timeline: readonly TimelineEntry[];
    }
  | {
      readonly ok: true;
      readonly type: 'ADD_INCIDENT_NOTE';
      readonly incidentId: string;
      readonly note: IncidentNote;
    }
  | {
      readonly ok: true;
      readonly type: 'TOGGLE_LOW_URGENCY_MUTE';
      readonly lowUrgencyMuted: boolean;
    }
  | { readonly ok: true; readonly type: 'TOGGLE_SHIFT_STATUS'; readonly onDuty: boolean }
  | { readonly ok: true; readonly type: 'SIMULATE_ALERT'; readonly incidentId: string }
  | { readonly ok: true; readonly type: 'PLAY_SIREN' }
  | { readonly ok: true; readonly type: 'STOP_SIREN' }
  | {
      readonly ok: true;
      readonly type: 'CHECK_NOTIFICATION_HEALTH';
      readonly notificationHealth: NotificationHealth;
    }
  | {
      readonly ok: true;
      readonly type: 'RUN_DELIVERY_TEST';
      readonly notificationId: string;
      readonly notificationHealth: NotificationHealth;
    }
  | {
      readonly ok: true;
      readonly type: 'RECORD_DELIVERY_RESULT';
      readonly notificationHealth: NotificationHealth;
    }
  | { readonly ok: true; readonly type: 'OPEN_CHROME_NOTIFICATION_SETTINGS' }
  | { readonly ok: true; readonly type: 'FAST_POLL_TICK' }
  | {
      readonly ok: true;
      readonly type: 'SET_FAST_POLL';
      readonly intervalMs: number | null;
    }
  | {
      readonly ok: true;
      readonly type: 'VALIDATE_FILTER';
      readonly valid: boolean;
      readonly matchedCount: number;
      readonly hasMore?: boolean | undefined;
      readonly latencyMs: number;
      readonly httpStatus?: number | undefined;
      readonly message: string;
    }
  | {
      readonly ok: true;
      readonly type: 'SYNC_GROUPS';
      readonly cachedGroups: CachedGroups;
      readonly latencyMs: number;
    }
  | {
      readonly ok: true;
      readonly type: 'RESOLVE_GROUP';
      readonly found: boolean;
      readonly group?: OcmGroup | undefined;
      readonly latencyMs: number;
      readonly httpStatus: number;
      readonly message: string;
    }
  | {
      readonly ok: true;
      readonly type: 'SYNC_USERS';
      readonly cachedUsers: CachedUsers;
      readonly latencyMs: number;
    }
  | {
      readonly ok: false;
      readonly error: string;
      readonly code?: ErrorCategory | undefined;
    };

/**
 * Exhaustiveness helper for `switch` statements over discriminated unions.
 */
export function assertNever(value: never, message?: string): never {
  throw new Error(message ?? `Unexpected discriminated union member: ${JSON.stringify(value)}`);
}

/**
 * Safely reads a priority policy from `PriorityAlertMatrix` without unsafe casts.
 */
export function getPriorityAlertSetting(
  matrix: PriorityAlertMatrix,
  priority: Priority,
): PriorityAlertSetting {
  switch (priority) {
    case 1:
      return matrix['1'];
    case 2:
      return matrix['2'];
    case 3:
      return matrix['3'];
    case 4:
      return matrix['4'];
    case 5:
      return matrix['5'];
    default:
      return assertNever(priority);
  }
}
