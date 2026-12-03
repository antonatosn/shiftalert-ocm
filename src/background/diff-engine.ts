import { evaluateRules, type RuleGroup } from '../shared/rule-engine.js';
import { getPriorityAlertSetting } from '../shared/types.js';
import type {
  AlertRule,
  AlertRuleAction,
  Event,
  ExtensionConfig,
  Incident,
  IncidentState,
  LocalIncidentRecord,
  Priority,
} from '../shared/types.js';

export const SIMULATED_INCIDENT_PREFIX = 'sim-';
export const MAX_RESOLVED_RECORDS = 100;

export type AlertTriggerReason = 'new_incident' | 'reassigned' | 'escalated' | 'reopened' | 'renag';

export interface DiffAlertEvent {
  readonly reason: AlertTriggerReason;
  readonly incident: Incident;
  readonly priority: Priority;
  readonly previousPriority?: Priority | undefined;
  readonly previousState?: IncidentState | undefined;
  readonly matchedRuleId?: string | undefined;
  readonly matchedRuleName?: string | undefined;
  readonly matchedAction?: AlertRuleAction | undefined;
}

export interface EvaluateDiffInput {
  readonly incomingIncidents: readonly Incident[];
  readonly previousIncidentsById: Readonly<Record<string, LocalIncidentRecord>>;
  readonly config: ExtensionConfig;
  readonly eventsByIncidentId?: Readonly<Record<string, readonly Event[]>> | undefined;
  readonly now?: Date | number | undefined;
  readonly markMissingAsResolved?: boolean | undefined;
}

export interface EvaluateDiffResult {
  readonly nextIncidentsById: Record<string, LocalIncidentRecord>;
  readonly alertEvents: readonly DiffAlertEvent[];
  readonly autoClearedIds: readonly string[];
  readonly suppressedIncidentIds: readonly string[];
  readonly activeAlarmIncidentIds: readonly string[];
  readonly highestActivePriority: Priority | null;
}

const EVENT_DEPENDENT_FIELDS = new Set<string>([
  'service',
  'severity',
  'flapping',
  'resource.name',
  'resource.displayName',
  'resource.type',
  'resource.application',
  'resource.service',
  'event.type.eventType',
]);

function groupUsesEventData(group: RuleGroup): boolean {
  if (group.items !== undefined) {
    for (const item of group.items) {
      if ('combinator' in item) {
        if (groupUsesEventData(item)) {
          return true;
        }
      } else if (EVENT_DEPENDENT_FIELDS.has(item.field)) {
        return true;
      }
    }
  }
  if (group.conditions !== undefined) {
    for (const cond of group.conditions) {
      if (EVENT_DEPENDENT_FIELDS.has(cond.field)) {
        return true;
      }
    }
  }
  if (group.groups !== undefined) {
    for (const child of group.groups) {
      if (groupUsesEventData(child)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Returns `true` when at least one enabled alert rule references event-level fields
 * (`service`, `severity`, `flapping`, `resource.*`, or `event.type.eventType`).
 */
export function rulesRequireEventData(rules: readonly AlertRule[]): boolean {
  for (const rule of rules) {
    if (!rule.enabled) {
      continue;
    }
    const root = rule.rootGroup ?? rule.group;
    if (root !== undefined && groupUsesEventData(root)) {
      return true;
    }
  }
  return false;
}

export function isResolvedOrClosedState(state: IncidentState): boolean {
  return state === 'resolved' || state === 'closed';
}

export function isAutoClearState(state: IncidentState): boolean {
  return state === 'inProgress' || state === 'resolved' || state === 'closed';
}

export function isSnoozedAt(record: LocalIncidentRecord, nowMs: number): boolean {
  if (record.snoozedUntil === null) {
    return false;
  }
  const untilMs = Date.parse(record.snoozedUntil);
  return Number.isFinite(untilMs) && nowMs < untilMs;
}

function resolveNowMs(now: Date | number | undefined): number {
  if (typeof now === 'number') {
    return Number.isFinite(now) ? now : Date.now();
  }
  if (now instanceof Date) {
    return Number.isFinite(now.getTime()) ? now.getTime() : Date.now();
  }
  return Date.now();
}

function getHigherPriority(a: Priority | null, b: Priority): Priority {
  if (a === null) {
    return b;
  }
  return b < a ? b : a;
}

const DANGEROUS_RECORD_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

function isSafeRecordKey(key: string): boolean {
  return key.length > 0 && !DANGEROUS_RECORD_KEYS.has(key);
}

function getOwnRecordValue<T>(
  record: Readonly<Record<string, T>> | undefined,
  key: string,
): T | undefined {
  if (record === undefined || !isSafeRecordKey(key) || !Object.hasOwn(record, key)) {
    return undefined;
  }
  return record[key];
}

function pruneResolvedRecords(
  recordsMap: ReadonlyMap<string, LocalIncidentRecord>,
): Record<string, LocalIncidentRecord> {
  const resolvedEntries: [string, LocalIncidentRecord][] = [];
  for (const [id, rec] of recordsMap.entries()) {
    if (isSafeRecordKey(id) && rec.triageBucket === 'resolved') {
      resolvedEntries.push([id, rec]);
    }
  }
  if (resolvedEntries.length <= MAX_RESOLVED_RECORDS) {
    return Object.fromEntries([...recordsMap.entries()].filter(([id]) => isSafeRecordKey(id)));
  }

  resolvedEntries.sort(([, a], [, b]) => {
    const aTime = Date.parse(a.incident.lastChanged ?? a.incident.createdTime);
    const bTime = Date.parse(b.incident.lastChanged ?? b.incident.createdTime);
    return (Number.isFinite(bTime) ? bTime : 0) - (Number.isFinite(aTime) ? aTime : 0);
  });

  const toDrop = new Set<string>(resolvedEntries.slice(MAX_RESOLVED_RECORDS).map(([id]) => id));
  return Object.fromEntries(
    [...recordsMap.entries()].filter(([id]) => isSafeRecordKey(id) && !toDrop.has(id)),
  );
}

/**
 * Evaluates Mix-and-Match `alertRules` and incident state transitions against previous
 * local records, computing new alerts, re-nags, snooze expiries, auto-clears, and active alarms.
 */
export function evaluateIncidentDiff(input: EvaluateDiffInput): EvaluateDiffResult {
  const nowMs = resolveNowMs(input.now);
  const nowIso = new Date(nowMs).toISOString();
  const markMissingAsResolved = input.markMissingAsResolved ?? true;
  const hasEnabledAlertRules = input.config.alertRules.some(
    (rule) => rule.enabled && rule.action.type === 'alert',
  );

  const previousMap = new Map<string, LocalIncidentRecord>();
  for (const [id, rec] of Object.entries(input.previousIncidentsById)) {
    if (isSafeRecordKey(id)) {
      previousMap.set(id, rec);
    }
  }
  const eventsMap = new Map<string, readonly Event[]>();
  if (input.eventsByIncidentId !== undefined) {
    for (const [id, evs] of Object.entries(input.eventsByIncidentId)) {
      if (isSafeRecordKey(id)) {
        eventsMap.set(id, evs);
      }
    }
  }

  const nextMap = new Map<string, LocalIncidentRecord>();
  const alertEvents: DiffAlertEvent[] = [];
  const autoClearedIds: string[] = [];
  const suppressedIncidentIds: string[] = [];
  const activeAlarmIncidentIds: string[] = [];
  let highestActivePriority: Priority | null = null;
  const seenIds = new Set<string>();

  for (const incoming of input.incomingIncidents) {
    if (!isSafeRecordKey(incoming.id)) {
      continue;
    }
    seenIds.add(incoming.id);
    const previous = previousMap.get(incoming.id);
    const incomingEvents = eventsMap.get(incoming.id);
    const events = incomingEvents ?? previous?.cachedEvents;

    const ruleEval = evaluateRules(incoming, input.config.alertRules, {
      events,
      teamAliases: input.config.teamAliases,
    });

    const isSuppressed = ruleEval.suppressed;
    const isWatched = !isSuppressed && (ruleEval.matched || !hasEnabledAlertRules);
    const matchedRuleId = ruleEval.ruleId;
    const matchedAction = ruleEval.action;

    if (isSuppressed) {
      suppressedIncidentIds.push(incoming.id);
    }

    const basePreserved = {
      ...(previous?.cachedEvents !== undefined ? { cachedEvents: previous.cachedEvents } : {}),
      ...(previous?.cachedEventsLastChanged !== undefined
        ? { cachedEventsLastChanged: previous.cachedEventsLastChanged }
        : {}),
      ...(events !== undefined ? { cachedEvents: events } : {}),
      ...(incomingEvents !== undefined && incoming.lastChanged !== undefined
        ? { cachedEventsLastChanged: incoming.lastChanged }
        : {}),
      ...(previous?.cachedTimeline !== undefined
        ? { cachedTimeline: previous.cachedTimeline }
        : {}),
      ...(previous?.cachedTimelineLastChanged !== undefined
        ? { cachedTimelineLastChanged: previous.cachedTimelineLastChanged }
        : {}),
      notes: previous?.notes ?? [],
      firstSeenAt: previous?.firstSeenAt ?? nowIso,
      ...(matchedRuleId !== undefined ? { matchedRuleId } : {}),
      ...(matchedAction !== undefined ? { matchedAction } : {}),
    };

    // 1. IBM state moved to resolved or closed -> auto-clear
    if (isResolvedOrClosedState(incoming.state)) {
      if (previous?.triageBucket === 'triggered') {
        autoClearedIds.push(incoming.id);
      }
      nextMap.set(incoming.id, {
        ...basePreserved,
        incident: incoming,
        triageBucket: 'resolved',
        localAckedAt: previous?.localAckedAt ?? nowIso,
        ...(previous?.localAckedBy !== undefined ? { localAckedBy: previous.localAckedBy } : {}),
        snoozedUntil: null,
        lastAlertedAt: previous?.lastAlertedAt ?? null,
        ...(previous?.lastRenagAt !== undefined ? { lastRenagAt: previous.lastRenagAt } : {}),
      });
      continue;
    }

    // 2. IBM state moved to inProgress -> auto-clear active alarm and mark acknowledged
    if (incoming.state === 'inProgress') {
      if (previous?.triageBucket === 'triggered') {
        autoClearedIds.push(incoming.id);
      }
      const ackActor =
        previous?.localAckedBy ?? (incoming.owner !== '-' ? incoming.owner : 'IBM OCM');
      nextMap.set(incoming.id, {
        ...basePreserved,
        incident: incoming,
        triageBucket: 'acknowledged',
        localAckedAt: previous?.localAckedAt ?? nowIso,
        localAckedBy: ackActor,
        snoozedUntil: null,
        lastAlertedAt: previous?.lastAlertedAt ?? null,
        ...(previous?.lastRenagAt !== undefined ? { lastRenagAt: previous.lastRenagAt } : {}),
      });
      continue;
    }

    // 3. Active unacknowledged IBM state, but suppressed or not matching watchlist rules
    if (!isWatched) {
      if (previous?.triageBucket === 'triggered') {
        autoClearedIds.push(incoming.id);
      }
      if (
        previous !== undefined &&
        (previous.notes.length > 0 || previous.triageBucket === 'acknowledged')
      ) {
        nextMap.set(incoming.id, {
          ...basePreserved,
          incident: incoming,
          triageBucket: 'acknowledged',
          localAckedAt: previous.localAckedAt,
          ...(previous.localAckedBy !== undefined ? { localAckedBy: previous.localAckedBy } : {}),
          snoozedUntil: null,
          lastAlertedAt: previous.lastAlertedAt,
          ...(previous.lastRenagAt !== undefined ? { lastRenagAt: previous.lastRenagAt } : {}),
        });
      }
      continue;
    }

    // 4. Watched active unacknowledged incident
    if (previous === undefined) {
      alertEvents.push({
        reason: 'new_incident',
        incident: incoming,
        priority: incoming.priority,
        matchedRuleId,
        matchedRuleName: ruleEval.ruleName,
        matchedAction,
      });
      nextMap.set(incoming.id, {
        ...basePreserved,
        incident: incoming,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: nowIso,
        lastAlertedAt: nowIso,
      });
      activeAlarmIncidentIds.push(incoming.id);
      highestActivePriority = getHigherPriority(highestActivePriority, incoming.priority);
      continue;
    }

    const wasResolvedOrClosed =
      previous.triageBucket === 'resolved' || isResolvedOrClosedState(previous.incident.state);
    if (wasResolvedOrClosed) {
      alertEvents.push({
        reason: 'reopened',
        incident: incoming,
        priority: incoming.priority,
        previousState: previous.incident.state,
        matchedRuleId,
        matchedRuleName: ruleEval.ruleName,
        matchedAction,
      });
      nextMap.set(incoming.id, {
        ...basePreserved,
        incident: incoming,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        lastAlertedAt: nowIso,
        lastRenagAt: null,
      });
      activeAlarmIncidentIds.push(incoming.id);
      highestActivePriority = getHigherPriority(highestActivePriority, incoming.priority);
      continue;
    }

    const priorityEscalated = incoming.priority < previous.incident.priority;
    if (priorityEscalated) {
      alertEvents.push({
        reason: 'escalated',
        incident: incoming,
        priority: incoming.priority,
        previousPriority: previous.incident.priority,
        matchedRuleId,
        matchedRuleName: ruleEval.ruleName,
        matchedAction,
      });
      nextMap.set(incoming.id, {
        ...basePreserved,
        incident: incoming,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        lastAlertedAt: nowIso,
        lastRenagAt: null,
      });
      activeAlarmIncidentIds.push(incoming.id);
      highestActivePriority = getHigherPriority(highestActivePriority, incoming.priority);
      continue;
    }

    const ownerOrTeamChanged =
      incoming.owner !== previous.incident.owner || incoming.team !== previous.incident.team;
    if (ownerOrTeamChanged) {
      alertEvents.push({
        reason: 'reassigned',
        incident: incoming,
        priority: incoming.priority,
        matchedRuleId,
        matchedRuleName: ruleEval.ruleName,
        matchedAction,
      });
      nextMap.set(incoming.id, {
        ...basePreserved,
        incident: incoming,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        lastAlertedAt: nowIso,
        lastRenagAt: null,
      });
      activeAlarmIncidentIds.push(incoming.id);
      highestActivePriority = getHigherPriority(highestActivePriority, incoming.priority);
      continue;
    }

    // Preserve local acknowledgement cleanly when IBM state hasn't moved away from active
    if (previous.triageBucket === 'acknowledged') {
      nextMap.set(incoming.id, {
        ...basePreserved,
        incident: incoming,
        triageBucket: 'acknowledged',
        localAckedAt: previous.localAckedAt,
        ...(previous.localAckedBy !== undefined ? { localAckedBy: previous.localAckedBy } : {}),
        snoozedUntil: previous.snoozedUntil,
        lastAlertedAt: previous.lastAlertedAt,
        ...(previous.lastRenagAt !== undefined ? { lastRenagAt: previous.lastRenagAt } : {}),
      });
      continue;
    }

    // Still triggered: evaluate snooze expiry and re-nag interval
    const hadSnooze = previous.snoozedUntil !== null;
    const stillSnoozed = isSnoozedAt(previous, nowMs);
    if (stillSnoozed) {
      nextMap.set(incoming.id, {
        ...basePreserved,
        incident: incoming,
        triageBucket: 'triggered',
        localAckedAt: previous.localAckedAt,
        snoozedUntil: previous.snoozedUntil,
        lastAlertedAt: previous.lastAlertedAt,
        ...(previous.lastRenagAt !== undefined ? { lastRenagAt: previous.lastRenagAt } : {}),
      });
      continue;
    }

    const snoozeJustExpired = hadSnooze;
    const prioritySetting = getPriorityAlertSetting(
      input.config.priorityAlertMatrix,
      incoming.priority,
    );
    const reNagIntervalMs = prioritySetting.reNagMinutes * 60_000;
    const lastNotifyAnchorIso =
      previous.lastRenagAt ?? previous.lastAlertedAt ?? previous.firstSeenAt;
    const lastNotifyMs = Date.parse(lastNotifyAnchorIso);
    const elapsedSinceNotifyMs = Number.isFinite(lastNotifyMs) ? nowMs - lastNotifyMs : 0;
    const reNagDue =
      snoozeJustExpired || (reNagIntervalMs > 0 && elapsedSinceNotifyMs >= reNagIntervalMs);

    let nextLastRenagAt = previous.lastRenagAt;
    if (reNagDue) {
      nextLastRenagAt = nowIso;
      alertEvents.push({
        reason: 'renag',
        incident: incoming,
        priority: incoming.priority,
        matchedRuleId,
        matchedRuleName: ruleEval.ruleName,
        matchedAction,
      });
    }

    nextMap.set(incoming.id, {
      ...basePreserved,
      incident: incoming,
      triageBucket: 'triggered',
      localAckedAt: previous.localAckedAt,
      snoozedUntil: null,
      lastAlertedAt: previous.lastAlertedAt ?? nowIso,
      ...(nextLastRenagAt !== undefined ? { lastRenagAt: nextLastRenagAt } : {}),
    });
    activeAlarmIncidentIds.push(incoming.id);
    highestActivePriority = getHigherPriority(highestActivePriority, incoming.priority);
  }

  // Handle previously tracked records missing from incoming poll results
  for (const [id, previous] of previousMap.entries()) {
    if (seenIds.has(id)) {
      continue;
    }

    if (id.startsWith(SIMULATED_INCIDENT_PREFIX)) {
      nextMap.set(id, previous);
      if (
        previous.triageBucket === 'triggered' &&
        !isSnoozedAt(previous, nowMs) &&
        previous.matchedAction?.type !== 'suppress'
      ) {
        activeAlarmIncidentIds.push(id);
        highestActivePriority = getHigherPriority(
          highestActivePriority,
          previous.incident.priority,
        );
      }
      continue;
    }

    if (markMissingAsResolved) {
      if (previous.triageBucket === 'triggered') {
        autoClearedIds.push(id);
      }
      if (previous.triageBucket !== 'resolved') {
        nextMap.set(id, {
          ...previous,
          triageBucket: 'resolved',
          snoozedUntil: null,
        });
      } else {
        nextMap.set(id, previous);
      }
      continue;
    }

    nextMap.set(id, previous);
    if (
      previous.triageBucket === 'triggered' &&
      !isSnoozedAt(previous, nowMs) &&
      previous.matchedAction?.type !== 'suppress'
    ) {
      activeAlarmIncidentIds.push(id);
      highestActivePriority = getHigherPriority(highestActivePriority, previous.incident.priority);
    }
  }

  return {
    nextIncidentsById: pruneResolvedRecords(nextMap),
    alertEvents,
    autoClearedIds,
    suppressedIncidentIds,
    activeAlarmIncidentIds,
    highestActivePriority,
  };
}

/**
 * Counts only unacknowledged (`triggered` and non-suppressed) incidents for toolbar badge display.
 */
export function countUnacknowledgedIncidents(
  incidentsById: Readonly<Record<string, LocalIncidentRecord>>,
): number {
  let count = 0;
  for (const [id, record] of Object.entries(incidentsById)) {
    if (!isSafeRecordKey(id)) {
      continue;
    }
    if (record.triageBucket === 'triggered' && record.matchedAction?.type !== 'suppress') {
      count += 1;
    }
  }
  return count;
}

function deepEqualUnknown(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) {
    return true;
  }
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqualUnknown(a[i], b[i])) {
        return false;
      }
    }
    return true;
  }
  const recA = a as Record<string, unknown>;
  const recB = b as Record<string, unknown>;
  const keysA = Object.keys(recA);
  const keysB = Object.keys(recB);
  if (keysA.length !== keysB.length) {
    return false;
  }
  for (const key of keysA) {
    if (!Object.hasOwn(recB, key) || !deepEqualUnknown(recA[key], recB[key])) {
      return false;
    }
  }
  return true;
}

/**
 * Compares two `incidentsById` maps structurally for dirty-write elision during fast polling.
 */
export function areIncidentsMapsEqual(
  a: Readonly<Record<string, LocalIncidentRecord>>,
  b: Readonly<Record<string, LocalIncidentRecord>>,
): boolean {
  const keysA = Object.keys(a).filter(isSafeRecordKey);
  const keysB = Object.keys(b).filter(isSafeRecordKey);
  if (keysA.length !== keysB.length) {
    return false;
  }
  for (const key of keysA) {
    const valA = getOwnRecordValue(a, key);
    const valB = getOwnRecordValue(b, key);
    if (valA === undefined || valB === undefined || !deepEqualUnknown(valA, valB)) {
      return false;
    }
  }
  return true;
}
