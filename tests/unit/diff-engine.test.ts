import { describe, expect, it } from 'vitest';
import {
  areIncidentsMapsEqual,
  countUnacknowledgedIncidents,
  evaluateIncidentDiff,
  rulesRequireEventData,
} from '../../src/background/diff-engine.js';
import { createDefaultConfig } from '../../src/shared/schemas.js';
import type {
  AlertRule,
  ExtensionConfig,
  Incident,
  LocalIncidentRecord,
} from '../../src/shared/types.js';

function makeIncident(overrides: Partial<Incident> = {}): Incident {
  return {
    id: 'inc-1',
    displayId: 'INC-101',
    summary: 'Checkout latency spike',
    priority: 3,
    state: 'unassigned',
    owner: '-',
    team: 'team-other',
    createdTime: '2026-11-29T10:00:00.000Z',
    lastChanged: '2026-11-29T10:01:00.000Z',
    eventSources: ['checkout-api'],
    ...overrides,
  };
}

function requireRecord(
  map: Readonly<Record<string, LocalIncidentRecord>>,
  id: string,
): LocalIncidentRecord {
  const rec = map[id];
  if (rec === undefined) {
    throw new Error(`Missing record ${id}`);
  }
  return rec;
}

function makeConfig(alertRules: AlertRule[] = []): ExtensionConfig {
  return {
    ...createDefaultConfig(),
    alertRules,
    teamAliases: { 'uuid-pay': 'Payments SRE' },
  };
}

describe('diff-engine', () => {
  it('detects rulesRequireEventData across nested Mix-and-Match groups', () => {
    const simpleRule: AlertRule = {
      id: 'r1',
      name: 'Team rule',
      enabled: true,
      rootGroup: {
        combinator: 'ALL',
        items: [{ field: 'team', operator: 'is', value: 'Payments SRE' }],
      },
      action: { type: 'alert', profile: 'p1_siren' },
    };
    expect(rulesRequireEventData([simpleRule])).toBe(false);

    const eventRule: AlertRule = {
      id: 'r2',
      name: 'Service & severity',
      enabled: true,
      rootGroup: {
        combinator: 'ALL',
        items: [
          {
            kind: 'group',
            combinator: 'ANY',
            items: [{ field: 'flapping', operator: 'is', value: true }],
          },
        ],
        groups: [
          {
            combinator: 'ANY',
            conditions: [{ field: 'severity', operator: '>=', value: 80 }],
          },
        ],
      },
      action: { type: 'alert', profile: 'p1_siren' },
    };
    expect(rulesRequireEventData([simpleRule, eventRule])).toBe(true);
  });

  it('detects new incident, reassignment, priority escalation, reopen, re-nag, and auto-clear', () => {
    const t0 = Date.parse('2026-11-29T12:00:00.000Z');
    const cfg = makeConfig(); // No custom rules -> watches active incidents via priorityAlertMatrix

    // 1. New incident
    const inc1 = makeIncident({ id: 'inc-1', priority: 3, state: 'unassigned', owner: '-' });
    const step1 = evaluateIncidentDiff({
      incomingIncidents: [inc1],
      previousIncidentsById: {},
      config: cfg,
      now: t0,
    });
    expect(step1.alertEvents).toHaveLength(1);
    expect(step1.alertEvents[0]?.reason).toBe('new_incident');
    expect(step1.nextIncidentsById['inc-1']?.triageBucket).toBe('triggered');
    expect(countUnacknowledgedIncidents(step1.nextIncidentsById)).toBe(1);

    // Add a local note & verify it is preserved across all transitions
    const withNote: Record<string, LocalIncidentRecord> = {
      ...step1.nextIncidentsById,
      'inc-1': {
        ...requireRecord(step1.nextIncidentsById, 'inc-1'),
        notes: [{ id: 'n1', createdAt: '2026-11-29T12:01:00.000Z', text: 'Investigating DB' }],
      },
    };

    // 2. Re-nag after 15 minutes (P3 default reNagMinutes = 15)
    const stepBeforeRenag = evaluateIncidentDiff({
      incomingIncidents: [inc1],
      previousIncidentsById: withNote,
      config: cfg,
      now: t0 + 10 * 60_000,
    });
    expect(stepBeforeRenag.alertEvents).toHaveLength(0);

    const stepRenag = evaluateIncidentDiff({
      incomingIncidents: [inc1],
      previousIncidentsById: stepBeforeRenag.nextIncidentsById,
      config: cfg,
      now: t0 + 15 * 60_000,
    });
    expect(stepRenag.alertEvents).toHaveLength(1);
    expect(stepRenag.alertEvents[0]?.reason).toBe('renag');
    expect(stepRenag.nextIncidentsById['inc-1']?.notes).toHaveLength(1);

    // 3. Reassignment (owner changes)
    const incReassigned = makeIncident({
      id: 'inc-1',
      priority: 3,
      state: 'assignedToIndividual',
      owner: 'john.doe',
    });
    const stepReassigned = evaluateIncidentDiff({
      incomingIncidents: [incReassigned],
      previousIncidentsById: stepRenag.nextIncidentsById,
      config: cfg,
      now: t0 + 16 * 60_000,
    });
    expect(stepReassigned.alertEvents[0]?.reason).toBe('reassigned');

    // 4. Priority escalation (P3 -> P1)
    const incEscalated = makeIncident({
      id: 'inc-1',
      priority: 1,
      state: 'assignedToIndividual',
      owner: 'john.doe',
    });
    const stepEscalated = evaluateIncidentDiff({
      incomingIncidents: [incEscalated],
      previousIncidentsById: stepReassigned.nextIncidentsById,
      config: cfg,
      now: t0 + 17 * 60_000,
    });
    expect(stepEscalated.alertEvents[0]?.reason).toBe('escalated');
    expect(stepEscalated.alertEvents[0]?.previousPriority).toBe(3);
    expect(stepEscalated.highestActivePriority).toBe(1);

    // 5. Auto-clear when IBM state moves to inProgress -> bucket becomes acknowledged & badge drops to 0
    const incInProgress = makeIncident({
      id: 'inc-1',
      priority: 1,
      state: 'inProgress',
      owner: 'john.doe',
    });
    const stepInProgress = evaluateIncidentDiff({
      incomingIncidents: [incInProgress],
      previousIncidentsById: stepEscalated.nextIncidentsById,
      config: cfg,
      now: t0 + 18 * 60_000,
    });
    expect(stepInProgress.autoClearedIds).toEqual(['inc-1']);
    expect(stepInProgress.activeAlarmIncidentIds).toEqual([]);
    expect(stepInProgress.nextIncidentsById['inc-1']?.triageBucket).toBe('acknowledged');
    expect(countUnacknowledgedIncidents(stepInProgress.nextIncidentsById)).toBe(0);

    // 6. Auto-clear to resolved when IBM state moves to resolved, then Reopen
    const incResolved = makeIncident({
      id: 'inc-1',
      priority: 1,
      state: 'resolved',
      owner: 'john.doe',
    });
    const stepResolved = evaluateIncidentDiff({
      incomingIncidents: [incResolved],
      previousIncidentsById: stepInProgress.nextIncidentsById,
      config: cfg,
      now: t0 + 20 * 60_000,
    });
    expect(stepResolved.nextIncidentsById['inc-1']?.triageBucket).toBe('resolved');

    const incReopened = makeIncident({
      id: 'inc-1',
      priority: 1,
      state: 'assignedToTeam',
      owner: '-',
    });
    const stepReopened = evaluateIncidentDiff({
      incomingIncidents: [incReopened],
      previousIncidentsById: stepResolved.nextIncidentsById,
      config: cfg,
      now: t0 + 25 * 60_000,
    });
    expect(stepReopened.alertEvents).toHaveLength(1);
    expect(stepReopened.alertEvents[0]?.reason).toBe('reopened');
    expect(stepReopened.nextIncidentsById['inc-1']?.triageBucket).toBe('triggered');
    expect(stepReopened.nextIncidentsById['inc-1']?.notes).toHaveLength(1);
  });

  it('evaluates Mix-and-Match alert & suppress rules and handles snooze, local ack, and missing-from-poll resolution', () => {
    const t0 = Date.parse('2026-11-29T12:00:00.000Z');
    const cfg = makeConfig([
      {
        id: 'suppress-staging',
        name: 'Suppress staging low prio',
        enabled: true,
        rootGroup: {
          combinator: 'ALL',
          items: [
            { field: 'service', operator: 'contains', value: 'staging' },
            { field: 'priority', operator: '>=', value: 4 },
          ],
        },
        action: { type: 'suppress', reason: 'Staging noise' },
      },
      {
        id: 'watch-payments',
        name: 'Payments urgent',
        enabled: true,
        rootGroup: {
          combinator: 'ALL',
          items: [
            { field: 'team', operator: 'is', value: 'Payments SRE' },
            { field: 'priority', operator: '<=', value: 2 },
          ],
        },
        action: { type: 'alert', profile: 'p1_siren', focusWindow: true },
      },
    ]);

    const stagingInc = makeIncident({
      id: 'inc-stg',
      priority: 4,
      team: 'uuid-pay',
      eventSources: ['checkout-staging'],
    });
    const otherInc = makeIncident({
      id: 'inc-other',
      priority: 1,
      team: 'unrelated-team',
    });
    const payInc = makeIncident({
      id: 'inc-pay',
      priority: 1,
      team: 'uuid-pay',
      eventSources: ['checkout-db'],
    });

    const res1 = evaluateIncidentDiff({
      incomingIncidents: [stagingInc, otherInc, payInc],
      previousIncidentsById: {},
      config: cfg,
      now: t0,
    });
    expect(res1.suppressedIncidentIds).toEqual(['inc-stg']);
    expect(res1.alertEvents).toHaveLength(1);
    expect(res1.alertEvents[0]?.incident.id).toBe('inc-pay');
    expect(res1.alertEvents[0]?.matchedRuleId).toBe('watch-payments');
    expect(Object.keys(res1.nextIncidentsById)).toEqual(['inc-pay']);

    // Local ack persists across unchanged polls
    const ackedMap: Record<string, LocalIncidentRecord> = {
      'inc-pay': {
        ...requireRecord(res1.nextIncidentsById, 'inc-pay'),
        triageBucket: 'acknowledged',
        localAckedAt: '2026-11-29T12:01:00.000Z',
        localAckedBy: 'john.doe',
      },
    };
    const resAcked = evaluateIncidentDiff({
      incomingIncidents: [payInc],
      previousIncidentsById: ackedMap,
      config: cfg,
      now: t0 + 60_000,
    });
    expect(resAcked.nextIncidentsById['inc-pay']?.triageBucket).toBe('acknowledged');
    expect(resAcked.alertEvents).toHaveLength(0);

    // Snoozed triggered incident stays silent until snooze expires, then resumes alerting
    const snoozedMap: Record<string, LocalIncidentRecord> = {
      'inc-pay': {
        ...requireRecord(res1.nextIncidentsById, 'inc-pay'),
        snoozedUntil: new Date(t0 + 5 * 60_000).toISOString(),
      },
    };
    const duringSnooze = evaluateIncidentDiff({
      incomingIncidents: [payInc],
      previousIncidentsById: snoozedMap,
      config: cfg,
      now: t0 + 2 * 60_000,
    });
    expect(duringSnooze.activeAlarmIncidentIds).toEqual([]);
    expect(duringSnooze.alertEvents).toHaveLength(0);

    const afterSnooze = evaluateIncidentDiff({
      incomingIncidents: [payInc],
      previousIncidentsById: duringSnooze.nextIncidentsById,
      config: cfg,
      now: t0 + 5 * 60_000,
    });
    expect(afterSnooze.activeAlarmIncidentIds).toEqual(['inc-pay']);
    expect(afterSnooze.alertEvents[0]?.reason).toBe('renag');

    // Missing incident from non-truncated Stage 1 poll auto-resolves, while sim-* is preserved
    const simRecord: LocalIncidentRecord = {
      incident: makeIncident({ id: 'sim-123', priority: 1 }),
      triageBucket: 'triggered',
      localAckedAt: null,
      snoozedUntil: null,
      firstSeenAt: new Date(t0).toISOString(),
      lastAlertedAt: new Date(t0).toISOString(),
      notes: [],
    };
    const resMissing = evaluateIncidentDiff({
      incomingIncidents: [],
      previousIncidentsById: { ...afterSnooze.nextIncidentsById, 'sim-123': simRecord },
      config: cfg,
      now: t0 + 6 * 60_000,
    });
    expect(resMissing.autoClearedIds).toEqual(['inc-pay']);
    expect(resMissing.nextIncidentsById['inc-pay']?.triageBucket).toBe('resolved');
    expect(resMissing.nextIncidentsById['sim-123']?.triageBucket).toBe('triggered');
    expect(resMissing.activeAlarmIncidentIds).toEqual(['sim-123']);

    // Truncated poll (markMissingAsResolved: false) preserves active records instead of auto-resolving
    const resTruncated = evaluateIncidentDiff({
      incomingIncidents: [],
      previousIncidentsById: afterSnooze.nextIncidentsById,
      config: cfg,
      now: t0 + 6 * 60_000,
      markMissingAsResolved: false,
    });
    expect(resTruncated.nextIncidentsById['inc-pay']?.triageBucket).toBe('triggered');
    expect(resTruncated.activeAlarmIncidentIds).toContain('inc-pay');

    // Prunes resolved records beyond MAX_RESOLVED_RECORDS (100)
    const manyResolved: Record<string, LocalIncidentRecord> = {};
    for (let i = 0; i < 105; i += 1) {
      manyResolved[`res-${String(i)}`] = {
        incident: makeIncident({
          id: `res-${String(i)}`,
          state: 'closed',
          lastChanged: new Date(t0 + i * 1000).toISOString(),
        }),
        triageBucket: 'resolved',
        localAckedAt: new Date(t0).toISOString(),
        snoozedUntil: null,
        firstSeenAt: new Date(t0).toISOString(),
        lastAlertedAt: null,
        notes: [],
      };
    }
    const pruned = evaluateIncidentDiff({
      incomingIncidents: [],
      previousIncidentsById: manyResolved,
      config: makeConfig(),
      now: t0 + 200_000,
    });
    expect(Object.keys(pruned.nextIncidentsById)).toHaveLength(100);
    expect(pruned.nextIncidentsById['res-0']).toBeUndefined();
    expect(pruned.nextIncidentsById['res-104']).toBeDefined();

    // Previously triggered incident with notes that becomes suppressed auto-clears alarm while preserving notes
    const withNotesTriggered: Record<string, LocalIncidentRecord> = {
      'inc-stg': {
        incident: stagingInc,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: new Date(t0).toISOString(),
        lastAlertedAt: new Date(t0).toISOString(),
        notes: [{ id: 'note-1', createdAt: new Date(t0).toISOString(), text: 'Staging spike' }],
      },
    };
    const suppressedPreserved = evaluateIncidentDiff({
      incomingIncidents: [stagingInc],
      previousIncidentsById: withNotesTriggered,
      config: cfg,
      now: t0 + 1000,
    });
    expect(suppressedPreserved.autoClearedIds).toEqual(['inc-stg']);
    expect(suppressedPreserved.nextIncidentsById['inc-stg']?.triageBucket).toBe('acknowledged');
    expect(suppressedPreserved.nextIncidentsById['inc-stg']?.notes).toHaveLength(1);

    // Preserves cachedEventsLastChanged & compares incident maps structurally for dirty-write elision
    const withEvents = evaluateIncidentDiff({
      incomingIncidents: [payInc],
      previousIncidentsById: {},
      config: makeConfig(),
      eventsByIncidentId: {
        'inc-pay': [{ summary: 'Latency', severity: 90 }],
      },
      now: t0,
    });
    expect(withEvents.nextIncidentsById['inc-pay']?.cachedEventsLastChanged).toBe(
      payInc.lastChanged,
    );

    const sameCopy: Record<string, LocalIncidentRecord> = {
      'inc-pay': {
        ...requireRecord(withEvents.nextIncidentsById, 'inc-pay'),
        notes: [...requireRecord(withEvents.nextIncidentsById, 'inc-pay').notes],
      },
    };
    expect(areIncidentsMapsEqual(withEvents.nextIncidentsById, sameCopy)).toBe(true);
    const modifiedCopy: Record<string, LocalIncidentRecord> = {
      'inc-pay': {
        ...requireRecord(withEvents.nextIncidentsById, 'inc-pay'),
        triageBucket: 'acknowledged',
      },
    };
    expect(areIncidentsMapsEqual(withEvents.nextIncidentsById, modifiedCopy)).toBe(false);
    expect(areIncidentsMapsEqual(withEvents.nextIncidentsById, {})).toBe(false);
  });

  it('ignores prototype-polluting incident IDs and reads/writes maps via safe Map/Object.hasOwn lookups (L8)', () => {
    const t0 = Date.parse('2026-11-29T12:00:00.000Z');
    const cfg: ExtensionConfig = {
      ...createDefaultConfig(),
      alertRules: [],
    };
    const safeInc = makeIncident({ id: 'inc-safe', priority: 2 });
    const protoInc = makeIncident({ id: '__proto__', priority: 1 });
    const ctorInc = makeIncident({ id: 'constructor', priority: 1 });
    const prototypeInc = makeIncident({ id: 'prototype', priority: 1 });

    const previousWithDangerousKeys: Record<string, LocalIncidentRecord> = Object.create(
      null,
    ) as Record<string, LocalIncidentRecord>;
    Object.defineProperty(previousWithDangerousKeys, '__proto__', {
      value: {
        incident: protoInc,
        triageBucket: 'triggered',
        localAckedAt: null,
        snoozedUntil: null,
        firstSeenAt: '2026-11-29T10:00:00.000Z',
        lastAlertedAt: '2026-11-29T10:00:00.000Z',
        notes: [],
      },
      enumerable: true,
      configurable: true,
    });

    const eventsWithProtoKey: Record<string, readonly { summary: string; severity: number }[]> = {
      'inc-safe': [{ summary: 'Safe event', severity: 90 }],
    };
    Object.defineProperty(eventsWithProtoKey, '__proto__', {
      value: [{ summary: 'Poisoned event', severity: 100 }],
      enumerable: true,
      configurable: true,
    });

    const res = evaluateIncidentDiff({
      incomingIncidents: [protoInc, ctorInc, prototypeInc, safeInc],
      previousIncidentsById: previousWithDangerousKeys,
      eventsByIncidentId: eventsWithProtoKey,
      config: cfg,
      now: t0,
    });

    expect(Object.keys(res.nextIncidentsById)).toEqual(['inc-safe']);
    expect(res.activeAlarmIncidentIds).toEqual(['inc-safe']);
    expect(res.alertEvents).toHaveLength(1);
    expect(res.alertEvents[0]?.incident.id).toBe('inc-safe');
    expect(res.nextIncidentsById['inc-safe']?.cachedEvents).toEqual([
      { summary: 'Safe event', severity: 90 },
    ]);
    expect(({} as Record<string, unknown>)['triageBucket']).toBeUndefined();
    expect(countUnacknowledgedIncidents(res.nextIncidentsById)).toBe(1);
    expect(countUnacknowledgedIncidents(previousWithDangerousKeys)).toBe(0);
    expect(areIncidentsMapsEqual(res.nextIncidentsById, res.nextIncidentsById)).toBe(true);
  });
});
