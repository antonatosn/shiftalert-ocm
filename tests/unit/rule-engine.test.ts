import { describe, expect, it } from 'vitest';
import {
  buildServerQueryParams,
  validateFilterExpression,
} from '../../src/shared/filter-validator.js';
import { searchIncidents } from '../../src/shared/fuzzy-search.js';
import {
  evaluateAllMatchingRules,
  evaluateCondition,
  evaluateRuleGroup,
  evaluateRules,
  evaluateSingleRule,
  isSafeRegexPattern,
  MAX_REGEX_CACHE_ENTRIES,
  MAX_REGEX_INPUT_LENGTH,
  MAX_REGEX_PATTERN_LENGTH,
  type AlertRule,
  type RuleEventLike,
  type RuleGroup,
  type RuleIncidentLike,
} from '../../src/shared/rule-engine.js';
import type {
  AlertRule as SharedAlertRule,
  AttributeSpec as SharedAttributeSpec,
  Event as SharedEvent,
  Incident as SharedIncident,
} from '../../src/shared/types.js';

const BASE_INCIDENT: RuleIncidentLike = {
  id: 'inc-uuid-1',
  displayId: 'INC-94821',
  priority: 1,
  state: 'assignedToTeam',
  owner: '-',
  closedOwner: '-',
  team: 'team-uuid-payments',
  closedTeam: '-',
  summary: 'Checkout DB connection pool exhausted in eu-west-1',
  eventSources: ['prometheus', 'cloudwatch'],
};

const BASE_EVENTS: readonly RuleEventLike[] = [
  {
    id: 'ev-1',
    severity: 80,
    flapping: false,
    resource: {
      name: 'checkout-db-primary',
      displayName: 'Checkout Database Primary',
      type: 'postgres',
      application: 'checkout',
    },
    type: { eventType: 'Saturation' },
  },
  {
    id: 'ev-2',
    severity: 50,
    flapping: true,
    resource: {
      name: 'checkout-api',
      application: 'checkout',
    },
    type: { eventType: 'LatencySpike' },
  },
];

const TEAM_ALIASES: Readonly<Record<string, string>> = {
  'team-uuid-payments': 'Payments SRE',
  'team-uuid-infra': 'Core Infra',
};

describe('evaluateCondition', () => {
  it('evaluates user/owner and unowned "-" sentinel accurately across active and closed states', () => {
    expect(evaluateCondition(BASE_INCIDENT, { field: 'user', operator: 'is', value: '-' })).toBe(
      true,
    );

    const ownedActive: RuleIncidentLike = {
      ...BASE_INCIDENT,
      owner: 'john.doe',
      closedOwner: '-',
      state: 'assignedToIndividual',
    };
    expect(
      evaluateCondition(ownedActive, { field: 'user', operator: 'is', value: 'john.doe' }),
    ).toBe(true);
    expect(evaluateCondition(ownedActive, { field: 'user', operator: 'is', value: '-' })).toBe(
      false,
    );

    const closedInc: RuleIncidentLike = {
      ...BASE_INCIDENT,
      owner: '-',
      closedOwner: 'jane.doe',
      state: 'closed',
    };
    expect(evaluateCondition(closedInc, { field: 'user', operator: 'is', value: 'jane.doe' })).toBe(
      true,
    );
  });

  it('evaluates service across correlated event resource fields and eventSources', () => {
    const ctx = { events: BASE_EVENTS };
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'service', operator: 'is', value: 'checkout-db-primary' },
        ctx,
      ),
    ).toBe(true);
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'service', operator: 'contains', value: 'Database' },
        ctx,
      ),
    ).toBe(true);
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'service', operator: 'is', value: 'postgres' },
        ctx,
      ),
    ).toBe(true);
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'service', operator: 'is', value: 'checkout' },
        ctx,
      ),
    ).toBe(true);
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'service', operator: 'is', value: 'prometheus' },
        ctx,
      ),
    ).toBe(true);
  });

  it('resolves team group UUIDs via teamAliases while keeping raw UUID matching', () => {
    const ctx = { teamAliases: TEAM_ALIASES };
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'team', operator: 'is', value: 'Payments SRE' },
        ctx,
      ),
    ).toBe(true);
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'team', operator: 'is', value: 'team-uuid-payments' },
        ctx,
      ),
    ).toBe(true);
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'team', operator: 'is_not', value: 'Payments SRE' },
        ctx,
      ),
    ).toBe(false);
  });

  it('evaluates priority, severity (max), flapping (any), state, summary, and eventSources', () => {
    const ctx = { events: BASE_EVENTS };
    expect(evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: '<=', value: 2 })).toBe(
      true,
    );
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: 'is', value: 'P1' }),
    ).toBe(true);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'severity', operator: '>=', value: 80 }, ctx),
    ).toBe(true);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'severity', operator: 'is', value: 'major' }, ctx),
    ).toBe(true);
    expect(evaluateCondition(BASE_INCIDENT, { field: 'severity', operator: '>=', value: 50 })).toBe(
      false,
    );
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'flapping', operator: 'is', value: true }, ctx),
    ).toBe(true);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'flapping', operator: 'is', value: 'false' }, ctx),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'state',
        operator: 'in',
        value: ['unassigned', 'assignedToTeam'],
      }),
    ).toBe(true);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'summary',
        operator: 'starts_with',
        value: 'checkout db',
      }),
    ).toBe(true);
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'resource.application', operator: 'is', value: 'checkout' },
        ctx,
      ),
    ).toBe(true);
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'event.type.eventType', operator: 'is', value: 'Saturation' },
        ctx,
      ),
    ).toBe(true);
  });

  it('handles multi-valued negation safely (NONE of candidates match)', () => {
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'eventSources',
        operator: 'is_not',
        value: 'prometheus',
      }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'eventSources',
        operator: 'not_contains',
        value: 'prom',
      }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'eventSources',
        operator: 'not_in',
        value: 'datadog, pagerduty',
      }),
    ).toBe(true);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'eventSources',
        operator: 'not_in',
        value: ['cloudwatch'],
      }),
    ).toBe(false);
  });

  it('supports fuzzy, regex (with safe try/catch on invalid regex), caseSensitive, and negate', () => {
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'summary',
        operator: 'fuzzy',
        value: 'chekout pool',
      }),
    ).toBe(true);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'summary',
        operator: 'regex',
        value: 'eu-(west|central)-1',
      }),
    ).toBe(true);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'summary',
        operator: 'regex',
        value: '[unclosed(',
      }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'summary',
        operator: 'contains',
        value: 'checkout',
        caseSensitive: true,
      }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, {
        field: 'priority',
        operator: '<=',
        value: 2,
        negate: true,
      }),
    ).toBe(false);

    // Blank values on substring/fuzzy/regex safely evaluate to false.
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'contains', value: '' }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'not_contains', value: '' }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'starts_with', value: '' }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'fuzzy', value: '   ' }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'regex', value: '' }),
    ).toBe(false);

    // Defensive type guards for malformed operator/value combinations and unknown fields.
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: 'is', value: [1, 2] }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'contains', value: ['a'] }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'starts_with', value: ['a'] }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'fuzzy', value: ['a'] }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'summary', operator: 'regex', value: ['a'] }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: '<=', value: [2] }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: '>=', value: [2] }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: '<=', value: 'not-a-num' }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: '>=', value: 'not-a-num' }),
    ).toBe(false);
    expect(evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: 'in', value: [] })).toBe(
      false,
    );
    expect(evaluateCondition(BASE_INCIDENT, { field: 'priority', operator: 'in', value: 1 })).toBe(
      true,
    );
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'flapping', operator: 'is', value: 'maybe' }),
    ).toBe(false);
    expect(
      evaluateCondition(BASE_INCIDENT, { field: 'unknownField', operator: 'is', value: 'x' }),
    ).toBe(false);
  });
});

describe('evaluateRuleGroup & evaluateRules', () => {
  it('supports arbitrarily nested ALL (AND) / ANY (OR) groups and group negation', () => {
    const complexGroup: RuleGroup = {
      combinator: 'ALL',
      items: [
        {
          kind: 'group',
          combinator: 'ANY',
          items: [
            { kind: 'condition', field: 'service', operator: 'is', value: 'checkout-db-primary' },
            { kind: 'condition', field: 'team', operator: 'is', value: 'Core Infra' },
          ],
        },
        {
          kind: 'group',
          combinator: 'ALL',
          negate: true,
          items: [{ kind: 'condition', field: 'summary', operator: 'contains', value: 'staging' }],
        },
        { kind: 'condition', field: 'priority', operator: '<=', value: 2 },
      ],
    };

    expect(
      evaluateRuleGroup(BASE_INCIDENT, complexGroup, {
        events: BASE_EVENTS,
        teamAliases: TEAM_ALIASES,
      }),
    ).toBe(true);

    const nestedConditionsAndGroups: RuleGroup = {
      combinator: 'OR',
      conditions: [{ field: 'priority', operator: 'is', value: 5 }],
      groups: [
        {
          combinator: 'AND',
          conditions: [{ field: 'state', operator: 'is', value: 'assignedToTeam' }],
        },
      ],
    };
    expect(evaluateRuleGroup(BASE_INCIDENT, nestedConditionsAndGroups)).toBe(true);

    // Empty group and rule without rootGroup/group must safely evaluate to false.
    expect(evaluateRuleGroup(BASE_INCIDENT, { combinator: 'ALL', items: [] })).toBe(false);
    expect(
      evaluateSingleRule(BASE_INCIDENT, {
        id: 'empty-rule',
        name: 'No Group',
        enabled: true,
        action: { type: 'alert' },
      }),
    ).toBe(false);
  });

  it('evaluates ordered rules returning first match and suppression state cleanly', () => {
    const suppressStaging: AlertRule = {
      id: 'rule-suppress-staging',
      name: 'Suppress Staging P4-P5',
      enabled: true,
      rootGroup: {
        combinator: 'ALL',
        conditions: [
          { field: 'summary', operator: 'contains', value: 'staging' },
          { field: 'priority', operator: '>=', value: 4 },
        ],
      },
      action: { type: 'suppress', reason: 'Non-prod low priority' },
    };

    const p1Checkout: AlertRule = {
      id: 'rule-p1-checkout',
      name: 'P1 Checkout Critical',
      enabled: true,
      group: {
        combinator: 'AND',
        items: [
          { field: 'team', operator: 'is', value: 'Payments SRE' },
          { field: 'priority', operator: '<=', value: 2 },
        ],
      },
      action: { type: 'alert', profile: 'p1_siren', focusWindow: true },
    };

    const disabledRule: AlertRule = {
      id: 'rule-disabled',
      name: 'Disabled',
      enabled: false,
      rootGroup: {
        combinator: 'ALL',
        items: [{ field: 'priority', operator: '>=', value: 1 }],
      },
      action: { type: 'suppress' },
    };

    const res = evaluateRules(BASE_INCIDENT, [disabledRule, suppressStaging, p1Checkout], {
      events: BASE_EVENTS,
      teamAliases: TEAM_ALIASES,
    });
    expect(res).toEqual({
      matched: true,
      ruleId: 'rule-p1-checkout',
      ruleName: 'P1 Checkout Critical',
      action: { type: 'alert', profile: 'p1_siren', focusWindow: true },
      suppressed: false,
    });

    const stagingIncident: RuleIncidentLike = {
      ...BASE_INCIDENT,
      priority: 4,
      summary: 'staging checkout-db disk warning',
    };
    const supRes = evaluateRules(stagingIncident, [suppressStaging, p1Checkout], {
      teamAliases: TEAM_ALIASES,
    });
    expect(supRes.matched).toBe(true);
    expect(supRes.ruleId).toBe('rule-suppress-staging');
    expect(supRes.suppressed).toBe(true);

    const noMatch = evaluateRules({ ...BASE_INCIDENT, priority: 5, team: 'other' }, [
      suppressStaging,
      p1Checkout,
    ]);
    expect(noMatch).toEqual({ matched: false, suppressed: false });
    expect('ruleId' in noMatch).toBe(false);
    expect('action' in noMatch).toBe(false);
    expect(evaluateSingleRule(BASE_INCIDENT, disabledRule)).toBe(false);

    const allMatched = evaluateAllMatchingRules(
      BASE_INCIDENT,
      [disabledRule, suppressStaging, p1Checkout],
      {
        teamAliases: TEAM_ALIASES,
      },
    );
    expect(allMatched.map((r) => r.id)).toEqual(['rule-p1-checkout']);
  });

  it('aligns seamlessly with src/shared/types.ts contracts and incident.resource/event.sender', () => {
    const sharedIncident: SharedIncident = {
      id: '3fa85f64-5717-11eb-ae93-0242ac130002',
      displayId: 'INC-10001',
      summary: 'Redis cache eviction surge',
      priority: 1,
      state: 'unassigned',
      owner: '-',
      team: 'team-cache',
      createdTime: '2026-11-29T10:00:00Z',
      eventSources: ['prometheus'],
      resource: {
        name: 'redis-cluster-01',
        application: 'session-store',
      },
    };
    const sharedEvent: SharedEvent = {
      summary: 'High memory fragmentation',
      severity: 90,
      flapping: true,
      sender: {
        displayName: 'Redis Primary',
        service: 'redis-svc',
      },
    };
    const sharedRules: readonly SharedAlertRule[] = [
      {
        id: 'shared-r1',
        name: 'Shared Contract Rule',
        enabled: true,
        rootGroup: {
          combinator: 'ALL',
          items: [
            { field: 'service', operator: 'is', value: 'redis-svc' },
            { field: 'severity', operator: '>=', value: 80 },
            { field: 'flapping', operator: 'is', value: true },
          ],
        },
        action: { type: 'alert', profile: 'p1_siren', focusWindow: true },
      },
    ];
    const sharedSpecs: readonly SharedAttributeSpec[] = [
      { name: 'state', attribute: 'state', type: 'string', operators: ['==', '!='] },
    ];

    expect(evaluateRules(sharedIncident, sharedRules, { events: [sharedEvent] }).matched).toBe(
      true,
    );
    expect(validateFilterExpression("state != 'closed'", { attributes: sharedSpecs }).valid).toBe(
      true,
    );
    expect(
      buildServerQueryParams({ alertRules: sharedRules, enableAutoPushdown: true }).event_filter_1,
    ).toBe('severity >= 80');
    expect(
      searchIncidents([sharedIncident], 'redis', {
        eventsByIncidentId: { [sharedIncident.id]: [sharedEvent] },
      })[0]?.item.id,
    ).toBe(sharedIncident.id);
  });

  it('safely handles prototype-property team names and severity strings without crashing (M3)', () => {
    for (const protoTeam of ['constructor', 'toString', 'valueOf', '__proto__', 'prototype']) {
      const inc: RuleIncidentLike = {
        ...BASE_INCIDENT,
        team: protoTeam,
      };
      expect(() =>
        evaluateCondition(
          inc,
          { field: 'team', operator: 'is', value: 'Payments SRE' },
          { teamAliases: TEAM_ALIASES },
        ),
      ).not.toThrow();
      expect(
        evaluateCondition(
          inc,
          { field: 'team', operator: 'is', value: protoTeam },
          { teamAliases: TEAM_ALIASES },
        ),
      ).toBe(true);
    }

    expect(() =>
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'severity', operator: '>=', value: 'constructor' },
        { events: BASE_EVENTS },
      ),
    ).not.toThrow();
    expect(
      evaluateCondition(
        BASE_INCIDENT,
        { field: 'severity', operator: '>=', value: 'toString' },
        { events: BASE_EVENTS },
      ),
    ).toBe(false);
  });

  it('evaluates regex rules in linear time via re2js, rejects unsupported/excessive patterns, bounds input length, and caches compiled regexes (M3/L9)', () => {
    expect(MAX_REGEX_PATTERN_LENGTH).toBe(200);
    expect(MAX_REGEX_INPUT_LENGTH).toBe(2000);
    expect(MAX_REGEX_CACHE_ENTRIES).toBe(256);

    // Unsupported, oversized, syntax-invalid, or excessive repeat-expansion patterns must be rejected.
    expect(isSafeRegexPattern('')).toBe(false);
    expect(isSafeRegexPattern('a'.repeat(MAX_REGEX_PATTERN_LENGTH + 1))).toBe(false);
    expect(isSafeRegexPattern('(foo)\\1')).toBe(false);
    expect(isSafeRegexPattern('\\k<name>')).toBe(false);
    expect(isSafeRegexPattern('(?=foo)bar')).toBe(false);
    expect(isSafeRegexPattern('(?<=foo)bar')).toBe(false);
    expect(isSafeRegexPattern('abc\\')).toBe(false);
    expect(isSafeRegexPattern('[]|abc')).toBe(false);
    expect(isSafeRegexPattern('[^]|abc')).toBe(false);
    expect(isSafeRegexPattern('a{51}')).toBe(false);
    expect(isSafeRegexPattern('a{1,100}')).toBe(false);
    expect(isSafeRegexPattern('(a{20}){20}')).toBe(false);

    // Safe SRE patterns must pass.
    expect(isSafeRegexPattern('^prod-(checkout|billing)-[0-9]+$')).toBe(true);
    expect(isSafeRegexPattern('eu-(west|central)-1')).toBe(true);
    expect(isSafeRegexPattern('[a-z(]+')).toBe(true);
    expect(isSafeRegexPattern('\\(a+\\)+')).toBe(true);
    expect(isSafeRegexPattern('a+?')).toBe(true);
    expect(isSafeRegexPattern('a{1,3}?')).toBe(true);
    expect(isSafeRegexPattern('error.*timeout')).toBe(true);
    expect(isSafeRegexPattern('a'.repeat(MAX_REGEX_PATTERN_LENGTH))).toBe(true);

    // Safe regex evaluation works cleanly.
    expect(
      evaluateCondition(
        { ...BASE_INCIDENT, summary: 'prod-checkout-42' },
        { field: 'summary', operator: 'regex', value: '^prod-(checkout|billing)-[0-9]+$' },
      ),
    ).toBe(true);

    // Historically catastrophic exponential & polynomial ReDoS patterns run in linear time via RE2JS
    // (or are rejected cleanly) without hanging on MAX_REGEX_INPUT_LENGTH inputs.
    const adversarial: RuleIncidentLike = {
      ...BASE_INCIDENT,
      summary: `${'a'.repeat(MAX_REGEX_INPUT_LENGTH - 1)}!`,
    };
    const redosPayloads = [
      ['(', 'a+', ')+$'].join(''),
      ['((', 'a|aa', '))+$'].join(''),
      ['[]|', '(', 'a+', ')+$'].join(''),
      ['[^]|', '(', 'a+', ')+$'].join(''),
      'a+a+a+a+a+a+b',
      '[a-z]+[a-z]+[a-z]+[a-z]+!',
      '(.+)(.+)(.+)(.+)(.+)!',
      '\\\\.*\\\\.*',
      'a'.repeat(MAX_REGEX_PATTERN_LENGTH + 50),
    ];
    const startMs = Date.now();
    for (const payload of redosPayloads) {
      expect(() =>
        evaluateCondition(adversarial, { field: 'summary', operator: 'regex', value: payload }),
      ).not.toThrow();
    }
    expect(Date.now() - startMs).toBeLessThan(1000);
    // Specifically assert non-matching exponential payload evaluates to false quickly
    expect(
      evaluateCondition(adversarial, {
        field: 'summary',
        operator: 'regex',
        value: ['((', 'a|aa', '))+$'].join(''),
      }),
    ).toBe(false);
    // And matching input evaluates accurately in linear time
    expect(
      evaluateCondition(
        { ...BASE_INCIDENT, summary: 'aaaa' },
        { field: 'summary', operator: 'regex', value: ['((', 'a|aa', '))+$'].join('') },
      ),
    ).toBe(true);

    // Input length is bounded to MAX_REGEX_INPUT_LENGTH.
    const longIncident: RuleIncidentLike = {
      ...BASE_INCIDENT,
      summary: `${'x'.repeat(MAX_REGEX_INPUT_LENGTH)}NEEDLE`,
    };
    expect(
      evaluateCondition(longIncident, { field: 'summary', operator: 'regex', value: 'NEEDLE' }),
    ).toBe(false);

    // Bounded regex cache handles > MAX_REGEX_CACHE_ENTRIES distinct patterns cleanly.
    for (let i = 0; i < MAX_REGEX_CACHE_ENTRIES + 10; i += 1) {
      expect(
        evaluateCondition(
          { ...BASE_INCIDENT, summary: `token-${String(i)}` },
          { field: 'summary', operator: 'regex', value: `^token-${String(i)}$` },
        ),
      ).toBe(true);
    }
    // Cached pattern hit after eviction cycles still evaluates cleanly.
    expect(
      evaluateCondition(
        { ...BASE_INCIDENT, summary: 'token-0' },
        { field: 'summary', operator: 'regex', value: '^token-0$' },
      ),
    ).toBe(true);
  });
});
