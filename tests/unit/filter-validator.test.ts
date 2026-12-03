import { describe, expect, it } from 'vitest';
import {
  buildServerQueryParams,
  compileServerQueryPlan,
  DEFAULT_INCIDENT_FILTER,
  derivePushdownEventFilters,
  FilterSyntaxError,
  LOOKBACK_SAFETY_BUFFER_MS,
  MAX_SAFE_LOOKBACK_MS,
  validateEventFilters,
  validateFilterExpression,
  type FilterAttributeSpec,
  type PushdownRuleLike,
} from '../../src/shared/filter-validator.js';

const INCIDENT_SPECS: readonly FilterAttributeSpec[] = [
  {
    name: 'state',
    type: 'string',
    operators: ['==', '!=', 'in', 'not in', 'is empty', 'is not empty'],
    values: ['unassigned', 'assignedToTeam', 'inProgress', 'resolved', 'closed'],
  },
  {
    name: 'priority',
    type: 'number',
    operators: ['==', '!=', '<=', '>=', '<', '>', 'in', 'not in'],
  },
  {
    name: 'summary',
    type: 'string',
    operators: [
      '==',
      '!=',
      'contains',
      'does not contain',
      'starts with',
      'is empty',
      'is not empty',
    ],
  },
  {
    name: 'owner',
    type: 'string',
  },
];

const EVENT_SPECS: readonly FilterAttributeSpec[] = [
  {
    name: 'severity',
    type: 'number',
    operators: ['==', '!=', '<=', '>=', '<', '>'],
  },
  {
    name: 'flapping',
    type: 'boolean',
    operators: ['==', '!='],
  },
  {
    name: 'resource.application',
    type: 'string',
    operators: ['==', '!=', 'contains', 'starts with'],
  },
];

describe('validateFilterExpression', () => {
  it('accepts valid single and multi-clause IBM filter expressions', () => {
    const res1 = validateFilterExpression("state != 'closed' and state != 'resolved'", {
      attributes: INCIDENT_SPECS,
    });
    expect(res1.valid).toBe(true);
    expect(res1.errors).toEqual([]);
    expect(res1.combiner).toBe('and');
    expect(res1.clauses).toHaveLength(2);

    const res2 = validateFilterExpression('priority <= 2 OR summary contains "timeout (504)"', {
      attributes: INCIDENT_SPECS,
    });
    expect(res2.valid).toBe(true);
    expect(res2.combiner).toBe('or');
    expect(res2.clauses[1]?.value).toBe('"timeout (504)"');
  });

  it('supports escaped quotes inside quoted strings and bracketed lists for in/not in', () => {
    const escaped = validateFilterExpression("summary contains 'it\\'s broken'");
    expect(escaped.valid).toBe(true);

    const inList = validateFilterExpression(
      "priority in [1, 2] and state not in ['closed', 'resolved']",
      {
        attributes: INCIDENT_SPECS,
      },
    );
    expect(inList.valid).toBe(true);
    expect(inList.clauses).toHaveLength(2);
  });

  it('handles empty expressions per allowEmpty option', () => {
    const emptyErr = validateFilterExpression('   ');
    expect(emptyErr.valid).toBe(false);
    expect(emptyErr.errors[0]?.code).toBe('EMPTY_EXPRESSION');

    const allowed = validateFilterExpression('   ', { allowEmpty: true });
    expect(allowed.valid).toBe(true);
    expect(allowed.clauses).toEqual([]);
  });

  it('rejects parentheses outside quoted literals', () => {
    const res = validateFilterExpression("(state != 'closed') and priority <= 2");
    expect(res.valid).toBe(false);
    expect(res.errors.some((e) => e.code === 'PARENTHESES_NOT_ALLOWED')).toBe(true);

    const parenIn = validateFilterExpression("state in ('open', 'inProgress')");
    expect(parenIn.valid).toBe(false);
    expect(parenIn.errors.some((e) => e.code === 'PARENTHESES_NOT_ALLOWED')).toBe(true);
  });

  it('enforces >= 1 space around operators and combiners', () => {
    const noSpaceBoth = validateFilterExpression("state!='closed'");
    expect(noSpaceBoth.valid).toBe(false);
    expect(noSpaceBoth.errors.filter((e) => e.code === 'MISSING_OPERATOR_SPACING')).toHaveLength(2);

    const noSpaceAfter = validateFilterExpression('priority <=2');
    expect(noSpaceAfter.valid).toBe(false);
    expect(noSpaceAfter.errors[0]?.code).toBe('MISSING_OPERATOR_SPACING');

    const noSpaceBeforeCombiner = validateFilterExpression("state == 'open'and priority == 1");
    expect(noSpaceBeforeCombiner.valid).toBe(false);
    expect(noSpaceBeforeCombiner.errors[0]?.code).toBe('MISSING_OPERATOR_SPACING');
  });

  it('rejects mixing AND and OR in the same expression', () => {
    const res = validateFilterExpression(
      "state != 'closed' and priority <= 2 or owner == 'jane.doe'",
    );
    expect(res.valid).toBe(false);
    expect(res.errors.some((e) => e.code === 'MIXED_COMBINERS')).toBe(true);
  });

  it('supports valueless operators and rejects trailing values after them', () => {
    const validEmpty = validateFilterExpression('summary is empty and state is not empty', {
      attributes: INCIDENT_SPECS,
    });
    expect(validEmpty.valid).toBe(true);
    expect(validEmpty.clauses[0]?.value).toBeUndefined();
    expect(validEmpty.clauses[1]?.operator).toBe('is not empty');

    const invalidEmpty = validateFilterExpression("summary is empty 'unexpected'");
    expect(invalidEmpty.valid).toBe(false);
    expect(invalidEmpty.errors.some((e) => e.code === 'VALUELESS_OPERATOR_HAS_VALUE')).toBe(true);

    const invalidNotEmpty = validateFilterExpression('summary is not empty 42');
    expect(invalidNotEmpty.valid).toBe(false);
    expect(invalidNotEmpty.errors.some((e) => e.code === 'VALUELESS_OPERATOR_HAS_VALUE')).toBe(
      true,
    );
  });

  it('validates quotes, unquoted strings, and malformed lists', () => {
    expect(validateFilterExpression("state == 'open").errors[0]?.code).toBe('UNTERMINATED_QUOTE');
    expect(validateFilterExpression('state == "open\'').errors[0]?.code).toBe('UNTERMINATED_QUOTE');
    expect(validateFilterExpression("state == 'open\\").errors[0]?.code).toBe('UNTERMINATED_QUOTE');
    expect(validateFilterExpression('state == closed').errors[0]?.code).toBe(
      'INVALID_VALUE_QUOTING',
    );
    expect(validateFilterExpression("summary == 'foo''bar'").errors[0]?.code).toBe(
      'INVALID_VALUE_QUOTING',
    );
    expect(validateFilterExpression('priority in []').errors[0]?.code).toBe('MISSING_VALUE');
    expect(validateFilterExpression('priority in [1,]').errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression('priority in [1, 2').errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression('priority in [1 2]').errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression('priority in [,]').errors[0]?.code).toBe('INVALID_SYNTAX');
  });

  it('enforces case-sensitive attribute names and allowed operators against AttributeSpec[]', () => {
    const caseMismatch = validateFilterExpression("State == 'unassigned'", {
      attributes: INCIDENT_SPECS,
    });
    expect(caseMismatch.valid).toBe(false);
    expect(caseMismatch.errors[0]?.code).toBe('ATTRIBUTE_CASE_MISMATCH');

    const unknownAttr = validateFilterExpression("nonExistentAttr == 'x'", {
      attributes: INCIDENT_SPECS,
    });
    expect(unknownAttr.valid).toBe(false);
    expect(unknownAttr.errors[0]?.code).toBe('UNKNOWN_ATTRIBUTE');

    const badOp = validateFilterExpression("priority contains '1'", {
      attributes: INCIDENT_SPECS,
    });
    expect(badOp.valid).toBe(false);
    expect(badOp.errors[0]?.code).toBe('UNSUPPORTED_OPERATOR');

    const noRestrictedOps = validateFilterExpression("owner == 'john.doe'", {
      attributes: INCIDENT_SPECS,
    });
    expect(noRestrictedOps.valid).toBe(true);
  });

  it('rejects single =, missing values, bad combiners, and stray syntax', () => {
    expect(validateFilterExpression("state = 'closed'").errors[0]?.code).toBe(
      'UNSUPPORTED_OPERATOR',
    );
    expect(validateFilterExpression('state ==').errors[0]?.code).toBe('MISSING_VALUE');
    expect(validateFilterExpression("and state == 'open'").errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression("state == 'open' and").errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression("state == 'open' priority == 1").errors[0]?.code).toBe(
      'INVALID_SYNTAX',
    );
    expect(validateFilterExpression("state == 'open' @").errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression('123 == 1').errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression('state').errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression('state ??? 1').errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression('state bogusOp 1').errors[0]?.code).toBe('INVALID_SYNTAX');
    expect(validateFilterExpression("state == 'a' ,").errors[0]?.code).toBe('INVALID_SYNTAX');
  });
});

describe('validateEventFilters', () => {
  it('validates up to 5 event filters and flags > 5', () => {
    const ok = validateEventFilters(
      ['severity >= 80', 'flapping == true', "resource.application == 'checkout'"],
      'and',
      { attributes: EVENT_SPECS },
    );
    expect(ok.valid).toBe(true);
    expect(ok.combiner).toBe('and');
    expect(ok.clauses).toHaveLength(3);

    const tooMany = validateEventFilters(
      [
        'severity >= 10',
        'severity >= 20',
        'severity >= 30',
        'severity >= 40',
        'severity >= 50',
        'severity >= 60',
      ],
      'or',
      { attributes: EVENT_SPECS },
    );
    expect(tooMany.valid).toBe(false);
    expect(tooMany.errors[0]?.code).toBe('TOO_MANY_EVENT_FILTERS');

    const empty = validateEventFilters(['   ', ''], 'and');
    expect(empty.valid).toBe(true);
    expect(empty.combiner).toBeUndefined();
  });
});

describe('buildServerQueryParams & Stage 1 pushdown', () => {
  it('builds default active query params with clamped lookback window', () => {
    const fixedNow = Date.UTC(2026, 10, 29, 12, 0, 0);
    const params = buildServerQueryParams({ now: fixedNow });
    expect(params.starttime).toBe(new Date(fixedNow - 168 * 3_600_000).toISOString());
    expect(params.incident_filter).toBe(DEFAULT_INCIDENT_FILTER);
    expect(params.endtime).toBeUndefined();

    const plan = compileServerQueryPlan({
      now: new Date(fixedNow),
      lookbackHours: 9999,
      includeEndtime: true,
      useDefaultActiveFilter: false,
      pageSize: 50,
      nextPageToken: 'tok-2',
    });
    expect(LOOKBACK_SAFETY_BUFFER_MS).toBe(15 * 60_000);
    expect(MAX_SAFE_LOOKBACK_MS).toBe(720 * 3_600_000 - 15 * 60_000);
    expect(plan.params.starttime).toBe(new Date(fixedNow - MAX_SAFE_LOOKBACK_MS).toISOString());
    expect(fixedNow - Date.parse(plan.params.starttime)).toBeLessThan(720 * 3_600_000);
    expect(plan.params.endtime).toBe(new Date(fixedNow).toISOString());
    expect(plan.params.incident_filter).toBeUndefined();
    expect(plan.params.page_size).toBe(50);
    expect(plan.params.next_page_token).toBe('tok-2');
    expect(plan.warnings).toHaveLength(1);

    const exact720 = buildServerQueryParams({ now: fixedNow, lookbackHours: 720 });
    expect(exact720.starttime).toBe(new Date(fixedNow - MAX_SAFE_LOOKBACK_MS).toISOString());
  });

  it('throws FilterSyntaxError on invalid explicit incident or event filters', () => {
    expect(() =>
      buildServerQueryParams({
        serverIncidentFilter: "(state != 'closed')",
      }),
    ).toThrow(FilterSyntaxError);

    expect(() =>
      buildServerQueryParams({
        eventFilters: ['severity >= 80', 'severity >= 90', 'a == 1', 'b == 2', 'c == 3', 'd == 4'],
      }),
    ).toThrow(FilterSyntaxError);

    const skipped = buildServerQueryParams({
      serverIncidentFilter: "(state != 'closed')",
      validate: false,
    });
    expect(skipped.incident_filter).toBe("(state != 'closed')");
  });

  it('includes explicit valid event_filter_1..5', () => {
    const params = buildServerQueryParams({
      eventCombiner: 'or',
      eventFilters: ['severity >= 80', 'flapping == true'],
      eventAttributes: EVENT_SPECS,
    });
    expect(params.event_combiner).toBe('or');
    expect(params.event_filter_1).toBe('severity >= 80');
    expect(params.event_filter_2).toBe('flapping == true');
    expect(params.event_filter_3).toBeUndefined();
  });

  it('safely pushes down sound single-combiner Stage 2 event filters without false negatives', () => {
    const allRule: PushdownRuleLike = {
      id: 'r1',
      enabled: true,
      action: { type: 'alert' },
      rootGroup: {
        combinator: 'ALL',
        items: [
          { field: 'priority', operator: '<=', value: 2 },
          { field: 'severity', operator: '>=', value: 80 },
          { field: 'flapping', operator: 'is', value: true },
          { field: 'resource.application', operator: 'is', value: 'checkout' },
        ],
      },
    };
    const suppressedRule: PushdownRuleLike = {
      id: 'sup',
      enabled: true,
      action: { type: 'suppress' },
      rootGroup: {
        combinator: 'ALL',
        items: [{ field: 'severity', operator: '<=', value: 20 }],
      },
    };

    const plan = compileServerQueryPlan({
      alertRules: [suppressedRule, allRule],
      enableAutoPushdown: true,
      eventAttributes: EVENT_SPECS,
    });
    expect(plan.pushedEventFilters).toEqual([
      'severity >= 80',
      'flapping == true',
      "resource.application == 'checkout'",
    ]);
    expect(plan.params.event_combiner).toBe('and');
    expect(plan.params.event_filter_1).toBe('severity >= 80');

    // ANY rule where every branch is an event filter pushes down with 'or'.
    const anyEventRule: PushdownRuleLike = {
      id: 'r2',
      enabled: true,
      action: { type: 'alert' },
      group: {
        combinator: 'ANY',
        conditions: [
          { field: 'severity', operator: '>=', value: 90 },
          { field: 'flapping', operator: 'is', value: true },
        ],
      },
    };
    expect(derivePushdownEventFilters([anyEventRule], EVENT_SPECS)).toEqual({
      combiner: 'or',
      filters: ['severity >= 90', 'flapping == true'],
    });

    // ANY rule mixing team (incident) + severity (event) MUST NOT push down!
    const unsafeMixedOr: PushdownRuleLike = {
      id: 'r3',
      enabled: true,
      action: { type: 'alert' },
      rootGroup: {
        combinator: 'ANY',
        items: [
          { field: 'team', operator: 'is', value: 'Payments' },
          { field: 'severity', operator: '>=', value: 90 },
        ],
      },
    };
    expect(derivePushdownEventFilters([unsafeMixedOr])).toBeUndefined();

    // Multiple active rules push down only shared intersection.
    const ruleA: PushdownRuleLike = {
      id: 'a',
      enabled: true,
      action: 'alert',
      rootGroup: {
        combinator: 'AND',
        items: [
          { field: 'severity', operator: '>=', value: 60 },
          { field: 'flapping', operator: 'is', value: true },
        ],
      },
    };
    const ruleB: PushdownRuleLike = {
      id: 'b',
      enabled: true,
      action: 'alert',
      rootGroup: {
        combinator: 'AND',
        items: [{ field: 'severity', operator: '>=', value: 60 }],
      },
    };
    expect(derivePushdownEventFilters([ruleA, ruleB])).toEqual({
      combiner: 'and',
      filters: ['severity >= 60'],
    });

    // Edge cases: negated group, empty group, >5 OR branches, nested OR subgroup, incompatible multi-rule.
    expect(
      derivePushdownEventFilters([
        {
          id: 'neg',
          enabled: true,
          action: { type: 'alert' },
          rootGroup: {
            combinator: 'ALL',
            negate: true,
            items: [{ field: 'severity', operator: '>=', value: 80 }],
          },
        },
      ]),
    ).toBeUndefined();
    expect(
      derivePushdownEventFilters([
        {
          id: 'empty',
          enabled: true,
          action: { type: 'alert' },
          rootGroup: { combinator: 'ALL', items: [] },
        },
      ]),
    ).toBeUndefined();
    expect(
      derivePushdownEventFilters([
        {
          id: 'nested-or',
          enabled: true,
          action: { type: 'alert' },
          rootGroup: {
            combinator: 'ANY',
            items: [
              { combinator: 'ALL', items: [{ field: 'severity', operator: '>=', value: 80 }] },
            ],
          },
        },
      ]),
    ).toBeUndefined();
    expect(
      derivePushdownEventFilters([
        {
          id: 'too-many-or',
          enabled: true,
          action: { type: 'alert' },
          rootGroup: {
            combinator: 'ANY',
            items: [
              { field: 'severity', operator: '>=', value: 10 },
              { field: 'severity', operator: '>=', value: 20 },
              { field: 'severity', operator: '>=', value: 30 },
              { field: 'severity', operator: '>=', value: 40 },
              { field: 'severity', operator: '>=', value: 50 },
              { field: 'severity', operator: '>=', value: 60 },
            ],
          },
        },
      ]),
    ).toBeUndefined();
    expect(
      derivePushdownEventFilters([
        ruleA,
        {
          id: 'no-event',
          enabled: true,
          action: { type: 'alert' },
          rootGroup: {
            combinator: 'ALL',
            items: [{ field: 'priority', operator: '<=', value: 2 }],
          },
        },
      ]),
    ).toBeUndefined();
    expect(
      derivePushdownEventFilters([
        ruleA,
        {
          id: 'or-rule',
          enabled: true,
          action: { type: 'alert' },
          rootGroup: {
            combinator: 'ANY',
            items: [{ field: 'severity', operator: '>=', value: 60 }],
          },
        },
      ]),
    ).toBeUndefined();
  });
});
