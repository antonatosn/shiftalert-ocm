/**
 * Stage 2 Composable Mix-and-Match Boolean Alert Rule Engine.
 *
 * Evaluates ordered, named alert rules with arbitrarily nested `ALL (AND)` / `ANY (OR)`
 * groups, condition/group negation, and rich operators across incident + correlated event
 * attributes (`user`, `service`, `priority`, `team`, `state`, `summary`, `eventSources`,
 * `severity`, `flapping`).
 */

import { fuzzyMatchText } from './fuzzy-search.js';

export type RuleField =
  | 'user'
  | 'service'
  | 'priority'
  | 'team'
  | 'state'
  | 'summary'
  | 'eventSources'
  | 'severity'
  | 'flapping';

export type RuleOperator =
  | 'is'
  | 'is_not'
  | 'contains'
  | 'not_contains'
  | 'starts_with'
  | 'fuzzy'
  | 'regex'
  | '<='
  | '>='
  | 'in'
  | 'not_in';

export type RuleCombinator = 'ALL' | 'ANY';

export type RuleValue = string | number | boolean | readonly (string | number | boolean)[];

export interface RuleCondition {
  readonly kind?: 'condition' | undefined;
  readonly id?: string | undefined;
  readonly field: RuleField | (string & {});
  readonly operator: RuleOperator;
  readonly value: RuleValue;
  readonly negate?: boolean | undefined;
  readonly caseSensitive?: boolean | undefined;
}

export interface RuleGroup {
  readonly kind?: 'group' | undefined;
  readonly id?: string | undefined;
  readonly combinator: RuleCombinator | 'AND' | 'OR';
  readonly negate?: boolean | undefined;
  readonly items?: readonly (RuleCondition | RuleGroup)[] | undefined;
  readonly conditions?: readonly RuleCondition[] | undefined;
  readonly groups?: readonly RuleGroup[] | undefined;
}

export interface AlertRuleAction {
  readonly type: 'alert' | 'suppress';
  readonly profile?: string | undefined;
  readonly focusWindow?: boolean | undefined;
  readonly notify?: boolean | undefined;
  readonly sound?: boolean | undefined;
  readonly reason?: string | undefined;
}

export interface AlertRule {
  readonly id: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly rootGroup?: RuleGroup | undefined;
  readonly group?: RuleGroup | undefined;
  readonly action: AlertRuleAction;
}

/** Structural resource shape from correlated IBM OCM events. */
export interface RuleEventResourceLike {
  readonly name?: string | undefined;
  readonly displayName?: string | undefined;
  readonly type?: string | undefined;
  readonly application?: string | undefined;
  readonly service?: string | undefined;
}

/** Structural correlated event shape from IBM OCM `/events`. */
export interface RuleEventLike {
  readonly id?: string | undefined;
  readonly severity?: number | string | undefined;
  readonly flapping?: boolean | undefined;
  readonly eventState?: string | undefined;
  readonly summary?: string | undefined;
  readonly resource?: RuleEventResourceLike | undefined;
  readonly sender?: RuleEventResourceLike | undefined;
  readonly type?: { readonly eventType?: string | undefined } | undefined;
}

/** Structural incident shape accepted by the rule engine. */
export interface RuleIncidentLike {
  readonly id: string;
  readonly displayId?: string | undefined;
  readonly priority: number;
  readonly state: string;
  readonly owner: string;
  readonly closedOwner?: string | undefined;
  readonly team: string;
  readonly closedTeam?: string | undefined;
  readonly summary: string;
  readonly eventSources: readonly string[];
  readonly resource?: RuleEventResourceLike | undefined;
  readonly cachedEvents?: readonly RuleEventLike[] | undefined;
  readonly events?: readonly RuleEventLike[] | undefined;
}

export interface RuleEvaluationContext {
  readonly events?: readonly RuleEventLike[] | undefined;
  readonly teamAliases?: Readonly<Record<string, string>> | undefined;
}

export interface RuleEvaluationResult {
  readonly matched: boolean;
  readonly ruleId?: string;
  readonly ruleName?: string;
  readonly action?: AlertRuleAction;
  readonly suppressed: boolean;
}

export const MAX_REGEX_PATTERN_LENGTH = 200;
export const MAX_REGEX_INPUT_LENGTH = 2000;
export const MAX_REGEX_CACHE_ENTRIES = 256;

const NEGATED_OPERATORS = new Set<RuleOperator>(['is_not', 'not_contains', 'not_in']);

const SEVERITY_NAME_MAP: Readonly<Record<string, number>> = {
  clear: 10,
  indeterminate: 20,
  warning: 40,
  minor: 60,
  major: 80,
  critical: 100,
};

const REGEX_CACHE = new Map<string, RegExp | null>();

interface QuantifierGroupState {
  hasQuantifier: boolean;
  hasAlternation: boolean;
}

interface ParsedBraceQuantifier {
  readonly nextIndex: number;
  readonly isRepeating: boolean;
}

function parseBraceQuantifier(
  pattern: string,
  openBraceIndex: number,
): ParsedBraceQuantifier | undefined {
  let idx = openBraceIndex + 1;
  let firstNum = '';
  while (idx < pattern.length) {
    const ch = pattern[idx];
    if (ch !== undefined && ch >= '0' && ch <= '9') {
      firstNum += ch;
      idx += 1;
    } else {
      break;
    }
  }
  if (firstNum.length === 0) {
    return undefined;
  }

  const nextCh = pattern[idx];
  if (nextCh === '}') {
    const exact = Number(firstNum);
    return { nextIndex: idx, isRepeating: exact > 1 };
  }
  if (nextCh !== ',') {
    return undefined;
  }
  idx += 1;

  let secondNum = '';
  while (idx < pattern.length) {
    const ch = pattern[idx];
    if (ch !== undefined && ch >= '0' && ch <= '9') {
      secondNum += ch;
      idx += 1;
    } else {
      break;
    }
  }
  if (pattern[idx] !== '}') {
    return undefined;
  }

  const isRepeating = secondNum.length === 0 || Number(secondNum) > 1;
  return { nextIndex: idx, isRepeating };
}

/**
 * Checks whether a regex pattern is bounded and free of common catastrophic-backtracking
 * (ReDoS) constructs such as nested quantifiers, quantified alternations, overlapping
 * repeated wildcards (`.*.*`), and backreferences.
 */
export function isSafeRegexPattern(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > MAX_REGEX_PATTERN_LENGTH) {
    return false;
  }

  const groupStack: QuantifierGroupState[] = [];
  let inCharClass = false;
  let charClassStart = -1;
  let lastWasQuantifier = false;
  let lastWildcardQuantified = false;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === undefined) {
      break;
    }

    if (ch === '\\') {
      const escaped = pattern[i + 1];
      if (escaped === undefined) {
        return false;
      }
      if (!inCharClass && ((escaped >= '1' && escaped <= '9') || escaped === 'k')) {
        return false;
      }
      i += 1;
      lastWasQuantifier = false;
      lastWildcardQuantified = false;
      continue;
    }

    if (inCharClass) {
      if (ch === ']' && i > charClassStart + 1) {
        inCharClass = false;
      }
      continue;
    }

    if (ch === '[') {
      inCharClass = true;
      charClassStart = pattern[i + 1] === '^' ? i + 1 : i;
      lastWasQuantifier = false;
      lastWildcardQuantified = false;
      continue;
    }

    if (ch === '(') {
      groupStack.push({ hasQuantifier: false, hasAlternation: false });
      lastWasQuantifier = false;
      lastWildcardQuantified = false;
      continue;
    }

    if (ch === '|') {
      const top = groupStack[groupStack.length - 1];
      if (top !== undefined) {
        top.hasAlternation = true;
      }
      lastWasQuantifier = false;
      lastWildcardQuantified = false;
      continue;
    }

    if (ch === ')') {
      const popped = groupStack.pop();
      const nextCh = pattern[i + 1];
      let outerRepeating = false;
      let outerQuantified = false;

      if (nextCh === '+' || nextCh === '*') {
        outerRepeating = true;
        outerQuantified = true;
      } else if (nextCh === '?') {
        outerQuantified = true;
      } else if (nextCh === '{') {
        const parsedBrace = parseBraceQuantifier(pattern, i + 1);
        if (parsedBrace !== undefined) {
          outerQuantified = true;
          outerRepeating = parsedBrace.isRepeating;
        }
      }

      if (popped !== undefined) {
        if (outerRepeating && (popped.hasQuantifier || popped.hasAlternation)) {
          return false;
        }
        const parent = groupStack[groupStack.length - 1];
        if (parent !== undefined && (popped.hasQuantifier || outerQuantified)) {
          parent.hasQuantifier = true;
        }
      }

      lastWasQuantifier = false;
      lastWildcardQuantified = false;
      continue;
    }

    if (ch === '+' || ch === '*' || ch === '?') {
      if (lastWasQuantifier) {
        return false;
      }
      const prev = pattern[i - 1];
      const next = pattern[i + 1];
      const isWildcard = prev === '.' && (i < 2 || pattern[i - 2] !== '\\');
      if (isWildcard && (ch === '*' || ch === '+')) {
        if (lastWildcardQuantified) {
          return false;
        }
        lastWildcardQuantified = true;
      } else {
        lastWildcardQuantified = false;
      }

      const top = groupStack[groupStack.length - 1];
      if (top !== undefined) {
        top.hasQuantifier = true;
      }

      // Skip optional lazy '?' modifier so 'a+?' does not trigger chained-quantifier rejection.
      if ((ch === '+' || ch === '*') && next === '?') {
        i += 1;
      }
      lastWasQuantifier = true;
      continue;
    }

    if (ch === '{') {
      const parsedBrace = parseBraceQuantifier(pattern, i);
      if (parsedBrace !== undefined) {
        if (lastWasQuantifier) {
          return false;
        }
        const prev = pattern[i - 1];
        const isWildcard = prev === '.' && (i < 2 || pattern[i - 2] !== '\\');
        if (isWildcard && parsedBrace.isRepeating && lastWildcardQuantified) {
          return false;
        }
        lastWildcardQuantified = isWildcard && parsedBrace.isRepeating;

        const top = groupStack[groupStack.length - 1];
        if (top !== undefined) {
          top.hasQuantifier = true;
        }
        i = parsedBrace.nextIndex;
        if (pattern[i + 1] === '?') {
          i += 1;
        }
        lastWasQuantifier = true;
        continue;
      }
    }

    // Allow harmless trailing '?' on an immediately preceding wildcard? Above handled; any literal resets wildcard streak.
    if (ch === '.') {
      const next = pattern[i + 1];
      if (next !== '*' && next !== '+' && next !== '{') {
        lastWildcardQuantified = false;
      }
    } else {
      lastWildcardQuantified = false;
    }
    lastWasQuantifier = false;
  }

  return true;
}

function getCompiledRegex(pattern: string, caseSensitive: boolean): RegExp | null {
  const cacheKey = `${caseSensitive ? '1' : '0'}:${pattern}`;
  if (REGEX_CACHE.has(cacheKey)) {
    return REGEX_CACHE.get(cacheKey) ?? null;
  }

  let compiled: RegExp | null = null;
  if (isSafeRegexPattern(pattern)) {
    try {
      compiled = new RegExp(pattern, caseSensitive ? '' : 'i');
    } catch {
      compiled = null;
    }
  }

  if (REGEX_CACHE.size >= MAX_REGEX_CACHE_ENTRIES) {
    const oldestKey = REGEX_CACHE.keys().next().value;
    if (oldestKey !== undefined) {
      REGEX_CACHE.delete(oldestKey);
    }
  }
  REGEX_CACHE.set(cacheKey, compiled);
  return compiled;
}

function isGroupNode(node: RuleCondition | RuleGroup): node is RuleGroup {
  if (node.kind === 'group') {
    return true;
  }
  if (node.kind === 'condition') {
    return false;
  }
  return 'combinator' in node;
}

function getGroupChildren(group: RuleGroup): readonly (RuleCondition | RuleGroup)[] {
  if (group.items !== undefined) {
    return group.items;
  }
  const children: (RuleCondition | RuleGroup)[] = [];
  if (group.conditions !== undefined) {
    children.push(...group.conditions);
  }
  if (group.groups !== undefined) {
    children.push(...group.groups);
  }
  return children;
}

function isClosedOrResolved(state: string): boolean {
  const lower = state.toLowerCase();
  return lower === 'closed' || lower === 'resolved';
}

function parseNumericValue(field: string, value: string | number | boolean): number | undefined {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : undefined;
  }
  if (typeof value === 'boolean') {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  if (field === 'priority') {
    const prioMatch = /^p([1-5])$/i.exec(trimmed);
    const digit = prioMatch?.[1];
    if (digit !== undefined) {
      return Number(digit);
    }
  }
  if (field === 'severity') {
    const sevKey = trimmed.toLowerCase();
    const mapped = Object.hasOwn(SEVERITY_NAME_MAP, sevKey) ? SEVERITY_NAME_MAP[sevKey] : undefined;
    if (mapped !== undefined) {
      return mapped;
    }
  }
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function parseBooleanValue(value: string | number | boolean): boolean | undefined {
  if (typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'string') {
    const lower = value.trim().toLowerCase();
    if (lower === 'true') {
      return true;
    }
    if (lower === 'false') {
      return false;
    }
  }
  return undefined;
}

function isRuleValueArray(value: RuleValue): value is readonly (string | number | boolean)[] {
  return Array.isArray(value);
}

function normalizeListValues(value: RuleValue): readonly (string | number | boolean)[] {
  if (isRuleValueArray(value)) {
    return value;
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((part) => part.trim())
      .filter((part) => part.length > 0);
  }
  return [value];
}

function extractOwnerOrTeamCandidates(
  primary: string,
  closedVal: string | undefined,
  state: string,
): string[] {
  const result: string[] = [];
  const trimmedPrimary = primary.trim();
  const trimmedClosed = closedVal?.trim();
  const closedState = isClosedOrResolved(state);

  if (
    closedState &&
    trimmedClosed !== undefined &&
    trimmedClosed.length > 0 &&
    trimmedClosed !== '-'
  ) {
    result.push(trimmedClosed);
  }
  if (trimmedPrimary.length > 0 && (trimmedPrimary !== '-' || result.length === 0)) {
    if (!result.includes(trimmedPrimary)) {
      result.push(trimmedPrimary);
    }
  }
  if (
    !closedState &&
    trimmedClosed !== undefined &&
    trimmedClosed.length > 0 &&
    trimmedClosed !== '-' &&
    !result.includes(trimmedClosed)
  ) {
    result.push(trimmedClosed);
  }
  return result;
}

function extractFieldCandidates(
  incident: RuleIncidentLike,
  field: string,
  context?: RuleEvaluationContext,
): readonly (string | number | boolean)[] {
  const events = context?.events ?? incident.cachedEvents ?? incident.events ?? [];

  switch (field) {
    case 'user':
    case 'owner':
      return extractOwnerOrTeamCandidates(incident.owner, incident.closedOwner, incident.state);

    case 'team': {
      const base = extractOwnerOrTeamCandidates(incident.team, incident.closedTeam, incident.state);
      const out: string[] = [...base];
      const aliases = context?.teamAliases;
      if (aliases !== undefined) {
        for (const id of base) {
          const rawAlias = Object.hasOwn(aliases, id) ? aliases[id] : undefined;
          if (typeof rawAlias === 'string') {
            const alias = rawAlias.trim();
            if (alias.length > 0 && !out.includes(alias)) {
              out.push(alias);
            }
          }
        }
      }
      return out;
    }

    case 'service': {
      const seen = new Set<string>();
      const out: string[] = [];
      const resources: (RuleEventResourceLike | undefined)[] = [incident.resource];
      for (const event of events) {
        resources.push(event.resource, event.sender);
      }
      for (const res of resources) {
        if (res === undefined) {
          continue;
        }
        for (const candidate of [
          res.name,
          res.displayName,
          res.service,
          res.type,
          res.application,
        ]) {
          const trimmed = candidate?.trim();
          if (trimmed !== undefined && trimmed.length > 0 && !seen.has(trimmed)) {
            seen.add(trimmed);
            out.push(trimmed);
          }
        }
      }
      for (const source of incident.eventSources) {
        const trimmed = source.trim();
        if (trimmed.length > 0 && !seen.has(trimmed)) {
          seen.add(trimmed);
          out.push(trimmed);
        }
      }
      return out;
    }

    case 'priority':
      return [incident.priority];

    case 'state':
      return [incident.state];

    case 'summary':
      return [incident.summary];

    case 'eventSources':
      return incident.eventSources.filter((src) => src.trim().length > 0);

    case 'severity': {
      let maxSeverity: number | undefined;
      for (const event of events) {
        if (event.severity === undefined) {
          continue;
        }
        const numeric = parseNumericValue('severity', event.severity);
        if (numeric !== undefined && (maxSeverity === undefined || numeric > maxSeverity)) {
          maxSeverity = numeric;
        }
      }
      return maxSeverity !== undefined ? [maxSeverity] : [];
    }

    case 'flapping':
      return [events.some((event) => event.flapping === true)];

    case 'resource.name':
    case 'resource.displayName':
    case 'resource.type':
    case 'resource.application':
    case 'resource.service': {
      const key = field.slice('resource.'.length) as keyof RuleEventResourceLike;
      const seen = new Set<string>();
      const out: string[] = [];
      const resources: (RuleEventResourceLike | undefined)[] = [incident.resource];
      for (const event of events) {
        resources.push(event.resource, event.sender);
      }
      for (const res of resources) {
        const val = res?.[key]?.trim();
        if (val !== undefined && val.length > 0 && !seen.has(val)) {
          seen.add(val);
          out.push(val);
        }
      }
      return out;
    }

    case 'event.type.eventType': {
      const seen = new Set<string>();
      const out: string[] = [];
      for (const event of events) {
        const val = event.type?.eventType?.trim();
        if (val !== undefined && val.length > 0 && !seen.has(val)) {
          seen.add(val);
          out.push(val);
        }
      }
      return out;
    }

    default:
      return [];
  }
}

function equalsScalar(
  field: string,
  candidate: string | number | boolean,
  target: string | number | boolean,
  caseSensitive: boolean,
): boolean {
  if (field === 'priority' || field === 'severity') {
    const numA = parseNumericValue(field, candidate);
    const numB = parseNumericValue(field, target);
    if (numA !== undefined && numB !== undefined) {
      return numA === numB;
    }
  }

  if (field === 'flapping' || typeof candidate === 'boolean') {
    const boolA = parseBooleanValue(candidate);
    const boolB = parseBooleanValue(target);
    if (boolA !== undefined && boolB !== undefined) {
      return boolA === boolB;
    }
  }

  const strA = String(candidate);
  const strB = String(target);
  return caseSensitive ? strA === strB : strA.toLowerCase() === strB.toLowerCase();
}

function evaluatePositiveOperator(
  field: string,
  operator: RuleOperator,
  candidates: readonly (string | number | boolean)[],
  value: RuleValue,
  caseSensitive: boolean,
): boolean {
  switch (operator) {
    case 'is':
    case 'is_not': {
      if (isRuleValueArray(value)) {
        return false;
      }
      return candidates.some((candidate) => equalsScalar(field, candidate, value, caseSensitive));
    }

    case 'contains':
    case 'not_contains': {
      if (isRuleValueArray(value)) {
        return false;
      }
      const needleRaw = String(value);
      if (needleRaw.length === 0) {
        return false;
      }
      const needle = caseSensitive ? needleRaw : needleRaw.toLowerCase();
      return candidates.some((candidate) => {
        const hay = caseSensitive ? String(candidate) : String(candidate).toLowerCase();
        return hay.includes(needle);
      });
    }

    case 'starts_with': {
      if (isRuleValueArray(value)) {
        return false;
      }
      const prefixRaw = String(value);
      if (prefixRaw.length === 0) {
        return false;
      }
      const prefix = caseSensitive ? prefixRaw : prefixRaw.toLowerCase();
      return candidates.some((candidate) => {
        const hay = caseSensitive ? String(candidate) : String(candidate).toLowerCase();
        return hay.startsWith(prefix);
      });
    }

    case 'fuzzy': {
      if (isRuleValueArray(value)) {
        return false;
      }
      const query = String(value).trim();
      if (query.length === 0) {
        return false;
      }
      return candidates.some((candidate) => fuzzyMatchText(String(candidate), query));
    }

    case 'regex': {
      if (isRuleValueArray(value)) {
        return false;
      }
      const pattern = String(value);
      const compiled = getCompiledRegex(pattern, caseSensitive);
      if (compiled === null) {
        return false;
      }
      return candidates.some((candidate) => {
        const text = String(candidate);
        const bounded =
          text.length > MAX_REGEX_INPUT_LENGTH ? text.slice(0, MAX_REGEX_INPUT_LENGTH) : text;
        return compiled.test(bounded);
      });
    }

    case '<=': {
      if (isRuleValueArray(value)) {
        return false;
      }
      const targetNum = parseNumericValue(field, value);
      if (targetNum === undefined) {
        return false;
      }
      return candidates.some((candidate) => {
        const candNum = parseNumericValue(field, candidate);
        return candNum !== undefined && candNum <= targetNum;
      });
    }

    case '>=': {
      if (isRuleValueArray(value)) {
        return false;
      }
      const targetNum = parseNumericValue(field, value);
      if (targetNum === undefined) {
        return false;
      }
      return candidates.some((candidate) => {
        const candNum = parseNumericValue(field, candidate);
        return candNum !== undefined && candNum >= targetNum;
      });
    }

    case 'in':
    case 'not_in': {
      const list = normalizeListValues(value);
      if (list.length === 0) {
        return false;
      }
      return candidates.some((candidate) =>
        list.some((item) => equalsScalar(field, candidate, item, caseSensitive)),
      );
    }
  }
}

/**
 * Evaluates a single leaf condition against an incident and optional event/alias context.
 */
export function evaluateCondition(
  incident: RuleIncidentLike,
  condition: RuleCondition,
  context?: RuleEvaluationContext,
): boolean {
  const candidates = extractFieldCandidates(incident, condition.field, context);
  const caseSensitive = condition.caseSensitive === true;

  // Guard: blank target on not_contains must not silently negate everything.
  if (
    condition.operator === 'not_contains' &&
    !isRuleValueArray(condition.value) &&
    String(condition.value).length === 0
  ) {
    return false;
  }

  const positive = evaluatePositiveOperator(
    condition.field,
    condition.operator,
    candidates,
    condition.value,
    caseSensitive,
  );

  let matched = NEGATED_OPERATORS.has(condition.operator) ? !positive : positive;
  if (condition.negate === true) {
    matched = !matched;
  }
  return matched;
}

/**
 * Evaluates a nested `ALL (AND)` / `ANY (OR)` rule group against an incident.
 * Empty rule groups safely evaluate to `false`.
 */
export function evaluateRuleGroup(
  incident: RuleIncidentLike,
  group: RuleGroup,
  context?: RuleEvaluationContext,
): boolean {
  const children = getGroupChildren(group);
  if (children.length === 0) {
    return false;
  }

  const isAll = group.combinator === 'ALL' || group.combinator === 'AND';
  let result: boolean;

  if (isAll) {
    result = children.every((child) =>
      isGroupNode(child)
        ? evaluateRuleGroup(incident, child, context)
        : evaluateCondition(incident, child, context),
    );
  } else {
    result = children.some((child) =>
      isGroupNode(child)
        ? evaluateRuleGroup(incident, child, context)
        : evaluateCondition(incident, child, context),
    );
  }

  return group.negate === true ? !result : result;
}

/**
 * Evaluates a single named alert rule against an incident.
 */
export function evaluateSingleRule(
  incident: RuleIncidentLike,
  rule: AlertRule,
  context?: RuleEvaluationContext,
): boolean {
  if (!rule.enabled) {
    return false;
  }
  const root = rule.rootGroup ?? rule.group;
  if (root === undefined) {
    return false;
  }
  return evaluateRuleGroup(incident, root, context);
}

/**
 * Evaluates ordered alert rules against an incident, returning the first matching enabled rule.
 */
export function evaluateRules(
  incident: RuleIncidentLike,
  rules: readonly AlertRule[],
  context?: RuleEvaluationContext,
): RuleEvaluationResult {
  for (const rule of rules) {
    if (evaluateSingleRule(incident, rule, context)) {
      return {
        matched: true,
        ruleId: rule.id,
        ruleName: rule.name,
        action: rule.action,
        suppressed: rule.action.type === 'suppress',
      };
    }
  }

  return {
    matched: false,
    suppressed: false,
  };
}

/**
 * Returns all enabled rules matching an incident (useful for Options Studio live preview).
 */
export function evaluateAllMatchingRules(
  incident: RuleIncidentLike,
  rules: readonly AlertRule[],
  context?: RuleEvaluationContext,
): readonly AlertRule[] {
  return rules.filter((rule) => evaluateSingleRule(incident, rule, context));
}
