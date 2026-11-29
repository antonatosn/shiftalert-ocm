/**
 * IBM On-Call Manager Swagger 2.0 Stage 1 filter syntax validator and query builder.
 *
 * Enforces IBM Cloud Event Management (`incident_filter` and `event_filter_1..5`) rules:
 * - Case-sensitive attribute names (optionally validated against cached `AttributeSpec[]`)
 * - At least one whitespace character around operators and logical combiners
 * - No mixing of `and` and `or` in a single expression
 * - No parentheses outside quoted literals
 * - Valueless operators (`is empty`, `is not empty`) must not take a value
 * - Valid single/double quotes for string literals and bracketed lists for `in` / `not in`
 */

export type FilterCombiner = 'and' | 'or';

export type FilterValidationErrorCode =
  | 'EMPTY_EXPRESSION'
  | 'PARENTHESES_NOT_ALLOWED'
  | 'UNTERMINATED_QUOTE'
  | 'MISSING_OPERATOR_SPACING'
  | 'MIXED_COMBINERS'
  | 'UNKNOWN_ATTRIBUTE'
  | 'ATTRIBUTE_CASE_MISMATCH'
  | 'UNSUPPORTED_OPERATOR'
  | 'VALUELESS_OPERATOR_HAS_VALUE'
  | 'MISSING_VALUE'
  | 'INVALID_VALUE_QUOTING'
  | 'TOO_MANY_EVENT_FILTERS'
  | 'INVALID_SYNTAX';

/** Structural subset of IBM Swagger `AttributeSpec` needed for filter validation. */
export interface FilterAttributeSpec {
  readonly name: string;
  readonly type?: string | undefined;
  readonly operators?: readonly string[] | undefined;
  readonly values?: readonly string[] | undefined;
}

export interface FilterValidationError {
  readonly code: FilterValidationErrorCode;
  readonly message: string;
  readonly position?: number;
  readonly token?: string;
}

export interface ParsedFilterClause {
  readonly attribute: string;
  readonly operator: string;
  readonly value?: string;
  readonly raw: string;
}

export interface FilterValidationResult {
  readonly valid: boolean;
  readonly errors: readonly FilterValidationError[];
  readonly combiner?: FilterCombiner;
  readonly clauses: readonly ParsedFilterClause[];
}

export interface ValidateFilterOptions {
  readonly attributes?: readonly FilterAttributeSpec[] | undefined;
  readonly allowEmpty?: boolean | undefined;
}

export interface ServerQueryParams {
  readonly starttime: string;
  readonly endtime?: string;
  readonly incident_filter?: string;
  readonly event_combiner?: FilterCombiner;
  readonly event_filter_1?: string;
  readonly event_filter_2?: string;
  readonly event_filter_3?: string;
  readonly event_filter_4?: string;
  readonly event_filter_5?: string;
  readonly page_size?: number;
  readonly next_page_token?: string;
}

/** Structural condition shape compatible with Stage 2 rule engine conditions. */
export interface PushdownConditionLike {
  readonly kind?: 'condition' | undefined;
  readonly field: string;
  readonly operator: string;
  readonly value?: string | number | boolean | readonly (string | number | boolean)[] | undefined;
}

/** Structural group shape compatible with Stage 2 rule engine groups. */
export interface PushdownGroupLike {
  readonly kind?: 'group' | undefined;
  readonly combinator: 'ALL' | 'ANY' | 'AND' | 'OR';
  readonly negate?: boolean | undefined;
  readonly conditions?: readonly PushdownConditionLike[] | undefined;
  readonly groups?: readonly PushdownGroupLike[] | undefined;
  readonly items?: readonly (PushdownConditionLike | PushdownGroupLike)[] | undefined;
}

/** Structural rule shape compatible with Stage 2 `AlertRule`. */
export interface PushdownRuleLike {
  readonly id: string;
  readonly enabled: boolean;
  readonly action: { readonly type: string } | string;
  readonly rootGroup?: PushdownGroupLike | undefined;
  readonly group?: PushdownGroupLike | undefined;
}

export interface BuildServerQueryParamsInput {
  readonly now?: Date | number | undefined;
  readonly lookbackHours?: number | undefined;
  readonly includeEndtime?: boolean | undefined;
  readonly serverIncidentFilter?: string | undefined;
  readonly useDefaultActiveFilter?: boolean | undefined;
  readonly eventCombiner?: FilterCombiner | undefined;
  readonly eventFilters?: readonly string[] | undefined;
  readonly alertRules?: readonly PushdownRuleLike[] | undefined;
  readonly enableAutoPushdown?: boolean | undefined;
  readonly incidentAttributes?: readonly FilterAttributeSpec[] | undefined;
  readonly eventAttributes?: readonly FilterAttributeSpec[] | undefined;
  readonly pageSize?: number | undefined;
  readonly nextPageToken?: string | undefined;
  readonly validate?: boolean | undefined;
}

export interface ServerQueryPlan {
  readonly params: ServerQueryParams;
  readonly pushedEventFilters: readonly string[];
  readonly warnings: readonly string[];
}

/** Thrown when Stage 1 filter compilation encounters invalid IBM filter syntax. */
export class FilterSyntaxError extends Error {
  public readonly errors: readonly FilterValidationError[];

  public constructor(errors: readonly FilterValidationError[]) {
    const firstMessage = errors[0]?.message ?? 'Invalid IBM filter expression';
    super(firstMessage);
    this.name = 'FilterSyntaxError';
    this.errors = errors;
  }
}

export const DEFAULT_INCIDENT_FILTER = "state != 'closed' and state != 'resolved'";
export const DEFAULT_LOOKBACK_HOURS = 168;
export const MIN_LOOKBACK_HOURS = 1;
export const MAX_LOOKBACK_HOURS = 720;
export const LOOKBACK_SAFETY_BUFFER_MS = 15 * 60_000;
export const MAX_SAFE_LOOKBACK_MS = MAX_LOOKBACK_HOURS * 3_600_000 - LOOKBACK_SAFETY_BUFFER_MS;
export const MAX_EVENT_FILTERS = 5;

const VALUELESS_OPERATORS = new Set<string>(['is empty', 'is not empty']);
const LIST_OPERATORS = new Set<string>(['in', 'not in']);

const STANDARD_SYMBOLIC_OPERATORS = new Set<string>(['==', '!=', '<=', '>=', '<', '>']);
const STANDARD_WORD_OPERATORS = new Set<string>([
  'is',
  'is not',
  'is empty',
  'is not empty',
  'contains',
  'not contains',
  'does not contain',
  'starts with',
  'ends with',
  'in',
  'not in',
]);

type TokenKind = 'word' | 'string' | 'symbol' | 'paren' | 'bracket' | 'comma';

interface Token {
  readonly kind: TokenKind;
  readonly value: string;
  readonly raw: string;
  readonly start: number;
  readonly end: number;
  readonly hadLeadingWhitespace: boolean;
}

interface LexResult {
  readonly tokens: readonly Token[];
  readonly errors: readonly FilterValidationError[];
}

const SYMBOL_CHARS = new Set(['=', '!', '<', '>']);

function isWhitespace(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r';
}

function isWordChar(ch: string): boolean {
  return (
    (ch >= 'a' && ch <= 'z') ||
    (ch >= 'A' && ch <= 'Z') ||
    (ch >= '0' && ch <= '9') ||
    ch === '_' ||
    ch === '.' ||
    ch === '-' ||
    ch === ':' ||
    ch === '/' ||
    ch === '*'
  );
}

function lexFilterExpression(input: string): LexResult {
  const tokens: Token[] = [];
  const errors: FilterValidationError[] = [];
  let index = 0;
  let sawWhitespaceSinceLastToken = true;

  while (index < input.length) {
    const ch = input[index];
    if (ch === undefined) {
      break;
    }

    if (isWhitespace(ch)) {
      sawWhitespaceSinceLastToken = true;
      index += 1;
      continue;
    }

    if (ch === '(' || ch === ')') {
      errors.push({
        code: 'PARENTHESES_NOT_ALLOWED',
        message: 'IBM filter expressions do not allow parentheses outside quoted strings.',
        position: index,
        token: ch,
      });
      tokens.push({
        kind: 'paren',
        value: ch,
        raw: ch,
        start: index,
        end: index + 1,
        hadLeadingWhitespace: sawWhitespaceSinceLastToken,
      });
      sawWhitespaceSinceLastToken = false;
      index += 1;
      continue;
    }

    if (ch === '[' || ch === ']') {
      tokens.push({
        kind: 'bracket',
        value: ch,
        raw: ch,
        start: index,
        end: index + 1,
        hadLeadingWhitespace: sawWhitespaceSinceLastToken,
      });
      sawWhitespaceSinceLastToken = false;
      index += 1;
      continue;
    }

    if (ch === ',') {
      tokens.push({
        kind: 'comma',
        value: ch,
        raw: ch,
        start: index,
        end: index + 1,
        hadLeadingWhitespace: sawWhitespaceSinceLastToken,
      });
      sawWhitespaceSinceLastToken = false;
      index += 1;
      continue;
    }

    if (ch === "'" || ch === '"') {
      const quote = ch;
      const start = index;
      index += 1;
      let content = '';
      let closed = false;

      while (index < input.length) {
        const inner = input[index];
        if (inner === undefined) {
          break;
        }
        if (inner === '\\') {
          const next = input[index + 1];
          if (next === undefined) {
            index += 1;
            break;
          }
          content += next;
          index += 2;
          continue;
        }
        if (inner === quote) {
          closed = true;
          index += 1;
          break;
        }
        content += inner;
        index += 1;
      }

      if (!closed) {
        errors.push({
          code: 'UNTERMINATED_QUOTE',
          message: `Unterminated string literal starting with ${quote} at position ${String(start)}.`,
          position: start,
          token: quote,
        });
        break;
      }

      tokens.push({
        kind: 'string',
        value: content,
        raw: input.slice(start, index),
        start,
        end: index,
        hadLeadingWhitespace: sawWhitespaceSinceLastToken,
      });
      sawWhitespaceSinceLastToken = false;
      continue;
    }

    if (SYMBOL_CHARS.has(ch)) {
      const start = index;
      const next = input[index + 1];
      let sym = ch;
      if ((ch === '=' || ch === '!' || ch === '<' || ch === '>') && next === '=') {
        sym = ch + next;
        index += 2;
      } else {
        index += 1;
      }
      tokens.push({
        kind: 'symbol',
        value: sym,
        raw: sym,
        start,
        end: index,
        hadLeadingWhitespace: sawWhitespaceSinceLastToken,
      });
      sawWhitespaceSinceLastToken = false;
      continue;
    }

    if (isWordChar(ch)) {
      const start = index;
      index += 1;
      while (index < input.length) {
        const inner = input[index];
        if (inner === undefined || !isWordChar(inner)) {
          break;
        }
        index += 1;
      }
      const word = input.slice(start, index);
      tokens.push({
        kind: 'word',
        value: word,
        raw: word,
        start,
        end: index,
        hadLeadingWhitespace: sawWhitespaceSinceLastToken,
      });
      sawWhitespaceSinceLastToken = false;
      continue;
    }

    errors.push({
      code: 'INVALID_SYNTAX',
      message: `Unexpected character "${ch}" at position ${String(index)}.`,
      position: index,
      token: ch,
    });
    index += 1;
    sawWhitespaceSinceLastToken = false;
  }

  return { tokens, errors };
}

function isNumericLiteral(value: string): boolean {
  return /^-?\d+(?:\.\d+)?$/.test(value);
}

function isBooleanLiteral(value: string): boolean {
  return value === 'true' || value === 'false';
}

function isAttributeName(value: string): boolean {
  return /^[a-zA-Z_][a-zA-Z0-9_.-]*$/.test(value);
}

interface MatchedOperator {
  readonly operator: string;
  readonly tokenCount: number;
  readonly firstToken: Token;
  readonly lastToken: Token;
}

function matchOperator(tokens: readonly Token[], index: number): MatchedOperator | undefined {
  const first = tokens[index];
  if (first === undefined) {
    return undefined;
  }

  if (first.kind === 'symbol') {
    return {
      operator: first.value,
      tokenCount: 1,
      firstToken: first,
      lastToken: first,
    };
  }

  if (first.kind !== 'word') {
    return undefined;
  }

  const w1 = first.value.toLowerCase();
  const second = tokens[index + 1];
  const third = tokens[index + 2];

  if (
    second?.kind === 'word' &&
    third?.kind === 'word' &&
    second.hadLeadingWhitespace &&
    third.hadLeadingWhitespace
  ) {
    const phrase3 = `${w1} ${second.value.toLowerCase()} ${third.value.toLowerCase()}`;
    if (phrase3 === 'is not empty' || phrase3 === 'does not contain') {
      return {
        operator: phrase3,
        tokenCount: 3,
        firstToken: first,
        lastToken: third,
      };
    }
  }

  if (second?.kind === 'word' && second.hadLeadingWhitespace) {
    const phrase2 = `${w1} ${second.value.toLowerCase()}`;
    if (
      phrase2 === 'is empty' ||
      phrase2 === 'is not' ||
      phrase2 === 'not contains' ||
      phrase2 === 'starts with' ||
      phrase2 === 'ends with' ||
      phrase2 === 'not in'
    ) {
      return {
        operator: phrase2,
        tokenCount: 2,
        firstToken: first,
        lastToken: second,
      };
    }
  }

  if (w1 === 'is' || w1 === 'contains' || w1 === 'in') {
    return {
      operator: w1,
      tokenCount: 1,
      firstToken: first,
      lastToken: first,
    };
  }

  return undefined;
}

function validateAttributeAgainstSpecs(
  attributeName: string,
  operator: string,
  position: number,
  specs: readonly FilterAttributeSpec[],
  errors: FilterValidationError[],
): void {
  const exactSpec = specs.find((spec) => spec.name === attributeName);
  if (exactSpec === undefined) {
    const lowerName = attributeName.toLowerCase();
    const caseMismatch = specs.find((spec) => spec.name.toLowerCase() === lowerName);
    if (caseMismatch !== undefined) {
      errors.push({
        code: 'ATTRIBUTE_CASE_MISMATCH',
        message: `Attribute "${attributeName}" has incorrect casing; expected exact case-sensitive attribute "${caseMismatch.name}".`,
        position,
        token: attributeName,
      });
    } else {
      errors.push({
        code: 'UNKNOWN_ATTRIBUTE',
        message: `Unknown attribute "${attributeName}".`,
        position,
        token: attributeName,
      });
    }
    return;
  }

  if (exactSpec.operators !== undefined && exactSpec.operators.length > 0) {
    const supported = exactSpec.operators.some(
      (allowed) => allowed.toLowerCase() === operator.toLowerCase(),
    );
    if (!supported) {
      errors.push({
        code: 'UNSUPPORTED_OPERATOR',
        message: `Operator "${operator}" is not supported for attribute "${attributeName}".`,
        position,
        token: operator,
      });
    }
  }
}

function isCombinerWord(token: Token | undefined): FilterCombiner | undefined {
  if (token?.kind !== 'word') {
    return undefined;
  }
  const lower = token.value.toLowerCase();
  if (lower === 'and') {
    return 'and';
  }
  if (lower === 'or') {
    return 'or';
  }
  return undefined;
}

interface ParsedValueResult {
  readonly nextIndex: number;
  readonly rawValue: string;
}

function parseScalarValueToken(
  token: Token,
  errors: FilterValidationError[],
): ParsedValueResult | undefined {
  if (token.kind === 'string') {
    return { nextIndex: 1, rawValue: token.raw };
  }
  if (token.kind === 'word') {
    if (isNumericLiteral(token.value) || isBooleanLiteral(token.value)) {
      return { nextIndex: 1, rawValue: token.raw };
    }
    errors.push({
      code: 'INVALID_VALUE_QUOTING',
      message: `String value "${token.value}" must be enclosed in single or double quotes.`,
      position: token.start,
      token: token.value,
    });
    return { nextIndex: 1, rawValue: token.raw };
  }
  return undefined;
}

function parseListValue(
  tokens: readonly Token[],
  startIndex: number,
  errors: FilterValidationError[],
): ParsedValueResult | undefined {
  const openToken = tokens[startIndex];
  if (openToken?.kind !== 'bracket' || openToken.value !== '[') {
    return undefined;
  }

  let idx = startIndex + 1;
  const parts: string[] = [];
  let expectItem = true;

  while (idx < tokens.length) {
    const current = tokens[idx];
    if (current === undefined) {
      break;
    }
    if (current.kind === 'bracket' && current.value === ']') {
      if (parts.length === 0) {
        errors.push({
          code: 'MISSING_VALUE',
          message: 'List value "[]" cannot be empty.',
          position: openToken.start,
          token: '[]',
        });
      } else if (expectItem) {
        errors.push({
          code: 'INVALID_SYNTAX',
          message: 'Trailing comma in list value.',
          position: current.start,
          token: ']',
        });
      }
      return {
        nextIndex: idx - startIndex + 1,
        rawValue: `[${parts.join(', ')}]`,
      };
    }

    if (expectItem) {
      const scalar = parseScalarValueToken(current, errors);
      if (scalar === undefined) {
        errors.push({
          code: 'INVALID_SYNTAX',
          message: `Expected literal value inside list at position ${String(current.start)}.`,
          position: current.start,
          token: current.raw,
        });
        return undefined;
      }
      parts.push(scalar.rawValue);
      expectItem = false;
      idx += scalar.nextIndex;
      continue;
    }

    if (current.kind === 'comma') {
      expectItem = true;
      idx += 1;
      continue;
    }

    errors.push({
      code: 'INVALID_SYNTAX',
      message: `Expected "," or "]" in list value near "${current.raw}".`,
      position: current.start,
      token: current.raw,
    });
    return undefined;
  }

  errors.push({
    code: 'INVALID_SYNTAX',
    message: `Unterminated list starting at position ${String(openToken.start)}.`,
    position: openToken.start,
    token: '[',
  });
  return undefined;
}

/**
 * Validates an IBM Swagger 2.0 filter expression (`incident_filter` or `event_filter_1..5`).
 */
export function validateFilterExpression(
  expression: string,
  options?: ValidateFilterOptions,
): FilterValidationResult {
  const trimmed = expression.trim();
  if (trimmed.length === 0) {
    if (options?.allowEmpty === true) {
      return { valid: true, errors: [], clauses: [] };
    }
    return {
      valid: false,
      errors: [
        {
          code: 'EMPTY_EXPRESSION',
          message: 'Filter expression cannot be empty.',
          position: 0,
        },
      ],
      clauses: [],
    };
  }

  const lexed = lexFilterExpression(expression);
  const errors: FilterValidationError[] = [...lexed.errors];
  const tokens = lexed.tokens;
  const clauses: ParsedFilterClause[] = [];

  if (errors.some((e) => e.code === 'PARENTHESES_NOT_ALLOWED' || e.code === 'UNTERMINATED_QUOTE')) {
    return { valid: false, errors, clauses };
  }

  let cursor = 0;
  let seenCombiner: FilterCombiner | undefined;
  let mixedCombinerReported = false;

  while (cursor < tokens.length) {
    const attrToken = tokens[cursor];
    if (attrToken === undefined) {
      break;
    }

    const leadingCombiner = isCombinerWord(attrToken);
    if (leadingCombiner !== undefined) {
      errors.push({
        code: 'INVALID_SYNTAX',
        message: `Unexpected logical combiner "${attrToken.value}" at position ${String(attrToken.start)}; expected an attribute name.`,
        position: attrToken.start,
        token: attrToken.value,
      });
      cursor += 1;
      continue;
    }

    if (attrToken.kind !== 'word' || !isAttributeName(attrToken.value)) {
      errors.push({
        code: 'INVALID_SYNTAX',
        message: `Expected attribute name at position ${String(attrToken.start)}, found "${attrToken.raw}".`,
        position: attrToken.start,
        token: attrToken.raw,
      });
      cursor += 1;
      continue;
    }

    if (clauses.length > 0 && !attrToken.hadLeadingWhitespace) {
      errors.push({
        code: 'MISSING_OPERATOR_SPACING',
        message: `Missing whitespace before attribute "${attrToken.value}" at position ${String(attrToken.start)}.`,
        position: attrToken.start,
        token: attrToken.value,
      });
    }

    const opMatch = matchOperator(tokens, cursor + 1);
    if (opMatch === undefined) {
      const nextToken = tokens[cursor + 1];
      errors.push({
        code: 'INVALID_SYNTAX',
        message:
          nextToken === undefined
            ? `Expected comparison operator after attribute "${attrToken.value}".`
            : `Invalid or missing operator "${nextToken.raw}" after attribute "${attrToken.value}".`,
        position: nextToken?.start ?? attrToken.end,
        token: nextToken?.raw ?? attrToken.value,
      });
      break;
    }

    if (!opMatch.firstToken.hadLeadingWhitespace) {
      errors.push({
        code: 'MISSING_OPERATOR_SPACING',
        message: `Operator "${opMatch.operator}" must have at least one space before it.`,
        position: opMatch.firstToken.start,
        token: opMatch.operator,
      });
    }

    const specs = options?.attributes;
    if (specs !== undefined) {
      validateAttributeAgainstSpecs(
        attrToken.value,
        opMatch.operator,
        attrToken.start,
        specs,
        errors,
      );
    } else if (opMatch.operator === '=') {
      errors.push({
        code: 'UNSUPPORTED_OPERATOR',
        message: 'Single "=" is not valid in IBM filter expressions; use "==" instead.',
        position: opMatch.firstToken.start,
        token: '=',
      });
    } else if (
      !STANDARD_SYMBOLIC_OPERATORS.has(opMatch.operator) &&
      !STANDARD_WORD_OPERATORS.has(opMatch.operator)
    ) {
      errors.push({
        code: 'UNSUPPORTED_OPERATOR',
        message: `Unsupported operator "${opMatch.operator}".`,
        position: opMatch.firstToken.start,
        token: opMatch.operator,
      });
    }

    let nextIndex = cursor + 1 + opMatch.tokenCount;

    if (VALUELESS_OPERATORS.has(opMatch.operator)) {
      const trailing = tokens[nextIndex];
      const trailingCombiner = isCombinerWord(trailing);
      if (trailing !== undefined && trailingCombiner === undefined) {
        errors.push({
          code: 'VALUELESS_OPERATOR_HAS_VALUE',
          message: `Valueless operator "${opMatch.operator}" must not have a comparison value (found "${trailing.raw}").`,
          position: trailing.start,
          token: trailing.raw,
        });
        nextIndex += 1;
      }
      clauses.push({
        attribute: attrToken.value,
        operator: opMatch.operator,
        raw: expression.slice(attrToken.start, opMatch.lastToken.end),
      });
    } else {
      const valueToken = tokens[nextIndex];
      if (valueToken === undefined || isCombinerWord(valueToken) !== undefined) {
        errors.push({
          code: 'MISSING_VALUE',
          message: `Operator "${opMatch.operator}" requires a value after "${attrToken.value}".`,
          position: opMatch.lastToken.end,
          token: opMatch.operator,
        });
        break;
      }

      if (!valueToken.hadLeadingWhitespace) {
        errors.push({
          code: 'MISSING_OPERATOR_SPACING',
          message: `Operator "${opMatch.operator}" must have at least one space after it.`,
          position: valueToken.start,
          token: opMatch.operator,
        });
      }

      let parsedValue: ParsedValueResult | undefined;
      if (LIST_OPERATORS.has(opMatch.operator) && valueToken.kind === 'bracket') {
        parsedValue = parseListValue(tokens, nextIndex, errors);
      } else {
        parsedValue = parseScalarValueToken(valueToken, errors);
      }

      if (parsedValue === undefined) {
        errors.push({
          code: 'INVALID_SYNTAX',
          message: `Invalid value "${valueToken.raw}" for operator "${opMatch.operator}".`,
          position: valueToken.start,
          token: valueToken.raw,
        });
        break;
      }

      const endToken = tokens[nextIndex + parsedValue.nextIndex - 1] ?? valueToken;
      const afterValue = tokens[nextIndex + parsedValue.nextIndex];
      const nextClauseHasOperator =
        afterValue !== undefined &&
        afterValue.hadLeadingWhitespace &&
        matchOperator(tokens, nextIndex + parsedValue.nextIndex + 1) !== undefined;

      if (
        afterValue !== undefined &&
        isCombinerWord(afterValue) === undefined &&
        !nextClauseHasOperator
      ) {
        if (afterValue.kind === 'string' || afterValue.kind === 'word') {
          errors.push({
            code: 'INVALID_VALUE_QUOTING',
            message: `Unexpected token "${afterValue.raw}" after value "${parsedValue.rawValue}"; multi-word or complex values must be quoted properly.`,
            position: afterValue.start,
            token: afterValue.raw,
          });
        } else {
          errors.push({
            code: 'INVALID_SYNTAX',
            message: `Unexpected token "${afterValue.raw}" after value "${parsedValue.rawValue}".`,
            position: afterValue.start,
            token: afterValue.raw,
          });
        }
        clauses.push({
          attribute: attrToken.value,
          operator: opMatch.operator,
          value: parsedValue.rawValue,
          raw: expression.slice(attrToken.start, endToken.end),
        });
        break;
      }

      clauses.push({
        attribute: attrToken.value,
        operator: opMatch.operator,
        value: parsedValue.rawValue,
        raw: expression.slice(attrToken.start, endToken.end),
      });

      nextIndex += parsedValue.nextIndex;
    }

    const combinerToken = tokens[nextIndex];
    if (combinerToken === undefined) {
      break;
    }

    const combiner = isCombinerWord(combinerToken);
    if (combiner === undefined) {
      errors.push({
        code: 'INVALID_SYNTAX',
        message: `Expected "and" or "or" between filter clauses, found "${combinerToken.raw}".`,
        position: combinerToken.start,
        token: combinerToken.raw,
      });
      break;
    }

    if (!combinerToken.hadLeadingWhitespace) {
      errors.push({
        code: 'MISSING_OPERATOR_SPACING',
        message: `Logical combiner "${combinerToken.value}" must have whitespace before it.`,
        position: combinerToken.start,
        token: combinerToken.value,
      });
    }

    if (seenCombiner === undefined) {
      seenCombiner = combiner;
    } else if (seenCombiner !== combiner && !mixedCombinerReported) {
      mixedCombinerReported = true;
      errors.push({
        code: 'MIXED_COMBINERS',
        message: `IBM filter expressions cannot mix "${seenCombiner}" and "${combiner}" in the same expression.`,
        position: combinerToken.start,
        token: combinerToken.value,
      });
    }

    if (nextIndex + 1 >= tokens.length) {
      errors.push({
        code: 'INVALID_SYNTAX',
        message: `Trailing logical combiner "${combinerToken.value}" must be followed by another filter clause.`,
        position: combinerToken.start,
        token: combinerToken.value,
      });
      break;
    }

    cursor = nextIndex + 1;
  }

  return {
    valid: errors.length === 0,
    errors,
    ...(seenCombiner !== undefined ? { combiner: seenCombiner } : {}),
    clauses,
  };
}

/**
 * Validates IBM `event_filter_1..5` array and `event_combiner`.
 */
export function validateEventFilters(
  filters: readonly string[],
  combiner: FilterCombiner,
  options?: ValidateFilterOptions,
): FilterValidationResult {
  const nonEmpty = filters.map((item) => item.trim()).filter((item) => item.length > 0);
  const errors: FilterValidationError[] = [];
  const clauses: ParsedFilterClause[] = [];

  if (nonEmpty.length > MAX_EVENT_FILTERS) {
    errors.push({
      code: 'TOO_MANY_EVENT_FILTERS',
      message: `IBM API supports at most ${String(MAX_EVENT_FILTERS)} event_filter parameters (received ${String(nonEmpty.length)}).`,
    });
  }

  for (const expr of nonEmpty.slice(0, MAX_EVENT_FILTERS)) {
    const res = validateFilterExpression(expr, options);
    errors.push(...res.errors);
    clauses.push(...res.clauses);
  }

  return {
    valid: errors.length === 0,
    errors,
    ...(nonEmpty.length > 0 ? { combiner } : {}),
    clauses,
  };
}

function getGroupNodes(
  group: PushdownGroupLike,
): readonly (PushdownConditionLike | PushdownGroupLike)[] {
  if (group.items !== undefined) {
    return group.items;
  }
  const combined: (PushdownConditionLike | PushdownGroupLike)[] = [];
  if (group.conditions !== undefined) {
    combined.push(...group.conditions);
  }
  if (group.groups !== undefined) {
    combined.push(...group.groups);
  }
  return combined;
}

function isGroupLike(node: PushdownConditionLike | PushdownGroupLike): node is PushdownGroupLike {
  if (node.kind === 'group') {
    return true;
  }
  if (node.kind === 'condition') {
    return false;
  }
  return 'combinator' in node;
}

function normalizeCombinator(combinator: 'ALL' | 'ANY' | 'AND' | 'OR'): 'ALL' | 'ANY' {
  return combinator === 'ALL' || combinator === 'AND' ? 'ALL' : 'ANY';
}

function isSuppressAction(action: { readonly type: string } | string): boolean {
  if (typeof action === 'string') {
    return action === 'suppress';
  }
  return action.type === 'suppress';
}

function quotePacOrFilterString(value: string): string {
  const escaped = value.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
  return `'${escaped}'`;
}

function conditionToEventFilter(
  cond: PushdownConditionLike,
  eventAttributes?: readonly FilterAttributeSpec[],
): string | undefined {
  let attrName: string | undefined;
  if (cond.field === 'severity') {
    attrName = 'severity';
  } else if (cond.field === 'flapping') {
    attrName = 'flapping';
  } else if (
    cond.field.startsWith('resource.') ||
    cond.field === 'event.type.eventType' ||
    eventAttributes?.some((spec) => spec.name === cond.field) === true
  ) {
    attrName = cond.field;
  }

  if (attrName === undefined) {
    return undefined;
  }

  let ibmOp: string | undefined;
  switch (cond.operator) {
    case 'is':
      ibmOp = '==';
      break;
    case 'is_not':
      ibmOp = '!=';
      break;
    case '<=':
    case '>=':
    case 'contains':
    case 'not_contains':
    case 'starts_with':
      ibmOp =
        cond.operator === 'not_contains'
          ? 'does not contain'
          : cond.operator === 'starts_with'
            ? 'starts with'
            : cond.operator;
      break;
    default:
      return undefined;
  }

  const rawValue = cond.value;
  if (rawValue === undefined || Array.isArray(rawValue)) {
    return undefined;
  }

  let serializedValue: string;
  if (typeof rawValue === 'number' || typeof rawValue === 'boolean') {
    serializedValue = String(rawValue);
  } else if (typeof rawValue === 'string') {
    const trimmed = rawValue.trim();
    if (trimmed.length === 0) {
      return undefined;
    }
    if (
      (attrName === 'severity' || attrName === 'flapping') &&
      (isNumericLiteral(trimmed) || isBooleanLiteral(trimmed))
    ) {
      serializedValue = trimmed;
    } else {
      serializedValue = quotePacOrFilterString(trimmed);
    }
  } else {
    return undefined;
  }

  const expression = `${attrName} ${ibmOp} ${serializedValue}`;
  const validation = validateFilterExpression(expression, {
    ...(eventAttributes !== undefined ? { attributes: eventAttributes } : {}),
  });
  return validation.valid ? expression : undefined;
}

/**
 * Derives sound Stage 1 `event_filter_1..5` constraints from Stage 2 rules without
 * introducing false negatives (only pushes down when guaranteed not to drop matching incidents).
 */
export function derivePushdownEventFilters(
  rules: readonly PushdownRuleLike[],
  eventAttributes?: readonly FilterAttributeSpec[],
): { readonly combiner: FilterCombiner; readonly filters: readonly string[] } | undefined {
  const activeAlertRules = rules.filter((rule) => rule.enabled && !isSuppressAction(rule.action));
  if (activeAlertRules.length === 0) {
    return undefined;
  }

  if (activeAlertRules.length === 1) {
    const onlyRule = activeAlertRules[0];
    const root = onlyRule?.rootGroup ?? onlyRule?.group;
    if (root === undefined || root.negate === true) {
      return undefined;
    }

    const nodes = getGroupNodes(root);
    if (nodes.length === 0) {
      return undefined;
    }

    const kind = normalizeCombinator(root.combinator);
    if (kind === 'ALL') {
      const filters: string[] = [];
      for (const node of nodes) {
        if (!isGroupLike(node)) {
          const expr = conditionToEventFilter(node, eventAttributes);
          if (expr !== undefined && !filters.includes(expr)) {
            filters.push(expr);
          }
        }
      }
      if (filters.length > 0) {
        return { combiner: 'and', filters: filters.slice(0, MAX_EVENT_FILTERS) };
      }
      return undefined;
    }

    // ANY (OR) root group: sound ONLY if EVERY branch is a single pushable event filter and <= 5.
    if (nodes.length <= MAX_EVENT_FILTERS) {
      const filters: string[] = [];
      for (const node of nodes) {
        if (isGroupLike(node)) {
          return undefined;
        }
        const expr = conditionToEventFilter(node, eventAttributes);
        if (expr === undefined) {
          return undefined;
        }
        filters.push(expr);
      }
      if (filters.length > 0) {
        return { combiner: 'or', filters };
      }
    }
    return undefined;
  }

  // Multiple active rules: push down only the intersection of identical top-level ALL event conditions
  // present in EVERY active alert rule.
  const perRuleSets: Set<string>[] = [];
  for (const rule of activeAlertRules) {
    const root = rule.rootGroup ?? rule.group;
    if (
      root === undefined ||
      root.negate === true ||
      normalizeCombinator(root.combinator) !== 'ALL'
    ) {
      return undefined;
    }
    const set = new Set<string>();
    for (const node of getGroupNodes(root)) {
      if (!isGroupLike(node)) {
        const expr = conditionToEventFilter(node, eventAttributes);
        if (expr !== undefined) {
          set.add(expr);
        }
      }
    }
    if (set.size === 0) {
      return undefined;
    }
    perRuleSets.push(set);
  }

  const firstSet = perRuleSets[0];
  if (firstSet === undefined) {
    return undefined;
  }

  const common: string[] = [];
  for (const expr of firstSet) {
    if (perRuleSets.every((set) => set.has(expr))) {
      common.push(expr);
    }
  }

  return common.length > 0
    ? { combiner: 'and', filters: common.slice(0, MAX_EVENT_FILTERS) }
    : undefined;
}

/**
 * Compiles Stage 1 IBM query parameters along with diagnostics/warnings.
 * Throws `FilterSyntaxError` if validation is enabled (default) and explicit filters fail syntax rules.
 */
export function compileServerQueryPlan(input: BuildServerQueryParamsInput = {}): ServerQueryPlan {
  const shouldValidate = input.validate !== false;
  const nowMs =
    typeof input.now === 'number'
      ? input.now
      : input.now instanceof Date
        ? input.now.getTime()
        : Date.now();
  const safeNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();

  const rawHours = input.lookbackHours ?? DEFAULT_LOOKBACK_HOURS;
  const clampedHours = Number.isFinite(rawHours)
    ? Math.min(MAX_LOOKBACK_HOURS, Math.max(MIN_LOOKBACK_HOURS, Math.round(rawHours)))
    : DEFAULT_LOOKBACK_HOURS;

  const lookbackMs = Math.min(clampedHours * 3_600_000, MAX_SAFE_LOOKBACK_MS);
  const starttime = new Date(safeNowMs - lookbackMs).toISOString();
  const warnings: string[] = [];

  if (rawHours !== clampedHours && Number.isFinite(rawHours)) {
    warnings.push(
      `Lookback window ${String(rawHours)}h clamped to [${String(MIN_LOOKBACK_HOURS)}, ${String(MAX_LOOKBACK_HOURS)}]h (${String(clampedHours)}h).`,
    );
  }

  let incidentFilter: string | undefined;
  const trimmedIncidentFilter = input.serverIncidentFilter?.trim();
  if (trimmedIncidentFilter !== undefined && trimmedIncidentFilter.length > 0) {
    if (shouldValidate) {
      const validation = validateFilterExpression(trimmedIncidentFilter, {
        attributes: input.incidentAttributes,
      });
      if (!validation.valid) {
        throw new FilterSyntaxError(validation.errors);
      }
    }
    incidentFilter = trimmedIncidentFilter;
  } else if (input.useDefaultActiveFilter !== false) {
    incidentFilter = DEFAULT_INCIDENT_FILTER;
  }

  let resolvedEventCombiner: FilterCombiner | undefined;
  let resolvedEventFilters: readonly string[] = [];
  let pushedEventFilters: readonly string[] = [];

  const explicitEventFilters = (input.eventFilters ?? [])
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

  if (explicitEventFilters.length > 0) {
    const combiner = input.eventCombiner ?? 'and';
    if (shouldValidate) {
      const validation = validateEventFilters(explicitEventFilters, combiner, {
        attributes: input.eventAttributes,
      });
      if (!validation.valid) {
        throw new FilterSyntaxError(validation.errors);
      }
    }
    resolvedEventCombiner = combiner;
    resolvedEventFilters = explicitEventFilters.slice(0, MAX_EVENT_FILTERS);
  } else if (input.enableAutoPushdown === true && input.alertRules !== undefined) {
    const pushed = derivePushdownEventFilters(input.alertRules, input.eventAttributes);
    if (pushed !== undefined) {
      resolvedEventCombiner = pushed.combiner;
      resolvedEventFilters = pushed.filters;
      pushedEventFilters = pushed.filters;
    }
  }

  const f1 = resolvedEventFilters[0];
  const f2 = resolvedEventFilters[1];
  const f3 = resolvedEventFilters[2];
  const f4 = resolvedEventFilters[3];
  const f5 = resolvedEventFilters[4];

  const params: ServerQueryParams = {
    starttime,
    ...(input.includeEndtime === true ? { endtime: new Date(safeNowMs).toISOString() } : {}),
    ...(incidentFilter !== undefined ? { incident_filter: incidentFilter } : {}),
    ...(resolvedEventCombiner !== undefined && resolvedEventFilters.length > 0
      ? { event_combiner: resolvedEventCombiner }
      : {}),
    ...(f1 !== undefined ? { event_filter_1: f1 } : {}),
    ...(f2 !== undefined ? { event_filter_2: f2 } : {}),
    ...(f3 !== undefined ? { event_filter_3: f3 } : {}),
    ...(f4 !== undefined ? { event_filter_4: f4 } : {}),
    ...(f5 !== undefined ? { event_filter_5: f5 } : {}),
    ...(input.pageSize !== undefined && Number.isInteger(input.pageSize) && input.pageSize > 0
      ? { page_size: input.pageSize }
      : {}),
    ...(input.nextPageToken !== undefined && input.nextPageToken.length > 0
      ? { next_page_token: input.nextPageToken }
      : {}),
  };

  return {
    params,
    pushedEventFilters,
    warnings,
  };
}

/**
 * Builds Stage 1 IBM query parameters (`starttime`, `incident_filter`, `event_filter_1..5`).
 */
export function buildServerQueryParams(input: BuildServerQueryParamsInput = {}): ServerQueryParams {
  return compileServerQueryPlan(input).params;
}
