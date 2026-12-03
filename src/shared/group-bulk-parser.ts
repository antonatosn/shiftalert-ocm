/**
 * Pure strict-TypeScript parser for multi-line bulk IBM On-Call Manager group import input.
 *
 * Supports newline-separated group names, UUIDs, or `'-'` default queue tokens with:
 * - Full-line (`# ...`, `// ...`) and whitespace-preceded inline comments
 * - Optional custom alias overrides via `=>` (checked first) or `=`
 * - Case-insensitive deduplication and per-line validation diagnostics
 */

export type BulkGroupKind = 'uuid' | 'name' | 'default_queue';

export interface BulkGroupEntry {
  readonly lineNumber: number;
  readonly query: string;
  readonly customAlias?: string | undefined;
  readonly kind: BulkGroupKind;
}

export interface BulkGroupInvalidLine {
  readonly lineNumber: number;
  readonly raw: string;
  readonly reason: string;
}

export interface BulkGroupParseResult {
  readonly entries: readonly BulkGroupEntry[];
  readonly commentLineCount: number;
  readonly inlineCommentCount: number;
  readonly blankLineCount: number;
  readonly duplicatesSkipped: number;
  readonly invalidLines: readonly BulkGroupInvalidLine[];
}

const STANDARD_UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const INLINE_COMMENT_REGEX = /\s(?:#|\/\/)/;

function hasQuotesOrControlChars(value: string): boolean {
  for (const ch of value) {
    if (ch === "'" || ch === '"') {
      return true;
    }
    const code = ch.charCodeAt(0);
    if (code === 0 || code === 9 || code === 10 || code === 13) {
      return true;
    }
  }
  return false;
}

/**
 * Classifies a group token as `'uuid'`, `'default_queue'`, `'name'`, or `'invalid'`.
 */
export function classifyBulkGroupToken(raw: string): BulkGroupKind | 'invalid' {
  if (hasQuotesOrControlChars(raw)) {
    return 'invalid';
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return 'invalid';
  }
  if (trimmed === '-') {
    return 'default_queue';
  }
  if (STANDARD_UUID_REGEX.test(trimmed)) {
    return 'uuid';
  }
  return 'name';
}

function describeInvalidTokenReason(rawQuery: string): string {
  if (hasQuotesOrControlChars(rawQuery)) {
    return 'Group identifier must not contain quotes or control characters (tab/newline/null).';
  }
  return 'Missing group name or UUID before alias separator.';
}

function stripInlineComment(line: string): { readonly text: string; readonly stripped: boolean } {
  const match = INLINE_COMMENT_REGEX.exec(line);
  if (match === null) {
    return { text: line, stripped: false };
  }
  return {
    text: line.slice(0, match.index),
    stripped: true,
  };
}

function splitAliasOverride(text: string): {
  readonly query: string;
  readonly customAlias?: string;
} {
  const arrowIdx = text.indexOf('=>');
  if (arrowIdx !== -1) {
    const query = text.slice(0, arrowIdx).trim();
    const alias = text.slice(arrowIdx + 2).trim();
    return alias.length > 0 ? { query, customAlias: alias } : { query };
  }

  const eqIdx = text.indexOf('=');
  if (eqIdx !== -1) {
    const query = text.slice(0, eqIdx).trim();
    const alias = text.slice(eqIdx + 1).trim();
    return alias.length > 0 ? { query, customAlias: alias } : { query };
  }

  return { query: text.trim() };
}

/**
 * Parses multi-line bulk group import text into deduplicated entries and line-level diagnostics.
 */
export function parseBulkGroupInput(rawText: string): BulkGroupParseResult {
  const lines = rawText.split(/\r?\n/);
  const entries: BulkGroupEntry[] = [];
  const invalidLines: BulkGroupInvalidLine[] = [];
  const seenKeys = new Set<string>();

  let commentLineCount = 0;
  let inlineCommentCount = 0;
  let blankLineCount = 0;
  let duplicatesSkipped = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i] ?? '';
    const lineNumber = i + 1;
    const trimmed = rawLine.trim();

    if (trimmed.length === 0) {
      blankLineCount += 1;
      continue;
    }

    if (trimmed.startsWith('#') || trimmed.startsWith('//')) {
      commentLineCount += 1;
      continue;
    }

    const { text: withoutComment, stripped } = stripInlineComment(trimmed);
    if (stripped) {
      inlineCommentCount += 1;
    }

    const { query, customAlias } = splitAliasOverride(withoutComment);
    const kind = classifyBulkGroupToken(query);
    if (kind === 'invalid') {
      invalidLines.push({
        lineNumber,
        raw: rawLine,
        reason: describeInvalidTokenReason(query),
      });
      continue;
    }

    const dedupeKey = query.toLowerCase();
    if (seenKeys.has(dedupeKey)) {
      duplicatesSkipped += 1;
      continue;
    }
    seenKeys.add(dedupeKey);

    entries.push({
      lineNumber,
      query,
      ...(customAlias !== undefined ? { customAlias } : {}),
      kind,
    });
  }

  return {
    entries,
    commentLineCount,
    inlineCommentCount,
    blankLineCount,
    duplicatesSkipped,
    invalidLines,
  };
}
