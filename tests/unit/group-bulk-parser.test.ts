import { describe, expect, it } from 'vitest';
import { classifyBulkGroupToken, parseBulkGroupInput } from '../../src/shared/group-bulk-parser.js';

describe('classifyBulkGroupToken', () => {
  it('classifies standard UUIDs, default queue "-", names, and invalid tokens', () => {
    expect(classifyBulkGroupToken('a4f98e10-771b-11ef-9c21-0242ac12c210')).toBe('uuid');
    expect(classifyBulkGroupToken('A4F98E10-771B-11EF-9C21-0242AC12C210')).toBe('uuid');
    expect(classifyBulkGroupToken('-')).toBe('default_queue');
    expect(classifyBulkGroupToken('Network & Security')).toBe('name');
    expect(classifyBulkGroupToken('team#1')).toBe('name');

    expect(classifyBulkGroupToken('')).toBe('invalid');
    expect(classifyBulkGroupToken('   ')).toBe('invalid');
    expect(classifyBulkGroupToken("'single-quoted'")).toBe('invalid');
    expect(classifyBulkGroupToken('"double-quoted"')).toBe('invalid');
    expect(classifyBulkGroupToken('bad\ttab')).toBe('invalid');
    expect(classifyBulkGroupToken('bad\nline')).toBe('invalid');
    expect(classifyBulkGroupToken('bad\rreturn')).toBe('invalid');
    expect(classifyBulkGroupToken('bad\0null')).toBe('invalid');
  });
});

describe('parseBulkGroupInput', () => {
  it('parses CRLF/LF lines, full-line and inline comments, aliases, special chars, and deduplication', () => {
    const input = [
      '# Production teams',
      '   // Secondary SRE groups',
      '',
      '  ',
      'payments-sre # primary checkout team',
      'Network & Security // sec team #1',
      'a4f98e10-771b-11ef-9c21-0242ac12c210 => Payments Override',
      'core-infra = Core Infrastructure',
      'billing-ops => ',
      'team#internal = Internal Ops',
      '- # fallback default queue',
      'PAYMENTS-SRE',
      'A4F98E10-771B-11EF-9C21-0242AC12C210',
    ].join('\r\n');

    const result = parseBulkGroupInput(input);

    expect(result.commentLineCount).toBe(2);
    expect(result.inlineCommentCount).toBe(3);
    expect(result.blankLineCount).toBe(2);
    expect(result.duplicatesSkipped).toBe(2);
    expect(result.invalidLines).toEqual([]);
    expect(result.entries).toEqual([
      { lineNumber: 5, query: 'payments-sre', kind: 'name' },
      { lineNumber: 6, query: 'Network & Security', kind: 'name' },
      {
        lineNumber: 7,
        query: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
        customAlias: 'Payments Override',
        kind: 'uuid',
      },
      {
        lineNumber: 8,
        query: 'core-infra',
        customAlias: 'Core Infrastructure',
        kind: 'name',
      },
      { lineNumber: 9, query: 'billing-ops', kind: 'name' },
      {
        lineNumber: 10,
        query: 'team#internal',
        customAlias: 'Internal Ops',
        kind: 'name',
      },
      { lineNumber: 11, query: '-', kind: 'default_queue' },
    ]);
  });

  it('prefers the first => over = when splitting custom aliases and handles LF line endings', () => {
    const result = parseBulkGroupInput('alpha=beta => Gamma\nbeta = Delta = Prod');
    expect(result.entries).toEqual([
      { lineNumber: 1, query: 'alpha=beta', customAlias: 'Gamma', kind: 'name' },
      { lineNumber: 2, query: 'beta', customAlias: 'Delta = Prod', kind: 'name' },
    ]);
  });

  it('records invalid lines with 1-based line numbers and clear reasons', () => {
    const result = parseBulkGroupInput(
      ['valid-team', '"quoted-team"', "it's-invalid", ' = Missing Query', 'bad\tcontrol'].join(
        '\n',
      ),
    );

    expect(result.entries).toEqual([{ lineNumber: 1, query: 'valid-team', kind: 'name' }]);
    expect(result.invalidLines).toEqual([
      {
        lineNumber: 2,
        raw: '"quoted-team"',
        reason:
          'Group identifier must not contain quotes or control characters (tab/newline/null).',
      },
      {
        lineNumber: 3,
        raw: "it's-invalid",
        reason:
          'Group identifier must not contain quotes or control characters (tab/newline/null).',
      },
      {
        lineNumber: 4,
        raw: ' = Missing Query',
        reason: 'Missing group name or UUID before alias separator.',
      },
      {
        lineNumber: 5,
        raw: 'bad\tcontrol',
        reason:
          'Group identifier must not contain quotes or control characters (tab/newline/null).',
      },
    ]);
  });

  it('handles empty input cleanly', () => {
    const empty = parseBulkGroupInput('');
    expect(empty).toEqual({
      entries: [],
      commentLineCount: 0,
      inlineCommentCount: 0,
      blankLineCount: 1,
      duplicatesSkipped: 0,
      invalidLines: [],
    });
  });
});
