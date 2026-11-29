import type { ReactNode } from 'react';
import { mergeHighlightRanges, type HighlightRange } from '../../shared/fuzzy-search.js';

export interface HighlightTextProps {
  readonly text: string;
  readonly ranges?: readonly HighlightRange[] | undefined;
  readonly className?: string | undefined;
}

/**
 * Renders plain text with deduplicated `<mark className="fuzzy-hl">` spans
 * for fuzzy-search match highlight ranges.
 */
export function HighlightText({ text, ranges, className }: HighlightTextProps): ReactNode {
  if (text.length === 0 || ranges === undefined || ranges.length === 0) {
    return className !== undefined ? <span className={className}>{text}</span> : <>{text}</>;
  }

  const merged = mergeHighlightRanges(ranges, text.length);
  if (merged.length === 0) {
    return className !== undefined ? <span className={className}>{text}</span> : <>{text}</>;
  }

  const parts: ReactNode[] = [];
  let cursor = 0;

  for (const range of merged) {
    if (range.start > cursor) {
      parts.push(text.slice(cursor, range.start));
    }
    parts.push(
      <mark key={`${String(range.start)}-${String(range.end)}`} className="fuzzy-hl">
        {text.slice(range.start, range.end)}
      </mark>,
    );
    cursor = range.end;
  }

  if (cursor < text.length) {
    parts.push(text.slice(cursor));
  }

  return className !== undefined ? <span className={className}>{parts}</span> : <>{parts}</>;
}
