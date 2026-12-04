/**
 * Pure strict-TypeScript weighted multi-field fuzzy search engine.
 *
 * Combines:
 * - Exact & word-boundary substring matching
 * - Tightly-scoped ordered subsequence and acronym matching
 * - Damerau-Levenshtein typo tolerance across word segments
 * - Weighted multi-field ranking and deduplicated half-open `[start, end)` highlight ranges
 */

export type FuzzyFieldName =
  | 'displayId'
  | 'service'
  | 'summary'
  | 'teamAlias'
  | 'team'
  | 'owner'
  | 'eventSources'
  | 'state'
  | 'priority';

/** Half-open character range `[start, end)` into the rendered field string. */
export interface HighlightRange {
  readonly start: number;
  readonly end: number;
}

/** Minimal resource shape used to derive service names when not explicitly passed. */
export interface SearchableResourceLike {
  readonly name?: string | undefined;
  readonly displayName?: string | undefined;
  readonly type?: string | undefined;
  readonly application?: string | undefined;
  readonly service?: string | undefined;
}

/** Minimal event shape used to derive service names from correlated events. */
export interface SearchableEventLike {
  readonly resource?: SearchableResourceLike | undefined;
  readonly sender?: SearchableResourceLike | undefined;
}

/** Structural incident input accepted by `searchIncidents`. */
export interface SearchableIncidentLike {
  readonly id: string;
  readonly displayId: string;
  readonly summary: string;
  readonly team: string;
  readonly owner: string;
  readonly state: string;
  readonly priority: number;
  readonly eventSources: readonly string[];
  readonly service?: string | undefined;
  readonly teamAlias?: string | undefined;
  readonly resource?: SearchableResourceLike | undefined;
  readonly cachedEvents?: readonly SearchableEventLike[] | undefined;
  readonly events?: readonly SearchableEventLike[] | undefined;
}

export interface FuzzySearchOptions {
  readonly teamAliases?: Readonly<Record<string, string>> | undefined;
  readonly eventsByIncidentId?:
    Readonly<Record<string, readonly SearchableEventLike[]>> | undefined;
  readonly limit?: number | undefined;
  readonly includeNonMatchesOnEmpty?: boolean | undefined;
  readonly weights?: Partial<Readonly<Record<FuzzyFieldName, number>>> | undefined;
}

export interface FuzzySearchResult<T extends SearchableIncidentLike> {
  readonly item: T;
  readonly score: number;
  readonly matchedFields: readonly FuzzyFieldName[];
  readonly highlights: Readonly<Partial<Record<FuzzyFieldName, readonly HighlightRange[]>>>;
}

export const DEFAULT_FIELD_WEIGHTS: Readonly<Record<FuzzyFieldName, number>> = {
  displayId: 100,
  service: 95,
  summary: 75,
  teamAlias: 70,
  team: 65,
  owner: 50,
  eventSources: 45,
  priority: 40,
  state: 35,
};

const FIELD_ORDER: readonly FuzzyFieldName[] = [
  'displayId',
  'service',
  'summary',
  'teamAlias',
  'team',
  'owner',
  'eventSources',
  'priority',
  'state',
];

interface WordSpan {
  readonly text: string;
  readonly start: number;
  readonly end: number;
}

interface TokenFieldMatch {
  readonly quality: number;
  readonly ranges: readonly HighlightRange[];
}

function isAlphaNum(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
}

function extractWordSpans(lowerText: string): readonly WordSpan[] {
  const spans: WordSpan[] = [];
  let idx = 0;
  while (idx < lowerText.length) {
    const ch = lowerText[idx];
    if (ch === undefined || !isAlphaNum(ch)) {
      idx += 1;
      continue;
    }
    const start = idx;
    idx += 1;
    while (idx < lowerText.length) {
      const inner = lowerText[idx];
      if (inner === undefined || !isAlphaNum(inner)) {
        break;
      }
      idx += 1;
    }
    spans.push({
      text: lowerText.slice(start, idx),
      start,
      end: idx,
    });
  }
  return spans;
}

/**
 * Merges overlapping or adjacent highlight ranges into sorted, non-overlapping half-open ranges.
 */
export function mergeHighlightRanges(
  ranges: readonly HighlightRange[],
  maxLength?: number,
): readonly HighlightRange[] {
  const normalized: HighlightRange[] = [];
  for (const range of ranges) {
    const start = Math.max(0, range.start);
    const end = maxLength !== undefined ? Math.min(maxLength, range.end) : range.end;
    if (end > start) {
      normalized.push({ start, end });
    }
  }

  if (normalized.length <= 1) {
    return normalized;
  }

  normalized.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));

  const merged: HighlightRange[] = [];
  let current = normalized[0];
  if (current === undefined) {
    return merged;
  }

  for (let i = 1; i < normalized.length; i += 1) {
    const next = normalized[i];
    if (next === undefined) {
      break;
    }
    if (next.start <= current.end) {
      current = { start: current.start, end: Math.max(current.end, next.end) };
    } else {
      merged.push(current);
      current = next;
    }
  }
  merged.push(current);
  return merged;
}

/**
 * Optimal string alignment (Damerau-Levenshtein) edit distance between two lowercase strings.
 */
export function damerauLevenshteinDistance(a: string, b: string): number {
  const lenA = a.length;
  const lenB = b.length;
  if (lenA === 0) {
    return lenB;
  }
  if (lenB === 0) {
    return lenA;
  }

  const stride = lenB + 1;
  const dp = new Int32Array((lenA + 1) * stride);

  for (let i = 0; i <= lenA; i += 1) {
    dp[i * stride] = i;
  }
  for (let j = 0; j <= lenB; j += 1) {
    dp[j] = j;
  }

  for (let i = 1; i <= lenA; i += 1) {
    const charA = a[i - 1];
    for (let j = 1; j <= lenB; j += 1) {
      const charB = b[j - 1];
      const cost = charA === charB ? 0 : 1;

      const del = (dp[(i - 1) * stride + j] ?? 0) + 1;
      const ins = (dp[i * stride + (j - 1)] ?? 0) + 1;
      const sub = (dp[(i - 1) * stride + (j - 1)] ?? 0) + cost;
      let best = Math.min(del, ins, sub);

      if (i > 1 && j > 1 && charA === b[j - 2] && a[i - 2] === charB) {
        const trans = (dp[(i - 2) * stride + (j - 2)] ?? 0) + 1;
        if (trans < best) {
          best = trans;
        }
      }

      dp[i * stride + j] = best;
    }
  }

  return dp[lenA * stride + lenB] ?? Math.max(lenA, lenB);
}

function findBestSubstringMatch(lowerText: string, token: string): TokenFieldMatch | undefined {
  let firstIdx = lowerText.indexOf(token);
  if (firstIdx === -1) {
    return undefined;
  }

  if (lowerText === token) {
    return {
      quality: 1.0,
      ranges: [{ start: 0, end: token.length }],
    };
  }

  if (firstIdx === 0) {
    return {
      quality: 0.96,
      ranges: [{ start: 0, end: token.length }],
    };
  }

  // Prefer a word-boundary occurrence if one exists later in the string.
  let bestIdx = firstIdx;
  let atBoundary = false;
  let searchFrom = firstIdx;
  while (searchFrom !== -1) {
    const prev = lowerText[searchFrom - 1];
    if (prev === undefined || !isAlphaNum(prev)) {
      bestIdx = searchFrom;
      atBoundary = true;
      break;
    }
    searchFrom = lowerText.indexOf(token, searchFrom + 1);
  }

  firstIdx = bestIdx;
  return {
    quality: atBoundary ? 0.91 : 0.78,
    ranges: [{ start: firstIdx, end: firstIdx + token.length }],
  };
}

function matchAcronym(words: readonly WordSpan[], token: string): TokenFieldMatch | undefined {
  if (token.length < 2 || words.length < 2) {
    return undefined;
  }

  // Match either pure word initials (e.g., "psre" across words or "cdb" -> checkout-db)
  // or contiguous prefix chars starting at word initials.
  const ranges: HighlightRange[] = [];
  let tokenIdx = 0;
  let wordIdx = 0;

  while (tokenIdx < token.length && wordIdx < words.length) {
    const word = words[wordIdx];
    const targetChar = token[tokenIdx];
    if (word === undefined || targetChar === undefined) {
      break;
    }
    if (word.text.startsWith(targetChar)) {
      let charOffset = 1;
      tokenIdx += 1;
      while (
        tokenIdx < token.length &&
        charOffset < word.text.length &&
        word.text[charOffset] === token[tokenIdx]
      ) {
        charOffset += 1;
        tokenIdx += 1;
      }
      ranges.push({ start: word.start, end: word.start + charOffset });
    }
    wordIdx += 1;
  }

  if (tokenIdx !== token.length || ranges.length < 2) {
    return undefined;
  }

  return {
    quality: 0.82,
    ranges: mergeHighlightRanges(ranges),
  };
}

function matchTightSubsequence(
  lowerText: string,
  words: readonly WordSpan[],
  token: string,
): TokenFieldMatch | undefined {
  if (token.length < 2) {
    return undefined;
  }

  // 1. Check acronym match across word boundaries first.
  const acronymMatch = matchAcronym(words, token);

  // 2. Check intra-word subsequence (e.g. "kfk" in "kafka", "chk" in "checkout", "pym" in "payments").
  const firstTokenChar = token[0];
  if (firstTokenChar === undefined) {
    return acronymMatch;
  }
  let bestWordMatch: TokenFieldMatch | undefined;
  for (const word of words) {
    if (word.text.length < token.length || !word.text.includes(firstTokenChar)) {
      continue;
    }
    let qi = 0;
    const indices: number[] = [];
    for (let wi = 0; wi < word.text.length && qi < token.length; wi += 1) {
      if (word.text[wi] === token[qi]) {
        indices.push(word.start + wi);
        qi += 1;
      }
    }
    if (qi === token.length && indices.length === token.length) {
      const first = indices[0] ?? 0;
      const last = indices[indices.length - 1] ?? 0;
      const span = last - first + 1;
      if (span <= token.length * 3 + 1) {
        const density = token.length / span;
        const prefixBonus = first === word.start ? 0.08 : 0;
        const quality = Math.min(0.84, 0.56 + density * 0.22 + prefixBonus);
        if (bestWordMatch === undefined || quality > bestWordMatch.quality) {
          const ranges = indices.map((pos) => ({ start: pos, end: pos + 1 }));
          bestWordMatch = { quality, ranges: mergeHighlightRanges(ranges) };
        }
      }
    }
  }

  // 3. Check short cross-word contiguous-cluster subsequence (e.g., "chkdb" in "checkout-db").
  let compactMatch: TokenFieldMatch | undefined;
  if (lowerText.length <= 64) {
    let qi = 0;
    const indices: number[] = [];
    for (let ti = 0; ti < lowerText.length && qi < token.length; ti += 1) {
      if (lowerText[ti] === token[qi]) {
        indices.push(ti);
        qi += 1;
      }
    }
    if (qi === token.length && indices.length === token.length) {
      const first = indices[0] ?? 0;
      const last = indices[indices.length - 1] ?? 0;
      const span = last - first + 1;
      if (span <= token.length * 3 + 3) {
        const density = token.length / span;
        const quality = Math.min(0.76, 0.5 + density * 0.24);
        compactMatch = {
          quality,
          ranges: mergeHighlightRanges(indices.map((pos) => ({ start: pos, end: pos + 1 }))),
        };
      }
    }
  }

  let best = acronymMatch;
  if (bestWordMatch !== undefined && (best === undefined || bestWordMatch.quality > best.quality)) {
    best = bestWordMatch;
  }
  if (compactMatch !== undefined && (best === undefined || compactMatch.quality > best.quality)) {
    best = compactMatch;
  }
  return best;
}

function exceedsMissingCharBound(token: string, candidate: string, maxDist: number): boolean {
  let missing = 0;
  for (const ch of token) {
    if (!candidate.includes(ch)) {
      missing += 1;
      if (missing > maxDist) {
        return true;
      }
    }
  }
  return false;
}

const MAX_TYPO_WORD_LENGTH = 64;

function matchTypoWord(
  lowerText: string,
  words: readonly WordSpan[],
  token: string,
): TokenFieldMatch | undefined {
  if (token.length < 3 || token.length > MAX_TYPO_WORD_LENGTH) {
    return undefined;
  }

  const maxDist = token.length <= 5 ? 1 : 2;
  let best: TokenFieldMatch | undefined;

  for (const word of words) {
    if (
      word.text.length > MAX_TYPO_WORD_LENGTH ||
      Math.abs(word.text.length - token.length) > maxDist ||
      exceedsMissingCharBound(token, word.text, maxDist)
    ) {
      continue;
    }
    const dist = damerauLevenshteinDistance(token, word.text);
    if (dist <= maxDist) {
      const quality = Math.max(
        0.42,
        0.76 - dist * 0.16 - Math.abs(word.text.length - token.length) * 0.02,
      );
      if (best === undefined || quality > best.quality) {
        best = {
          quality,
          ranges: [{ start: word.start, end: word.end }],
        };
      }
    }
  }

  if (
    words.length > 1 &&
    lowerText.length <= 32 &&
    Math.abs(lowerText.length - token.length) <= maxDist
  ) {
    const wholeDist = damerauLevenshteinDistance(token, lowerText);
    if (wholeDist <= maxDist) {
      const quality = Math.max(0.45, 0.78 - wholeDist * 0.16);
      if (best === undefined || quality > best.quality) {
        best = {
          quality,
          ranges: [{ start: 0, end: lowerText.length }],
        };
      }
    }
  }

  return best;
}

function matchTokenAgainstField(text: string, token: string): TokenFieldMatch | undefined {
  if (text.length === 0 || token.length === 0) {
    return undefined;
  }

  const lowerText = text.toLowerCase();
  const sub = findBestSubstringMatch(lowerText, token);
  if (sub !== undefined) {
    return sub;
  }

  const words = extractWordSpans(lowerText);
  const subseq = matchTightSubsequence(lowerText, words, token);
  const typo = matchTypoWord(lowerText, words, token);

  if (subseq !== undefined && typo !== undefined) {
    return subseq.quality >= typo.quality ? subseq : typo;
  }
  return subseq ?? typo;
}

/**
 * Evaluates whether `candidate` fuzzy-matches `query` using the same multi-token
 * substring, subsequence/acronym, and edit-distance matching semantics.
 */
export function fuzzyMatchText(candidate: string, query: string): boolean {
  const tokens = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter((part) => part.length > 0);
  if (tokens.length === 0) {
    return false;
  }
  return tokens.every((token) => matchTokenAgainstField(candidate, token) !== undefined);
}

function resolveServiceText(
  incident: SearchableIncidentLike,
  eventsByIncidentId?: Readonly<Record<string, readonly SearchableEventLike[]>>,
): string {
  if (incident.service !== undefined && incident.service.trim().length > 0) {
    return incident.service;
  }

  const eventsFromMap =
    eventsByIncidentId !== undefined && Object.hasOwn(eventsByIncidentId, incident.id)
      ? eventsByIncidentId[incident.id]
      : undefined;
  const events: readonly SearchableEventLike[] =
    eventsFromMap ?? incident.cachedEvents ?? incident.events ?? [];
  const seen = new Set<string>();
  const parts: string[] = [];

  const resources: (SearchableResourceLike | undefined)[] = [incident.resource];
  for (const event of events) {
    resources.push(event.resource, event.sender);
  }

  for (const res of resources) {
    if (res === undefined) {
      continue;
    }
    for (const candidate of [res.displayName, res.name, res.service, res.application, res.type]) {
      const trimmed = candidate?.trim();
      if (trimmed !== undefined && trimmed.length > 0 && !seen.has(trimmed)) {
        seen.add(trimmed);
        parts.push(trimmed);
      }
    }
  }

  for (const src of incident.eventSources) {
    const trimmed = src.trim();
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      parts.push(trimmed);
    }
  }

  return parts.join(', ');
}

function buildFieldValues(
  incident: SearchableIncidentLike,
  options?: FuzzySearchOptions,
): Readonly<Record<FuzzyFieldName, string>> {
  const rawAliasFromMap =
    options?.teamAliases !== undefined && Object.hasOwn(options.teamAliases, incident.team)
      ? options.teamAliases[incident.team]
      : undefined;
  const aliasFromMap = typeof rawAliasFromMap === 'string' ? rawAliasFromMap : undefined;
  const teamAlias = incident.teamAlias ?? aliasFromMap ?? incident.team;
  return {
    displayId: incident.displayId,
    service: resolveServiceText(incident, options?.eventsByIncidentId),
    summary: incident.summary,
    teamAlias,
    team: incident.team,
    owner: incident.owner,
    eventSources: incident.eventSources.join(', '),
    priority: `P${String(incident.priority)}`,
    state: incident.state,
  };
}

/**
 * Searches and ranks incidents across weighted fields using multi-token fuzzy matching,
 * returning deduplicated character highlight ranges per field.
 */
export function searchIncidents<T extends SearchableIncidentLike>(
  incidents: readonly T[],
  query: string,
  options?: FuzzySearchOptions,
): readonly FuzzySearchResult<T>[] {
  const trimmedQuery = query.trim();
  if (trimmedQuery.length === 0) {
    if (options?.includeNonMatchesOnEmpty === false) {
      return [];
    }
    const sliced = options?.limit !== undefined ? incidents.slice(0, options.limit) : incidents;
    return sliced.map((item) => ({
      item,
      score: 0,
      matchedFields: [],
      highlights: {},
    }));
  }

  const lowerFullQuery = trimmedQuery.toLowerCase();
  const tokens = lowerFullQuery.split(/\s+/).filter((token) => token.length > 0);
  if (tokens.length === 0) {
    return [];
  }

  const weights: Record<FuzzyFieldName, number> = {
    ...DEFAULT_FIELD_WEIGHTS,
    ...(options?.weights ?? {}),
  };

  const results: FuzzySearchResult<T>[] = [];

  for (const item of incidents) {
    const fieldValues = buildFieldValues(item, options);
    const fieldHighlightAccumulator: Partial<Record<FuzzyFieldName, HighlightRange[]>> = {};
    const matchedFieldSet = new Set<FuzzyFieldName>();
    let totalScore = 0;
    let allTokensMatched = true;

    for (const token of tokens) {
      let bestTokenScore = 0;
      let tokenMatchedAnyField = false;

      for (const field of FIELD_ORDER) {
        const text = fieldValues[field];
        if (text.length === 0) {
          continue;
        }
        const match = matchTokenAgainstField(text, token);
        if (match === undefined) {
          continue;
        }
        tokenMatchedAnyField = true;
        matchedFieldSet.add(field);

        const existing = fieldHighlightAccumulator[field] ?? [];
        existing.push(...match.ranges);
        fieldHighlightAccumulator[field] = existing;

        const weightedScore = match.quality * weights[field];
        if (weightedScore > bestTokenScore) {
          bestTokenScore = weightedScore;
        }
      }

      if (!tokenMatchedAnyField) {
        allTokensMatched = false;
        break;
      }

      totalScore += bestTokenScore;
    }

    if (!allTokensMatched) {
      continue;
    }

    // Bonus when the full multi-token query matches contiguously in a high-value field.
    if (tokens.length > 1) {
      for (const field of FIELD_ORDER) {
        const text = fieldValues[field];
        if (text.length === 0) {
          continue;
        }
        const fullSub = findBestSubstringMatch(text.toLowerCase(), lowerFullQuery);
        if (fullSub !== undefined) {
          totalScore += fullSub.quality * weights[field] * 0.5;
          const existing = fieldHighlightAccumulator[field] ?? [];
          existing.push(...fullSub.ranges);
          fieldHighlightAccumulator[field] = existing;
        }
      }
    }

    const highlights: Partial<Record<FuzzyFieldName, readonly HighlightRange[]>> = {};
    const matchedFields: FuzzyFieldName[] = [];

    for (const field of FIELD_ORDER) {
      if (!matchedFieldSet.has(field)) {
        continue;
      }
      matchedFields.push(field);
      const rawRanges = fieldHighlightAccumulator[field];
      if (rawRanges !== undefined && rawRanges.length > 0) {
        highlights[field] = mergeHighlightRanges(rawRanges, fieldValues[field].length);
      }
    }

    results.push({
      item,
      score: Math.round(totalScore * 100) / 100,
      matchedFields,
      highlights,
    });
  }

  results.sort((a, b) => {
    if (b.score !== a.score) {
      return b.score - a.score;
    }
    if (a.item.priority !== b.item.priority) {
      return a.item.priority - b.item.priority;
    }
    return a.item.displayId.localeCompare(b.item.displayId);
  });

  return options?.limit !== undefined ? results.slice(0, options.limit) : results;
}
