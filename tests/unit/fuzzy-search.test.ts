import { describe, expect, it } from 'vitest';
import {
  damerauLevenshteinDistance,
  fuzzyMatchText,
  mergeHighlightRanges,
  searchIncidents,
  type SearchableIncidentLike,
} from '../../src/shared/fuzzy-search.js';

const SAMPLE_INCIDENTS: readonly SearchableIncidentLike[] = [
  {
    id: 'inc-1',
    displayId: 'INC-94821',
    service: 'checkout-db',
    summary: 'EU region connection pool exhausted',
    team: 'team-pay',
    owner: 'jane.doe',
    state: 'assignedToTeam',
    priority: 1,
    eventSources: ['prometheus'],
  },
  {
    id: 'inc-2',
    displayId: 'INC-77104',
    summary: 'Consumer lag spiking across brokers',
    team: 'team-stream',
    owner: 'john.doe',
    state: 'assignedToIndividual',
    priority: 2,
    eventSources: ['datadog'],
    cachedEvents: [
      {
        resource: {
          name: 'kafka-broker-eu',
          displayName: 'kafka-broker',
        },
      },
    ],
  },
  {
    id: 'inc-3',
    displayId: 'INC-51002',
    service: 'billing-gateway',
    summary: 'Elevated 502 responses on webhook endpoint [prod] (critical)*',
    team: 'team-pay',
    owner: 'jane.doe',
    state: 'inProgress',
    priority: 3,
    eventSources: ['cloudwatch', 'sentry'],
  },
];

const TEAM_ALIASES: Readonly<Record<string, string>> = {
  'team-pay': 'Payments SRE',
  'team-stream': 'Streaming Platform',
};

describe('mergeHighlightRanges & damerauLevenshteinDistance', () => {
  it('deduplicates, sorts, clamps, and merges overlapping or adjacent ranges', () => {
    expect(
      mergeHighlightRanges(
        [
          { start: 5, end: 9 },
          { start: 0, end: 3 },
          { start: 3, end: 6 },
          { start: 12, end: 25 },
          { start: 8, end: 8 },
        ],
        15,
      ),
    ).toEqual([
      { start: 0, end: 9 },
      { start: 12, end: 15 },
    ]);
  });

  it('computes Damerau-Levenshtein distance including adjacent transpositions', () => {
    expect(damerauLevenshteinDistance('payments', 'paymnts')).toBe(1);
    expect(damerauLevenshteinDistance('payments', 'pyaments')).toBe(1);
    expect(damerauLevenshteinDistance('', 'abc')).toBe(3);
    expect(damerauLevenshteinDistance('abc', '')).toBe(3);
  });
});

describe('searchIncidents', () => {
  it('ranks displayId and service matches above lower-weight fields', () => {
    const byId = searchIncidents(SAMPLE_INCIDENTS, '9482', { teamAliases: TEAM_ALIASES });
    expect(byId[0]?.item.id).toBe('inc-1');
    expect(byId[0]?.highlights.displayId).toEqual([{ start: 4, end: 8 }]);

    const byPriority = searchIncidents(SAMPLE_INCIDENTS, 'p1', { teamAliases: TEAM_ALIASES });
    expect(byPriority).toHaveLength(1);
    expect(byPriority[0]?.item.id).toBe('inc-1');
    expect(byPriority[0]?.highlights.priority).toEqual([{ start: 0, end: 2 }]);
  });

  it('matches multi-token abbreviated and cross-field queries ("chk db eu", "kfk jhn")', () => {
    const chk = searchIncidents(SAMPLE_INCIDENTS, 'chk db eu', { teamAliases: TEAM_ALIASES });
    expect(chk).toHaveLength(1);
    expect(chk[0]?.item.id).toBe('inc-1');
    expect(chk[0]?.matchedFields).toContain('service');
    expect(chk[0]?.matchedFields).toContain('summary');

    const serviceText = SAMPLE_INCIDENTS[0]?.service ?? '';
    for (const r of chk[0]?.highlights.service ?? []) {
      expect(r.start).toBeGreaterThanOrEqual(0);
      expect(r.end).toBeLessThanOrEqual(serviceText.length);
      expect(r.end).toBeGreaterThan(r.start);
    }

    const kfk = searchIncidents(SAMPLE_INCIDENTS, 'kfk jhn', { teamAliases: TEAM_ALIASES });
    expect(kfk).toHaveLength(1);
    expect(kfk[0]?.item.id).toBe('inc-2');
    expect(kfk[0]?.matchedFields).toContain('service');
    expect(kfk[0]?.matchedFields).toContain('owner');
  });

  it('tolerates typos via Damerau-Levenshtein and resolves team aliases', () => {
    const omittedTeam = searchIncidents(SAMPLE_INCIDENTS, 'paymnts', { teamAliases: TEAM_ALIASES });
    expect(omittedTeam.map((r) => r.item.id)).toEqual(['inc-1', 'inc-3']);
    expect(omittedTeam[0]?.highlights.teamAlias).toEqual([
      { start: 0, end: 4 },
      { start: 5, end: 8 },
    ]);

    const typoTeam = searchIncidents(SAMPLE_INCIDENTS, 'paymants', { teamAliases: TEAM_ALIASES });
    expect(typoTeam.map((r) => r.item.id)).toEqual(['inc-1', 'inc-3']);
    expect(typoTeam[0]?.highlights.teamAlias).toEqual([{ start: 0, end: 8 }]);

    const acronymTeam = searchIncidents(SAMPLE_INCIDENTS, 'psre', { teamAliases: TEAM_ALIASES });
    expect(acronymTeam.map((r) => r.item.id)).toEqual(['inc-1', 'inc-3']);
  });

  it('handles empty queries, limit, regex metacharacters, and fuzzyMatchText safely', () => {
    const empty = searchIncidents(SAMPLE_INCIDENTS, '   ');
    expect(empty).toHaveLength(3);
    expect(empty[0]?.score).toBe(0);

    const emptyHidden = searchIncidents(SAMPLE_INCIDENTS, '', {
      includeNonMatchesOnEmpty: false,
    });
    expect(emptyHidden).toEqual([]);

    const limited = searchIncidents(SAMPLE_INCIDENTS, 'paymnts', {
      teamAliases: TEAM_ALIASES,
      limit: 1,
    });
    expect(limited).toHaveLength(1);

    const specialChars = searchIncidents(SAMPLE_INCIDENTS, '[prod] (critical)*');
    expect(specialChars).toHaveLength(1);
    expect(specialChars[0]?.item.id).toBe('inc-3');

    expect(fuzzyMatchText('checkout-db', 'chk')).toBe(true);
    expect(fuzzyMatchText('checkout-db', '   ')).toBe(false);
    expect(fuzzyMatchText('checkout-db', 'zzzzzz')).toBe(false);

    // Full contiguous multi-token query bonus & tie-breaker ordering.
    const phrase = searchIncidents(SAMPLE_INCIDENTS, 'connection pool');
    expect(phrase[0]?.item.id).toBe('inc-1');

    const tieIncidents: SearchableIncidentLike[] = [
      {
        id: 't2',
        displayId: 'INC-200',
        service: 'payments',
        summary: 'alert',
        team: 'core',
        owner: 'a',
        state: 'unassigned',
        priority: 3,
        eventSources: [],
      },
      {
        id: 't1',
        displayId: 'INC-100',
        service: 'payments',
        summary: 'alert',
        team: 'core',
        owner: 'a',
        state: 'unassigned',
        priority: 1,
        eventSources: [],
      },
      {
        id: 't0',
        displayId: 'INC-050',
        service: 'payments',
        summary: 'alert',
        team: 'core',
        owner: 'a',
        state: 'unassigned',
        priority: 1,
        eventSources: [],
      },
    ];
    const tied = searchIncidents(tieIncidents, 'payments', { weights: { service: 120 } });
    expect(tied.map((r) => r.item.id)).toEqual(['t0', 't1', 't2']);
  });

  it('searches 600 incidents quickly without lag', () => {
    const dataset: SearchableIncidentLike[] = [];
    for (let i = 0; i < 600; i += 1) {
      dataset.push({
        id: `inc-${String(i)}`,
        displayId: `INC-${String(10000 + i)}`,
        service: i === 420 ? 'checkout-db-primary' : `service-node-${String(i % 40)}`,
        summary: `Automated alert payload for cluster shard ${String(i)} in us-east`,
        team: `team-${String(i % 10)}`,
        owner: i === 420 ? 'john.doe' : `user.${String(i % 25)}`,
        state: 'assignedToTeam',
        priority: (i % 5) + 1,
        eventSources: ['prometheus'],
      });
    }

    const start = performance.now();
    const res = searchIncidents(dataset, 'chkout jhn');
    const elapsedMs = performance.now() - start;

    expect(res[0]?.item.id).toBe('inc-420');
    expect(elapsedMs).toBeLessThan(250);
  });

  it('safely handles Object.prototype incident IDs/teams and skips Damerau-Levenshtein on oversized words (M4/L7)', () => {
    const protoIncident: SearchableIncidentLike = {
      id: 'toString',
      displayId: 'INC-PROTO',
      summary: `Outage on ${'a'.repeat(120)} cluster`,
      team: 'valueOf',
      owner: 'john.doe',
      state: 'unassigned',
      priority: 1,
      eventSources: ['prometheus'],
    };

    const results = searchIncidents([protoIncident], 'inc-proto', {
      eventsByIncidentId: {},
      teamAliases: {},
    });
    expect(results).toHaveLength(1);
    expect(results[0]?.item.id).toBe('toString');

    // L7: oversized typo token (>64 chars) does not allocate huge DP matrices
    const longTokenQuery = `${'a'.repeat(90)}z`;
    expect(() => searchIncidents([protoIncident], longTokenQuery)).not.toThrow();
    expect(searchIncidents([protoIncident], longTokenQuery)).toHaveLength(0);
  });
});
