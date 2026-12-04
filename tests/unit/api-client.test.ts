import { describe, expect, it, vi } from 'vitest';
import {
  buildRequestHeaders,
  createOcmApiClient,
  encodeBasicAuthHeader,
  MAX_RESPONSE_BYTES,
  MAX_V2_PAGES,
  type OcmApiError,
  resolveEffectiveApiBaseUrl,
} from '../../src/background/api-client.js';
import type { HttpClient } from '../../src/shared/chrome-adapters.js';
import { createDefaultConfig, createDefaultSecrets } from '../../src/shared/schemas.js';
import type { ExtensionConfig, ExtensionSecrets, Incident } from '../../src/shared/types.js';

const VALID_UUID = '12345678-1234-1111-8000-1234567890ab';

function makeIncident(overrides: Partial<Incident> = {}): Incident {
  return {
    id: VALID_UUID,
    displayId: 'INC-1001',
    summary: 'Checkout DB connection pool exhausted',
    priority: 1,
    state: 'unassigned',
    owner: '-',
    team: 'Payments SRE',
    createdTime: '2026-11-29T10:00:00.000Z',
    lastChanged: '2026-11-29T10:01:00.000Z',
    eventSources: ['checkout-db'],
    ...overrides,
  };
}

function makeConfig(overrides: Partial<ExtensionConfig> = {}): ExtensionConfig {
  return {
    ...createDefaultConfig(),
    apiBaseUrl: 'https://ocm.example.com/api',
    apiKeyName: 'key-user',
    ...overrides,
  };
}

function makeSecrets(overrides: Partial<ExtensionSecrets> = {}): ExtensionSecrets {
  return {
    ...createDefaultSecrets(),
    apiKeyPassword: 'key-secret-password',
    apiOrigin: 'https://ocm.example.com',
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('api-client', () => {
  it('encodes UTF-8 HTTP Basic Auth and always sets credentials: omit', async () => {
    const fetchMock = vi.fn<HttpClient['fetch']>(() =>
      Promise.resolve(jsonResponse({ incidents: [makeIncident()], hasMore: false })),
    );
    const client = createOcmApiClient({ fetch: fetchMock }, { now: () => 1_764_410_400_000 });
    const cfg = makeConfig({ apiKeyName: 'ops-user' });
    const secrets = makeSecrets({ apiKeyPassword: 'p@ss:wörd' });

    const result = await client.queryIncidents(cfg, secrets);
    expect(result.incidents).toHaveLength(1);
    expect(result.endpointUsed).toBe('/incidentquery/v2');
    expect(result.pagesFetched).toBe(1);

    const call = fetchMock.mock.calls[0];
    expect(call).toBeDefined();
    const init = call?.[1];
    expect(init?.credentials).toBe('omit');
    expect(init?.method).toBe('GET');
    const headers = init?.headers as Record<string, string>;
    expect(headers['Authorization']).toBe(encodeBasicAuthHeader('ops-user', 'p@ss:wörd'));
  });

  it('resolves normalized API base URL and builds Basic Auth headers', () => {
    const cfg = makeConfig({
      apiBaseUrl: 'https://ocm.example.com/api///',
      apiKeyName: 'ops-user',
    });
    const secrets = makeSecrets({
      apiKeyPassword: 'ibm-secret-password',
    });

    expect(resolveEffectiveApiBaseUrl(cfg)).toBe('https://ocm.example.com/api');

    const headers = buildRequestHeaders(cfg, secrets);
    expect(headers).toEqual({
      Accept: 'application/json',
      Authorization: encodeBasicAuthHeader('ops-user', 'ibm-secret-password'),
    });
  });

  it('paginates /incidentquery/v2 across matchedIncidents & incidents and enforces max 10 pages cap', async () => {
    let pageCalls = 0;
    const fetchMock = vi.fn<HttpClient['fetch']>((url) => {
      pageCalls += 1;
      const parsed = new URL(url);
      if (pageCalls === 1) {
        expect(parsed.searchParams.get('next_page_token')).toBeNull();
        return Promise.resolve(
          jsonResponse({
            matchedIncidents: [makeIncident({ id: 'inc-1' })],
            hasMore: true,
            nextPageToken: 'tok-2',
            totalMatches: 25,
          }),
        );
      }
      if (pageCalls === 2) {
        expect(parsed.searchParams.get('next_page_token')).toBe('tok-2');
        return Promise.resolve(
          jsonResponse({
            incidents: [makeIncident({ id: 'inc-2' }), makeIncident({ id: 'inc-1' })],
            hasMore: false,
            totalIncidents: 2,
          }),
        );
      }
      return Promise.resolve(jsonResponse({ incidents: [], hasMore: false }));
    });

    const client = createOcmApiClient({ fetch: fetchMock });
    const res = await client.queryIncidents(makeConfig(), makeSecrets());
    expect(res.pagesFetched).toBe(2);
    expect(res.incidents.map((i) => i.id)).toEqual(['inc-1', 'inc-2']);
    expect(res.truncatedByPageCap).toBe(false);
    expect(res.totalIncidents).toBe(2);

    // Verify 10-page safety cap stops infinite pagination
    let infinitePage = 0;
    const infiniteFetch = vi.fn<HttpClient['fetch']>(() => {
      infinitePage += 1;
      return Promise.resolve(
        jsonResponse({
          incidents: [makeIncident({ id: `inc-${String(infinitePage)}` })],
          hasMore: true,
          nextPageToken: `tok-${String(infinitePage + 1)}`,
        }),
      );
    });
    const cappedClient = createOcmApiClient({ fetch: infiniteFetch });
    const cappedRes = await cappedClient.queryIncidents(makeConfig(), makeSecrets());
    expect(cappedRes.pagesFetched).toBe(MAX_V2_PAGES);
    expect(cappedRes.truncatedByPageCap).toBe(true);
    expect(cappedRes.incidents).toHaveLength(MAX_V2_PAGES);
  });

  it('automatically falls back to /incidentquery/v1 on 404 or 501 and warns at 500 cap', async () => {
    const fallback500 = Array.from({ length: 500 }, (_, i) =>
      makeIncident({ id: `v1-${String(i)}`, displayId: `INC-${String(i)}` }),
    );
    const fetchMock = vi.fn<HttpClient['fetch']>((url) => {
      if (url.includes('/incidentquery/v2')) {
        return Promise.resolve(jsonResponse({ message: 'Not found' }, 404));
      }
      if (url.includes('/incidentquery/v1')) {
        expect(url).not.toContain('page_size=');
        return Promise.resolve(jsonResponse(fallback500, 200));
      }
      return Promise.resolve(jsonResponse({}, 500));
    });

    const client = createOcmApiClient({ fetch: fetchMock });
    const res = await client.queryIncidents(makeConfig(), makeSecrets(), { pageSize: 50 });
    expect(res.endpointUsed).toBe('/incidentquery/v1');
    expect(res.pagesFetched).toBe(1);
    expect(res.incidents).toHaveLength(500);
    expect(res.hitV1LimitWarning).toBe(true);

    const fetch501 = vi.fn<HttpClient['fetch']>((url) => {
      if (url.includes('/incidentquery/v2')) {
        return Promise.resolve(jsonResponse({ message: 'Not implemented' }, 501));
      }
      return Promise.resolve(jsonResponse({ incidents: [makeIncident({ id: 'v1-obj' })] }, 200));
    });
    const client501 = createOcmApiClient({ fetch: fetch501 });
    const res501 = await client501.queryIncidents(makeConfig(), makeSecrets());
    expect(res501.endpointUsed).toBe('/incidentquery/v1');
    expect(res501.hitV1LimitWarning).toBe(false);
    expect(res501.incidents[0]?.id).toBe('v1-obj');
  });

  it('fetches incident attributes, event attributes, single incident, events, and timeline', async () => {
    const fetchMock = vi.fn<HttpClient['fetch']>((url) => {
      if (url.endsWith('/incidentattributes')) {
        return Promise.resolve(
          jsonResponse([{ attribute: 'priority', type: 'number', operators: ['==', '<=', '>='] }]),
        );
      }
      if (url.endsWith('/eventattributes')) {
        return Promise.resolve(
          jsonResponse({
            attributes: [{ name: 'severity', type: 'number', operators: ['>='] }],
          }),
        );
      }
      if (url.endsWith(`/${VALID_UUID}/events`)) {
        return Promise.resolve(
          jsonResponse({
            events: [{ summary: 'CPU > 95%', severity: 100, flapping: true }],
          }),
        );
      }
      if (url.endsWith(`/${VALID_UUID}/timeline`)) {
        return Promise.resolve(
          jsonResponse({
            timeline: [{ type: 'created', timestamp: '2026-11-29T10:00:00.000Z' }],
          }),
        );
      }
      if (url.endsWith(`/${VALID_UUID}`)) {
        return Promise.resolve(jsonResponse(makeIncident()));
      }
      return Promise.resolve(jsonResponse({}, 404));
    });

    const client = createOcmApiClient({ fetch: fetchMock });
    const cfg = makeConfig();
    const secrets = makeSecrets();

    const incAttrs = await client.fetchIncidentAttributes(cfg, secrets);
    expect(incAttrs[0]?.name).toBe('priority');

    const evAttrs = await client.fetchEventAttributes(cfg, secrets);
    expect(evAttrs[0]?.name).toBe('severity');

    const inc = await client.fetchIncidentById(cfg, secrets, VALID_UUID);
    expect(inc.id).toBe(VALID_UUID);

    const events = await client.fetchIncidentEvents(cfg, secrets, VALID_UUID);
    expect(events[0]?.severity).toBe(100);

    const timeline = await client.fetchIncidentTimeline(cfg, secrets, VALID_UUID);
    expect(timeline[0]?.type).toBe('created');

    await expect(client.fetchIncidentById(cfg, secrets, 'not-a-uuid')).rejects.toMatchObject({
      category: 'schema',
    });

    const diag = await client.testConnection(cfg, secrets);
    expect(diag.diagnostics.ok).toBe(true);
    expect(diag.diagnostics.attributeCount).toBe(1);
    expect(diag.eventAttributes).toHaveLength(1);
  });

  it('classifies auth, tls, filter_syntax, rate_limit, server, schema, and timeout errors', async () => {
    const cases: {
      status: number;
      body: unknown;
      expectedCategory: OcmApiError['category'];
    }[] = [
      { status: 401, body: { message: 'Invalid credentials' }, expectedCategory: 'auth' },
      { status: 403, body: { message: 'Missing permission' }, expectedCategory: 'auth' },
      {
        status: 400,
        body: { message: 'Bad filter', errors: [{ code: 'BAD_FILTER', message: 'No parens' }] },
        expectedCategory: 'filter_syntax',
      },
      { status: 429, body: { message: 'Too many requests' }, expectedCategory: 'rate_limit' },
      { status: 503, body: { message: 'Service unavailable' }, expectedCategory: 'server' },
    ];

    for (const c of cases) {
      const client = createOcmApiClient({
        fetch: () => Promise.resolve(jsonResponse(c.body, c.status)),
      });
      await expect(client.queryIncidents(makeConfig(), makeSecrets())).rejects.toMatchObject({
        category: c.expectedCategory,
        httpStatus: c.status,
      });
    }

    // Invalid local filter caught before network call
    const noFetch = vi.fn<HttpClient['fetch']>();
    const filterClient = createOcmApiClient({ fetch: noFetch });
    await expect(
      filterClient.queryIncidents(
        makeConfig({ serverIncidentFilter: "(state == 'unassigned')" }),
        makeSecrets(),
      ),
    ).rejects.toMatchObject({ category: 'filter_syntax' });
    expect(noFetch).not.toHaveBeenCalled();

    // Schema errors: empty body, invalid JSON, Zod mismatch
    const emptyClient = createOcmApiClient({
      fetch: () => Promise.resolve(new Response('', { status: 200 })),
    });
    await expect(
      emptyClient.fetchIncidentAttributes(makeConfig(), makeSecrets()),
    ).rejects.toMatchObject({
      category: 'schema',
    });

    const malformedClient = createOcmApiClient({
      fetch: () => Promise.resolve(new Response('{not-json', { status: 200 })),
    });
    await expect(
      malformedClient.fetchIncidentAttributes(makeConfig(), makeSecrets()),
    ).rejects.toMatchObject({ category: 'schema' });

    const invalidPayloadClient = createOcmApiClient({
      fetch: () => Promise.resolve(jsonResponse({ incidents: [{ id: 123 }] })),
    });
    await expect(
      invalidPayloadClient.queryIncidents(makeConfig(), makeSecrets()),
    ).rejects.toMatchObject({
      category: 'schema',
    });

    // Network/transport errors: tls, network
    const tlsErrClient = createOcmApiClient({
      fetch: () => Promise.reject(new Error('net::ERR_CERT_AUTHORITY_INVALID')),
    });
    await expect(
      tlsErrClient.fetchIncidentAttributes(makeConfig(), makeSecrets()),
    ).rejects.toMatchObject({ category: 'tls' });

    const netErrClient = createOcmApiClient({
      fetch: () => Promise.reject(new Error('ECONNRESET socket hang up')),
    });
    const diagErr = await netErrClient.testConnection(makeConfig(), makeSecrets());
    expect(diagErr.diagnostics.ok).toBe(false);
    expect(diagErr.diagnostics.errorCategory).toBe('network');

    // Invalid baseUrl, external pre-aborted signal, code-only error details, and non-404 /eventattributes error
    await expect(
      netErrClient.fetchIncidentAttributes(
        makeConfig({ apiBaseUrl: 'not-a-valid-url' }),
        makeSecrets(),
      ),
    ).rejects.toMatchObject({ category: 'network' });

    const preAborted = new AbortController();
    preAborted.abort(new Error('Cancelled early'));
    const abortClient = createOcmApiClient({
      fetch: (_u, init) => {
        const reason: unknown = init?.signal?.reason;
        return Promise.reject(reason instanceof Error ? reason : new Error('aborted'));
      },
    });
    await expect(
      abortClient.fetchIncidentAttributes(makeConfig(), makeSecrets(), preAborted.signal),
    ).rejects.toMatchObject({ category: 'network' });

    const stringErrClient = createOcmApiClient({
      fetch: () =>
        Promise.resolve(
          jsonResponse({ errors: ['missing operator spacing', { code: 'BAD_FILTER' }] }, 400),
        ),
    });
    await expect(stringErrClient.queryIncidents(makeConfig(), makeSecrets())).rejects.toMatchObject(
      {
        category: 'filter_syntax',
        message: expect.stringContaining('missing operator spacing') as string,
      },
    );

    // IBM OCM returns HTTP 400 "Invalid Authorization format" (plain text or JSON) for bad Basic auth
    const auth400TextClient = createOcmApiClient({
      fetch: () => Promise.resolve(new Response('Invalid Authorization format', { status: 400 })),
    });
    await expect(
      auth400TextClient.queryIncidents(makeConfig(), makeSecrets()),
    ).rejects.toMatchObject({
      category: 'auth',
      httpStatus: 400,
      message: 'Invalid Authorization format',
    });

    const auth400JsonClient = createOcmApiClient({
      fetch: () =>
        Promise.resolve(jsonResponse({ message: 'Invalid API key credentials supplied' }, 400)),
    });
    await expect(
      auth400JsonClient.queryIncidents(makeConfig(), makeSecrets()),
    ).rejects.toMatchObject({
      category: 'auth',
      httpStatus: 400,
    });

    const eventAttrsFailClient = createOcmApiClient({
      fetch: (url) => {
        if (url.endsWith('/incidentattributes')) {
          return Promise.resolve(jsonResponse([{ name: 'priority', type: 'number' }], 200));
        }
        return Promise.resolve(jsonResponse({ message: 'Forbidden' }, 403));
      },
    });
    const evFailDiag = await eventAttrsFailClient.testConnection(makeConfig(), makeSecrets());
    expect(evFailDiag.diagnostics.ok).toBe(false);
    expect(evFailDiag.diagnostics.errorCategory).toBe('auth');

    // Conditional HTTP ETag / Last-Modified -> 304 Not Modified skips JSON parsing
    const etagFetch = vi.fn<HttpClient['fetch']>((_url, init) => {
      const headers = init?.headers as Record<string, string>;
      if (
        headers['If-None-Match'] === '"rev-1"' &&
        headers['If-Modified-Since'] === 'Sat, 29 Nov 2025 10:00:00 GMT'
      ) {
        return Promise.resolve(
          new Response(null, {
            status: 304,
            headers: {
              ETag: '"rev-1"',
              'Last-Modified': 'Sat, 29 Nov 2025 10:00:00 GMT',
            },
          }),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ incidents: [makeIncident()], hasMore: false }), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            ETag: '"rev-1"',
            'Last-Modified': 'Sat, 29 Nov 2025 10:00:00 GMT',
          },
        }),
      );
    });
    const etagClient = createOcmApiClient({ fetch: etagFetch });
    const firstQuery = await etagClient.queryIncidents(makeConfig(), makeSecrets());
    expect(firstQuery.notModified).toBe(false);
    expect(firstQuery.etag).toBe('"rev-1"');
    expect(firstQuery.lastModified).toBe('Sat, 29 Nov 2025 10:00:00 GMT');

    const cachedQuery = await etagClient.queryIncidents(makeConfig(), makeSecrets(), {
      validators: { etag: firstQuery.etag, lastModified: firstQuery.lastModified },
    });
    expect(cachedQuery.notModified).toBe(true);
    expect(cachedQuery.incidents).toEqual([]);
    expect(cachedQuery.etag).toBe('"rev-1"');
    expect(cachedQuery.pagesFetched).toBe(1);

    // Timeout cancellation via AbortController
    vi.useFakeTimers();
    try {
      const slowClient = createOcmApiClient(
        {
          fetch: (_url, init) =>
            new Promise((_resolve, reject) => {
              init?.signal?.addEventListener('abort', () => {
                reject(new DOMException('The operation was aborted', 'AbortError'));
              });
            }),
        },
        { timeoutMs: 250 },
      );
      const promise = slowClient.fetchIncidentAttributes(makeConfig(), makeSecrets());
      const assertion = expect(promise).rejects.toMatchObject({
        category: 'network',
        isTimeout: true,
      });
      await vi.advanceTimersByTimeAsync(300);
      await assertion;
    } finally {
      vi.useRealTimers();
    }
  });

  it('fetches IBM OCM groups list, resolves group by ID or name, handles 404, and extracts nested error bodies', async () => {
    const groupA = {
      id: 'aaaa1111-2222-3333-4444-555566667777',
      name: 'payments_sre',
      label: 'Payments SRE',
      notifyUnassignedShifts: 'true',
      users: ['john.doe@example.com', 'jane.doe@example.com'],
    };
    const groupB = {
      id: 'bbbb1111-2222-3333-4444-555566667777',
      name: 'Edge SRE',
      users: ['oncall@example.com'],
    };

    let listFormat: 'array' | 'wrapped' = 'array';
    const fetchMock = vi.fn<HttpClient['fetch']>((url) => {
      if (url.endsWith('/groups/v1')) {
        const body = listFormat === 'array' ? [groupA] : { groups: [groupA, groupB] };
        return Promise.resolve(jsonResponse(body, 200));
      }
      if (url.includes(`/groups/v1/${groupA.id}?groupId=true`)) {
        return Promise.resolve(jsonResponse(groupA, 200));
      }
      if (url.includes('/groups/v1/DevOps%20%26%20SRE?groupId=false')) {
        return Promise.resolve(jsonResponse(groupB, 200));
      }
      if (url.includes('/groups/v1/unknown-team')) {
        return Promise.resolve(
          jsonResponse({ error: { statusCode: 404, message: 'Not Found' } }, 404),
        );
      }
      if (url.includes('/groups/v1/forbidden-team')) {
        return Promise.resolve(
          jsonResponse(
            {
              error: {
                statusCode: 403,
                name: 'ForbiddenError',
                message: 'Missing public.groups permission',
                code: 'AUTHORIZATION_REQUIRED',
              },
            },
            403,
          ),
        );
      }
      return Promise.resolve(jsonResponse({ error: { code: 'SERVER_ERR' } }, 500));
    });

    const client = createOcmApiClient({ fetch: fetchMock });
    const cfg = makeConfig();
    const secrets = makeSecrets();

    const listFromArray = await client.fetchGroups(cfg, secrets);
    expect(listFromArray).toHaveLength(1);
    expect(listFromArray[0]?.notifyUnassignedShifts).toBe(true);
    expect(listFromArray[0]?.label).toBe('Payments SRE');

    const firstInit = fetchMock.mock.calls[0]?.[1];
    expect(firstInit?.credentials).toBe('omit');
    expect((firstInit?.headers as Record<string, string>)['Authorization']).toMatch(/^Basic /);

    listFormat = 'wrapped';
    const listFromWrapped = await client.fetchGroups(cfg, secrets);
    expect(listFromWrapped).toHaveLength(2);

    const byId = await client.fetchGroupByIdentifier(cfg, secrets, groupA.id, true);
    expect(byId?.name).toBe('payments_sre');

    const byNameEncoded = await client.fetchGroupByIdentifier(
      cfg,
      secrets,
      ' DevOps & SRE ',
      false,
    );
    expect(byNameEncoded?.id).toBe(groupB.id);

    const missing = await client.fetchGroupByIdentifier(cfg, secrets, 'unknown-team', false);
    expect(missing).toBeNull();

    await expect(
      client.fetchGroupByIdentifier(cfg, secrets, 'forbidden-team', false),
    ).rejects.toMatchObject({
      category: 'auth',
      httpStatus: 403,
      message: 'Missing public.groups permission',
    });

    await expect(
      client.fetchGroupByIdentifier(cfg, secrets, 'err-team', false),
    ).rejects.toMatchObject({
      category: 'server',
      httpStatus: 500,
      message: 'SERVER_ERR',
    });

    await expect(client.fetchGroupByIdentifier(cfg, secrets, '   ', false)).rejects.toMatchObject({
      category: 'schema',
      httpStatus: null,
    });

    // L9: reject dot segments and path separators in group lookup identifiers
    for (const badId of ['.', '..', 'ops/team', 'ops\\team']) {
      await expect(client.fetchGroupByIdentifier(cfg, secrets, badId, false)).rejects.toMatchObject(
        {
          category: 'schema',
          httpStatus: null,
        },
      );
    }
  });

  it('posts /incimgmt/v1/{id} updates with 200/303/403/409 handling and fetches /users/v1', async () => {
    const updatedInc = makeIncident({
      state: 'inProgress',
      owner: 'john.doe@example.com',
      team: 'aaaa1111-2222-3333-4444-555566667777',
    });
    let postMode: '200-inc' | '200-empty' | '303' | '400' | '403' | '409' = '200-inc';
    let usersMode: 'array' | 'wrapped' | '403' = 'array';

    const fetchMock = vi.fn<HttpClient['fetch']>((url, init) => {
      if (url.includes('/incimgmt/v1/')) {
        if (postMode === '303') {
          return Promise.resolve(new Response(null, { status: 303 }));
        }
        if (postMode === '200-empty') {
          return Promise.resolve(new Response('', { status: 200 }));
        }
        if (postMode === '400') {
          return Promise.resolve(jsonResponse({ message: 'Invalid field transition' }, 400));
        }
        if (postMode === '403') {
          return Promise.resolve(jsonResponse({ error: 'Forbidden' }, 403));
        }
        if (postMode === '409') {
          return Promise.resolve(jsonResponse({ message: 'Conflict on incident state' }, 409));
        }
        return Promise.resolve(jsonResponse(updatedInc, 200));
      }

      if (url.includes('/users/v1')) {
        if (usersMode === '403') {
          return Promise.resolve(jsonResponse({ error: 'Forbidden: public.users' }, 403));
        }
        const user1 = {
          id: 'john.doe@example.com',
          fullName: 'John Doe',
          emailAddress: 'john.doe@example.com',
          groups: ['aaaa1111-2222-3333-4444-555566667777'],
          roles: ['operator'],
        };
        const payload = usersMode === 'array' ? [user1] : { users: [user1] };
        return Promise.resolve(jsonResponse(payload, 200));
      }

      expect(init?.method).toBeDefined();
      return Promise.resolve(jsonResponse({}, 404));
    });

    const client = createOcmApiClient({ fetch: fetchMock });
    const cfg = makeConfig();
    const secrets = makeSecrets();

    const res200 = await client.updateIncident(cfg, secrets, VALID_UUID, {
      state: 'inProgress',
      owner: 'john.doe@example.com',
    });
    expect(res200?.state).toBe('inProgress');
    expect(res200?.owner).toBe('john.doe@example.com');
    const postInit = fetchMock.mock.calls[0]?.[1];
    expect(postInit?.method).toBe('POST');
    expect(postInit?.credentials).toBe('omit');
    expect((postInit?.headers as Record<string, string>)['Content-Type']).toBe('application/json');
    expect((postInit?.headers as Record<string, string>)['Accept']).toBe('application/json');
    expect((postInit?.headers as Record<string, string>)['Authorization']).toMatch(/^Basic /);

    postMode = '200-empty';
    expect(
      await client.updateIncident(cfg, secrets, VALID_UUID, { state: 'inProgress' }),
    ).toBeNull();

    postMode = '303';
    expect(
      await client.updateIncident(cfg, secrets, VALID_UUID, { state: 'inProgress' }),
    ).toBeNull();

    postMode = '403';
    const err403Promise = client.updateIncident(cfg, secrets, VALID_UUID, { state: 'inProgress' });
    await Promise.all([
      expect(err403Promise).rejects.toMatchObject({
        category: 'auth',
        httpStatus: 403,
      }),
      expect(err403Promise).rejects.toThrow('cem.incidents.edit_incidents'),
    ]);

    postMode = '409';
    const err409Promise = client.updateIncident(cfg, secrets, VALID_UUID, { state: 'inProgress' });
    await Promise.all([
      expect(err409Promise).rejects.toMatchObject({
        httpStatus: 409,
      }),
      expect(err409Promise).rejects.toThrow('Bad state transition'),
    ]);

    postMode = '400';
    await expect(
      client.updateIncident(cfg, secrets, VALID_UUID, { state: 'inProgress' }),
    ).rejects.toMatchObject({
      category: 'filter_syntax',
      httpStatus: 400,
    });

    await expect(
      client.updateIncident(cfg, secrets, 'not-a-uuid', { state: 'inProgress' }),
    ).rejects.toMatchObject({
      category: 'schema',
      httpStatus: null,
    });

    await expect(client.updateIncident(cfg, secrets, VALID_UUID, {})).rejects.toMatchObject({
      category: 'schema',
      httpStatus: null,
    });

    const usersArr = await client.fetchUsers(cfg, secrets);
    expect(usersArr).toHaveLength(1);
    expect(usersArr[0]?.id).toBe('john.doe@example.com');
    expect(fetchMock.mock.calls.at(-1)?.[0]).toContain('/users/v1?groupId=true');

    usersMode = 'wrapped';
    const usersWrapped = await client.fetchUsers(cfg, secrets, false);
    expect(usersWrapped).toHaveLength(1);
    expect(fetchMock.mock.calls.at(-1)?.[0]).toContain('/users/v1?groupId=false');

    usersMode = '403';
    await expect(client.fetchUsers(cfg, secrets)).rejects.toMatchObject({
      category: 'auth',
      httpStatus: 403,
    });
  });

  it('rejects cleanly without calling fetch when API Base URL is blank', async () => {
    const noFetch = vi.fn<HttpClient['fetch']>(() => {
      throw new Error('fetch should not be called');
    });
    const client = createOcmApiClient({ fetch: noFetch });
    const blankCfg = makeConfig({ apiBaseUrl: '' });
    const secrets = makeSecrets();

    await expect(client.queryIncidents(blankCfg, secrets)).rejects.toMatchObject({
      category: 'unknown',
      httpStatus: null,
      message:
        'API Base URL is not configured. Set your API Base URL in Options -> Connection & Shift.',
    });
    await expect(client.fetchGroups(blankCfg, secrets)).rejects.toMatchObject({
      category: 'unknown',
      httpStatus: null,
    });
    await expect(client.fetchUsers(blankCfg, secrets)).rejects.toMatchObject({
      category: 'unknown',
      httpStatus: null,
    });
    await expect(
      client.updateIncident(blankCfg, secrets, VALID_UUID, { state: 'inProgress' }),
    ).rejects.toMatchObject({
      category: 'unknown',
      httpStatus: null,
    });
    const diag = await client.testConnection(blankCfg, secrets);
    expect(diag.diagnostics.ok).toBe(false);
    expect(diag.diagnostics.errorCategory).toBe('unknown');
    expect(diag.diagnostics.message).toContain('API Base URL is not configured');
    expect(noFetch).not.toHaveBeenCalled();
  });

  it('enforces URL policy, fail-closed apiOrigin, uniform host permissions, manual redirect/303, streaming 5 MiB cap, and error redaction (M1, M5, L2, L3, L5)', async () => {
    const noFetch = vi.fn<HttpClient['fetch']>(() => {
      throw new Error('fetch must not run on blocked preflight checks');
    });
    const blockedClient = createOcmApiClient(
      { fetch: noFetch },
      { hasHostPermission: () => Promise.resolve(false) },
    );

    // Reject cleartext non-loopback HTTP, non-HTTP schemes, userinfo, query, and hash
    for (const badUrl of [
      'http://remote.example.com/api',
      'ftp://ocm.example.com/api',
      'https://user:pass@ocm.example.com/api',
      'https://ocm.example.com/api?token=secret',
      'https://ocm.example.com/api#frag',
    ]) {
      await expect(
        blockedClient.queryIncidents(makeConfig({ apiBaseUrl: badUrl }), makeSecrets()),
      ).rejects.toMatchObject({ category: 'network', httpStatus: null });
    }

    // M1: fail closed on BOTH empty apiOrigin and mismatched apiOrigin when password is stored
    await expect(
      blockedClient.queryIncidents(
        makeConfig({ apiBaseUrl: 'https://ocm.example.com/api' }),
        makeSecrets({ apiOrigin: '' }),
      ),
    ).rejects.toMatchObject({ category: 'auth', httpStatus: null });
    await expect(
      blockedClient.queryIncidents(
        makeConfig({ apiBaseUrl: 'https://ocm.example.com/api' }),
        makeSecrets({ apiOrigin: 'https://other.example.com' }),
      ),
    ).rejects.toMatchObject({ category: 'auth', httpStatus: null });

    // L5: enforce host permission uniformly (HTTPS, loopback, AND unauthenticated probes)
    await expect(
      blockedClient.queryIncidents(
        makeConfig({ apiBaseUrl: 'https://ocm.example.com/api' }),
        makeSecrets({ apiOrigin: 'https://ocm.example.com' }),
      ),
    ).rejects.toMatchObject({ category: 'auth', httpStatus: null });
    await expect(
      blockedClient.queryIncidents(
        makeConfig({ apiBaseUrl: 'http://127.0.0.1:8080/api' }),
        makeSecrets({ apiOrigin: 'http://127.0.0.1:8080' }),
      ),
    ).rejects.toMatchObject({ category: 'auth', httpStatus: null });
    await expect(
      blockedClient.queryIncidents(
        makeConfig({ apiBaseUrl: 'https://ocm.example.com/api' }),
        makeSecrets({ apiKeyPassword: '', apiOrigin: '' }),
      ),
    ).rejects.toMatchObject({ category: 'auth', httpStatus: null });
    expect(noFetch).not.toHaveBeenCalled();

    // L3: uses redirect: 'manual'; allows POST 303 (returns null without following) while blocking GET 303, 302, and opaqueredirect
    const manualFetch = vi.fn<HttpClient['fetch']>((_url, init) => {
      if (init?.method === 'POST') {
        return Promise.resolve(
          new Response(null, { status: 303, headers: { Location: 'https://evil.example/steal' } }),
        );
      }
      return Promise.resolve(jsonResponse({ incidents: [], hasMore: false }));
    });
    const allowedLoopbackClient = createOcmApiClient(
      { fetch: manualFetch },
      { hasHostPermission: () => Promise.resolve(true) },
    );
    await allowedLoopbackClient.queryIncidents(
      makeConfig({ apiBaseUrl: 'http://127.0.0.1:8080/api' }),
      makeSecrets({ apiOrigin: 'http://127.0.0.1:8080' }),
    );
    expect(manualFetch.mock.calls[0]?.[1]?.redirect).toBe('manual');

    const post303Result = await allowedLoopbackClient.updateIncident(
      makeConfig({ apiBaseUrl: 'http://127.0.0.1:8080/api' }),
      makeSecrets({ apiOrigin: 'http://127.0.0.1:8080' }),
      VALID_UUID,
      { state: 'inProgress' },
    );
    expect(post303Result).toBeNull();
    expect(manualFetch).toHaveBeenCalledTimes(2);

    const get303Client = createOcmApiClient({
      fetch: () =>
        Promise.resolve(
          new Response(null, { status: 303, headers: { Location: 'https://evil.example/' } }),
        ),
    });
    await expect(get303Client.queryIncidents(makeConfig(), makeSecrets())).rejects.toMatchObject({
      category: 'network',
      httpStatus: 303,
      message:
        'Request blocked: server attempted an HTTP redirect (credentials are never forwarded across redirects).',
    });

    const get302Client = createOcmApiClient({
      fetch: () =>
        Promise.resolve(
          new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } }),
        ),
    });
    await expect(get302Client.queryIncidents(makeConfig(), makeSecrets())).rejects.toMatchObject({
      category: 'network',
      httpStatus: 302,
    });

    const opaqueRedirectResponse = {
      type: 'opaqueredirect',
      status: 0,
      ok: false,
      headers: new Headers(),
      body: null,
    } as unknown as Response;
    const opaqueClient = createOcmApiClient({
      fetch: () => Promise.resolve(opaqueRedirectResponse),
    });
    await expect(opaqueClient.queryIncidents(makeConfig(), makeSecrets())).rejects.toMatchObject({
      category: 'network',
      httpStatus: null,
      message:
        'Request blocked: server attempted an HTTP redirect (credentials are never forwarded across redirects).',
    });

    // L2: redacts apiKeyName & apiKeyPassword in OcmApiError.message, errorResponse, errors, and bad baseUrl errors
    const leakClient = createOcmApiClient({
      fetch: () =>
        Promise.resolve(
          jsonResponse(
            {
              message: 'Rejected user ops-key-secret-user with pw key-secret-password',
              errors: [
                { code: 'ERR', message: 'Denied ops-key-secret-user / key-secret-password' },
              ],
            },
            401,
          ),
        ),
    });
    let caughtError: unknown;
    try {
      await leakClient.queryIncidents(
        makeConfig({ apiKeyName: 'ops-key-secret-user' }),
        makeSecrets({ apiKeyPassword: 'key-secret-password' }),
      );
    } catch (err: unknown) {
      caughtError = err;
    }
    expect(caughtError).toBeInstanceOf(Error);
    const apiErr = caughtError as OcmApiError;
    expect(apiErr.message).not.toContain('ops-key-secret-user');
    expect(apiErr.message).not.toContain('key-secret-password');
    expect(JSON.stringify(apiErr.errors)).not.toContain('ops-key-secret-user');
    expect(JSON.stringify(apiErr.errors)).not.toContain('key-secret-password');
    expect(JSON.stringify(apiErr.errorResponse)).not.toContain('key-secret-password');

    await expect(
      leakClient.queryIncidents(
        makeConfig({
          apiBaseUrl: 'http://key-secret-password.evil.example/api',
          apiKeyName: 'ops-key-secret-user',
        }),
        makeSecrets({ apiKeyPassword: 'key-secret-password' }),
      ),
    ).rejects.toSatisfy((err: Error) => !err.message.includes('key-secret-password'));

    // M5: Content-Length > MAX_RESPONSE_BYTES and streaming ReadableStream abort mid-stream
    const headerTooBigClient = createOcmApiClient({
      fetch: () =>
        Promise.resolve(
          new Response('{}', {
            status: 200,
            headers: { 'Content-Length': String(MAX_RESPONSE_BYTES + 1) },
          }),
        ),
    });
    await expect(
      headerTooBigClient.fetchIncidentAttributes(makeConfig(), makeSecrets()),
    ).rejects.toMatchObject({ category: 'schema' });

    let cancelledStream = false;
    let chunksEmitted = 0;
    const chunkSize = 1024 * 1024; // 1 MiB per chunk
    const hugeStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksEmitted += 1;
        controller.enqueue(new Uint8Array(chunkSize).fill(0x78));
      },
      cancel() {
        cancelledStream = true;
      },
    });
    const streamingTooBigClient = createOcmApiClient({
      fetch: () => Promise.resolve(new Response(hugeStream, { status: 200 })),
    });
    await expect(
      streamingTooBigClient.updateIncident(makeConfig(), makeSecrets(), VALID_UUID, {
        state: 'inProgress',
      }),
    ).rejects.toMatchObject({ category: 'schema' });
    expect(cancelledStream).toBe(true);
    expect(chunksEmitted).toBeGreaterThanOrEqual(6);
    expect(chunksEmitted).toBeLessThanOrEqual(7);
  });
});
