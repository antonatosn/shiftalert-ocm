// @vitest-environment node
import { Buffer } from 'node:buffer';
import http from 'node:http';
import net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createDefaultSeedIncidents,
  createMockOcmServer,
  DEFAULT_MOCK_OCM_PASSWORD,
  DEFAULT_MOCK_OCM_USERNAME,
  generateUuidV1,
  type MockAttributeSpec,
  type MockErrorResponse,
  type MockEvent,
  type MockGroup,
  type MockGroupWireResponse,
  type MockIncident,
  type MockOcmServer,
  type MockTimelineEntry,
  type MockUserSummary,
} from '../../dev-harness/mock-ocm-server.js';
import {
  createMockProxyServer,
  type MockProxyServer,
} from '../../dev-harness/mock-proxy-server.js';
import {
  AttributeListResponseSchema,
  ErrorResponseSchema,
  EventsResponseSchema,
  IncidentIdSchema,
  IncidentSchema,
  IncidentV1ResponseSchema,
  IncidentV2ResponseSchema,
  TimelineResponseSchema,
} from '../../src/shared/schemas.js';

function basicAuthHeader(username: string, password: string): string {
  return `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString('base64')}`;
}

interface SimpleHttpResponse {
  readonly statusCode: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly body: string;
}

function httpViaProxy(
  proxyPort: number,
  targetUrl: string,
  headers: Readonly<Record<string, string>> = {},
): Promise<SimpleHttpResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        path: targetUrl,
        method: 'GET',
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => {
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

interface ConnectTunnelResult {
  readonly connectStatusCode: number;
  readonly connectHeadersRaw: string;
  readonly tunneledResponse: string | null;
}

function connectTunnelHttpGet(
  proxyPort: number,
  targetHost: string,
  targetPort: number,
  httpPath: string,
  proxyHeaders: readonly string[] = [],
  upstreamHeaders: readonly string[] = [],
): Promise<ConnectTunnelResult> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port: proxyPort });
    let buffer = Buffer.alloc(0);
    let connectDone = false;
    let connectStatusCode = 0;
    let connectHeadersRaw = '';

    socket.on('error', reject);

    socket.on('connect', () => {
      const connectLines = [
        `CONNECT ${targetHost}:${String(targetPort)} HTTP/1.1`,
        `Host: ${targetHost}:${String(targetPort)}`,
        ...proxyHeaders,
        '',
        '',
      ];
      socket.write(connectLines.join('\r\n'));
    });

    socket.on('data', (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);

      if (!connectDone) {
        const headerEndIdx = buffer.indexOf('\r\n\r\n');
        if (headerEndIdx === -1) {
          return;
        }
        connectDone = true;
        connectHeadersRaw = buffer.subarray(0, headerEndIdx).toString('utf8');
        const statusLine = connectHeadersRaw.split('\r\n')[0] ?? '';
        const statusMatch = /^HTTP\/\d+\.\d+\s+(\d{3})/.exec(statusLine);
        connectStatusCode =
          statusMatch?.[1] !== undefined ? Number.parseInt(statusMatch[1], 10) : 0;

        buffer = buffer.subarray(headerEndIdx + 4);

        if (connectStatusCode !== 200) {
          socket.end();
          resolve({
            connectStatusCode,
            connectHeadersRaw,
            tunneledResponse: null,
          });
          return;
        }

        const getLines = [
          `GET ${httpPath} HTTP/1.1`,
          `Host: ${targetHost}:${String(targetPort)}`,
          ...upstreamHeaders,
          'Connection: close',
          '',
          '',
        ];
        socket.write(getLines.join('\r\n'));
      }
    });

    socket.on('end', () => {
      if (!connectDone) {
        reject(new Error('Proxy socket closed before CONNECT response completed'));
        return;
      }
      if (connectStatusCode === 200) {
        resolve({
          connectStatusCode,
          connectHeadersRaw,
          tunneledResponse: buffer.toString('utf8'),
        });
      }
    });
  });
}

describe('dev-harness: mock-ocm-server & mock-proxy-server', () => {
  const ocmServers: MockOcmServer[] = [];
  const proxyServers: MockProxyServer[] = [];

  afterEach(async () => {
    while (proxyServers.length > 0) {
      const proxy = proxyServers.pop();
      if (proxy !== undefined) {
        await proxy.close();
      }
    }
    while (ocmServers.length > 0) {
      const server = ocmServers.pop();
      if (server !== undefined) {
        await server.close();
      }
    }
  });

  async function startOcm(
    options?: Parameters<typeof createMockOcmServer>[0],
  ): Promise<MockOcmServer> {
    const server = await createMockOcmServer(options);
    ocmServers.push(server);
    return server;
  }

  async function startProxy(
    options?: Parameters<typeof createMockProxyServer>[0],
  ): Promise<MockProxyServer> {
    const proxy = await createMockProxyServer(options);
    proxyServers.push(proxy);
    return proxy;
  }

  it('enforces HTTP Basic Auth (401/403) and responds to CORS preflight', async () => {
    const ocm = await startOcm({ seedDefaultData: true });
    expect(ocm.port).toBeGreaterThan(0);
    expect(ocm.url).toBe(`http://127.0.0.1:${String(ocm.port)}`);

    const missingAuth = await fetch(`${ocm.url}/api/incidentquery/v2`);
    expect(missingAuth.status).toBe(401);
    expect(missingAuth.headers.get('www-authenticate')).toContain('Basic');
    const missingBody = (await missingAuth.json()) as MockErrorResponse;
    expect(missingBody.errors[0]?.code).toBe('UNAUTHORIZED');

    const badAuth = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, 'wrong-pass') },
    });
    expect(badAuth.status).toBe(401);

    const forbiddenAuth = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: basicAuthHeader('forbidden', 'any-pass') },
    });
    expect(forbiddenAuth.status).toBe(403);
    const forbiddenBody = (await forbiddenAuth.json()) as MockErrorResponse;
    expect(forbiddenBody.errors[0]?.code).toBe('FORBIDDEN');

    const preflight = await fetch(`${ocm.url}/api/incidentquery/v2`, { method: 'OPTIONS' });
    expect(preflight.status).toBe(204);

    const validAuth = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: {
        Authorization: basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD),
      },
    });
    expect(validAuth.status).toBe(200);
    const validJson = (await validAuth.json()) as {
      incidents: MockIncident[];
      hasMore: boolean;
    };
    expect(validJson.incidents).toHaveLength(3);
    expect(validJson.hasMore).toBe(false);
  });

  it('supports /api/incidentquery/v2 pagination and incidents vs matchedIncidents toggle', async () => {
    const ocm = await startOcm({ pageSize: 2 });
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    for (let i = 1; i <= 5; i += 1) {
      ocm.injectIncident({
        displayId: `INC-${String(100 + i)}`,
        summary: `Paginated incident ${String(i)}`,
        priority: 1,
      });
    }

    const page1Res = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth },
    });
    expect(page1Res.status).toBe(200);
    const page1 = (await page1Res.json()) as {
      incidents: MockIncident[];
      hasMore: boolean;
      nextPageToken?: string;
    };
    expect(page1.incidents).toHaveLength(2);
    expect(page1.hasMore).toBe(true);
    expect(page1.nextPageToken).toBeTruthy();

    const page2Res = await fetch(
      `${ocm.url}/api/incidentquery/v2?next_page_token=${encodeURIComponent(page1.nextPageToken ?? '')}`,
      { headers: { Authorization: auth } },
    );
    const page2 = (await page2Res.json()) as {
      incidents: MockIncident[];
      hasMore: boolean;
      nextPageToken?: string;
    };
    expect(page2.incidents).toHaveLength(2);
    expect(page2.hasMore).toBe(true);
    expect(page2.nextPageToken).toBeTruthy();

    const page3Res = await fetch(
      `${ocm.url}/api/incidentquery/v2?next_page_token=${encodeURIComponent(page2.nextPageToken ?? '')}`,
      { headers: { Authorization: auth } },
    );
    const page3 = (await page3Res.json()) as {
      incidents: MockIncident[];
      hasMore: boolean;
      nextPageToken?: string;
    };
    expect(page3.incidents).toHaveLength(1);
    expect(page3.hasMore).toBe(false);
    expect(page3.nextPageToken).toBeUndefined();

    const allIds = [...page1.incidents, ...page2.incidents, ...page3.incidents].map(
      (inc) => inc.displayId,
    );
    expect(allIds).toEqual(['INC-101', 'INC-102', 'INC-103', 'INC-104', 'INC-105']);

    // Toggle to matchedIncidents key
    ocm.setV2ResponseKey('matchedIncidents');
    const matchedRes = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth },
    });
    const matchedJson = (await matchedRes.json()) as {
      incidents?: MockIncident[];
      matchedIncidents?: MockIncident[];
      hasMore: boolean;
    };
    expect(matchedJson.incidents).toBeUndefined();
    expect(matchedJson.matchedIncidents).toHaveLength(2);

    // Invalid page token -> 400
    const badTokenRes = await fetch(`${ocm.url}/api/incidentquery/v2?next_page_token=bogus`, {
      headers: { Authorization: auth },
    });
    expect(badTokenRes.status).toBe(400);
  });

  it('filters v2 queries by starttime, endtime, incident_filter, and event_filter_1..5', async () => {
    const ocm = await startOcm();
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    ocm.injectIncident({
      displayId: 'INC-1',
      summary: 'Checkout DB overload',
      priority: 1,
      state: 'assignedToTeam',
      owner: '-',
      team: 'payments-sre',
      createdTime: '2026-11-28T10:00:00.000Z',
      events: [
        {
          summary: 'High CPU on checkout-db',
          severity: 100,
          resource: { name: 'checkout-db', application: 'checkout' },
        },
      ],
    });
    ocm.injectIncident({
      displayId: 'INC-2',
      summary: 'Billing cache warning',
      priority: 3,
      state: 'closed',
      owner: 'john.doe',
      team: 'billing-sre',
      createdTime: '2026-11-29T10:00:00.000Z',
      events: [
        {
          summary: 'Cache evictions',
          severity: 40,
          resource: { name: 'redis-billing', application: 'billing' },
        },
      ],
    });
    ocm.injectIncident({
      displayId: 'INC-3',
      summary: 'Auth gateway latency spike',
      priority: 2,
      state: 'assignedToIndividual',
      owner: 'jane.doe',
      team: 'edge-sre',
      createdTime: '2026-11-20T10:00:00.000Z',
      events: [
        {
          summary: 'p99 > 2s',
          severity: 60,
          resource: { name: 'auth-gw', application: 'identity' },
        },
      ],
    });

    const filteredRes = await fetch(
      `${ocm.url}/api/incidentquery/v2?starttime=2026-11-27T00:00:00Z&incident_filter=${encodeURIComponent(
        "priority <= 2 and state != 'closed' and owner is empty",
      )}&event_filter_1=${encodeURIComponent('severity >= "major"')}&event_filter_2=${encodeURIComponent(
        'resource.application == "checkout"',
      )}&event_combiner=and`,
      { headers: { Authorization: auth } },
    );
    expect(filteredRes.status).toBe(200);
    const filteredJson = (await filteredRes.json()) as { incidents: MockIncident[] };
    expect(filteredJson.incidents.map((i) => i.displayId)).toEqual(['INC-1']);

    const orEventRes = await fetch(
      `${ocm.url}/api/incidentquery/v2?event_combiner=or&event_filter_1=${encodeURIComponent(
        'resource.application == "checkout"',
      )}&event_filter_2=${encodeURIComponent('resource.application == "identity"')}`,
      { headers: { Authorization: auth } },
    );
    expect(orEventRes.status).toBe(200);
    const orEventJson = (await orEventRes.json()) as { incidents: MockIncident[] };
    expect(orEventJson.incidents.map((i) => i.displayId)).toEqual(['INC-1', 'INC-3']);

    const mixedFilterRes = await fetch(
      `${ocm.url}/api/incidentquery/v2?incident_filter=${encodeURIComponent(
        "priority == 1 and state != 'closed' or owner == 'jane.doe'",
      )}`,
      { headers: { Authorization: auth } },
    );
    expect(mixedFilterRes.status).toBe(400);

    const parenFilterRes = await fetch(
      `${ocm.url}/api/incidentquery/v2?incident_filter=${encodeURIComponent('(priority == 1)')}`,
      { headers: { Authorization: auth } },
    );
    expect(parenFilterRes.status).toBe(400);
  });

  it('implements /api/incidentquery/v1 with 500-incident cap and attribute metadata endpoints', async () => {
    const ocm = await startOcm();
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    for (let i = 0; i < 505; i += 1) {
      ocm.injectIncident({
        displayId: `INC-${String(i + 1)}`,
        summary: `Load item ${String(i + 1)}`,
        priority: 3,
      });
    }

    const v1Res = await fetch(`${ocm.url}/api/incidentquery/v1`, {
      headers: { Authorization: auth },
    });
    expect(v1Res.status).toBe(200);
    const v1List = (await v1Res.json()) as MockIncident[];
    expect(Array.isArray(v1List)).toBe(true);
    expect(v1List).toHaveLength(500);

    const incAttrRes = await fetch(`${ocm.url}/api/incidentquery/v1/incidentattributes`, {
      headers: { Authorization: auth },
    });
    expect(incAttrRes.status).toBe(200);
    const incAttrs = (await incAttrRes.json()) as MockAttributeSpec[];
    expect(incAttrs.some((a) => a.attribute === 'priority')).toBe(true);
    expect(incAttrs.some((a) => a.attribute === 'state')).toBe(true);

    const evAttrRes = await fetch(`${ocm.url}/api/incidentquery/v1/eventattributes`, {
      headers: { Authorization: auth },
    });
    expect(evAttrRes.status).toBe(200);
    const evAttrs = (await evAttrRes.json()) as MockAttributeSpec[];
    expect(evAttrs.some((a) => a.attribute === 'severity')).toBe(true);
    expect(evAttrs.some((a) => a.attribute === 'resource.application')).toBe(true);
  });

  it('implements /v1/:id, /v1/:id/events, /v1/:id/timeline, UUID validation, and updateIncident', async () => {
    const ocm = await startOcm();
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    const created = ocm.injectIncident({
      summary: 'Payment gateway timeout',
      priority: 2,
      state: 'assignedToTeam',
      team: 'payments-sre',
      owner: '-',
      events: [
        {
          summary: 'HTTP 504 surge on /charge',
          severity: 80,
          flapping: true,
          resource: { name: 'payment-api', displayName: 'Payment API', type: 'service' },
          runbook: [{ name: 'Payment 504 Runbook', url: 'https://runbooks.internal/pay-504' }],
          urls: [{ url: 'https://grafana.internal/pay', description: 'Dashboard' }],
        },
      ],
    });

    // Invalid UUID format -> 400
    const badIdRes = await fetch(`${ocm.url}/api/incidentquery/v1/not-a-valid-uuid`, {
      headers: { Authorization: auth },
    });
    expect(badIdRes.status).toBe(400);

    // Valid UUID v1 not found -> 404
    const missingIdRes = await fetch(`${ocm.url}/api/incidentquery/v1/${generateUuidV1()}`, {
      headers: { Authorization: auth },
    });
    expect(missingIdRes.status).toBe(404);

    // Single incident
    const singleRes = await fetch(`${ocm.url}/api/incidentquery/v1/${created.id}`, {
      headers: { Authorization: auth },
    });
    expect(singleRes.status).toBe(200);
    const singleJson = (await singleRes.json()) as MockIncident;
    expect(singleJson.id).toBe(created.id);
    expect(singleJson.summary).toBe('Payment gateway timeout');

    // Events
    const eventsRes = await fetch(`${ocm.url}/api/incidentquery/v1/${created.id}/events`, {
      headers: { Authorization: auth },
    });
    expect(eventsRes.status).toBe(200);
    const eventsJson = (await eventsRes.json()) as MockEvent[];
    expect(eventsJson).toHaveLength(1);
    expect(eventsJson[0]?.flapping).toBe(true);
    expect(eventsJson[0]?.resource.name).toBe('payment-api');

    // Update incident and verify timeline entries
    const updated = ocm.updateIncident(created.id, {
      priority: 1,
      state: 'inProgress',
      owner: 'john.doe',
    });
    expect(updated.priority).toBe(1);
    expect(updated.state).toBe('inProgress');
    expect(updated.owner).toBe('john.doe');

    const timelineRes = await fetch(`${ocm.url}/api/incidentquery/v1/${created.id}/timeline`, {
      headers: { Authorization: auth },
    });
    expect(timelineRes.status).toBe(200);
    const timelineJson = (await timelineRes.json()) as MockTimelineEntry[];
    expect(timelineJson.map((entry) => entry.type)).toEqual([
      'created',
      'instance',
      'ownerchange',
      'statechange',
    ]);
  });

  it('supports failure injection modes (401, 403, 429, 500, v2_404), request inspection, and HTTP control routes', async () => {
    const ocm = await startOcm();
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    // Control route injects incident without Basic Auth
    const injectRes = await fetch(`${ocm.url}/__control/incidents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        displayId: 'INC-E2E-1',
        summary: 'E2E injected outage',
        priority: 1,
      }),
    });
    expect(injectRes.status).toBe(201);
    const injectJson = (await injectRes.json()) as { incident: MockIncident };
    expect(injectJson.incident.displayId).toBe('INC-E2E-1');

    // Control failure injection: v2_404 fails v2 but allows v1 fallback
    const failV2Res = await fetch(`${ocm.url}/__control/failure`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'v2_404' }),
    });
    expect(failV2Res.status).toBe(200);

    const v2Fail = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth },
    });
    expect(v2Fail.status).toBe(404);

    const v1Fallback = await fetch(`${ocm.url}/api/incidentquery/v1`, {
      headers: { Authorization: auth },
    });
    expect(v1Fallback.status).toBe(200);
    const v1Data = (await v1Fallback.json()) as MockIncident[];
    expect(v1Data).toHaveLength(1);

    // Programmatic 429, 403, 401, transient 500
    ocm.setFailureMode('429');
    const res429 = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth },
    });
    expect(res429.status).toBe(429);
    expect(res429.headers.get('retry-after')).toBe('5');

    ocm.setFailureMode('403');
    expect(
      (await fetch(`${ocm.url}/api/incidentquery/v2`, { headers: { Authorization: auth } })).status,
    ).toBe(403);

    ocm.setFailureMode('401');
    expect(
      (await fetch(`${ocm.url}/api/incidentquery/v2`, { headers: { Authorization: auth } })).status,
    ).toBe(401);

    ocm.setFailureMode('500', { remainingRequests: 1 });
    expect(
      (await fetch(`${ocm.url}/api/incidentquery/v2`, { headers: { Authorization: auth } })).status,
    ).toBe(500);
    expect(
      (await fetch(`${ocm.url}/api/incidentquery/v2`, { headers: { Authorization: auth } })).status,
    ).toBe(200);

    expect(ocm.getRequests().length).toBeGreaterThanOrEqual(7);

    // Control reset with seed=true
    const resetRes = await fetch(`${ocm.url}/__control/reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ seed: true }),
    });
    expect(resetRes.status).toBe(200);
    expect(ocm.getRequests()).toHaveLength(0);
    expect(ocm.getIncidents()).toHaveLength(createDefaultSeedIncidents().length);
  });

  it('forwards HTTP proxy requests and enforces 407 Proxy-Authorization when configured', async () => {
    const ocm = await startOcm({ seedDefaultData: true });
    const ocmAuth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    // Unauthenticated proxy
    const openProxy = await startProxy();
    const openResp = await httpViaProxy(openProxy.port, `${ocm.url}/api/incidentquery/v2`, {
      Authorization: ocmAuth,
    });
    expect(openResp.statusCode).toBe(200);
    const parsedOpen = JSON.parse(openResp.body) as { incidents: MockIncident[] };
    expect(parsedOpen.incidents).toHaveLength(3);
    expect(openProxy.getProxiedRequests()).toHaveLength(1);
    expect(openProxy.getProxiedRequests()[0]?.type).toBe('http');

    // Authenticated proxy
    const authProxy = await startProxy({
      auth: { username: 'proxy-user', password: 'proxy-secret' },
    });

    const missingProxyAuth = await httpViaProxy(authProxy.port, `${ocm.url}/api/incidentquery/v2`, {
      Authorization: ocmAuth,
    });
    expect(missingProxyAuth.statusCode).toBe(407);
    expect(missingProxyAuth.headers['proxy-authenticate']).toBe('Basic realm="MockProxy"');

    const badProxyAuth = await httpViaProxy(authProxy.port, `${ocm.url}/api/incidentquery/v2`, {
      Authorization: ocmAuth,
      'Proxy-Authorization': basicAuthHeader('proxy-user', 'bad-secret'),
    });
    expect(badProxyAuth.statusCode).toBe(407);

    const goodProxyAuth = await httpViaProxy(authProxy.port, `${ocm.url}/api/incidentquery/v2`, {
      Authorization: ocmAuth,
      'Proxy-Authorization': basicAuthHeader('proxy-user', 'proxy-secret'),
    });
    expect(goodProxyAuth.statusCode).toBe(200);
    const parsedAuthed = JSON.parse(goodProxyAuth.body) as { incidents: MockIncident[] };
    expect(parsedAuthed.incidents).toHaveLength(3);
    expect(authProxy.getProxiedRequests().map((r) => r.statusCode)).toEqual([407, 407, 200]);

    authProxy.reset();
    expect(authProxy.getRequestCount()).toBe(0);
  });

  it('handles HTTPS/TCP CONNECT tunneling and 407 Proxy Authentication Required', async () => {
    const ocm = await startOcm({ seedDefaultData: true });
    const ocmAuth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    // Unauthenticated CONNECT tunnel
    const openProxy = await startProxy();
    const openTunnel = await connectTunnelHttpGet(
      openProxy.port,
      '127.0.0.1',
      ocm.port,
      '/api/incidentquery/v2',
      [],
      [`Authorization: ${ocmAuth}`],
    );
    expect(openTunnel.connectStatusCode).toBe(200);
    expect(openTunnel.tunneledResponse).toContain('HTTP/1.1 200 OK');
    expect(openTunnel.tunneledResponse).toContain('INC-94821');
    expect(openProxy.getProxiedRequests()[0]?.type).toBe('connect');

    // Authenticated CONNECT tunnel
    const authProxy = await startProxy({
      username: 'corp-user',
      password: 'corp-password',
    });

    const unauthedTunnel = await connectTunnelHttpGet(
      authProxy.port,
      '127.0.0.1',
      ocm.port,
      '/api/incidentquery/v2',
    );
    expect(unauthedTunnel.connectStatusCode).toBe(407);
    expect(unauthedTunnel.connectHeadersRaw).toContain(
      'Proxy-Authenticate: Basic realm="MockProxy"',
    );
    expect(unauthedTunnel.tunneledResponse).toBeNull();

    const wrongCredsTunnel = await connectTunnelHttpGet(
      authProxy.port,
      '127.0.0.1',
      ocm.port,
      '/api/incidentquery/v2',
      [`Proxy-Authorization: ${basicAuthHeader('corp-user', 'nope')}`],
    );
    expect(wrongCredsTunnel.connectStatusCode).toBe(407);

    const authedTunnel = await connectTunnelHttpGet(
      authProxy.port,
      '127.0.0.1',
      ocm.port,
      '/api/incidentquery/v2',
      [`Proxy-Authorization: ${basicAuthHeader('corp-user', 'corp-password')}`],
      [`Authorization: ${ocmAuth}`],
    );
    expect(authedTunnel.connectStatusCode).toBe(200);
    expect(authedTunnel.tunneledResponse).toContain('HTTP/1.1 200 OK');
    expect(authedTunnel.tunneledResponse).toContain('INC-94821');
    expect(authProxy.getProxiedRequests().map((r) => r.statusCode)).toEqual([407, 407, 200]);
  });

  it('produces responses valid against src/shared/schemas.ts and handles control updates and proxy 502s', async () => {
    const ocm = await startOcm({ seedDefaultData: true });
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    const v2Raw: unknown = await (
      await fetch(`${ocm.url}/api/incidentquery/v2`, { headers: { Authorization: auth } })
    ).json();
    const v2Parsed = IncidentV2ResponseSchema.parse(v2Raw);
    expect(v2Parsed.incidents).toHaveLength(3);
    const firstId = v2Parsed.incidents?.[0]?.id ?? '';
    expect(IncidentIdSchema.safeParse(firstId).success).toBe(true);

    // Control key toggle & PATCH update
    await fetch(`${ocm.url}/__control/v2-response-key`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: 'matchedIncidents' }),
    });
    const v2MatchedRaw: unknown = await (
      await fetch(`${ocm.url}/api/incidentquery/v2`, { headers: { Authorization: auth } })
    ).json();
    const v2MatchedParsed = IncidentV2ResponseSchema.parse(v2MatchedRaw);
    expect(v2MatchedParsed.matchedIncidents).toHaveLength(3);

    const patchRes = await fetch(`${ocm.url}/__control/incidents/${firstId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ state: 'inProgress', owner: 'oncall.eng' }),
    });
    expect(patchRes.status).toBe(200);

    const v1Raw: unknown = await (
      await fetch(`${ocm.url}/api/incidentquery/v1`, { headers: { Authorization: auth } })
    ).json();
    expect(IncidentV1ResponseSchema.safeParse(v1Raw).success).toBe(true);

    const singleRaw: unknown = await (
      await fetch(`${ocm.url}/api/incidentquery/v1/${firstId}`, {
        headers: { Authorization: auth },
      })
    ).json();
    expect(IncidentSchema.parse(singleRaw).owner).toBe('oncall.eng');

    const eventsRaw: unknown = await (
      await fetch(`${ocm.url}/api/incidentquery/v1/${firstId}/events`, {
        headers: { Authorization: auth },
      })
    ).json();
    expect(EventsResponseSchema.parse(eventsRaw).length).toBeGreaterThanOrEqual(1);

    const timelineRaw: unknown = await (
      await fetch(`${ocm.url}/api/incidentquery/v1/${firstId}/timeline`, {
        headers: { Authorization: auth },
      })
    ).json();
    expect(TimelineResponseSchema.parse(timelineRaw).length).toBeGreaterThanOrEqual(3);

    const incAttrsRaw: unknown = await (
      await fetch(`${ocm.url}/api/incidentquery/v1/incidentattributes`, {
        headers: { Authorization: auth },
      })
    ).json();
    expect(AttributeListResponseSchema.parse(incAttrsRaw).length).toBeGreaterThan(5);

    const errRaw: unknown = await (await fetch(`${ocm.url}/api/incidentquery/v2`)).json();
    expect(ErrorResponseSchema.safeParse(errRaw).success).toBe(true);

    const ctrlReqs = (await (await fetch(`${ocm.url}/__control/requests`)).json()) as {
      requests: unknown[];
    };
    expect(ctrlReqs.requests.length).toBeGreaterThanOrEqual(7);

    // Closed upstream port returns 502 from proxy
    const deadOcm = await createMockOcmServer();
    const deadPort = deadOcm.port;
    await deadOcm.close();

    const proxy = await startProxy();
    const badGatewayRes = await httpViaProxy(
      proxy.port,
      `http://127.0.0.1:${String(deadPort)}/api/incidentquery/v2`,
    );
    expect(badGatewayRes.statusCode).toBe(502);
  });

  it('emits ETag on /api/incidentquery/v2, returns 304 Not Modified on matching If-None-Match, and invalidates on mutations', async () => {
    const ocm = await startOcm({ seedDefaultData: true });
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);
    const rev1 = ocm.getDatasetRevision();

    const firstRes = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth },
    });
    expect(firstRes.status).toBe(200);
    const etag1 = firstRes.headers.get('etag');
    expect(etag1).toBeTruthy();
    const firstJson = (await firstRes.json()) as { incidents: MockIncident[] };
    expect(firstJson.incidents).toHaveLength(3);

    // Matching If-None-Match -> 304 Not Modified with empty body & ETag
    const notModRes = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: {
        Authorization: auth,
        'If-None-Match': etag1 ?? '',
      },
    });
    expect(notModRes.status).toBe(304);
    expect(notModRes.headers.get('etag')).toBe(etag1);
    expect(await notModRes.text()).toBe('');

    // Different query string does not reuse the unfiltered ETag
    const filteredRes = await fetch(
      `${ocm.url}/api/incidentquery/v2?incident_filter=${encodeURIComponent('priority == 1')}`,
      {
        headers: {
          Authorization: auth,
          'If-None-Match': etag1 ?? '',
        },
      },
    );
    expect(filteredRes.status).toBe(200);
    expect(filteredRes.headers.get('etag')).not.toBe(etag1);

    // Injecting an incident increments datasetRevision and invalidates etag1
    const injected = ocm.injectIncident({
      displayId: 'INC-ETAG-NEW',
      summary: 'New incident invalidates ETag',
      priority: 1,
    });
    expect(ocm.getDatasetRevision()).toBeGreaterThan(rev1);

    const afterInjectRes = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: {
        Authorization: auth,
        'If-None-Match': etag1 ?? '',
      },
    });
    expect(afterInjectRes.status).toBe(200);
    const etag2 = afterInjectRes.headers.get('etag');
    expect(etag2).toBeTruthy();
    expect(etag2).not.toBe(etag1);

    // Re-checking with etag2 returns 304, then updateIncident invalidates etag2
    const notMod2 = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth, 'If-None-Match': etag2 ?? '' },
    });
    expect(notMod2.status).toBe(304);

    ocm.updateIncident(injected.id, { state: 'inProgress', owner: 'sre.lead' });
    const afterUpdateRes = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth, 'If-None-Match': etag2 ?? '' },
    });
    expect(afterUpdateRes.status).toBe(200);
    const etag3 = afterUpdateRes.headers.get('etag');
    expect(etag3).not.toBe(etag2);

    // Control mutation (reset) also increments datasetRevision and invalidates etag3
    await fetch(`${ocm.url}/__control/reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ seed: true }),
    });
    const afterResetRes = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth, 'If-None-Match': etag3 ?? '' },
    });
    expect(afterResetRes.status).toBe(200);
    expect(afterResetRes.headers.get('etag')).not.toBe(etag3);
  });

  it('implements Groups API (/api/groups/v1 & /api/groups/v1/:name) with Basic Auth, groupId, usersObj, URL decoding, 404, and 403', async () => {
    const ocm = await startOcm();
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    // Basic Auth required for Groups API
    expect((await fetch(`${ocm.url}/api/groups/v1`)).status).toBe(401);
    expect((await fetch(`${ocm.url}/api/groups/v1/devops`)).status).toBe(401);
    expect(
      (
        await fetch(`${ocm.url}/api/groups/v1`, {
          headers: { Authorization: basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, 'wrong-secret') },
        })
      ).status,
    ).toBe(401);

    // GET /api/groups/v1 returns seeded mock groups
    const listRes = await fetch(`${ocm.url}/api/groups/v1`, {
      headers: { Authorization: auth },
    });
    expect(listRes.status).toBe(200);
    const groupsList = (await listRes.json()) as MockGroup[];
    expect(groupsList.some((g) => g.id === 'a4f98e10-771b-11ef-9c21-0242ac12c210')).toBe(true);
    expect(groupsList.some((g) => g.name === 'devops' && g.label === 'Core Platform')).toBe(true);
    expect(groupsList.some((g) => g.name === 'Network & Security')).toBe(true);

    // Lookup by UUID with groupId=true
    const byIdRes = await fetch(
      `${ocm.url}/api/groups/v1/a4f98e10-771b-11ef-9c21-0242ac12c210?groupId=true`,
      { headers: { Authorization: auth } },
    );
    expect(byIdRes.status).toBe(200);
    const paymentsGroup = (await byIdRes.json()) as MockGroupWireResponse;
    expect(paymentsGroup.name).toBe('payments-sre');
    expect(paymentsGroup.label).toBe('Payments SRE');
    expect(paymentsGroup.notifyUnassignedShifts).toBe(true);
    expect(paymentsGroup.users).toEqual(['john.doe@example.com', 'jane.doe@example.com']);

    // Without groupId=true, searching by UUID string does not match name
    const uuidAsNameRes = await fetch(
      `${ocm.url}/api/groups/v1/a4f98e10-771b-11ef-9c21-0242ac12c210?groupId=false`,
      { headers: { Authorization: auth } },
    );
    expect(uuidAsNameRes.status).toBe(404);
    expect((await uuidAsNameRes.json()) as { error: string }).toEqual({ error: 'Group not found' });

    // Lookup by URL-encoded special-character name Network%20%26%20Security
    const encodedRes = await fetch(
      `${ocm.url}/api/groups/v1/Network%20%26%20Security?groupId=false`,
      { headers: { Authorization: auth } },
    );
    expect(encodedRes.status).toBe(200);
    const netSecGroup = (await encodedRes.json()) as MockGroupWireResponse;
    expect(netSecGroup.id).toBe('b5a09f20-771b-11ef-9c21-0242ac12d321');
    expect(netSecGroup.name).toBe('Network & Security');
    expect(netSecGroup.users).toEqual(['oncall-primary@example.com']);

    // usersObj=true returns { [user]: {} } map
    const usersObjRes = await fetch(
      `${ocm.url}/api/groups/v1/a4f98e10-771b-11ef-9c21-0242ac12c210?groupId=true&usersObj=true`,
      { headers: { Authorization: auth } },
    );
    expect(usersObjRes.status).toBe(200);
    const usersObjGroup = (await usersObjRes.json()) as MockGroupWireResponse;
    expect(usersObjGroup.users).toEqual({
      'john.doe@example.com': {},
      'jane.doe@example.com': {},
    });

    // Unmatched group -> 404 { error: 'Group not found' }
    const notFoundRes = await fetch(`${ocm.url}/api/groups/v1/non-existent-team`, {
      headers: { Authorization: auth },
    });
    expect(notFoundRes.status).toBe(404);
    expect((await notFoundRes.json()) as { error: string }).toEqual({ error: 'Group not found' });

    // setGroupsForbidden(true) -> 403 on both list and single lookup
    ocm.setGroupsForbidden(true);
    expect(
      (await fetch(`${ocm.url}/api/groups/v1`, { headers: { Authorization: auth } })).status,
    ).toBe(403);
    expect(
      (await fetch(`${ocm.url}/api/groups/v1/devops`, { headers: { Authorization: auth } })).status,
    ).toBe(403);

    // Control route toggles groupsForbidden back off
    const ctrlForbiddenOff = await fetch(`${ocm.url}/__control/groups-forbidden`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ forbidden: false }),
    });
    expect(ctrlForbiddenOff.status).toBe(200);
    expect(
      (await fetch(`${ocm.url}/api/groups/v1/devops`, { headers: { Authorization: auth } })).status,
    ).toBe(200);

    // setGroups replaces groups dynamically and reset() restores seeded groups
    ocm.setGroups([
      {
        id: 'custom-uuid-1',
        name: 'custom-oncall',
        label: 'Custom On-Call',
        notifyUnassignedShifts: true,
        users: ['sre.one'],
      },
    ]);
    const customList = (await (
      await fetch(`${ocm.url}/api/groups/v1`, { headers: { Authorization: auth } })
    ).json()) as MockGroup[];
    expect(customList).toHaveLength(1);
    expect(customList[0]?.name).toBe('custom-oncall');

    ocm.reset();
    const restoredList = (await (
      await fetch(`${ocm.url}/api/groups/v1`, { headers: { Authorization: auth } })
    ).json()) as MockGroup[];
    expect(restoredList.length).toBeGreaterThanOrEqual(4);
  });

  it('implements Incidents Management POST /api/incimgmt/v1/:id with strict validation, timeline/ETag updates, and error injection', async () => {
    const ocm = await startOcm();
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    const created = ocm.injectIncident({
      displayId: 'INC-MGMT-1',
      summary: 'Checkout latency spike',
      priority: 1,
      state: 'assignedToTeam',
      team: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
      owner: '-',
    });

    // Capture baseline ETag before mutation
    const v2Before = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth },
    });
    const etagBefore = v2Before.headers.get('etag');
    expect(etagBefore).toBeTruthy();

    // Basic Auth required
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'inProgress' }),
        })
      ).status,
    ).toBe(401);

    // Invalid UUID v1 -> 400
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/not-a-uuid`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'inProgress' }),
        })
      ).status,
    ).toBe(400);

    // Validation: empty object, empty body, unknown field, invalid state, resolutionCode gating -> 400
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: '',
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'inProgress', unexpectedField: true }),
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'nonexistentState' }),
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'inProgress', resolutionCode: 'rejected' }),
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'resolved', resolutionCode: 'invalid' }),
        })
      ).status,
    ).toBe(400);

    // Unknown valid UUID v1 -> 404
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${generateUuidV1()}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'inProgress' }),
        })
      ).status,
    ).toBe(404);

    // Valid 200 mutation -> updates state/owner, firstInProgressTime, ETag, timeline, and lastUpdateRequests
    const ackRes = await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
      method: 'POST',
      headers: { Authorization: auth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        state: 'inProgress',
        owner: 'john.doe@example.com',
      }),
    });
    expect(ackRes.status).toBe(200);
    const ackJson = (await ackRes.json()) as MockIncident;
    expect(ackJson.state).toBe('inProgress');
    expect(ackJson.owner).toBe('john.doe@example.com');
    expect(ackJson.firstInProgressTime).not.toBe('1970-01-01T00:00:00.000Z');

    // ETag must be invalidated so conditional GET returns 200 (not stale 304)
    const v2After = await fetch(`${ocm.url}/api/incidentquery/v2`, {
      headers: { Authorization: auth, 'If-None-Match': etagBefore ?? '' },
    });
    expect(v2After.status).toBe(200);
    expect(v2After.headers.get('etag')).not.toBe(etagBefore);

    // Timeline includes ownerchange & statechange
    const timelineJson = (await (
      await fetch(`${ocm.url}/api/incidentquery/v1/${created.id}/timeline`, {
        headers: { Authorization: auth },
      })
    ).json()) as MockTimelineEntry[];
    expect(timelineJson.map((entry) => entry.type)).toEqual([
      'created',
      'instance',
      'ownerchange',
      'statechange',
    ]);

    expect(ocm.lastUpdateRequests).toHaveLength(1);
    expect(ocm.getUpdateRequests()[0]?.incidentId).toBe(created.id);
    expect(ocm.getUpdateRequests()[0]?.body).toEqual({
      state: 'inProgress',
      owner: 'john.doe@example.com',
    });

    // Clear owner/team with '-' and resolve with resolutionCode: 'rejected'
    const resolveRes = await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
      method: 'POST',
      headers: { Authorization: auth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        state: 'resolved',
        resolutionCode: 'rejected',
        team: '-',
        owner: '-',
      }),
    });
    expect(resolveRes.status).toBe(200);
    const resolvedJson = (await resolveRes.json()) as MockIncident;
    expect(resolvedJson.state).toBe('resolved');
    expect(resolvedJson.team).toBe('-');
    expect(resolvedJson.owner).toBe('-');

    // Error injection via setEditIncidentsStatus(403 | 409 | 500) & control route
    ocm.setEditIncidentsStatus(403);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'closed' }),
        })
      ).status,
    ).toBe(403);

    ocm.setEditIncidentsStatus(409);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'closed' }),
        })
      ).status,
    ).toBe(409);

    ocm.setEditIncidentsStatus(500);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'closed' }),
        })
      ).status,
    ).toBe(500);

    const ctrlRestore = await fetch(`${ocm.url}/__control/edit-incidents-status`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 200 }),
    });
    expect(ctrlRestore.status).toBe(200);
    expect(
      (
        await fetch(`${ocm.url}/api/incimgmt/v1/${created.id}`, {
          method: 'POST',
          headers: { Authorization: auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ state: 'closed' }),
        })
      ).status,
    ).toBe(200);
  });

  it('implements Users API (/api/users/v1 & /api/users/v1/:id) with Basic Auth, groupId toggle, 403, and 404', async () => {
    const ocm = await startOcm();
    const auth = basicAuthHeader(DEFAULT_MOCK_OCM_USERNAME, DEFAULT_MOCK_OCM_PASSWORD);

    // Basic Auth required
    expect((await fetch(`${ocm.url}/api/users/v1`)).status).toBe(401);
    expect((await fetch(`${ocm.url}/api/users/v1/john.doe%40example.com`)).status).toBe(401);

    // Default (groupId=false) returns group names
    const usersByNameRes = await fetch(`${ocm.url}/api/users/v1`, {
      headers: { Authorization: auth },
    });
    expect(usersByNameRes.status).toBe(200);
    const usersByName = (await usersByNameRes.json()) as MockUserSummary[];
    expect(usersByName.length).toBeGreaterThanOrEqual(4);
    const johnByName = usersByName.find((u) => u.id === 'john.doe@example.com');
    expect(johnByName?.fullName).toBe('John Doe');
    expect(johnByName?.groups).toEqual(['payments-sre', 'devops']);

    // groupId=true returns canonical group IDs
    const usersByIdRes = await fetch(`${ocm.url}/api/users/v1?groupId=true`, {
      headers: { Authorization: auth },
    });
    expect(usersByIdRes.status).toBe(200);
    const usersById = (await usersByIdRes.json()) as MockUserSummary[];
    const johnById = usersById.find((u) => u.id === 'john.doe@example.com');
    expect(johnById?.groups).toEqual(['a4f98e10-771b-11ef-9c21-0242ac12c210', 'devops']);

    const primaryById = usersById.find((u) => u.id === 'oncall-primary@example.com');
    expect(primaryById?.fullName).toBe('On-Call Primary');
    expect(primaryById?.groups).toEqual(['b5a09f20-771b-11ef-9c21-0242ac12d321']);

    // Consistency with /api/groups/v1 users arrays
    const groupsRes = (await (
      await fetch(`${ocm.url}/api/groups/v1`, { headers: { Authorization: auth } })
    ).json()) as MockGroup[];
    const knownUserIds = new Set(usersById.map((u) => u.id));
    for (const group of groupsRes) {
      for (const memberId of group.users ?? []) {
        expect(knownUserIds.has(memberId)).toBe(true);
      }
    }

    // Single user lookup with URL decoding + groupId=true vs false + 404
    const singleUserByIdRes = await fetch(
      `${ocm.url}/api/users/v1/oncall-primary%40example.com?groupId=true`,
      { headers: { Authorization: auth } },
    );
    expect(singleUserByIdRes.status).toBe(200);
    const singlePrimary = (await singleUserByIdRes.json()) as MockUserSummary;
    expect(singlePrimary.groups).toEqual(['b5a09f20-771b-11ef-9c21-0242ac12d321']);

    const singleUserByNameRes = await fetch(
      `${ocm.url}/api/users/v1/oncall-primary%40example.com?groupId=false`,
      { headers: { Authorization: auth } },
    );
    expect(singleUserByNameRes.status).toBe(200);
    expect(((await singleUserByNameRes.json()) as MockUserSummary).groups).toEqual([
      'Network & Security',
    ]);

    expect(
      (
        await fetch(`${ocm.url}/api/users/v1/missing%40example.com`, {
          headers: { Authorization: auth },
        })
      ).status,
    ).toBe(404);

    // setUsersForbidden(true) & control route -> 403
    ocm.setUsersForbidden(true);
    expect(
      (await fetch(`${ocm.url}/api/users/v1`, { headers: { Authorization: auth } })).status,
    ).toBe(403);
    expect(
      (
        await fetch(`${ocm.url}/api/users/v1/john.doe%40example.com`, {
          headers: { Authorization: auth },
        })
      ).status,
    ).toBe(403);

    await fetch(`${ocm.url}/__control/users-forbidden`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ forbidden: false }),
    });
    expect(
      (await fetch(`${ocm.url}/api/users/v1`, { headers: { Authorization: auth } })).status,
    ).toBe(200);
  });
});
