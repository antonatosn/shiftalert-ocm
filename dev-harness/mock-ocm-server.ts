import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type MockPriority = 1 | 2 | 3 | 4 | 5;

export type MockIncidentState =
  | 'unassigned'
  | 'assignedToTeam'
  | 'assignedToIndividual'
  | 'inProgress'
  | 'onHold'
  | 'resolved'
  | 'closed';

export interface MockIncident {
  readonly id: string;
  readonly displayId: string;
  readonly summary: string;
  readonly priority: MockPriority;
  readonly state: MockIncidentState;
  readonly eventSources: readonly string[];
  readonly team: string;
  readonly owner: string;
  readonly closedTeam: string;
  readonly closedOwner: string;
  readonly lastChanged: string;
  readonly createdTime: string;
  readonly firstInProgressTime: string;
  readonly timeToAcknowledge: number;
  readonly resolvedTime: string;
  readonly timeToResolve: number;
  readonly lastResolvedTime: string;
  readonly incidentURL: string;
  readonly eventsURL: string;
  readonly timelineURL: string;
  readonly assignedBy?: string;
}

export interface MockEventResource {
  readonly type?: string;
  readonly name?: string;
  readonly displayName?: string;
  readonly application?: string;
}

export interface MockEventType {
  readonly statusOrThreshold?: string;
  readonly eventType?: string;
}

export interface MockUrlAndDescription {
  readonly url: string;
  readonly description: string;
}

export interface MockRunbook {
  readonly name?: string;
  readonly url?: string;
  readonly description?: string;
}

export interface MockEvent {
  readonly instanceUuid: string;
  readonly deduplicationKey: string;
  readonly resource: MockEventResource;
  readonly summary: string;
  readonly severity: number;
  readonly sender?: MockEventResource;
  readonly type: MockEventType;
  readonly urls?: readonly MockUrlAndDescription[];
  readonly eventState?: 'open' | 'clear' | 'closed';
  readonly runbook?: readonly MockRunbook[];
  readonly lastOccurrence?: string;
  readonly firstOccurrence?: string;
  readonly flapping?: boolean;
  readonly incidentUuid?: string;
  readonly eventsURL?: string;
}

export type MockTimelineEntryType =
  'created' | 'instance' | 'comment' | 'ownerchange' | 'statechange';

export interface MockTimelineEntry {
  readonly timestamp: string;
  readonly type: MockTimelineEntryType;
  readonly timelineUuid: string;
  readonly eventid?: string;
  readonly comment?: string;
  readonly commentBy?: string;
  readonly team?: string;
  readonly owner?: string;
  readonly newState?: string;
}

export interface MockAttributeSpec {
  readonly attribute: string;
  readonly operators: readonly string[];
  readonly description: string;
  readonly type: string;
  readonly values?: readonly string[];
}

export interface MockErrorDetail {
  readonly code: string;
  readonly message: string;
}

export interface MockErrorResponse {
  readonly message: string;
  readonly errors: readonly MockErrorDetail[];
  readonly warnings: readonly MockErrorDetail[];
}

export type MockFailureMode = '400' | '401' | '403' | '429' | '500' | 'v2_404' | 'v2_501';

export type MockV2ResponseKey = 'incidents' | 'matchedIncidents';

export interface MockRecordedRequest {
  readonly method: string;
  readonly path: string;
  readonly query: Readonly<Record<string, string>>;
  readonly authorized: boolean;
  readonly username: string | null;
  readonly statusCode: number;
  readonly timestamp: string;
}

export interface MockInjectIncidentInput {
  readonly id?: string;
  readonly displayId?: string;
  readonly summary?: string;
  readonly priority?: MockPriority;
  readonly state?: MockIncidentState;
  readonly eventSources?: readonly string[];
  readonly team?: string;
  readonly owner?: string;
  readonly closedTeam?: string;
  readonly closedOwner?: string;
  readonly lastChanged?: string;
  readonly createdTime?: string;
  readonly firstInProgressTime?: string;
  readonly timeToAcknowledge?: number;
  readonly resolvedTime?: string;
  readonly timeToResolve?: number;
  readonly lastResolvedTime?: string;
  readonly incidentURL?: string;
  readonly eventsURL?: string;
  readonly timelineURL?: string;
  readonly assignedBy?: string;
  readonly events?: readonly Partial<MockEvent>[];
  readonly timeline?: readonly Partial<MockTimelineEntry>[];
}

export interface MockUpdateIncidentPatch {
  readonly displayId?: string;
  readonly summary?: string;
  readonly priority?: MockPriority;
  readonly state?: MockIncidentState;
  readonly eventSources?: readonly string[];
  readonly team?: string;
  readonly owner?: string;
  readonly closedTeam?: string;
  readonly closedOwner?: string;
  readonly lastChanged?: string;
  readonly firstInProgressTime?: string;
  readonly timeToAcknowledge?: number;
  readonly resolvedTime?: string;
  readonly timeToResolve?: number;
  readonly lastResolvedTime?: string;
  readonly assignedBy?: string;
  readonly events?: readonly Partial<MockEvent>[];
  readonly timelineEntry?: Partial<MockTimelineEntry>;
}

export interface MockGroup {
  readonly id?: string;
  readonly name: string;
  readonly label?: string;
  readonly notifyUnassignedShifts?: boolean;
  readonly users?: readonly string[];
}

export interface MockGroupWireResponse {
  readonly id?: string;
  readonly name: string;
  readonly label?: string;
  readonly notifyUnassignedShifts?: boolean;
  readonly users?: readonly string[] | Readonly<Record<string, Readonly<Record<string, never>>>>;
}

export type MockEditIncidentsStatus = 200 | 403 | 409 | 500;

export interface MockIncidentUpdateRequest {
  readonly incidentId: string;
  readonly body: Readonly<Record<string, unknown>>;
  readonly timestamp: string;
}

export interface MockUserSummary {
  readonly id: string;
  readonly fullName: string;
  readonly emailAddress: string;
  readonly altEmailAddress?: string;
  readonly groups: readonly string[];
  readonly roles: readonly string[];
  readonly deletionRequested: boolean;
}

export interface MockOcmServerOptions {
  readonly port?: number;
  readonly host?: string;
  readonly username?: string;
  readonly password?: string;
  readonly pageSize?: number;
  readonly v1MaxResults?: number;
  readonly v2ResponseKey?: MockV2ResponseKey;
  readonly seedDefaultData?: boolean;
  readonly initialIncidents?: readonly MockInjectIncidentInput[];
  readonly initialGroups?: readonly MockGroup[];
  readonly initialUsers?: readonly MockUserSummary[];
}

export interface MockOcmServer {
  readonly url: string;
  readonly port: number;
  readonly close: () => Promise<void>;
  readonly reset: (options?: { readonly seed?: boolean }) => void;
  readonly injectIncident: (input?: MockInjectIncidentInput) => MockIncident;
  readonly updateIncident: (id: string, patch: MockUpdateIncidentPatch) => MockIncident;
  readonly setFailureMode: (
    mode: MockFailureMode | null,
    options?: { readonly remainingRequests?: number },
  ) => void;
  readonly setV2ResponseKey: (key: MockV2ResponseKey) => void;
  readonly setGroups: (groups: readonly MockGroup[]) => void;
  readonly setGroupsForbidden: (forbidden: boolean) => void;
  readonly getGroups: () => readonly MockGroup[];
  readonly setUsers: (users: readonly MockUserSummary[]) => void;
  readonly setUsersForbidden: (forbidden: boolean) => void;
  readonly getUsers: () => readonly MockUserSummary[];
  readonly setEditIncidentsStatus: (status: MockEditIncidentsStatus) => void;
  readonly getUpdateRequests: () => readonly MockIncidentUpdateRequest[];
  readonly lastUpdateRequests: readonly MockIncidentUpdateRequest[];
  readonly getRequests: () => readonly MockRecordedRequest[];
  readonly getIncidents: () => readonly MockIncident[];
  readonly getDatasetRevision: () => number;
}

export const DEFAULT_MOCK_OCM_USERNAME = 'ocm-test-key';
export const DEFAULT_MOCK_OCM_PASSWORD = 'ocm-test-secret';

const SWAGGER_UUID_V1_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const EPOCH_ISO = '1970-01-01T00:00:00.000Z';

const SEVERITY_LEVEL_MAP: Readonly<Record<string, number>> = {
  clear: 10,
  indeterminate: 20,
  information: 30,
  warning: 40,
  minor: 50,
  major: 60,
  critical: 100,
};

const INCIDENT_ATTRIBUTES: readonly MockAttributeSpec[] = [
  {
    attribute: 'priority',
    operators: ['==', '!=', '<', '<=', '>', '>='],
    description: 'Priority of an incident, 1 is highest priority',
    type: 'integer',
    values: ['1', '2', '3', '4', '5'],
  },
  {
    attribute: 'state',
    operators: ['==', '!=', 'is empty', 'is not empty'],
    description: 'Current lifecycle state of the incident',
    type: 'string',
    values: [
      'unassigned',
      'assignedToTeam',
      'assignedToIndividual',
      'inProgress',
      'onHold',
      'resolved',
      'closed',
    ],
  },
  {
    attribute: 'owner',
    operators: ['==', '!=', 'contains', 'starts with', 'ends with', 'is empty', 'is not empty'],
    description: 'Individual assigned to the incident (- indicates unowned)',
    type: 'string',
  },
  {
    attribute: 'team',
    operators: ['==', '!=', 'contains', 'starts with', 'ends with', 'is empty', 'is not empty'],
    description: 'Group identifier responsible for the incident (- indicates default queue)',
    type: 'string',
  },
  {
    attribute: 'closedOwner',
    operators: ['==', '!=', 'is empty', 'is not empty'],
    description: 'Owner assigned before the incident was closed',
    type: 'string',
  },
  {
    attribute: 'closedTeam',
    operators: ['==', '!=', 'is empty', 'is not empty'],
    description: 'Team assigned before the incident was closed',
    type: 'string',
  },
  {
    attribute: 'summary',
    operators: ['==', '!=', 'contains', 'starts with', 'ends with'],
    description: 'Human readable digest of the events that make up the incident',
    type: 'string',
  },
  {
    attribute: 'displayId',
    operators: ['==', '!=', 'contains', 'starts with'],
    description: 'Human friendly incident identifier',
    type: 'string',
  },
  {
    attribute: 'createdTime',
    operators: ['==', '!=', '<', '<=', '>', '>='],
    description: 'RFC3339 timestamp when the incident was created',
    type: 'string',
  },
  {
    attribute: 'lastChanged',
    operators: ['==', '!=', '<', '<=', '>', '>='],
    description: 'RFC3339 timestamp when the incident was last changed',
    type: 'string',
  },
  {
    attribute: 'assignedBy',
    operators: ['==', '!=', 'is empty', 'is not empty'],
    description: 'Origin of assignment such as POLICY or USER',
    type: 'string',
  },
  {
    attribute: 'eventSources',
    operators: ['==', '!=', 'contains'],
    description: 'Sources of correlated events',
    type: 'string',
  },
];

const EVENT_ATTRIBUTES: readonly MockAttributeSpec[] = [
  {
    attribute: 'severity',
    operators: ['==', '!=', '<', '<=', '>', '>='],
    description: 'Severity level of the event (10 to 100 or named severity)',
    type: 'string',
    values: ['clear', 'indeterminate', 'information', 'warning', 'minor', 'major', 'critical'],
  },
  {
    attribute: 'summary',
    operators: ['==', '!=', 'contains', 'starts with', 'ends with'],
    description: 'Brief description of the event',
    type: 'string',
  },
  {
    attribute: 'resource.name',
    operators: ['==', '!=', 'contains', 'starts with', 'ends with'],
    description: 'Primary resource name affected by the event',
    type: 'string',
  },
  {
    attribute: 'resource.displayName',
    operators: ['==', '!=', 'contains', 'starts with'],
    description: 'Display name of the affected resource',
    type: 'string',
  },
  {
    attribute: 'resource.type',
    operators: ['==', '!=', 'contains'],
    description: 'Type of the resource causing the event',
    type: 'string',
  },
  {
    attribute: 'resource.application',
    operators: ['==', '!=', 'contains', 'starts with'],
    description: 'Application name associated with the resource',
    type: 'string',
  },
  {
    attribute: 'type.eventType',
    operators: ['==', '!=', 'contains', 'starts with'],
    description: 'Categorization event type',
    type: 'string',
  },
  {
    attribute: 'type.statusOrThreshold',
    operators: ['==', '!=', 'contains'],
    description: 'Status or threshold causing the event',
    type: 'string',
  },
  {
    attribute: 'eventState',
    operators: ['==', '!='],
    description: 'State of the event instance',
    type: 'string',
    values: ['open', 'clear', 'closed'],
  },
  {
    attribute: 'flapping',
    operators: ['==', '!='],
    description: 'Whether the event instance is currently flapping',
    type: 'boolean',
    values: ['true', 'false'],
  },
];

interface StoredIncidentRecord {
  incident: MockIncident;
  events: MockEvent[];
  timeline: MockTimelineEntry[];
}

interface ActiveFailureState {
  mode: MockFailureMode;
  remainingRequests: number | null;
}

class FilterSyntaxError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'FilterSyntaxError';
  }
}

interface ParsedFilterClause {
  readonly attribute: string;
  readonly operator: string;
  readonly rawValue: string | null;
}

interface ParsedFilterExpression {
  readonly combiner: 'and' | 'or' | null;
  readonly clauses: readonly ParsedFilterClause[];
}

export function generateUuidV1(): string {
  const bytes = crypto.randomBytes(16);
  const b6 = bytes[6] ?? 0;
  const b8 = bytes[8] ?? 0;
  bytes[6] = (b6 & 0x0f) | 0x10;
  bytes[8] = (b8 & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export function createDefaultSeedGroups(): readonly MockGroup[] {
  return [
    {
      id: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
      name: 'payments-sre',
      label: 'Payments SRE',
      notifyUnassignedShifts: true,
      users: ['john.doe@example.com', 'jane.doe@example.com'],
    },
    {
      id: 'c6b1a030-771b-11ef-9c21-0242ac12e432',
      name: 'platform-edge',
      label: 'Platform Edge',
      notifyUnassignedShifts: true,
      users: ['jane.doe@example.com', 'oncall-lead@example.com'],
    },
    {
      id: 'devops',
      name: 'devops',
      label: 'Core Platform',
      notifyUnassignedShifts: false,
      users: ['john.doe@example.com'],
    },
    {
      id: 'b5a09f20-771b-11ef-9c21-0242ac12d321',
      name: 'Network & Security',
      label: 'Network & Security',
      notifyUnassignedShifts: false,
      users: ['oncall-primary@example.com'],
    },
  ];
}

export function createDefaultSeedUsers(): readonly MockUserSummary[] {
  return [
    {
      id: 'john.doe@example.com',
      fullName: 'John Doe',
      emailAddress: 'john.doe@example.com',
      altEmailAddress: 'john.doe@pager.example.com',
      groups: ['a4f98e10-771b-11ef-9c21-0242ac12c210', 'devops'],
      roles: ['Operator', 'Responder'],
      deletionRequested: false,
    },
    {
      id: 'jane.doe@example.com',
      fullName: 'Jane Doe',
      emailAddress: 'jane.doe@example.com',
      groups: ['a4f98e10-771b-11ef-9c21-0242ac12c210', 'c6b1a030-771b-11ef-9c21-0242ac12e432'],
      roles: ['Operator', 'Responder'],
      deletionRequested: false,
    },
    {
      id: 'oncall-primary@example.com',
      fullName: 'On-Call Primary',
      emailAddress: 'oncall-primary@example.com',
      groups: ['b5a09f20-771b-11ef-9c21-0242ac12d321'],
      roles: ['Administrator', 'Responder'],
      deletionRequested: false,
    },
    {
      id: 'oncall-lead@example.com',
      fullName: 'On-Call Lead',
      emailAddress: 'oncall-lead@example.com',
      groups: ['c6b1a030-771b-11ef-9c21-0242ac12e432'],
      roles: ['Supervisor'],
      deletionRequested: false,
    },
  ];
}

function formatUserResponse(
  user: MockUserSummary,
  groups: readonly MockGroup[],
  useGroupId: boolean,
): MockUserSummary {
  const mappedGroups = user.groups.map((gid) => {
    const matched = groups.find((g) => g.id === gid || g.name === gid);
    if (matched === undefined) {
      return gid;
    }
    return useGroupId ? (matched.id ?? matched.name) : matched.name;
  });

  return {
    id: user.id,
    fullName: user.fullName,
    emailAddress: user.emailAddress,
    ...(user.altEmailAddress !== undefined ? { altEmailAddress: user.altEmailAddress } : {}),
    groups: mappedGroups,
    roles: user.roles,
    deletionRequested: user.deletionRequested,
  };
}

function formatGroupResponse(group: MockGroup, usersAsObject: boolean): MockGroupWireResponse {
  let formattedUsers:
    readonly string[] | Readonly<Record<string, Readonly<Record<string, never>>>> | undefined =
    group.users;

  if (usersAsObject) {
    const entries = new Map<string, Readonly<Record<string, never>>>();
    for (const user of group.users ?? []) {
      if (user === '__proto__' || user === 'constructor' || user === 'prototype') {
        continue;
      }
      entries.set(user, {});
    }
    formattedUsers = Object.fromEntries(entries);
  }

  return {
    ...(group.id !== undefined ? { id: group.id } : {}),
    name: group.name,
    ...(group.label !== undefined ? { label: group.label } : {}),
    ...(group.notifyUnassignedShifts !== undefined
      ? { notifyUnassignedShifts: group.notifyUnassignedShifts }
      : {}),
    ...(formattedUsers !== undefined ? { users: formattedUsers } : {}),
  };
}

export function createDefaultSeedIncidents(nowMs = Date.now()): readonly MockInjectIncidentInput[] {
  const p1Created = new Date(nowMs - 8 * 60_000).toISOString();
  const p2Created = new Date(nowMs - 25 * 60_000).toISOString();
  const p3Created = new Date(nowMs - 95 * 60_000).toISOString();

  return [
    {
      displayId: 'INC-94821',
      summary: 'Checkout PostgreSQL primary connection pool saturated (99% active)',
      priority: 1,
      state: 'assignedToTeam',
      team: 'payments-sre',
      owner: '-',
      eventSources: ['Prometheus', 'Datadog'],
      assignedBy: 'POLICY',
      createdTime: p1Created,
      lastChanged: p1Created,
      events: [
        {
          summary: 'pg_stat_activity active connections >= 99% on checkout-db-eu-01',
          severity: 100,
          eventState: 'open',
          flapping: false,
          resource: {
            name: 'checkout-db-eu-01',
            displayName: 'Checkout Primary DB (EU)',
            type: 'postgresql',
            application: 'checkout',
          },
          type: {
            eventType: 'saturation',
            statusOrThreshold: '99%',
          },
          runbook: [
            {
              name: 'Checkout DB Pool Saturation Runbook',
              url: 'https://runbooks.internal/checkout-db-pool',
            },
          ],
          urls: [
            {
              url: 'https://grafana.internal/d/checkout-db',
              description: 'Grafana Checkout DB Dashboard',
            },
          ],
          firstOccurrence: p1Created,
          lastOccurrence: p1Created,
        },
      ],
    },
    {
      displayId: 'INC-94819',
      summary: 'Kafka consumer lag exceeding 45,000 messages on billing-events',
      priority: 2,
      state: 'assignedToIndividual',
      team: 'payments-sre',
      owner: 'john.doe',
      eventSources: ['Instana'],
      assignedBy: 'POLICY',
      createdTime: p2Created,
      lastChanged: p2Created,
      events: [
        {
          summary: 'Kafka consumer group billing-workers lagging by 48,120 offsets',
          severity: 60,
          eventState: 'open',
          flapping: true,
          resource: {
            name: 'kafka-billing-events',
            displayName: 'Billing Events Kafka Cluster',
            type: 'kafka',
            application: 'billing',
          },
          type: {
            eventType: 'lag',
            statusOrThreshold: '> 25000',
          },
          firstOccurrence: p2Created,
          lastOccurrence: p2Created,
        },
      ],
    },
    {
      displayId: 'INC-94804',
      summary: 'Staging API gateway elevated 502 rate during canary rollout',
      priority: 3,
      state: 'inProgress',
      team: 'platform-edge',
      owner: 'jane.doe',
      eventSources: ['Prometheus'],
      createdTime: p3Created,
      lastChanged: new Date(nowMs - 40 * 60_000).toISOString(),
      firstInProgressTime: new Date(nowMs - 40 * 60_000).toISOString(),
      timeToAcknowledge: 3_300_000,
      events: [
        {
          summary: '502 Bad Gateway rate at 4.2% on staging-ingress-gateway',
          severity: 50,
          eventState: 'open',
          flapping: false,
          resource: {
            name: 'staging-ingress-gateway',
            displayName: 'Staging Ingress Gateway',
            type: 'envoy',
            application: 'edge-gateway',
          },
          type: {
            eventType: 'error_rate',
            statusOrThreshold: '4.2%',
          },
          firstOccurrence: p3Created,
          lastOccurrence: p3Created,
        },
      ],
    },
  ];
}

function splitFilterClauses(expression: string): ParsedFilterExpression {
  const trimmed = expression.trim();
  if (trimmed.length === 0) {
    return { combiner: null, clauses: [] };
  }

  let inSingle = false;
  let inDouble = false;
  let combiner: 'and' | 'or' | null = null;
  const parts: string[] = [];
  let startIdx = 0;

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    const prev = i > 0 ? trimmed[i - 1] : '';

    if (ch === "'" && !inDouble && prev !== '\\') {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle && prev !== '\\') {
      inDouble = !inDouble;
      continue;
    }

    if (inSingle || inDouble) {
      continue;
    }

    if (ch === '(' || ch === ')') {
      throw new FilterSyntaxError('Parentheses are not allowed in IBM OCM filter expressions');
    }

    const rest = trimmed.slice(i);
    const andMatch = /^\s+and\s+/i.exec(rest);
    if (andMatch !== null) {
      if (combiner === 'or') {
        throw new FilterSyntaxError('Cannot mix AND and OR logical operators in one filter');
      }
      combiner = 'and';
      parts.push(trimmed.slice(startIdx, i));
      i += andMatch[0].length - 1;
      startIdx = i + 1;
      continue;
    }

    const orMatch = /^\s+or\s+/i.exec(rest);
    if (orMatch !== null) {
      if (combiner === 'and') {
        throw new FilterSyntaxError('Cannot mix AND and OR logical operators in one filter');
      }
      combiner = 'or';
      parts.push(trimmed.slice(startIdx, i));
      i += orMatch[0].length - 1;
      startIdx = i + 1;
    }
  }

  if (inSingle || inDouble) {
    throw new FilterSyntaxError('Unterminated quote in filter expression');
  }

  parts.push(trimmed.slice(startIdx));

  const clauses = parts.map(parseSingleClause);
  return { combiner, clauses };
}

function parseSingleClause(rawClause: string): ParsedFilterClause {
  const clause = rawClause.trim();
  if (clause.length === 0) {
    throw new FilterSyntaxError('Empty clause in filter expression');
  }

  const valuelessMatch = /^([A-Za-z][A-Za-z0-9_.]*)\s+(is\s+not\s+empty|is\s+empty)$/i.exec(clause);
  if (valuelessMatch !== null) {
    const attr = valuelessMatch[1];
    const op = valuelessMatch[2];
    if (attr !== undefined && op !== undefined) {
      return {
        attribute: attr,
        operator: op.toLowerCase().replace(/\s+/g, ' '),
        rawValue: null,
      };
    }
  }

  const valueMatch =
    /^([A-Za-z][A-Za-z0-9_.]*)\s+(==|!=|<=|>=|<|>|starts\s+with|ends\s+with|contains)\s+(.+)$/i.exec(
      clause,
    );
  if (valueMatch !== null) {
    const attr = valueMatch[1];
    const op = valueMatch[2];
    const rawVal = valueMatch[3];
    if (attr !== undefined && op !== undefined && rawVal !== undefined) {
      return {
        attribute: attr,
        operator: op.toLowerCase().replace(/\s+/g, ' '),
        rawValue: rawVal.trim(),
      };
    }
  }

  throw new FilterSyntaxError(`Invalid filter clause: "${clause}"`);
}

function unquoteValue(raw: string): string {
  if (
    (raw.startsWith("'") && raw.endsWith("'") && raw.length >= 2) ||
    (raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2)
  ) {
    return raw.slice(1, -1);
  }
  return raw;
}

function isEmptyAttributeValue(val: unknown): boolean {
  if (val === undefined || val === null) {
    return true;
  }
  if (typeof val === 'string') {
    return val.length === 0 || val === '-';
  }
  if (Array.isArray(val)) {
    return val.length === 0;
  }
  return false;
}

function normalizeComparable(
  attr: string,
  actual: unknown,
  rawExpected: string,
): { left: number | string; right: number | string } | null {
  const expectedStr = unquoteValue(rawExpected);

  if (attr === 'severity') {
    const leftNum =
      typeof actual === 'number'
        ? actual
        : typeof actual === 'string'
          ? (SEVERITY_LEVEL_MAP[actual.toLowerCase()] ?? Number(actual))
          : Number.NaN;
    const mappedRight = SEVERITY_LEVEL_MAP[expectedStr.toLowerCase()];
    const rightNum = mappedRight ?? Number(expectedStr);
    if (!Number.isNaN(leftNum) && !Number.isNaN(rightNum)) {
      return { left: leftNum, right: rightNum };
    }
  }

  if (typeof actual === 'number') {
    const rightNum = Number(expectedStr);
    if (!Number.isNaN(rightNum)) {
      return { left: actual, right: rightNum };
    }
  }

  if (typeof actual === 'boolean') {
    return { left: String(actual), right: expectedStr.toLowerCase() };
  }

  if (typeof actual === 'string') {
    if (attr === 'createdTime' || attr === 'lastChanged') {
      const leftDate = Date.parse(actual);
      const rightDate = Date.parse(expectedStr);
      if (!Number.isNaN(leftDate) && !Number.isNaN(rightDate)) {
        return { left: leftDate, right: rightDate };
      }
    }
    return { left: actual, right: expectedStr };
  }

  return null;
}

function evaluateClauseAgainstValue(
  attr: string,
  actual: unknown,
  clause: ParsedFilterClause,
): boolean {
  if (clause.operator === 'is empty') {
    return isEmptyAttributeValue(actual);
  }
  if (clause.operator === 'is not empty') {
    return !isEmptyAttributeValue(actual);
  }

  const rawExpected = clause.rawValue;
  if (rawExpected === null) {
    return false;
  }
  const expectedStr = unquoteValue(rawExpected);

  if (Array.isArray(actual)) {
    const items = actual.map((item) => String(item));
    switch (clause.operator) {
      case '==':
        return items.includes(expectedStr);
      case '!=':
        return !items.includes(expectedStr);
      case 'contains':
        return items.some((item) => item.includes(expectedStr));
      case 'starts with':
        return items.some((item) => item.startsWith(expectedStr));
      case 'ends with':
        return items.some((item) => item.endsWith(expectedStr));
      default:
        return false;
    }
  }

  if (actual === undefined || actual === null) {
    return clause.operator === '!=';
  }

  const comparable = normalizeComparable(attr, actual, rawExpected);
  if (comparable === null) {
    return false;
  }

  switch (clause.operator) {
    case '==':
      return comparable.left === comparable.right;
    case '!=':
      return comparable.left !== comparable.right;
    case '<':
      return comparable.left < comparable.right;
    case '<=':
      return comparable.left <= comparable.right;
    case '>':
      return comparable.left > comparable.right;
    case '>=':
      return comparable.left >= comparable.right;
    case 'contains':
      return String(comparable.left).includes(String(comparable.right));
    case 'starts with':
      return String(comparable.left).startsWith(String(comparable.right));
    case 'ends with':
      return String(comparable.left).endsWith(String(comparable.right));
    default:
      return false;
  }
}

function getIncidentAttribute(incident: MockIncident, attr: string): unknown {
  switch (attr) {
    case 'id':
      return incident.id;
    case 'displayId':
      return incident.displayId;
    case 'summary':
      return incident.summary;
    case 'priority':
      return incident.priority;
    case 'state':
      return incident.state;
    case 'eventSources':
      return incident.eventSources;
    case 'team':
      return incident.team;
    case 'owner':
      return incident.owner;
    case 'closedTeam':
      return incident.closedTeam;
    case 'closedOwner':
      return incident.closedOwner;
    case 'lastChanged':
      return incident.lastChanged;
    case 'createdTime':
      return incident.createdTime;
    case 'firstInProgressTime':
      return incident.firstInProgressTime;
    case 'timeToAcknowledge':
      return incident.timeToAcknowledge;
    case 'resolvedTime':
      return incident.resolvedTime;
    case 'timeToResolve':
      return incident.timeToResolve;
    case 'lastResolvedTime':
      return incident.lastResolvedTime;
    case 'assignedBy':
      return incident.assignedBy;
    default:
      return undefined;
  }
}

function getEventAttribute(event: MockEvent, attr: string): unknown {
  switch (attr) {
    case 'instanceUuid':
      return event.instanceUuid;
    case 'deduplicationKey':
      return event.deduplicationKey;
    case 'summary':
      return event.summary;
    case 'severity':
      return event.severity;
    case 'eventState':
      return event.eventState;
    case 'flapping':
      return event.flapping;
    case 'resource.name':
      return event.resource.name;
    case 'resource.displayName':
      return event.resource.displayName;
    case 'resource.type':
      return event.resource.type;
    case 'resource.application':
      return event.resource.application;
    case 'type.eventType':
      return event.type.eventType;
    case 'type.statusOrThreshold':
      return event.type.statusOrThreshold;
    default:
      return undefined;
  }
}

function evaluateParsedFilter<T>(
  item: T,
  parsed: ParsedFilterExpression,
  getter: (target: T, attr: string) => unknown,
): boolean {
  if (parsed.clauses.length === 0) {
    return true;
  }

  const checkClause = (clause: ParsedFilterClause): boolean =>
    evaluateClauseAgainstValue(clause.attribute, getter(item, clause.attribute), clause);

  if (parsed.combiner === 'or') {
    return parsed.clauses.some(checkClause);
  }
  return parsed.clauses.every(checkClause);
}

function makeErrorResponse(
  message: string,
  code: string,
  detailMessage = message,
): MockErrorResponse {
  return {
    message,
    errors: [{ code, message: detailMessage }],
    warnings: [],
  };
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(payload)),
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, If-None-Match',
    'Access-Control-Expose-Headers': 'ETag',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, OPTIONS',
    ...extraHeaders,
  });
  res.end(payload);
}

function sendNotModified(res: http.ServerResponse, etag: string): void {
  res.writeHead(304, {
    ETag: etag,
    'Cache-Control': 'no-cache',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, If-None-Match',
    'Access-Control-Expose-Headers': 'ETag',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, OPTIONS',
  });
  res.end();
}

function computeV2Etag(
  datasetRevision: number,
  v2ResponseKey: MockV2ResponseKey,
  pageSize: number,
  searchParams: URLSearchParams,
): string {
  const sortedParams = Array.from(searchParams.entries())
    .sort(([aKey, aVal], [bKey, bVal]) =>
      aKey === bKey ? aVal.localeCompare(bVal) : aKey.localeCompare(bKey),
    )
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
  const queryDigest = crypto
    .createHash('sha256')
    .update(`${v2ResponseKey}:${String(pageSize)}:${sortedParams}`)
    .digest('hex')
    .slice(0, 12);
  return `"ocm-v2-r${String(datasetRevision)}-${queryDigest}"`;
}

function matchesIfNoneMatch(headerValue: string | string[] | undefined, etag: string): boolean {
  if (headerValue === undefined) {
    return false;
  }
  const raw = Array.isArray(headerValue) ? headerValue.join(',') : headerValue;
  const normalizedTarget = etag.startsWith('W/') ? etag.slice(2) : etag;
  return raw
    .split(',')
    .map((candidate) => candidate.trim())
    .some((candidate) => {
      if (candidate === '*') {
        return true;
      }
      const normalizedCandidate = candidate.startsWith('W/') ? candidate.slice(2) : candidate;
      return normalizedCandidate === normalizedTarget;
    });
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (raw.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw) as unknown);
      } catch (err: unknown) {
        reject(err instanceof Error ? err : new Error('Invalid JSON body'));
      }
    });
    req.on('error', (err: unknown) => {
      reject(err instanceof Error ? err : new Error('Request stream error'));
    });
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function safeTimingEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseBasicAuthHeader(headerValue: string | undefined): {
  readonly username: string;
  readonly password: string;
} | null {
  if (headerValue === undefined) {
    return null;
  }
  const match = /^Basic\s+(\S+)$/i.exec(headerValue.trim());
  if (match === null) {
    return null;
  }
  const encoded = match[1];
  if (encoded === undefined) {
    return null;
  }
  const decoded = Buffer.from(encoded, 'base64').toString('utf8');
  const colonIdx = decoded.indexOf(':');
  if (colonIdx === -1) {
    return null;
  }
  return {
    username: decoded.slice(0, colonIdx),
    password: decoded.slice(colonIdx + 1),
  };
}

function encodePageToken(offset: number): string {
  return `ocm_page_${Buffer.from(String(offset), 'utf8').toString('base64url')}`;
}

function decodePageToken(token: string): number | null {
  if (!token.startsWith('ocm_page_')) {
    return null;
  }
  const encoded = token.slice('ocm_page_'.length);
  if (encoded.length === 0) {
    return null;
  }
  const decoded = Buffer.from(encoded, 'base64url').toString('utf8');
  if (!/^\d+$/.test(decoded)) {
    return null;
  }
  const parsed = Number.parseInt(decoded, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

function parseQueryTimestamp(raw: string | null, paramName: string): number | null {
  if (raw === null || raw.trim().length === 0) {
    return null;
  }
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) {
    throw new FilterSyntaxError(`Invalid ${paramName} timestamp: "${raw}"`);
  }
  return ms;
}

function extractQueryMap(searchParams: URLSearchParams): Readonly<Record<string, string>> {
  const entries = new Map<string, string>();
  for (const [key, value] of searchParams.entries()) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }
    entries.set(key, value);
  }
  return Object.fromEntries(entries);
}

function toMockPriority(value: unknown): MockPriority | undefined {
  if (value === 1 || value === 2 || value === 3 || value === 4 || value === 5) {
    return value;
  }
  return undefined;
}

function toMockIncidentState(value: unknown): MockIncidentState | undefined {
  switch (value) {
    case 'unassigned':
    case 'assignedToTeam':
    case 'assignedToIndividual':
    case 'inProgress':
    case 'onHold':
    case 'resolved':
    case 'closed':
      return value;
    default:
      return undefined;
  }
}

export async function createMockOcmServer(
  options: MockOcmServerOptions = {},
): Promise<MockOcmServer> {
  const host = options.host ?? '127.0.0.1';
  const requestedPort = options.port ?? 0;
  const expectedUsername = options.username ?? DEFAULT_MOCK_OCM_USERNAME;
  const expectedPassword = options.password ?? DEFAULT_MOCK_OCM_PASSWORD;
  const pageSize = Math.max(1, options.pageSize ?? 50);
  const v1MaxResults = Math.max(1, options.v1MaxResults ?? 500);
  const initialV2Key: MockV2ResponseKey = options.v2ResponseKey ?? 'incidents';

  let v2ResponseKey: MockV2ResponseKey = initialV2Key;
  let failureState: ActiveFailureState | null = null;
  let sequenceCounter = 10000;
  let datasetRevision = 1;
  let baseUrl = '';
  let groups: MockGroup[] = [...(options.initialGroups ?? createDefaultSeedGroups())];
  let groupsForbidden = false;
  let users: MockUserSummary[] = [...(options.initialUsers ?? createDefaultSeedUsers())];
  let usersForbidden = false;
  let editIncidentsStatus: MockEditIncidentsStatus = 200;

  const store = new Map<string, StoredIncidentRecord>();
  const recordedRequests: MockRecordedRequest[] = [];
  const recordedUpdateRequests: MockIncidentUpdateRequest[] = [];

  const buildEvent = (
    incidentId: string,
    partial: Partial<MockEvent>,
    timestamp: string,
    fallbackSummary: string,
  ): MockEvent => {
    const instanceUuid = partial.instanceUuid ?? generateUuidV1();
    return {
      instanceUuid,
      deduplicationKey: partial.deduplicationKey ?? `dedup-${instanceUuid}`,
      resource: partial.resource ?? {
        name: 'default-service',
        displayName: 'Default Service',
        type: 'service',
        application: 'core',
      },
      summary: partial.summary ?? fallbackSummary,
      severity: partial.severity ?? 60,
      ...(partial.sender !== undefined ? { sender: partial.sender } : {}),
      type: partial.type ?? {
        eventType: 'status',
        statusOrThreshold: 'Degraded',
      },
      ...(partial.urls !== undefined ? { urls: partial.urls } : {}),
      eventState: partial.eventState ?? 'open',
      ...(partial.runbook !== undefined ? { runbook: partial.runbook } : {}),
      firstOccurrence: partial.firstOccurrence ?? timestamp,
      lastOccurrence: partial.lastOccurrence ?? timestamp,
      flapping: partial.flapping ?? false,
      incidentUuid: partial.incidentUuid ?? incidentId,
      eventsURL: partial.eventsURL ?? `${baseUrl}/api/incidentquery/v1/${incidentId}/events`,
    };
  };

  const buildTimelineEntry = (
    partial: Partial<MockTimelineEntry>,
    defaultTimestamp: string,
  ): MockTimelineEntry => {
    return {
      timestamp: partial.timestamp ?? defaultTimestamp,
      type: partial.type ?? 'created',
      timelineUuid: partial.timelineUuid ?? generateUuidV1(),
      ...(partial.eventid !== undefined ? { eventid: partial.eventid } : {}),
      ...(partial.comment !== undefined ? { comment: partial.comment } : {}),
      ...(partial.commentBy !== undefined ? { commentBy: partial.commentBy } : {}),
      ...(partial.team !== undefined ? { team: partial.team } : {}),
      ...(partial.owner !== undefined ? { owner: partial.owner } : {}),
      ...(partial.newState !== undefined ? { newState: partial.newState } : {}),
    };
  };

  const injectIncident = (input: MockInjectIncidentInput = {}): MockIncident => {
    sequenceCounter += 1;
    const nowIso = new Date().toISOString();
    const id = input.id ?? generateUuidV1();
    const createdTime = input.createdTime ?? nowIso;
    const lastChanged = input.lastChanged ?? createdTime;
    const state: MockIncidentState = input.state ?? 'assignedToTeam';
    const summary = input.summary ?? `Synthetic incident ${String(sequenceCounter)}`;

    const incident: MockIncident = {
      id,
      displayId: input.displayId ?? `INC-${String(sequenceCounter)}`,
      summary,
      priority: input.priority ?? 2,
      state,
      eventSources: input.eventSources ?? ['Prometheus'],
      team: input.team ?? 'sre-primary',
      owner: input.owner ?? '-',
      closedTeam: input.closedTeam ?? '-',
      closedOwner: input.closedOwner ?? '-',
      lastChanged,
      createdTime,
      firstInProgressTime: input.firstInProgressTime ?? EPOCH_ISO,
      timeToAcknowledge: input.timeToAcknowledge ?? 0,
      resolvedTime: input.resolvedTime ?? EPOCH_ISO,
      timeToResolve: input.timeToResolve ?? 0,
      lastResolvedTime: input.lastResolvedTime ?? EPOCH_ISO,
      incidentURL: input.incidentURL ?? `${baseUrl}/api/incidentquery/v1/${id}`,
      eventsURL: input.eventsURL ?? `${baseUrl}/api/incidentquery/v1/${id}/events`,
      timelineURL: input.timelineURL ?? `${baseUrl}/api/incidentquery/v1/${id}/timeline`,
      ...(input.assignedBy !== undefined ? { assignedBy: input.assignedBy } : {}),
    };

    const events: MockEvent[] =
      input.events !== undefined
        ? input.events.map((ev) => buildEvent(id, ev, createdTime, summary))
        : [buildEvent(id, {}, createdTime, summary)];

    const timeline: MockTimelineEntry[] =
      input.timeline !== undefined
        ? input.timeline.map((entry) => buildTimelineEntry(entry, createdTime))
        : [
            {
              timestamp: createdTime,
              type: 'created',
              timelineUuid: generateUuidV1(),
            },
            ...(events[0] !== undefined
              ? [
                  {
                    timestamp: createdTime,
                    type: 'instance' as const,
                    timelineUuid: generateUuidV1(),
                    eventid: events[0].instanceUuid,
                  },
                ]
              : []),
          ];

    store.set(id, { incident, events, timeline });
    datasetRevision += 1;
    return incident;
  };

  const updateIncident = (id: string, patch: MockUpdateIncidentPatch): MockIncident => {
    const existing = store.get(id);
    if (existing === undefined) {
      throw new Error(`Incident not found: ${id}`);
    }

    const prev = existing.incident;
    const nowIso = patch.lastChanged ?? new Date().toISOString();
    const nextState = patch.state ?? prev.state;
    const nextTeam = patch.team ?? prev.team;
    const nextOwner = patch.owner ?? prev.owner;

    const firstInProgressTime =
      patch.firstInProgressTime ??
      (nextState === 'inProgress' && prev.firstInProgressTime === EPOCH_ISO
        ? nowIso
        : prev.firstInProgressTime);

    const resolvedTime =
      patch.resolvedTime ??
      ((nextState === 'resolved' || nextState === 'closed') && prev.resolvedTime === EPOCH_ISO
        ? nowIso
        : prev.resolvedTime);

    const lastResolvedTime =
      patch.lastResolvedTime ??
      (nextState === 'resolved' || nextState === 'closed' ? nowIso : prev.lastResolvedTime);

    const assignedBy = patch.assignedBy ?? prev.assignedBy;

    const updated: MockIncident = {
      ...prev,
      displayId: patch.displayId ?? prev.displayId,
      summary: patch.summary ?? prev.summary,
      priority: patch.priority ?? prev.priority,
      state: nextState,
      eventSources: patch.eventSources ?? prev.eventSources,
      team: nextTeam,
      owner: nextOwner,
      closedTeam: patch.closedTeam ?? prev.closedTeam,
      closedOwner: patch.closedOwner ?? prev.closedOwner,
      lastChanged: nowIso,
      firstInProgressTime,
      timeToAcknowledge: patch.timeToAcknowledge ?? prev.timeToAcknowledge,
      resolvedTime,
      timeToResolve: patch.timeToResolve ?? prev.timeToResolve,
      lastResolvedTime,
      ...(assignedBy !== undefined ? { assignedBy } : {}),
    };

    existing.incident = updated;

    if (patch.events !== undefined) {
      existing.events = patch.events.map((ev) => buildEvent(id, ev, nowIso, updated.summary));
    }

    if (patch.timelineEntry !== undefined) {
      existing.timeline.push(buildTimelineEntry(patch.timelineEntry, nowIso));
    } else {
      if (nextTeam !== prev.team || nextOwner !== prev.owner) {
        existing.timeline.push({
          timestamp: nowIso,
          type: 'ownerchange',
          timelineUuid: generateUuidV1(),
          team: nextTeam,
          owner: nextOwner,
        });
      }
      if (nextState !== prev.state) {
        existing.timeline.push({
          timestamp: nowIso,
          type: 'statechange',
          timelineUuid: generateUuidV1(),
          newState: nextState,
        });
      }
    }

    datasetRevision += 1;
    return updated;
  };

  const setFailureMode = (
    mode: MockFailureMode | null,
    failureOpts?: { readonly remainingRequests?: number },
  ): void => {
    if (mode === null) {
      failureState = null;
      return;
    }
    failureState = {
      mode,
      remainingRequests: failureOpts?.remainingRequests ?? null,
    };
  };

  const setV2ResponseKey = (key: MockV2ResponseKey): void => {
    v2ResponseKey = key;
    datasetRevision += 1;
  };

  const setGroups = (nextGroups: readonly MockGroup[]): void => {
    groups = [...nextGroups];
  };

  const setGroupsForbidden = (forbidden: boolean): void => {
    groupsForbidden = forbidden;
  };

  const setUsers = (nextUsers: readonly MockUserSummary[]): void => {
    users = [...nextUsers];
  };

  const setUsersForbidden = (forbidden: boolean): void => {
    usersForbidden = forbidden;
  };

  const setEditIncidentsStatus = (status: MockEditIncidentsStatus): void => {
    editIncidentsStatus = status;
  };

  const seedInitialData = (shouldSeed: boolean): void => {
    if (options.initialIncidents !== undefined && options.initialIncidents.length > 0) {
      for (const item of options.initialIncidents) {
        injectIncident(item);
      }
      return;
    }
    if (shouldSeed) {
      for (const item of createDefaultSeedIncidents()) {
        injectIncident(item);
      }
    }
  };

  const reset = (resetOpts?: { readonly seed?: boolean }): void => {
    store.clear();
    recordedRequests.length = 0;
    recordedUpdateRequests.length = 0;
    failureState = null;
    v2ResponseKey = initialV2Key;
    sequenceCounter = 10000;
    datasetRevision += 1;
    groups = [...(options.initialGroups ?? createDefaultSeedGroups())];
    groupsForbidden = false;
    users = [...(options.initialUsers ?? createDefaultSeedUsers())];
    usersForbidden = false;
    editIncidentsStatus = 200;
    seedInitialData(resetOpts?.seed ?? options.seedDefaultData ?? false);
  };

  const consumeFailureForRequest = (pathname: string): MockFailureMode | null => {
    if (failureState === null) {
      return null;
    }
    const currentMode = failureState.mode;
    const isV2Endpoint = pathname === '/api/incidentquery/v2';
    if ((currentMode === 'v2_404' || currentMode === 'v2_501') && !isV2Endpoint) {
      return null;
    }
    if (failureState.remainingRequests !== null) {
      failureState.remainingRequests -= 1;
      if (failureState.remainingRequests <= 0) {
        failureState = null;
      }
    }
    return currentMode;
  };

  const recordAndRespond = (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    pathname: string,
    query: Readonly<Record<string, string>>,
    authorized: boolean,
    username: string | null,
    statusCode: number,
    body: unknown,
    extraHeaders?: Readonly<Record<string, string>>,
  ): void => {
    recordedRequests.push({
      method: req.method ?? 'GET',
      path: pathname,
      query,
      authorized,
      username,
      statusCode,
      timestamp: new Date().toISOString(),
    });
    sendJson(res, statusCode, body, extraHeaders);
  };

  const queryFilteredIncidents = (searchParams: URLSearchParams): readonly MockIncident[] => {
    const startMs = parseQueryTimestamp(searchParams.get('starttime'), 'starttime');
    const endMs = parseQueryTimestamp(searchParams.get('endtime'), 'endtime');

    const incidentFilterRaw = searchParams.get('incident_filter');
    const parsedIncidentFilter =
      incidentFilterRaw !== null && incidentFilterRaw.trim().length > 0
        ? splitFilterClauses(incidentFilterRaw)
        : null;

    const combinerRaw = (searchParams.get('event_combiner') ?? 'and').toLowerCase();
    if (combinerRaw !== 'and' && combinerRaw !== 'or') {
      throw new FilterSyntaxError(`Invalid event_combiner: "${combinerRaw}"`);
    }

    const parsedEventFilters: ParsedFilterExpression[] = [];
    for (let i = 1; i <= 5; i += 1) {
      const rawEvFilter = searchParams.get(`event_filter_${String(i)}`);
      if (rawEvFilter !== null && rawEvFilter.trim().length > 0) {
        parsedEventFilters.push(splitFilterClauses(rawEvFilter));
      }
    }

    const results: MockIncident[] = [];
    for (const record of store.values()) {
      const createdMs = Date.parse(record.incident.createdTime);
      if (startMs !== null && !Number.isNaN(createdMs) && createdMs < startMs) {
        continue;
      }
      if (endMs !== null && !Number.isNaN(createdMs) && createdMs > endMs) {
        continue;
      }
      if (
        parsedIncidentFilter !== null &&
        !evaluateParsedFilter(record.incident, parsedIncidentFilter, getIncidentAttribute)
      ) {
        continue;
      }
      if (parsedEventFilters.length > 0) {
        const matchesFilter = (evFilter: ParsedFilterExpression): boolean =>
          record.events.some((ev) => evaluateParsedFilter(ev, evFilter, getEventAttribute));

        const eventMatched =
          combinerRaw === 'or'
            ? parsedEventFilters.some(matchesFilter)
            : parsedEventFilters.every(matchesFilter);

        if (!eventMatched) {
          continue;
        }
      }
      results.push(record.incident);
    }

    return results;
  };

  const parsePartialEventResource = (raw: Record<string, unknown>): MockEventResource => ({
    ...(typeof raw['type'] === 'string' ? { type: raw['type'] } : {}),
    ...(typeof raw['name'] === 'string' ? { name: raw['name'] } : {}),
    ...(typeof raw['displayName'] === 'string' ? { displayName: raw['displayName'] } : {}),
    ...(typeof raw['application'] === 'string' ? { application: raw['application'] } : {}),
  });

  const parsePartialEvent = (raw: Record<string, unknown>): Partial<MockEvent> => {
    const resourceRaw = raw['resource'];
    const senderRaw = raw['sender'];
    const typeRaw = raw['type'];
    const eventStateRaw = raw['eventState'];
    const eventState =
      eventStateRaw === 'open' || eventStateRaw === 'clear' || eventStateRaw === 'closed'
        ? eventStateRaw
        : undefined;
    const urlsRaw = raw['urls'];
    const urls = Array.isArray(urlsRaw)
      ? urlsRaw.filter(isRecord).flatMap((u) =>
          typeof u['url'] === 'string'
            ? [
                {
                  url: u['url'],
                  description: typeof u['description'] === 'string' ? u['description'] : '',
                },
              ]
            : [],
        )
      : undefined;
    const runbookRaw = raw['runbook'];
    const runbook = Array.isArray(runbookRaw)
      ? runbookRaw.filter(isRecord).map((r) => ({
          ...(typeof r['name'] === 'string' ? { name: r['name'] } : {}),
          ...(typeof r['url'] === 'string' ? { url: r['url'] } : {}),
          ...(typeof r['description'] === 'string' ? { description: r['description'] } : {}),
        }))
      : undefined;

    return {
      ...(typeof raw['instanceUuid'] === 'string' ? { instanceUuid: raw['instanceUuid'] } : {}),
      ...(typeof raw['deduplicationKey'] === 'string'
        ? { deduplicationKey: raw['deduplicationKey'] }
        : {}),
      ...(isRecord(resourceRaw) ? { resource: parsePartialEventResource(resourceRaw) } : {}),
      ...(typeof raw['summary'] === 'string' ? { summary: raw['summary'] } : {}),
      ...(typeof raw['severity'] === 'number' ? { severity: raw['severity'] } : {}),
      ...(isRecord(senderRaw) ? { sender: parsePartialEventResource(senderRaw) } : {}),
      ...(isRecord(typeRaw)
        ? {
            type: {
              ...(typeof typeRaw['statusOrThreshold'] === 'string'
                ? { statusOrThreshold: typeRaw['statusOrThreshold'] }
                : {}),
              ...(typeof typeRaw['eventType'] === 'string'
                ? { eventType: typeRaw['eventType'] }
                : {}),
            },
          }
        : {}),
      ...(urls !== undefined ? { urls } : {}),
      ...(eventState !== undefined ? { eventState } : {}),
      ...(runbook !== undefined ? { runbook } : {}),
      ...(typeof raw['lastOccurrence'] === 'string'
        ? { lastOccurrence: raw['lastOccurrence'] }
        : {}),
      ...(typeof raw['firstOccurrence'] === 'string'
        ? { firstOccurrence: raw['firstOccurrence'] }
        : {}),
      ...(typeof raw['flapping'] === 'boolean' ? { flapping: raw['flapping'] } : {}),
      ...(typeof raw['incidentUuid'] === 'string' ? { incidentUuid: raw['incidentUuid'] } : {}),
      ...(typeof raw['eventsURL'] === 'string' ? { eventsURL: raw['eventsURL'] } : {}),
    };
  };

  const parsePartialTimelineEntry = (raw: Record<string, unknown>): Partial<MockTimelineEntry> => {
    const rawType = raw['type'];
    const entryType: MockTimelineEntryType | undefined =
      rawType === 'created' ||
      rawType === 'instance' ||
      rawType === 'comment' ||
      rawType === 'ownerchange' ||
      rawType === 'statechange'
        ? rawType
        : undefined;

    return {
      ...(typeof raw['timestamp'] === 'string' ? { timestamp: raw['timestamp'] } : {}),
      ...(entryType !== undefined ? { type: entryType } : {}),
      ...(typeof raw['timelineUuid'] === 'string' ? { timelineUuid: raw['timelineUuid'] } : {}),
      ...(typeof raw['eventid'] === 'string' ? { eventid: raw['eventid'] } : {}),
      ...(typeof raw['comment'] === 'string' ? { comment: raw['comment'] } : {}),
      ...(typeof raw['commentBy'] === 'string' ? { commentBy: raw['commentBy'] } : {}),
      ...(typeof raw['team'] === 'string' ? { team: raw['team'] } : {}),
      ...(typeof raw['owner'] === 'string' ? { owner: raw['owner'] } : {}),
      ...(typeof raw['newState'] === 'string' ? { newState: raw['newState'] } : {}),
    };
  };

  const parseIncidentInputFromBody = (raw: Record<string, unknown>): MockInjectIncidentInput => {
    const priority = toMockPriority(raw['priority']);
    const state = toMockIncidentState(raw['state']);
    const eventSourcesRaw = raw['eventSources'];
    const eventSources = Array.isArray(eventSourcesRaw)
      ? eventSourcesRaw.map((item) => String(item))
      : undefined;
    const eventsRaw = raw['events'];
    const events = Array.isArray(eventsRaw)
      ? eventsRaw.filter(isRecord).map(parsePartialEvent)
      : undefined;
    const timelineRaw = raw['timeline'];
    const timeline = Array.isArray(timelineRaw)
      ? timelineRaw.filter(isRecord).map(parsePartialTimelineEntry)
      : undefined;

    return {
      ...(typeof raw['id'] === 'string' ? { id: raw['id'] } : {}),
      ...(typeof raw['displayId'] === 'string' ? { displayId: raw['displayId'] } : {}),
      ...(typeof raw['summary'] === 'string' ? { summary: raw['summary'] } : {}),
      ...(priority !== undefined ? { priority } : {}),
      ...(state !== undefined ? { state } : {}),
      ...(eventSources !== undefined ? { eventSources } : {}),
      ...(typeof raw['team'] === 'string' ? { team: raw['team'] } : {}),
      ...(typeof raw['owner'] === 'string' ? { owner: raw['owner'] } : {}),
      ...(typeof raw['closedTeam'] === 'string' ? { closedTeam: raw['closedTeam'] } : {}),
      ...(typeof raw['closedOwner'] === 'string' ? { closedOwner: raw['closedOwner'] } : {}),
      ...(typeof raw['lastChanged'] === 'string' ? { lastChanged: raw['lastChanged'] } : {}),
      ...(typeof raw['createdTime'] === 'string' ? { createdTime: raw['createdTime'] } : {}),
      ...(typeof raw['assignedBy'] === 'string' ? { assignedBy: raw['assignedBy'] } : {}),
      ...(events !== undefined ? { events } : {}),
      ...(timeline !== undefined ? { timeline } : {}),
    };
  };

  const parseIncidentPatchFromBody = (raw: Record<string, unknown>): MockUpdateIncidentPatch => {
    const priority = toMockPriority(raw['priority']);
    const state = toMockIncidentState(raw['state']);
    const eventSourcesRaw = raw['eventSources'];
    const eventSources = Array.isArray(eventSourcesRaw)
      ? eventSourcesRaw.map((item) => String(item))
      : undefined;
    const eventsRaw = raw['events'];
    const events = Array.isArray(eventsRaw)
      ? eventsRaw.filter(isRecord).map(parsePartialEvent)
      : undefined;
    const timelineEntryRaw = raw['timelineEntry'];
    const timelineEntry = isRecord(timelineEntryRaw)
      ? parsePartialTimelineEntry(timelineEntryRaw)
      : undefined;

    return {
      ...(typeof raw['displayId'] === 'string' ? { displayId: raw['displayId'] } : {}),
      ...(typeof raw['summary'] === 'string' ? { summary: raw['summary'] } : {}),
      ...(priority !== undefined ? { priority } : {}),
      ...(state !== undefined ? { state } : {}),
      ...(eventSources !== undefined ? { eventSources } : {}),
      ...(typeof raw['team'] === 'string' ? { team: raw['team'] } : {}),
      ...(typeof raw['owner'] === 'string' ? { owner: raw['owner'] } : {}),
      ...(typeof raw['closedTeam'] === 'string' ? { closedTeam: raw['closedTeam'] } : {}),
      ...(typeof raw['closedOwner'] === 'string' ? { closedOwner: raw['closedOwner'] } : {}),
      ...(typeof raw['lastChanged'] === 'string' ? { lastChanged: raw['lastChanged'] } : {}),
      ...(typeof raw['assignedBy'] === 'string' ? { assignedBy: raw['assignedBy'] } : {}),
      ...(events !== undefined ? { events } : {}),
      ...(timelineEntry !== undefined ? { timelineEntry } : {}),
    };
  };

  const handleControlRequest = async (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    pathname: string,
  ): Promise<void> => {
    const method = req.method ?? 'GET';

    if (method === 'GET' && pathname === '/__control/requests') {
      sendJson(res, 200, { requests: recordedRequests });
      return;
    }

    if (method === 'GET' && pathname === '/__control/updates') {
      sendJson(res, 200, { updates: recordedUpdateRequests });
      return;
    }

    let body: unknown;
    try {
      body = await readJsonBody(req);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON';
      sendJson(res, 400, makeErrorResponse(msg, 'BAD_REQUEST'));
      return;
    }

    const obj = isRecord(body) ? body : {};

    if (method === 'POST' && pathname === '/__control/reset') {
      const seed = typeof obj['seed'] === 'boolean' ? obj['seed'] : undefined;
      reset(seed !== undefined ? { seed } : undefined);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (method === 'POST' && pathname === '/__control/failure') {
      const rawMode = obj['mode'] ?? obj['failureMode'] ?? null;
      const remaining =
        typeof obj['remainingRequests'] === 'number' ? obj['remainingRequests'] : undefined;
      if (rawMode === null || rawMode === 'none') {
        setFailureMode(null);
        sendJson(res, 200, { ok: true, mode: null });
        return;
      }
      if (
        rawMode === '400' ||
        rawMode === '401' ||
        rawMode === '403' ||
        rawMode === '429' ||
        rawMode === '500' ||
        rawMode === 'v2_404' ||
        rawMode === 'v2_501'
      ) {
        setFailureMode(
          rawMode,
          remaining !== undefined ? { remainingRequests: remaining } : undefined,
        );
        sendJson(res, 200, { ok: true, mode: rawMode });
        return;
      }
      sendJson(res, 400, makeErrorResponse('Unsupported failure mode', 'BAD_REQUEST'));
      return;
    }

    if (method === 'POST' && pathname === '/__control/v2-response-key') {
      const key = obj['key'];
      if (key === 'incidents' || key === 'matchedIncidents') {
        setV2ResponseKey(key);
        sendJson(res, 200, { ok: true, key });
        return;
      }
      sendJson(
        res,
        400,
        makeErrorResponse('key must be incidents or matchedIncidents', 'BAD_REQUEST'),
      );
      return;
    }

    if (method === 'POST' && pathname === '/__control/groups-forbidden') {
      const rawForbidden = obj['forbidden'] ?? obj['enabled'];
      if (typeof rawForbidden !== 'boolean') {
        sendJson(res, 400, makeErrorResponse('forbidden must be a boolean', 'BAD_REQUEST'));
        return;
      }
      setGroupsForbidden(rawForbidden);
      sendJson(res, 200, { ok: true, forbidden: rawForbidden });
      return;
    }

    if (method === 'POST' && pathname === '/__control/groups') {
      const rawGroups = obj['groups'];
      if (!Array.isArray(rawGroups)) {
        sendJson(res, 400, makeErrorResponse('groups must be an array', 'BAD_REQUEST'));
        return;
      }
      const nextGroups: MockGroup[] = [];
      for (const item of rawGroups) {
        if (!isRecord(item) || typeof item['name'] !== 'string' || item['name'].length === 0) {
          continue;
        }
        const usersRaw = item['users'];
        const users = Array.isArray(usersRaw)
          ? usersRaw.filter((u): u is string => typeof u === 'string')
          : undefined;
        nextGroups.push({
          ...(typeof item['id'] === 'string' ? { id: item['id'] } : {}),
          name: item['name'],
          ...(typeof item['label'] === 'string' ? { label: item['label'] } : {}),
          ...(typeof item['notifyUnassignedShifts'] === 'boolean'
            ? { notifyUnassignedShifts: item['notifyUnassignedShifts'] }
            : {}),
          ...(users !== undefined ? { users } : {}),
        });
      }
      setGroups(nextGroups);
      sendJson(res, 200, { ok: true, groups: nextGroups });
      return;
    }

    if (method === 'POST' && pathname === '/__control/users-forbidden') {
      const rawForbidden = obj['forbidden'] ?? obj['enabled'];
      if (typeof rawForbidden !== 'boolean') {
        sendJson(res, 400, makeErrorResponse('forbidden must be a boolean', 'BAD_REQUEST'));
        return;
      }
      setUsersForbidden(rawForbidden);
      sendJson(res, 200, { ok: true, forbidden: rawForbidden });
      return;
    }

    if (method === 'POST' && pathname === '/__control/edit-incidents-status') {
      const status = obj['status'];
      if (status !== 200 && status !== 403 && status !== 409 && status !== 500) {
        sendJson(
          res,
          400,
          makeErrorResponse('status must be 200, 403, 409, or 500', 'BAD_REQUEST'),
        );
        return;
      }
      setEditIncidentsStatus(status);
      sendJson(res, 200, { ok: true, status });
      return;
    }

    if ((method === 'PATCH' || method === 'POST') && pathname.startsWith('/__control/incidents/')) {
      const id = pathname.slice('/__control/incidents/'.length);
      try {
        const updated = updateIncident(id, parseIncidentPatchFromBody(obj));
        sendJson(res, 200, { incident: updated });
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Not found';
        sendJson(res, 404, makeErrorResponse(msg, 'NOT_FOUND'));
      }
      return;
    }

    if (method === 'POST' && pathname === '/__control/incidents') {
      if (obj['action'] === 'update' && typeof obj['id'] === 'string' && isRecord(obj['patch'])) {
        try {
          const updated = updateIncident(obj['id'], parseIncidentPatchFromBody(obj['patch']));
          sendJson(res, 200, { incident: updated });
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : 'Not found';
          sendJson(res, 404, makeErrorResponse(msg, 'NOT_FOUND'));
        }
        return;
      }

      if (Array.isArray(obj['incidents'])) {
        const created = obj['incidents']
          .filter(isRecord)
          .map((item) => injectIncident(parseIncidentInputFromBody(item)));
        sendJson(res, 201, { incidents: created });
        return;
      }

      const incidentInputRaw = isRecord(obj['incident']) ? obj['incident'] : obj;
      const mergedInput: MockInjectIncidentInput = {
        ...parseIncidentInputFromBody(incidentInputRaw),
        ...(Array.isArray(obj['events'])
          ? { events: obj['events'].filter(isRecord).map(parsePartialEvent) }
          : {}),
        ...(Array.isArray(obj['timeline'])
          ? { timeline: obj['timeline'].filter(isRecord).map(parsePartialTimelineEntry) }
          : {}),
      };
      const created = injectIncident(mergedInput);
      const stored = store.get(created.id);
      sendJson(res, 201, {
        incident: created,
        events: stored?.events ?? [],
        timeline: stored?.timeline ?? [],
      });
      return;
    }

    sendJson(res, 404, makeErrorResponse(`Unknown control route: ${pathname}`, 'NOT_FOUND'));
  };

  const ALLOWED_INCIMGMT_KEYS = new Set([
    'state',
    'resolutionCode',
    'owner',
    'team',
    'matchedPolicies',
  ]);

  const handleIncimgmtPost = async (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    pathname: string,
    query: Readonly<Record<string, string>>,
    username: string,
  ): Promise<void> => {
    if (req.method !== 'POST') {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        405,
        makeErrorResponse('Method not allowed', 'METHOD_NOT_ALLOWED'),
      );
      return;
    }

    const rawId = pathname.slice('/api/incimgmt/v1/'.length);
    if (rawId.length === 0 || rawId.includes('/') || !SWAGGER_UUID_V1_PATTERN.test(rawId)) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        400,
        makeErrorResponse(`Invalid incident UUID format: "${rawId}"`, 'INVALID_UUID'),
      );
      return;
    }

    let rawBody: unknown;
    try {
      rawBody = await readJsonBody(req);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON body';
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        400,
        makeErrorResponse(msg, 'BAD_REQUEST'),
      );
      return;
    }

    if (!isRecord(rawBody) || Object.keys(rawBody).length === 0) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        400,
        makeErrorResponse('Incident update payload must be a non-empty JSON object', 'BAD_REQUEST'),
      );
      return;
    }

    for (const key of Object.keys(rawBody)) {
      if (!ALLOWED_INCIMGMT_KEYS.has(key)) {
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          username,
          400,
          makeErrorResponse(`Unknown property in incident update payload: "${key}"`, 'BAD_REQUEST'),
        );
        return;
      }
    }

    let nextState: MockIncidentState | undefined;
    if ('state' in rawBody) {
      nextState = toMockIncidentState(rawBody['state']);
      if (nextState === undefined) {
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          username,
          400,
          makeErrorResponse('Invalid incident state in update payload', 'BAD_REQUEST'),
        );
        return;
      }
    }

    if ('resolutionCode' in rawBody) {
      const code = rawBody['resolutionCode'];
      if (code !== '' && code !== 'rejected') {
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          username,
          400,
          makeErrorResponse('resolutionCode must be "" or "rejected"', 'BAD_REQUEST'),
        );
        return;
      }
      if (nextState !== 'resolved' && nextState !== 'closed') {
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          username,
          400,
          makeErrorResponse(
            'resolutionCode requires state to be "resolved" or "closed"',
            'BAD_REQUEST',
          ),
        );
        return;
      }
    }

    if ('owner' in rawBody && typeof rawBody['owner'] !== 'string') {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        400,
        makeErrorResponse('owner must be a string', 'BAD_REQUEST'),
      );
      return;
    }

    if ('team' in rawBody && typeof rawBody['team'] !== 'string') {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        400,
        makeErrorResponse('team must be a string', 'BAD_REQUEST'),
      );
      return;
    }

    if ('matchedPolicies' in rawBody && !Array.isArray(rawBody['matchedPolicies'])) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        400,
        makeErrorResponse('matchedPolicies must be an array', 'BAD_REQUEST'),
      );
      return;
    }

    if (editIncidentsStatus === 403) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        403,
        makeErrorResponse(
          'Forbidden: API key lacks cem.incidents.edit_incidents permission',
          'FORBIDDEN',
        ),
      );
      return;
    }

    if (editIncidentsStatus === 409) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        409,
        makeErrorResponse('Conflict: Bad state transition', 'CONFLICT'),
      );
      return;
    }

    if (editIncidentsStatus === 500) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        500,
        makeErrorResponse('Internal server error updating incident', 'INTERNAL_ERROR'),
      );
      return;
    }

    const lookupId = store.has(rawId) ? rawId : rawId.toLowerCase();
    if (!store.has(lookupId)) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        username,
        404,
        makeErrorResponse(`Incident not found: ${rawId}`, 'NOT_FOUND'),
      );
      return;
    }

    const nowIso = new Date().toISOString();
    const patch: MockUpdateIncidentPatch = {
      ...(nextState !== undefined ? { state: nextState } : {}),
      ...(typeof rawBody['owner'] === 'string' ? { owner: rawBody['owner'] } : {}),
      ...(typeof rawBody['team'] === 'string' ? { team: rawBody['team'] } : {}),
      lastChanged: nowIso,
    };

    const updated = updateIncident(lookupId, patch);

    const bodyEntries = new Map<string, unknown>();
    for (const key of ALLOWED_INCIMGMT_KEYS) {
      if (key in rawBody) {
        bodyEntries.set(key, rawBody[key]);
      }
    }
    recordedUpdateRequests.push({
      incidentId: lookupId,
      body: Object.fromEntries(bodyEntries),
      timestamp: nowIso,
    });

    recordAndRespond(req, res, pathname, query, true, username, 200, updated);
  };

  const handleApiRequest = async (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    pathname: string,
    searchParams: URLSearchParams,
  ): Promise<void> => {
    const query = extractQueryMap(searchParams);
    const parsedAuth = parseBasicAuthHeader(req.headers.authorization);

    const injectedFailure = consumeFailureForRequest(pathname);
    if (injectedFailure !== null) {
      const authName = parsedAuth?.username ?? null;
      const isAuthed =
        parsedAuth !== null &&
        safeTimingEqual(parsedAuth.username, expectedUsername) &&
        safeTimingEqual(parsedAuth.password, expectedPassword);

      switch (injectedFailure) {
        case '400':
          recordAndRespond(
            req,
            res,
            pathname,
            query,
            isAuthed,
            authName,
            400,
            makeErrorResponse('Injected 400 Bad Request', 'BAD_REQUEST'),
          );
          return;
        case '401':
          recordAndRespond(
            req,
            res,
            pathname,
            query,
            false,
            authName,
            401,
            makeErrorResponse('Injected 401 Unauthorized', 'UNAUTHORIZED'),
            { 'WWW-Authenticate': 'Basic realm="IBM On-Call Manager"' },
          );
          return;
        case '403':
          recordAndRespond(
            req,
            res,
            pathname,
            query,
            isAuthed,
            authName,
            403,
            makeErrorResponse(
              'Injected 403 Forbidden: API key lacks cem.incidents.list_incidents',
              'FORBIDDEN',
            ),
          );
          return;
        case '429':
          recordAndRespond(
            req,
            res,
            pathname,
            query,
            isAuthed,
            authName,
            429,
            makeErrorResponse('Injected 429 Too Many Requests', 'RATE_LIMITED'),
            { 'Retry-After': '5' },
          );
          return;
        case '500':
          recordAndRespond(
            req,
            res,
            pathname,
            query,
            isAuthed,
            authName,
            500,
            makeErrorResponse('Injected 500 Internal Server Error', 'INTERNAL_ERROR'),
          );
          return;
        case 'v2_404':
          recordAndRespond(
            req,
            res,
            pathname,
            query,
            isAuthed,
            authName,
            404,
            makeErrorResponse('Endpoint /api/incidentquery/v2 not found', 'NOT_FOUND'),
          );
          return;
        case 'v2_501':
          recordAndRespond(
            req,
            res,
            pathname,
            query,
            isAuthed,
            authName,
            501,
            makeErrorResponse('Endpoint /api/incidentquery/v2 not implemented', 'NOT_IMPLEMENTED'),
          );
          return;
      }
    }

    if (parsedAuth === null) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        false,
        null,
        401,
        makeErrorResponse('Missing or malformed Basic Authorization header', 'UNAUTHORIZED'),
        { 'WWW-Authenticate': 'Basic realm="IBM On-Call Manager"' },
      );
      return;
    }

    if (parsedAuth.username === 'forbidden' && !safeTimingEqual(expectedUsername, 'forbidden')) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        false,
        parsedAuth.username,
        403,
        makeErrorResponse(
          'Forbidden: API key lacks cem.incidents.list_incidents permission',
          'FORBIDDEN',
        ),
      );
      return;
    }

    const validCreds =
      safeTimingEqual(parsedAuth.username, expectedUsername) &&
      safeTimingEqual(parsedAuth.password, expectedPassword);

    if (!validCreds) {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        false,
        parsedAuth.username,
        401,
        makeErrorResponse('Invalid API key name or password', 'UNAUTHORIZED'),
        { 'WWW-Authenticate': 'Basic realm="IBM On-Call Manager"' },
      );
      return;
    }

    if (pathname.startsWith('/api/incimgmt/v1/')) {
      await handleIncimgmtPost(req, res, pathname, query, parsedAuth.username);
      return;
    }

    if (req.method !== 'GET') {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        parsedAuth.username,
        405,
        makeErrorResponse('Method not allowed', 'METHOD_NOT_ALLOWED'),
      );
      return;
    }

    if (pathname === '/api/incidentquery/v1/incidentattributes') {
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        parsedAuth.username,
        200,
        INCIDENT_ATTRIBUTES,
      );
      return;
    }

    if (pathname === '/api/incidentquery/v1/eventattributes') {
      recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 200, EVENT_ATTRIBUTES);
      return;
    }

    if (pathname === '/api/incidentquery/v2') {
      try {
        const filtered = queryFilteredIncidents(searchParams);
        const tokenParam = searchParams.get('next_page_token');
        let offset = 0;
        if (tokenParam !== null && tokenParam.length > 0) {
          const decodedOffset = decodePageToken(tokenParam);
          if (decodedOffset === null) {
            recordAndRespond(
              req,
              res,
              pathname,
              query,
              true,
              parsedAuth.username,
              400,
              makeErrorResponse(`Invalid next_page_token: "${tokenParam}"`, 'BAD_REQUEST'),
            );
            return;
          }
          offset = decodedOffset;
        }

        const pageIncidents = filtered.slice(offset, offset + pageSize);
        const nextOffset = offset + pageSize;
        const hasMore = nextOffset < filtered.length;
        const nextPageToken = hasMore ? encodePageToken(nextOffset) : undefined;
        const etag =
          offset === 0
            ? computeV2Etag(datasetRevision, v2ResponseKey, pageSize, searchParams)
            : undefined;

        if (etag !== undefined && matchesIfNoneMatch(req.headers['if-none-match'], etag)) {
          recordedRequests.push({
            method: req.method ?? 'GET',
            path: pathname,
            query,
            authorized: true,
            username: parsedAuth.username,
            statusCode: 304,
            timestamp: new Date().toISOString(),
          });
          sendNotModified(res, etag);
          return;
        }

        const payload =
          v2ResponseKey === 'matchedIncidents'
            ? {
                matchedIncidents: pageIncidents,
                hasMore,
                ...(nextPageToken !== undefined ? { nextPageToken } : {}),
              }
            : {
                incidents: pageIncidents,
                hasMore,
                ...(nextPageToken !== undefined ? { nextPageToken } : {}),
              };

        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          parsedAuth.username,
          200,
          payload,
          etag !== undefined ? { ETag: etag, 'Cache-Control': 'no-cache' } : undefined,
        );
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Bad query filter';
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          parsedAuth.username,
          400,
          makeErrorResponse(msg, 'BAD_FILTER'),
        );
      }
      return;
    }

    if (pathname === '/api/incidentquery/v1') {
      try {
        const filtered = queryFilteredIncidents(searchParams);
        const capped = filtered.slice(0, v1MaxResults);
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 200, capped);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Bad query filter';
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          parsedAuth.username,
          400,
          makeErrorResponse(msg, 'BAD_FILTER'),
        );
      }
      return;
    }

    const v1SubMatch = /^\/api\/incidentquery\/v1\/([^/]+)(?:\/(events|timeline))?$/.exec(pathname);
    if (v1SubMatch !== null) {
      const incidentId = v1SubMatch[1];
      const subResource = v1SubMatch[2];
      if (incidentId === undefined || !SWAGGER_UUID_V1_PATTERN.test(incidentId)) {
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          parsedAuth.username,
          400,
          makeErrorResponse(`Invalid incident UUID format: "${incidentId ?? ''}"`, 'INVALID_UUID'),
        );
        return;
      }

      const stored = store.get(incidentId);
      if (stored === undefined) {
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          parsedAuth.username,
          404,
          makeErrorResponse(`Incident not found: ${incidentId}`, 'NOT_FOUND'),
        );
        return;
      }

      if (subResource === 'events') {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 200, stored.events);
        return;
      }
      if (subResource === 'timeline') {
        recordAndRespond(
          req,
          res,
          pathname,
          query,
          true,
          parsedAuth.username,
          200,
          stored.timeline,
        );
        return;
      }
      recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 200, stored.incident);
      return;
    }

    if (pathname === '/api/groups/v1') {
      if (groupsForbidden) {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 403, {
          error: 'Forbidden: API key lacks public.groups permission',
        });
        return;
      }
      const usersAsObject = searchParams.get('usersObj') === 'true';
      const payload = groups.map((group) => formatGroupResponse(group, usersAsObject));
      recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 200, payload);
      return;
    }

    if (pathname.startsWith('/api/groups/v1/')) {
      if (groupsForbidden) {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 403, {
          error: 'Forbidden: API key lacks public.groups permission',
        });
        return;
      }
      const encodedTarget = pathname.slice('/api/groups/v1/'.length);
      if (encodedTarget.length === 0 || encodedTarget.includes('/')) {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 404, {
          error: 'Group not found',
        });
        return;
      }
      let decodedTarget: string;
      try {
        decodedTarget = decodeURIComponent(encodedTarget);
      } catch {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 400, {
          error: 'Invalid URL encoding in group identifier',
        });
        return;
      }
      const byId = searchParams.get('groupId') === 'true';
      const usersAsObject = searchParams.get('usersObj') === 'true';
      const matchedGroup = groups.find((group) =>
        byId ? group.id === decodedTarget : group.name === decodedTarget,
      );
      if (matchedGroup === undefined) {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 404, {
          error: 'Group not found',
        });
        return;
      }
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        parsedAuth.username,
        200,
        formatGroupResponse(matchedGroup, usersAsObject),
      );
      return;
    }

    if (pathname === '/api/users/v1') {
      if (usersForbidden) {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 403, {
          error: 'Forbidden: API key lacks public.users permission',
        });
        return;
      }
      const useGroupId = searchParams.get('groupId') === 'true';
      const payload = users.map((user) => formatUserResponse(user, groups, useGroupId));
      recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 200, payload);
      return;
    }

    if (pathname.startsWith('/api/users/v1/')) {
      if (usersForbidden) {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 403, {
          error: 'Forbidden: API key lacks public.users permission',
        });
        return;
      }
      const encodedTarget = pathname.slice('/api/users/v1/'.length);
      if (encodedTarget.length === 0 || encodedTarget.includes('/')) {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 404, {
          error: 'User not found',
        });
        return;
      }
      let decodedTarget: string;
      try {
        decodedTarget = decodeURIComponent(encodedTarget);
      } catch {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 400, {
          error: 'Invalid URL encoding in user identifier',
        });
        return;
      }
      const matchedUser = users.find((user) => user.id === decodedTarget);
      if (matchedUser === undefined) {
        recordAndRespond(req, res, pathname, query, true, parsedAuth.username, 404, {
          error: 'User not found',
        });
        return;
      }
      const useGroupId = searchParams.get('groupId') === 'true';
      recordAndRespond(
        req,
        res,
        pathname,
        query,
        true,
        parsedAuth.username,
        200,
        formatUserResponse(matchedUser, groups, useGroupId),
      );
      return;
    }

    recordAndRespond(
      req,
      res,
      pathname,
      query,
      true,
      parsedAuth.username,
      404,
      makeErrorResponse(`Endpoint not found: ${pathname}`, 'NOT_FOUND'),
    );
  };

  const server = http.createServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type, If-None-Match',
        'Access-Control-Expose-Headers': 'ETag',
        'Access-Control-Allow-Methods': 'GET, POST, PATCH, OPTIONS',
      });
      res.end();
      return;
    }

    const requestUrl = new URL(req.url ?? '/', `http://${host}`);
    const pathname = requestUrl.pathname;

    if (pathname.startsWith('/__control/')) {
      void handleControlRequest(req, res, pathname).catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : 'Internal control error';
        sendJson(res, 500, makeErrorResponse(msg, 'INTERNAL_ERROR'));
      });
      return;
    }

    void handleApiRequest(req, res, pathname, requestUrl.searchParams).catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : 'Internal server error';
      if (!res.headersSent) {
        sendJson(res, 500, makeErrorResponse(msg, 'INTERNAL_ERROR'));
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const address = server.address();
  if (address === null || typeof address === 'string') {
    throw new Error('Failed to resolve bound port for Mock OCM server');
  }

  const boundPort = address.port;
  baseUrl = `http://${host}:${String(boundPort)}`;

  seedInitialData(options.seedDefaultData ?? false);

  const close = (): Promise<void> =>
    new Promise((resolve, reject) => {
      server.closeAllConnections();
      server.close((err) => {
        if (err !== undefined) {
          reject(err);
          return;
        }
        resolve();
      });
    });

  return {
    url: baseUrl,
    port: boundPort,
    close,
    reset,
    injectIncident,
    updateIncident,
    setFailureMode,
    setV2ResponseKey,
    setGroups,
    setGroupsForbidden,
    getGroups: () => [...groups],
    setUsers,
    setUsersForbidden,
    getUsers: () => [...users],
    setEditIncidentsStatus,
    getUpdateRequests: () => [...recordedUpdateRequests],
    get lastUpdateRequests() {
      return [...recordedUpdateRequests];
    },
    getRequests: () => [...recordedRequests],
    getIncidents: () => Array.from(store.values(), (entry) => entry.incident),
    getDatasetRevision: () => datasetRevision,
  };
}

function getCliArgValue(args: readonly string[], flag: string): string | undefined {
  const index = args.indexOf(flag);
  if (index === -1) {
    return undefined;
  }
  return args[index + 1];
}

function isDirectCliInvocation(metaUrl: string): boolean {
  const entry = process.argv[1];
  if (entry === undefined || entry.length === 0) {
    return false;
  }
  const modulePath = fileURLToPath(metaUrl);
  const resolvedEntry = fs.existsSync(entry) ? fs.realpathSync(entry) : path.resolve(entry);
  const resolvedModule = fs.existsSync(modulePath)
    ? fs.realpathSync(modulePath)
    : path.resolve(modulePath);

  if (process.platform === 'win32') {
    return resolvedEntry.toLowerCase() === resolvedModule.toLowerCase();
  }
  return resolvedEntry === resolvedModule;
}

async function runCli(): Promise<void> {
  const args = process.argv.slice(2);
  const portArg = getCliArgValue(args, '--port') ?? process.env['OCM_MOCK_PORT'];
  const hostArg = getCliArgValue(args, '--host') ?? process.env['OCM_MOCK_HOST'];
  const usernameArg = getCliArgValue(args, '--username') ?? process.env['OCM_MOCK_USER'];
  const passwordArg = getCliArgValue(args, '--password') ?? process.env['OCM_MOCK_PASS'];
  const pageSizeArg = getCliArgValue(args, '--page-size') ?? process.env['OCM_MOCK_PAGE_SIZE'];
  const noSeed = args.includes('--no-seed');

  const parsedPort = portArg !== undefined ? Number.parseInt(portArg, 10) : 8443;
  const parsedPageSize = pageSizeArg !== undefined ? Number.parseInt(pageSizeArg, 10) : 50;

  const instance = await createMockOcmServer({
    port: Number.isNaN(parsedPort) ? 8443 : parsedPort,
    ...(hostArg !== undefined ? { host: hostArg } : {}),
    ...(usernameArg !== undefined ? { username: usernameArg } : {}),
    ...(passwordArg !== undefined ? { password: passwordArg } : {}),
    pageSize: Number.isNaN(parsedPageSize) ? 50 : parsedPageSize,
    seedDefaultData: !noSeed,
  });

  process.stdout.write(
    `[mock-ocm-server] Listening on ${instance.url} (incidents: ${String(instance.getIncidents().length)})\n`,
  );

  const shutdown = (): void => {
    void instance.close().then(() => {
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (isDirectCliInvocation(import.meta.url)) {
  void runCli();
}
