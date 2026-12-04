import { useMemo, useState } from 'react';
import {
  MAX_EVENT_FILTERS,
  validateEventFilters,
  validateFilterExpression,
} from '../../shared/filter-validator.js';
import { type BulkGroupEntry, parseBulkGroupInput } from '../../shared/group-bulk-parser.js';
import { evaluateRules, type RuleIncidentLike } from '../../shared/rule-engine.js';
import {
  buildEffectiveTeamAliases,
  getOwnRecordValue,
  isSafeRecordKey,
} from '../../shared/schemas.js';
import type {
  AlertRule,
  AlertRuleAction,
  AttributeSpec,
  CachedGroups,
  EventCombiner,
  ExtensionConfig,
  LocalIncidentRecord,
  OcmGroup,
  RuleCombinator,
  RuleCondition,
  RuleField,
  RuleGroup,
  RuleOperator,
} from '../../shared/types.js';
import { sendExtensionRequest } from '../runtime-client.js';

export interface FiltersTabProps {
  readonly config: ExtensionConfig;
  readonly incidentsById: Readonly<Record<string, LocalIncidentRecord>>;
  readonly cachedIncidentAttributes: readonly AttributeSpec[];
  readonly cachedEventAttributes: readonly AttributeSpec[];
  readonly cachedGroups: CachedGroups;
  readonly onChangeConfig: (updater: (prev: ExtensionConfig) => ExtensionConfig) => void;
  readonly onGroupsSynced: (cachedGroups: CachedGroups) => void;
}

const RULE_FIELDS: readonly { readonly value: RuleField; readonly label: string }[] = [
  { value: 'user', label: 'User (owner)' },
  { value: 'service', label: 'Service / Resource' },
  { value: 'priority', label: 'Priority (1–5)' },
  { value: 'team', label: 'Team / Group' },
  { value: 'state', label: 'Incident State' },
  { value: 'summary', label: 'Summary' },
  { value: 'eventSources', label: 'Event Source' },
  { value: 'severity', label: 'Event Severity (10–100)' },
  { value: 'flapping', label: 'Flapping' },
];

const RULE_OPERATORS: readonly { readonly value: RuleOperator; readonly label: string }[] = [
  { value: 'is', label: 'is' },
  { value: 'is_not', label: 'is not' },
  { value: 'contains', label: 'contains' },
  { value: 'not_contains', label: 'does not contain' },
  { value: 'starts_with', label: 'starts with' },
  { value: 'fuzzy', label: 'fuzzy' },
  { value: 'regex', label: 'regex' },
  { value: '<=', label: '<=' },
  { value: '>=', label: '>=' },
  { value: 'in', label: 'in (csv)' },
  { value: 'not_in', label: 'not in (csv)' },
];

type ActionPresetKey = 'p1_siren_window' | 'urgent_chime' | 'toast_only' | 'suppress';

const ACTION_PRESETS: readonly { readonly key: ActionPresetKey; readonly label: string }[] = [
  { key: 'p1_siren_window', label: 'P1 Siren + Focus' },
  { key: 'urgent_chime', label: 'Urgent Chime' },
  { key: 'toast_only', label: 'Notification Only' },
  { key: 'suppress', label: 'Suppress / Mute' },
];

interface SamplePreviewIncident extends RuleIncidentLike {
  readonly displayId: string;
  readonly serviceLabel: string;
}

const SAMPLE_PREVIEW_INCIDENTS: readonly SamplePreviewIncident[] = [
  {
    id: 'a8f12e40-771b-11ef-9c21-0242ac120001',
    displayId: 'INC-94821',
    priority: 1,
    state: 'assignedToTeam',
    owner: '-',
    team: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
    summary:
      'Primary Checkout PostgreSQL write connection pool exhausted across eu-de-az2 causing HTTP 503 failures',
    eventSources: ['Prometheus', 'Envoy'],
    serviceLabel: 'checkout-db',
    resource: { name: 'prod-checkout-db-01', service: 'checkout-db', application: 'checkout' },
    cachedEvents: [
      {
        summary: 'pgbouncer_pool_waiting_clients > 250 on prod-checkout-db-01',
        severity: 100,
        flapping: true,
        resource: { name: 'prod-checkout-db-01', service: 'checkout-db' },
      },
    ],
  },
  {
    id: 'b2c41d90-771b-11ef-9c21-0242ac120002',
    displayId: 'INC-94819',
    priority: 2,
    state: 'assignedToIndividual',
    owner: 'john.doe',
    team: 'devops',
    summary: 'Kafka consumer lag on billing-settlement-eu exceeding 45,000 messages',
    eventSources: ['Alertmanager'],
    serviceLabel: 'billing-kafka',
    resource: { name: 'kafka-eu-broker-03', service: 'billing-kafka', application: 'billing' },
    cachedEvents: [
      {
        summary: 'billing-worker-v3 consumer lag = 48,210 (> 25k)',
        severity: 80,
        flapping: false,
        resource: { name: 'kafka-eu-broker-03', service: 'billing-kafka' },
      },
    ],
  },
  {
    id: 'c3d82f10-771b-11ef-9c21-0242ac120003',
    displayId: 'INC-94811',
    priority: 2,
    state: 'inProgress',
    owner: 'jane.doe',
    team: 'devops',
    summary: 'TLS certificate expiring in 48h for webhook-relay.example.com',
    eventSources: ['Cert-Manager'],
    serviceLabel: 'webhook-relay',
    resource: { name: 'webhook-relay', service: 'webhook-relay' },
    cachedEvents: [
      {
        summary: 'x509 cert expires in 47h 18m on webhook-relay',
        severity: 60,
        flapping: false,
        resource: { name: 'webhook-relay' },
      },
    ],
  },
  {
    id: 'd4e93a20-771b-11ef-9c21-0242ac120004',
    displayId: 'INC-94798',
    priority: 4,
    state: 'assignedToTeam',
    owner: 'john.doe',
    team: 'a4f98e10-771b-11ef-9c21-0242ac12c210',
    summary: 'Elevated Redis key evictions on staging-cache-session-02 in eu-de',
    eventSources: ['Datadog'],
    serviceLabel: 'staging-redis',
    resource: { name: 'staging-cache-session-02', service: 'staging-redis' },
    cachedEvents: [
      {
        summary: 'Redis evicted_keys/s > 1200 on staging-cache-session-02',
        severity: 40,
        flapping: false,
        resource: { name: 'staging-cache-session-02', service: 'staging-redis' },
      },
    ],
  },
];

function isGroupNode(node: RuleCondition | RuleGroup): node is RuleGroup {
  if (node.kind === 'group') {
    return true;
  }
  if (node.kind === 'condition') {
    return false;
  }
  return 'combinator' in node;
}

function normalizeCombinator(combinator: RuleCombinator): 'ALL' | 'ANY' {
  return combinator === 'ALL' || combinator === 'AND' ? 'ALL' : 'ANY';
}

function getGroupChildren(group: RuleGroup): readonly (RuleCondition | RuleGroup)[] {
  if (group.items !== undefined) {
    return group.items;
  }
  const combined: (RuleCondition | RuleGroup)[] = [];
  if (group.conditions !== undefined) {
    combined.push(...group.conditions);
  }
  if (group.groups !== undefined) {
    combined.push(...group.groups);
  }
  return combined;
}

function normalizeGroup(group: RuleGroup): RuleGroup {
  const children = getGroupChildren(group).map((child) =>
    isGroupNode(child) ? normalizeGroup(child) : { ...child, kind: 'condition' as const },
  );
  return {
    kind: 'group',
    ...(group.id !== undefined ? { id: group.id } : {}),
    combinator: normalizeCombinator(group.combinator),
    ...(group.negate !== undefined ? { negate: group.negate } : {}),
    items: children,
  };
}

function getRootGroup(rule: AlertRule): RuleGroup {
  const raw = rule.rootGroup ?? rule.group;
  if (raw === undefined) {
    return { kind: 'group', combinator: 'ALL', items: [] };
  }
  return normalizeGroup(raw);
}

function actionToPresetKey(action: AlertRuleAction): ActionPresetKey {
  if (action.type === 'suppress') {
    return 'suppress';
  }
  if (action.profile === 'p1_siren' || action.focusWindow === true) {
    return 'p1_siren_window';
  }
  if (action.sound === false || action.profile === 'p4_ping' || action.profile === 'p5_subtle') {
    return 'toast_only';
  }
  return 'urgent_chime';
}

function presetKeyToAction(preset: ActionPresetKey): AlertRuleAction {
  switch (preset) {
    case 'p1_siren_window':
      return {
        type: 'alert',
        profile: 'p1_siren',
        focusWindow: true,
        notify: true,
        sound: true,
      };
    case 'urgent_chime':
      return {
        type: 'alert',
        profile: 'p2_urgent',
        focusWindow: false,
        notify: true,
        sound: true,
      };
    case 'toast_only':
      return {
        type: 'alert',
        profile: 'p4_ping',
        focusWindow: false,
        notify: true,
        sound: false,
      };
    case 'suppress':
      return {
        type: 'suppress',
        profile: 'none',
        focusWindow: false,
        notify: false,
        sound: false,
      };
  }
}

function formatRuleValue(value: RuleCondition['value']): string {
  if (Array.isArray(value)) {
    return value.map((item) => String(item)).join(', ');
  }
  return String(value);
}

function getPlaceholderForField(field: RuleField): string {
  switch (field) {
    case 'user':
      return 'e.g. john.doe or -';
    case 'service':
      return 'e.g. checkout-db';
    case 'priority':
      return 'e.g. 2';
    case 'team':
      return 'e.g. Payments SRE';
    case 'state':
      return 'e.g. assignedToTeam';
    case 'summary':
      return 'e.g. 503 or connection pool';
    case 'eventSources':
      return 'e.g. Prometheus';
    case 'severity':
      return 'e.g. 80';
    case 'flapping':
      return 'true or false';
  }
}

function createConditionId(): string {
  return `cond-${String(Date.now())}-${Math.random().toString(36).slice(2, 7)}`;
}

function createGroupId(): string {
  return `grp-${String(Date.now())}-${Math.random().toString(36).slice(2, 7)}`;
}

function createDefaultCondition(): RuleCondition {
  return {
    kind: 'condition',
    id: createConditionId(),
    field: 'service',
    operator: 'contains',
    value: '',
  };
}

interface RuleGroupEditorProps {
  readonly group: RuleGroup;
  readonly ruleIndex: number;
  readonly depth: number;
  readonly pathPrefix: string;
  readonly onChangeGroup: (nextGroup: RuleGroup) => void;
  readonly onRemoveSelf?: (() => void) | undefined;
}

function RuleGroupEditor({
  group,
  ruleIndex,
  depth,
  pathPrefix,
  onChangeGroup,
  onRemoveSelf,
}: RuleGroupEditorProps) {
  const children = getGroupChildren(group);
  const combinator = normalizeCombinator(group.combinator);
  const combSelectId = `${pathPrefix}-comb`;

  const updateChild = (idx: number, nextChild: RuleCondition | RuleGroup): void => {
    const nextItems = children.map((item, i) => (i === idx ? nextChild : item));
    onChangeGroup({ ...group, kind: 'group', combinator, items: nextItems });
  };

  const removeChild = (idx: number): void => {
    const nextItems = children.filter((_, i) => i !== idx);
    onChangeGroup({ ...group, kind: 'group', combinator, items: nextItems });
  };

  const addCondition = (): void => {
    const nextItems = [...children, createDefaultCondition()];
    onChangeGroup({ ...group, kind: 'group', combinator, items: nextItems });
  };

  const addNestedGroup = (): void => {
    const nested: RuleGroup = {
      kind: 'group',
      id: createGroupId(),
      combinator: combinator === 'ALL' ? 'ANY' : 'ALL',
      items: [createDefaultCondition()],
    };
    const nextItems = [...children, nested];
    onChangeGroup({ ...group, kind: 'group', combinator, items: nextItems });
  };

  return (
    <div
      className={depth > 0 ? 'ml-3 pl-3 py-2 border-l space-y-2' : 'space-y-2'}
      style={depth > 0 ? { borderColor: 'var(--ext-hairline-strong)' } : undefined}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <label htmlFor={combSelectId} style={{ color: 'var(--ext-muted)' }}>
            {depth === 0 ? 'Match' : 'Nested Group'}
          </label>
          <select
            id={combSelectId}
            aria-label={
              depth === 0
                ? `Rule ${String(ruleIndex + 1)} combinator`
                : `Nested group combinator (${pathPrefix})`
            }
            value={combinator}
            onChange={(e) => {
              const nextComb: 'ALL' | 'ANY' = e.target.value === 'ANY' ? 'ANY' : 'ALL';
              onChangeGroup({ ...group, kind: 'group', combinator: nextComb, items: children });
            }}
            className="px-2 py-0.5 rounded-[4px] font-mono-ops text-xs border outline-none"
            style={{
              background: 'var(--ext-surface-2)',
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          >
            <option value="ALL">Match ALL (AND)</option>
            <option value="ANY">Match ANY (OR)</option>
          </select>

          <label
            className="inline-flex items-center gap-1 cursor-pointer text-xs"
            style={{ color: 'var(--ext-muted)' }}
          >
            <input
              type="checkbox"
              checked={group.negate === true}
              aria-label={`Invert group (${pathPrefix})`}
              onChange={(e) => {
                onChangeGroup({
                  ...group,
                  kind: 'group',
                  combinator,
                  items: children,
                  negate: e.target.checked,
                });
              }}
            />
            <span>NOT</span>
          </label>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={addCondition}
            className="text-xs underline cursor-pointer"
            style={{ color: 'var(--ext-fg-2)' }}
          >
            + Condition
          </button>
          {depth < 3 && (
            <button
              type="button"
              onClick={addNestedGroup}
              className="text-xs underline cursor-pointer"
              style={{ color: 'var(--ext-muted)' }}
            >
              + Nested Group
            </button>
          )}
          {onRemoveSelf !== undefined && (
            <button
              type="button"
              onClick={onRemoveSelf}
              className="text-xs cursor-pointer"
              style={{ color: 'var(--ext-muted)' }}
            >
              Remove Group
            </button>
          )}
        </div>
      </div>

      {children.length === 0 ? (
        <div className="text-xs font-mono-ops py-1" style={{ color: 'var(--ext-muted)' }}>
          Empty group — add a condition to match incidents.
        </div>
      ) : (
        <div className="space-y-1.5">
          {children.map((child, idx) => {
            const childPath = `${pathPrefix}-${String(idx)}`;
            if (isGroupNode(child)) {
              return (
                <RuleGroupEditor
                  key={child.id ?? childPath}
                  group={child}
                  ruleIndex={ruleIndex}
                  depth={depth + 1}
                  pathPrefix={childPath}
                  onChangeGroup={(nextSub) => {
                    updateChild(idx, nextSub);
                  }}
                  onRemoveSelf={() => {
                    removeChild(idx);
                  }}
                />
              );
            }

            const condKey = child.id ?? childPath;
            return (
              <div key={condKey} className="flex flex-wrap items-center gap-1.5">
                <select
                  aria-label={`Condition field (${childPath})`}
                  value={child.field}
                  onChange={(e) => {
                    updateChild(idx, { ...child, field: e.target.value as RuleField });
                  }}
                  className="px-2 py-1 rounded-[4px] text-xs border outline-none"
                  style={{
                    background: 'var(--ext-input)',
                    borderColor: 'var(--ext-hairline-strong)',
                    color: 'var(--ext-fg)',
                  }}
                >
                  {RULE_FIELDS.map((f) => (
                    <option key={f.value} value={f.value}>
                      {f.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label={`Condition operator (${childPath})`}
                  value={child.operator}
                  onChange={(e) => {
                    updateChild(idx, { ...child, operator: e.target.value as RuleOperator });
                  }}
                  className="px-2 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                  style={{
                    background: 'var(--ext-input)',
                    borderColor: 'var(--ext-hairline-strong)',
                    color: 'var(--ext-fg)',
                  }}
                >
                  {RULE_OPERATORS.map((op) => (
                    <option key={op.value} value={op.value}>
                      {op.label}
                    </option>
                  ))}
                </select>

                <input
                  type="text"
                  aria-label={`Condition value (${childPath})`}
                  value={formatRuleValue(child.value)}
                  placeholder={getPlaceholderForField(child.field)}
                  onChange={(e) => {
                    updateChild(idx, { ...child, value: e.target.value });
                  }}
                  className="flex-1 min-w-[130px] px-2 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                  style={{
                    background: 'var(--ext-input)',
                    borderColor: 'var(--ext-hairline-strong)',
                    color: 'var(--ext-fg)',
                  }}
                />

                <button
                  type="button"
                  onClick={() => {
                    removeChild(idx);
                  }}
                  aria-label={`Remove condition ${String(idx + 1)}`}
                  className="px-1.5 py-1 rounded-[4px] text-xs cursor-pointer"
                  style={{ color: 'var(--ext-muted)' }}
                >
                  ✕
                </button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

interface AliasRow {
  readonly groupId: string;
  readonly alias: string;
}

export type GroupIdKind = 'default_queue' | 'uuid' | 'name' | 'invalid';

const STANDARD_UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Classifies an IBM OCM team group identifier or legacy group name.
 */
export function classifyGroupId(raw: string): GroupIdKind {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.includes("'") ||
    trimmed.includes('"') ||
    hasControlChars(trimmed)
  ) {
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

function getGroupKindLabel(kind: GroupIdKind): string {
  switch (kind) {
    case 'default_queue':
      return 'Queue';
    case 'uuid':
      return 'UUID';
    case 'name':
      return 'Name';
    case 'invalid':
      return 'Invalid';
  }
}

interface FilterPreset {
  readonly label: string;
  readonly expression: string;
}

const INCIDENT_FILTER_PRESETS: readonly FilterPreset[] = [
  { label: 'Active only', expression: "state != 'closed' and state != 'resolved'" },
  { label: 'P1 & P2', expression: 'priority == 1 or priority == 2' },
  {
    label: 'P1 active',
    expression: "priority == 1 and state != 'closed' and state != 'resolved'",
  },
  { label: 'Unassigned', expression: "state == 'unassigned'" },
];

const FALLBACK_INCIDENT_ATTRIBUTES: readonly AttributeSpec[] = [
  {
    name: 'state',
    attribute: 'state',
    type: 'string',
    operators: ['==', '!=', 'in', 'not in'],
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
    name: 'priority',
    attribute: 'priority',
    type: 'number',
    operators: ['==', '!=', '<=', '>='],
    values: ['1', '2', '3', '4', '5'],
  },
  {
    name: 'team',
    attribute: 'team',
    type: 'string',
    operators: ['==', '!=', 'in', 'not in'],
  },
  {
    name: 'owner',
    attribute: 'owner',
    type: 'string',
    operators: ['==', '!=', 'in', 'not in'],
  },
  {
    name: 'lastChanged',
    attribute: 'lastChanged',
    type: 'string',
    operators: ['>=', '<='],
  },
  {
    name: 'assignedBy',
    attribute: 'assignedBy',
    type: 'string',
    operators: ['==', '!='],
  },
];

interface IbmCheckFeedback {
  readonly loading: boolean;
  readonly ok?: boolean;
  readonly message?: string;
}

function getNonEmptyGroupId(group: OcmGroup): string {
  return group.id !== undefined ? group.id.trim() : '';
}

function getGroupDisplayLabel(group: OcmGroup): string {
  const trimmedLabel = group.label?.trim();
  return trimmedLabel !== undefined && trimmedLabel.length > 0 ? trimmedLabel : group.name;
}

function findCachedGroup(query: string, groups: readonly OcmGroup[]): OcmGroup | undefined {
  const trimmed = query.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  const lower = trimmed.toLowerCase();
  return (
    groups.find((g) => getNonEmptyGroupId(g).toLowerCase() === lower) ??
    groups.find((g) => g.name.trim().toLowerCase() === lower) ??
    groups.find((g) => g.label?.trim().toLowerCase() === lower)
  );
}

function upsertGroupInCache(
  cached: CachedGroups,
  resolved: OcmGroup,
): { readonly next: CachedGroups; readonly changed: boolean } {
  const resolvedIdLower = getNonEmptyGroupId(resolved).toLowerCase();
  const resolvedNameLower = resolved.name.trim().toLowerCase();
  const existingIndex = cached.groups.findIndex((g) => {
    const existingIdLower = getNonEmptyGroupId(g).toLowerCase();
    if (resolvedIdLower.length > 0 && existingIdLower === resolvedIdLower) {
      return true;
    }
    return g.name.trim().toLowerCase() === resolvedNameLower;
  });

  if (existingIndex < 0) {
    return {
      next: {
        ...cached,
        groups: [...cached.groups, resolved],
      },
      changed: true,
    };
  }

  const existing = cached.groups[existingIndex];
  if (
    existing !== undefined &&
    existing.id === resolved.id &&
    existing.name === resolved.name &&
    existing.label === resolved.label &&
    (existing.users?.length ?? 0) === (resolved.users?.length ?? 0)
  ) {
    return { next: cached, changed: false };
  }

  return {
    next: {
      ...cached,
      groups: cached.groups.map((g, i) => (i === existingIndex ? resolved : g)),
    },
    changed: true,
  };
}

function aliasRowsToRecord(rows: readonly AliasRow[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const row of rows) {
    const k = row.groupId.trim();
    if (k.length > 0) {
      out[k] = row.alias;
    }
  }
  return out;
}

/**
 * Alert Filters Tab: Mix-and-Match Boolean Rule Builder, Live Evaluation Preview,
 * Stage 1 IBM Swagger Syntax Linter, and Team Alias Map.
 */
export function FiltersTab({
  config,
  incidentsById,
  cachedIncidentAttributes,
  cachedEventAttributes,
  cachedGroups,
  onChangeConfig,
  onGroupsSynced,
}: FiltersTabProps) {
  const [forceSamplePreview, setForceSamplePreview] = useState<boolean>(false);
  const [newAliasGroupId, setNewAliasGroupId] = useState<string>('');
  const [newAliasName, setNewAliasName] = useState<string>('');
  const [aliasManuallyEdited, setAliasManuallyEdited] = useState<boolean>(false);
  const [isResolvingAlias, setIsResolvingAlias] = useState<boolean>(false);
  const [addAliasFeedback, setAddAliasFeedback] = useState<{
    readonly tone: 'ok' | 'warn' | 'error';
    readonly message: string;
  } | null>(null);
  const [showBulkImport, setShowBulkImport] = useState<boolean>(false);
  const [bulkGroupText, setBulkGroupText] = useState<string>('');
  const [isBulkResolving, setIsBulkResolving] = useState<boolean>(false);
  const [bulkImportFeedback, setBulkImportFeedback] = useState<{
    readonly tone: 'ok' | 'warn';
    readonly message: string;
  } | null>(null);
  const [showAttrRef, setShowAttrRef] = useState<boolean>(false);
  const [showSyncedGroups, setShowSyncedGroups] = useState<boolean>(false);
  const [isSyncingGroups, setIsSyncingGroups] = useState<boolean>(false);
  const [syncGroupsFeedback, setSyncGroupsFeedback] = useState<{
    readonly ok: boolean;
    readonly warn?: boolean;
    readonly message: string;
  } | null>(null);
  const [isTestingIbmFilter, setIsTestingIbmFilter] = useState<boolean>(false);
  const [ibmFilterStatus, setIbmFilterStatus] = useState<{
    readonly ok: boolean;
    readonly message: string;
  } | null>(null);
  const [groupCheckStatus, setGroupCheckStatus] = useState<
    Readonly<Record<string, IbmCheckFeedback>>
  >({});

  const loadedPreviewIncidents: readonly SamplePreviewIncident[] = useMemo(() => {
    const records = Object.values(incidentsById);
    return records.map((rec) => ({
      id: rec.incident.id,
      displayId:
        rec.incident.displayId.length > 0 ? rec.incident.displayId : rec.incident.id.slice(0, 8),
      priority: rec.incident.priority,
      state: rec.incident.state,
      owner: rec.incident.owner,
      ...(rec.incident.closedOwner !== undefined ? { closedOwner: rec.incident.closedOwner } : {}),
      team: rec.incident.team,
      ...(rec.incident.closedTeam !== undefined ? { closedTeam: rec.incident.closedTeam } : {}),
      summary: rec.incident.summary,
      eventSources: rec.incident.eventSources,
      ...(rec.incident.resource !== undefined ? { resource: rec.incident.resource } : {}),
      ...(rec.cachedEvents !== undefined ? { cachedEvents: rec.cachedEvents } : {}),
      serviceLabel:
        rec.incident.resource?.service ??
        rec.incident.resource?.name ??
        rec.incident.eventSources[0] ??
        'service',
    }));
  }, [incidentsById]);

  const effectiveTeamAliases = useMemo(
    () => buildEffectiveTeamAliases(cachedGroups.groups, config.teamAliases),
    [cachedGroups.groups, config.teamAliases],
  );

  const usingSamples = forceSamplePreview || loadedPreviewIncidents.length === 0;
  const previewIncidents = usingSamples ? SAMPLE_PREVIEW_INCIDENTS : loadedPreviewIncidents;

  const previewResults = useMemo(() => {
    return previewIncidents.map((inc) => {
      const evaluation = evaluateRules(inc, config.alertRules, {
        ...(inc.cachedEvents !== undefined ? { events: inc.cachedEvents } : {}),
        teamAliases: effectiveTeamAliases,
      });
      return { incident: inc, evaluation };
    });
  }, [previewIncidents, config.alertRules, effectiveTeamAliases]);

  const matchedCount = useMemo(
    () => previewResults.filter((item) => item.evaluation.matched).length,
    [previewResults],
  );

  const incidentFilterValidation = useMemo(() => {
    return validateFilterExpression(config.serverIncidentFilter, {
      allowEmpty: true,
      ...(cachedIncidentAttributes.length > 0 ? { attributes: cachedIncidentAttributes } : {}),
    });
  }, [config.serverIncidentFilter, cachedIncidentAttributes]);

  const eventFilterValidation = useMemo(() => {
    return validateEventFilters(config.eventFilters, config.eventCombiner, {
      ...(cachedEventAttributes.length > 0 ? { attributes: cachedEventAttributes } : {}),
    });
  }, [config.eventFilters, config.eventCombiner, cachedEventAttributes]);

  const aliasEntries = useMemo(
    () => Object.entries(config.teamAliases).map(([groupId, alias]) => ({ groupId, alias })),
    [config.teamAliases],
  );

  const observedTeams = useMemo(() => {
    const counts = new Map<string, number>();
    for (const record of Object.values(incidentsById)) {
      const t1 = record.incident.team.trim();
      if (t1.length > 0) {
        counts.set(t1, (counts.get(t1) ?? 0) + 1);
      }
      const t2 = record.incident.closedTeam?.trim();
      if (t2 !== undefined && t2.length > 0) {
        counts.set(t2, (counts.get(t2) ?? 0) + 1);
      }
    }

    const enumValues = new Set<string>();
    const teamSpec = cachedIncidentAttributes.find((spec) => spec.name === 'team');
    for (const v of teamSpec?.values ?? []) {
      const trimmed = v.trim();
      if (trimmed.length > 0) {
        enumValues.add(trimmed);
      }
    }

    const mappedKeys = new Set(Object.keys(config.teamAliases).map((k) => k.trim()));
    const unmappedSet = new Set<string>();
    for (const k of counts.keys()) {
      if (!mappedKeys.has(k) && classifyGroupId(k) !== 'invalid') {
        unmappedSet.add(k);
      }
    }
    for (const k of enumValues) {
      if (!mappedKeys.has(k) && classifyGroupId(k) !== 'invalid') {
        unmappedSet.add(k);
      }
    }

    return {
      counts,
      enumValues,
      unmapped: Array.from(unmappedSet),
    };
  }, [incidentsById, cachedIncidentAttributes, config.teamAliases]);

  const referenceAttributes = useMemo(
    () =>
      cachedIncidentAttributes.length > 0 ? cachedIncidentAttributes : FALLBACK_INCIDENT_ATTRIBUTES,
    [cachedIncidentAttributes],
  );

  const handleAddRule = (): void => {
    const nextIndex = config.alertRules.length + 1;
    const newRule: AlertRule = {
      id: `rule-${String(Date.now())}-${String(nextIndex)}`,
      name: `Custom Rule #${String(nextIndex)}`,
      enabled: true,
      rootGroup: {
        kind: 'group',
        id: createGroupId(),
        combinator: 'ALL',
        items: [
          {
            kind: 'condition',
            id: createConditionId(),
            field: 'priority',
            operator: '<=',
            value: '2',
          },
        ],
      },
      action: presetKeyToAction('urgent_chime'),
    };
    onChangeConfig((prev) => ({
      ...prev,
      alertRules: [...prev.alertRules, newRule],
    }));
  };

  const updateRule = (index: number, updater: (rule: AlertRule) => AlertRule): void => {
    onChangeConfig((prev) => ({
      ...prev,
      alertRules: prev.alertRules.map((rule, i) => (i === index ? updater(rule) : rule)),
    }));
  };

  const deleteRule = (index: number): void => {
    onChangeConfig((prev) => ({
      ...prev,
      alertRules: prev.alertRules.filter((_, i) => i !== index),
    }));
  };

  const moveRule = (index: number, delta: -1 | 1): void => {
    onChangeConfig((prev) => {
      const target = index + delta;
      if (target < 0 || target >= prev.alertRules.length) {
        return prev;
      }
      const copy = [...prev.alertRules];
      const current = copy[index];
      const swapped = copy[target];
      if (current === undefined || swapped === undefined) {
        return prev;
      }
      copy[index] = swapped;
      copy[target] = current;
      return { ...prev, alertRules: copy };
    });
  };

  const handleAddEventFilter = (): void => {
    if (config.eventFilters.length >= MAX_EVENT_FILTERS) {
      return;
    }
    onChangeConfig((prev) => ({
      ...prev,
      eventFilters: [...prev.eventFilters, ''],
    }));
  };

  const handleUpdateEventFilter = (idx: number, val: string): void => {
    onChangeConfig((prev) => ({
      ...prev,
      eventFilters: prev.eventFilters.map((item, i) => (i === idx ? val : item)),
    }));
  };

  const handleRemoveEventFilter = (idx: number): void => {
    onChangeConfig((prev) => ({
      ...prev,
      eventFilters: prev.eventFilters.filter((_, i) => i !== idx),
    }));
  };

  const resolvedLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const group of cachedGroups.groups) {
      const display = getGroupDisplayLabel(group);
      map.set(group.name, display);
      const groupId = getNonEmptyGroupId(group);
      if (groupId.length > 0) {
        map.set(groupId, display);
      }
      if (group.label !== undefined && group.label.trim().length > 0) {
        map.set(group.label.trim(), display);
      }
    }
    return map;
  }, [cachedGroups.groups]);

  const syncResolvedGroupToCache = (resolved: OcmGroup): void => {
    const { next, changed } = upsertGroupInCache(cachedGroups, resolved);
    if (changed) {
      onGroupsSynced(next);
    }
  };

  const handleNewGroupIdChange = (raw: string): void => {
    setNewAliasGroupId(raw);
    if (!aliasManuallyEdited) {
      const matched = findCachedGroup(raw, cachedGroups.groups);
      if (matched !== undefined) {
        setNewAliasName(getGroupDisplayLabel(matched));
        return;
      }
      const kind = classifyGroupId(raw);
      setNewAliasName(kind === 'name' ? raw.trim() : '');
    }
  };

  const handleNewAliasNameChange = (raw: string): void => {
    setNewAliasName(raw);
    setAliasManuallyEdited(raw.trim().length > 0);
  };

  const commitNewAlias = (key: string, alias: string): void => {
    onChangeConfig((prev) => ({
      ...prev,
      teamAliases: {
        ...prev.teamAliases,
        [key]: alias,
      },
    }));
    setNewAliasGroupId('');
    setNewAliasName('');
    setAliasManuallyEdited(false);
  };

  const bulkParsed = useMemo(() => parseBulkGroupInput(bulkGroupText), [bulkGroupText]);
  const bulkTotalComments = bulkParsed.commentLineCount + bulkParsed.inlineCommentCount;

  const BULK_RESOLVE_CHUNK_SIZE = 4;

  const requestResolveGroup = async (
    query: string,
    byId: boolean,
  ): Promise<{
    readonly group?: OcmGroup;
    readonly httpStatus?: number;
    readonly error?: string;
  }> => {
    const res = await sendExtensionRequest({ type: 'RESOLVE_GROUP', query, byId });
    if (!res.ok) {
      return { error: res.error };
    }
    if (res.type === 'RESOLVE_GROUP') {
      if (res.found && res.group !== undefined) {
        return { group: res.group, httpStatus: res.httpStatus };
      }
      return {
        httpStatus: res.httpStatus,
        error: res.message,
      };
    }
    return {};
  };

  const resolveGroupLive = async (
    query: string,
    byId: boolean,
  ): Promise<{
    readonly group?: OcmGroup;
    readonly httpStatus?: number;
    readonly error?: string;
  }> => {
    setIsResolvingAlias(true);
    try {
      return await requestResolveGroup(query, byId);
    } finally {
      setIsResolvingAlias(false);
    }
  };

  interface BulkResolvedItem {
    readonly key: string;
    readonly alias: string;
    readonly resolvedToGuid: boolean;
    readonly group?: OcmGroup;
  }

  const resolveSingleBulkEntry = async (entry: BulkGroupEntry): Promise<BulkResolvedItem> => {
    if (entry.kind === 'default_queue') {
      return {
        key: '-',
        alias: entry.customAlias ?? 'Default Queue',
        resolvedToGuid: false,
      };
    }

    const cachedMatch = findCachedGroup(entry.query, cachedGroups.groups);
    const cachedGuid = cachedMatch !== undefined ? getNonEmptyGroupId(cachedMatch) : '';
    if (cachedMatch !== undefined && (entry.kind === 'uuid' || cachedGuid.length > 0)) {
      const targetKey = cachedGuid.length > 0 ? cachedGuid : entry.query;
      return {
        key: targetKey,
        alias: entry.customAlias ?? getGroupDisplayLabel(cachedMatch),
        resolvedToGuid: cachedGuid.length > 0,
      };
    }

    const live = await requestResolveGroup(entry.query, entry.kind === 'uuid');
    if (live.group !== undefined) {
      const resolvedGuid = getNonEmptyGroupId(live.group);
      if (resolvedGuid.length > 0) {
        return {
          key: resolvedGuid,
          alias: entry.customAlias ?? getGroupDisplayLabel(live.group),
          resolvedToGuid: true,
          group: live.group,
        };
      }
      return {
        key: entry.query,
        alias: entry.customAlias ?? getGroupDisplayLabel(live.group),
        resolvedToGuid: false,
        group: live.group,
      };
    }

    return {
      key: entry.query,
      alias: entry.customAlias ?? entry.query,
      resolvedToGuid: false,
    };
  };

  const handleBulkResolveAndAdd = async (): Promise<void> => {
    const entries = bulkParsed.entries;
    const totalComments = bulkTotalComments;
    const invalidLines = bulkParsed.invalidLines;
    if (entries.length === 0) {
      return;
    }

    setIsBulkResolving(true);
    setBulkImportFeedback(null);
    try {
      const resolvedItems: BulkResolvedItem[] = [];
      for (let i = 0; i < entries.length; i += BULK_RESOLVE_CHUNK_SIZE) {
        const chunk = entries.slice(i, i + BULK_RESOLVE_CHUNK_SIZE);
        const chunkResults = await Promise.all(chunk.map((entry) => resolveSingleBulkEntry(entry)));
        resolvedItems.push(...chunkResults);
      }

      let resolvedCount = 0;
      let fallbackCount = 0;
      let nextCache = cachedGroups;
      let cacheChanged = false;

      for (const item of resolvedItems) {
        if (item.resolvedToGuid) {
          resolvedCount += 1;
        } else {
          fallbackCount += 1;
        }
        if (item.group !== undefined) {
          const upserted = upsertGroupInCache(nextCache, item.group);
          if (upserted.changed) {
            nextCache = upserted.next;
            cacheChanged = true;
          }
        }
      }

      if (cacheChanged) {
        onGroupsSynced(nextCache);
      }

      onChangeConfig((prev) => {
        const nextAliases = { ...prev.teamAliases };
        for (const item of resolvedItems) {
          nextAliases[item.key] = item.alias;
        }
        return { ...prev, teamAliases: nextAliases };
      });

      setBulkGroupText(
        invalidLines.length > 0 ? invalidLines.map((item) => item.raw).join('\n') : '',
      );

      const breakdown: string[] = [];
      if (resolvedCount > 0) {
        breakdown.push(`${String(resolvedCount)} resolved to GUID`);
      }
      if (fallbackCount > 0) {
        breakdown.push(`${String(fallbackCount)} stored as name`);
      }
      const breakdownSuffix = breakdown.length > 0 ? ` (${breakdown.join(', ')})` : '';
      const commentsSuffix =
        totalComments > 0
          ? ` · ${String(totalComments)} ${totalComments === 1 ? 'comment' : 'comments'} ignored`
          : '';
      const invalidSuffix =
        invalidLines.length > 0
          ? ` · ${String(invalidLines.length)} invalid ${invalidLines.length === 1 ? 'line' : 'lines'} kept`
          : '';

      setBulkImportFeedback({
        tone: fallbackCount > 0 && resolvedCount === 0 ? 'warn' : 'ok',
        message: `Added ${String(resolvedItems.length)} ${resolvedItems.length === 1 ? 'group' : 'groups'}${breakdownSuffix}${commentsSuffix}${invalidSuffix}`,
      });
    } finally {
      setIsBulkResolving(false);
    }
  };

  const handleAddTeamAlias = async (): Promise<void> => {
    const id = newAliasGroupId.trim();
    const kind = classifyGroupId(id);
    if (kind === 'invalid') {
      return;
    }

    setAddAliasFeedback(null);
    const manualAlias = newAliasName.trim();

    if (kind === 'default_queue') {
      commitNewAlias(id, manualAlias.length > 0 ? manualAlias : 'Default Queue');
      return;
    }

    if (kind === 'uuid') {
      let resolvedGroup = findCachedGroup(id, cachedGroups.groups);
      let liveError: { readonly httpStatus?: number; readonly error?: string } = {};

      if (resolvedGroup === undefined && manualAlias.length === 0) {
        const live = await resolveGroupLive(id, true);
        resolvedGroup = live.group;
        liveError = live;
      }

      if (resolvedGroup !== undefined) {
        const canonicalId = getNonEmptyGroupId(resolvedGroup) || id;
        const alias = manualAlias.length > 0 ? manualAlias : getGroupDisplayLabel(resolvedGroup);
        syncResolvedGroupToCache(resolvedGroup);
        commitNewAlias(canonicalId, alias);
        setAddAliasFeedback({
          tone: 'ok',
          message: `Resolved "${id}" → ${canonicalId} (alias: ${alias})`,
        });
        return;
      }

      if (manualAlias.length === 0) {
        const reason =
          liveError.httpStatus !== undefined && liveError.httpStatus > 0
            ? `HTTP ${String(liveError.httpStatus)}`
            : (liveError.error ?? 'not found on IBM');
        setAddAliasFeedback({
          tone: 'error',
          message: `Could not resolve GUID "${id}" on IBM (${reason}) — enter a friendly alias to add manually.`,
        });
        return;
      }

      commitNewAlias(id, manualAlias);
      return;
    }

    // kind === 'name': resolve group name/label to canonical IBM GUID when available
    let resolvedGroup = findCachedGroup(id, cachedGroups.groups);
    let liveStatus: number | undefined;

    if (resolvedGroup === undefined || getNonEmptyGroupId(resolvedGroup).length === 0) {
      const live = await resolveGroupLive(id, false);
      liveStatus = live.httpStatus;
      if (live.group !== undefined) {
        resolvedGroup = live.group;
      }
    }

    const resolvedGuid = resolvedGroup !== undefined ? getNonEmptyGroupId(resolvedGroup) : '';
    if (resolvedGroup !== undefined && resolvedGuid.length > 0) {
      const alias =
        aliasManuallyEdited && manualAlias.length > 0
          ? manualAlias
          : getGroupDisplayLabel(resolvedGroup);
      syncResolvedGroupToCache(resolvedGroup);
      commitNewAlias(resolvedGuid, alias);
      setAddAliasFeedback({
        tone: 'ok',
        message: `Resolved "${id}" → ${resolvedGuid} (alias: ${alias})`,
      });
      return;
    }

    // Legacy group without separate GUID or 404/403/offline: store as name so entry is never blocked
    const fallbackAlias =
      aliasManuallyEdited && manualAlias.length > 0
        ? manualAlias
        : resolvedGroup !== undefined
          ? getGroupDisplayLabel(resolvedGroup)
          : manualAlias.length > 0
            ? manualAlias
            : id;
    commitNewAlias(id, fallbackAlias);
    setAddAliasFeedback({
      tone: 'warn',
      message:
        liveStatus === 403
          ? `Added "${id}" as name (not resolved to GUID on IBM · 403 public.groups)`
          : `Added "${id}" as name (not resolved to GUID on IBM)`,
    });
  };

  const handleQuickAddObservedTeam = (teamId: string): void => {
    const matched = findCachedGroup(teamId, cachedGroups.groups);
    if (matched !== undefined) {
      const matchedId = getNonEmptyGroupId(matched);
      setNewAliasGroupId(matchedId.length > 0 ? matchedId : teamId);
      setNewAliasName(getGroupDisplayLabel(matched));
      setAliasManuallyEdited(false);
      return;
    }
    const kind = classifyGroupId(teamId);
    if (kind === 'name') {
      onChangeConfig((prev) => ({
        ...prev,
        teamAliases: {
          ...prev.teamAliases,
          [teamId]: teamId,
        },
      }));
      return;
    }
    setNewAliasGroupId(teamId);
    setNewAliasName('');
    setAliasManuallyEdited(false);
  };

  const handleSyncGroupsFromIbm = async (): Promise<void> => {
    setIsSyncingGroups(true);
    setSyncGroupsFeedback(null);
    try {
      const res = await sendExtensionRequest({ type: 'SYNC_GROUPS' });
      if (!res.ok) {
        setSyncGroupsFeedback({ ok: false, message: `Error: ${res.error}` });
        return;
      }
      if (res.type === 'SYNC_GROUPS') {
        onGroupsSynced(res.cachedGroups);
        if (res.cachedGroups.status === 'ok') {
          setSyncGroupsFeedback({
            ok: true,
            message: `Synced ${String(res.cachedGroups.groups.length)} groups (${String(res.latencyMs)}ms)`,
          });
        } else if (res.cachedGroups.status === 'forbidden') {
          const detail = res.cachedGroups.errorMessage;
          setSyncGroupsFeedback({
            ok: false,
            warn: true,
            message:
              detail !== undefined && detail !== null && detail.length > 0
                ? detail
                : '403: enable public.groups scope on API key',
          });
        } else {
          const detail = res.cachedGroups.errorMessage;
          setSyncGroupsFeedback({
            ok: false,
            message: `Error: ${
              detail !== undefined && detail !== null && detail.length > 0
                ? detail
                : 'Group sync failed'
            }`,
          });
        }
      }
    } finally {
      setIsSyncingGroups(false);
    }
  };

  const handleOverrideSyncedGroup = (group: OcmGroup): void => {
    const key =
      group.id !== undefined && group.id.trim().length > 0 ? group.id.trim() : group.name.trim();
    if (!isSafeRecordKey(key)) {
      return;
    }
    const displayLabel = getGroupDisplayLabel(group);
    onChangeConfig((prev) => ({
      ...prev,
      teamAliases: {
        ...prev.teamAliases,
        [key]: getOwnRecordValue(prev.teamAliases, key) ?? displayLabel,
      },
    }));
  };

  const handleCheckGroupOnIbm = async (groupId: string): Promise<void> => {
    const trimmed = groupId.trim();
    if (classifyGroupId(trimmed) === 'invalid') {
      return;
    }
    setGroupCheckStatus((prev) => ({ ...prev, [trimmed]: { loading: true } }));

    const resolveRes = await sendExtensionRequest({
      type: 'RESOLVE_GROUP',
      query: trimmed,
    });

    if (!resolveRes.ok) {
      setGroupCheckStatus((prev) => ({
        ...prev,
        [trimmed]: { loading: false, ok: false, message: resolveRes.error },
      }));
      return;
    }

    if (resolveRes.type !== 'RESOLVE_GROUP') {
      return;
    }

    if (resolveRes.found && resolveRes.group !== undefined) {
      const resolvedGroup = resolveRes.group;
      const displayName = getGroupDisplayLabel(resolvedGroup);
      const memberCount = resolvedGroup.users?.length ?? 0;
      const resolvedGuid = getNonEmptyGroupId(resolvedGroup);
      syncResolvedGroupToCache(resolvedGroup);

      const migratedToGuid = resolvedGuid.length > 0 && resolvedGuid !== trimmed;

      onChangeConfig((prev) => {
        const currentAlias = getOwnRecordValue(prev.teamAliases, trimmed)?.trim() ?? '';
        const shouldUseOfficialLabel = currentAlias.length === 0 || currentAlias === trimmed;
        const resolvedAlias = shouldUseOfficialLabel ? displayName : currentAlias;

        if (migratedToGuid && isSafeRecordKey(resolvedGuid)) {
          const nextAliases: Record<string, string> = {};
          for (const [k, v] of Object.entries(prev.teamAliases)) {
            if (!isSafeRecordKey(k)) {
              continue;
            }
            if (k.trim() === trimmed) {
              const existingCanonical =
                getOwnRecordValue(prev.teamAliases, resolvedGuid)?.trim() ?? '';
              nextAliases[resolvedGuid] =
                shouldUseOfficialLabel && existingCanonical.length > 0
                  ? existingCanonical
                  : resolvedAlias;
            } else if (k !== resolvedGuid) {
              nextAliases[k] = v;
            }
          }
          if (!Object.hasOwn(nextAliases, resolvedGuid)) {
            nextAliases[resolvedGuid] = resolvedAlias;
          }
          return { ...prev, teamAliases: nextAliases };
        }

        if (shouldUseOfficialLabel && currentAlias !== displayName && isSafeRecordKey(trimmed)) {
          return {
            ...prev,
            teamAliases: {
              ...prev.teamAliases,
              [trimmed]: displayName,
            },
          };
        }
        return prev;
      });

      if (migratedToGuid) {
        setGroupCheckStatus((prev) => {
          const next: Record<string, IbmCheckFeedback> = {};
          for (const [k, v] of Object.entries(prev)) {
            if (k !== trimmed) {
              next[k] = v;
            }
          }
          next[resolvedGuid] = {
            loading: false,
            ok: true,
            message: `Resolved to GUID · ${displayName} (${String(memberCount)} members)`,
          };
          return next;
        });
        return;
      }

      setGroupCheckStatus((prev) => ({
        ...prev,
        [trimmed]: {
          loading: false,
          ok: true,
          message: `IBM Group Verified · ${displayName} (${String(memberCount)} members)`,
        },
      }));
      return;
    }

    if (resolveRes.httpStatus === 404) {
      setGroupCheckStatus((prev) => ({
        ...prev,
        [trimmed]: {
          loading: false,
          ok: false,
          message: 'Not found in IBM Groups (404)',
        },
      }));
      return;
    }

    if (resolveRes.httpStatus === 403) {
      const filterRes = await sendExtensionRequest({
        type: 'VALIDATE_FILTER',
        incidentFilter: `team == '${trimmed}'`,
        lookbackHours: 720,
      });
      if (!filterRes.ok) {
        setGroupCheckStatus((prev) => ({
          ...prev,
          [trimmed]: {
            loading: false,
            ok: false,
            message: `${filterRes.error} (Groups API 403 — checked via incidents)`,
          },
        }));
        return;
      }
      if (filterRes.type === 'VALIDATE_FILTER') {
        const base = filterRes.valid
          ? filterRes.matchedCount === 0
            ? 'IBM 0 matched (30d)'
            : `IBM OK · ${String(filterRes.matchedCount)} matched (30d)`
          : filterRes.message;
        setGroupCheckStatus((prev) => ({
          ...prev,
          [trimmed]: {
            loading: false,
            ok: filterRes.valid,
            message: `${base} (Groups API 403 — checked via incidents)`,
          },
        }));
      }
      return;
    }

    setGroupCheckStatus((prev) => ({
      ...prev,
      [trimmed]: {
        loading: false,
        ok: false,
        message: resolveRes.message,
      },
    }));
  };

  const handleTestIncidentFilterOnIbm = async (): Promise<void> => {
    setIsTestingIbmFilter(true);
    setIbmFilterStatus(null);
    try {
      const res = await sendExtensionRequest({
        type: 'VALIDATE_FILTER',
        incidentFilter: config.serverIncidentFilter,
        eventCombiner: config.eventCombiner,
        eventFilters: config.eventFilters.filter((f) => f.trim().length > 0),
        lookbackHours: config.lookbackHours,
      });
      if (!res.ok) {
        setIbmFilterStatus({ ok: false, message: res.error });
        return;
      }
      if (res.type === 'VALIDATE_FILTER') {
        setIbmFilterStatus({
          ok: res.valid,
          message: res.valid
            ? `IBM ${String(res.httpStatus ?? 200)} OK · ${String(res.matchedCount)} matched · ${String(res.latencyMs)}ms`
            : res.message,
        });
      }
    } finally {
      setIsTestingIbmFilter(false);
    }
  };

  const handleInsertAttributeClause = (spec: AttributeSpec): void => {
    const firstVal = spec.values?.[0];
    const clause =
      spec.type === 'number'
        ? `${spec.name} == ${firstVal ?? '1'}`
        : firstVal !== undefined
          ? `${spec.name} == '${firstVal}'`
          : `${spec.name} == ''`;
    onChangeConfig((prev) => {
      const current = prev.serverIncidentFilter.trim();
      if (current.length === 0) {
        return { ...prev, serverIncidentFilter: clause };
      }
      const combiner = /\bor\b/i.test(current) && !/\band\b/i.test(current) ? 'or' : 'and';
      return { ...prev, serverIncidentFilter: `${current} ${combiner} ${clause}` };
    });
    setIbmFilterStatus(null);
  };

  return (
    <section aria-labelledby="filters-heading" className="space-y-6 max-w-4xl">
      {/* Section Header */}
      <div
        className="flex flex-wrap items-baseline justify-between gap-2 pb-3 border-b"
        style={{ borderColor: 'var(--ext-hairline)' }}
      >
        <div>
          <h2 id="filters-heading" className="text-sm font-semibold">
            Alert Filters (Mix &amp; Match)
          </h2>
          <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
            Combine User, Service, Priority, Team, State, Summary, Event Source, Severity &amp;
            Flapping with nested AND/OR rule groups.
          </p>
        </div>
        <button
          type="button"
          onClick={handleAddRule}
          className="px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer"
          style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
        >
          + Add Rule
        </button>
      </div>

      {/* Stage 2 Mix-and-Match Rules List */}
      {config.alertRules.length === 0 ? (
        <div
          className="px-4 py-6 border rounded-[4px] text-center space-y-2"
          style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
        >
          <p className="text-xs font-medium">No mix-and-match alert rules configured.</p>
          <p className="text-xs" style={{ color: 'var(--ext-muted)' }}>
            All Stage 1 incidents fall back to your default Priority Alert Matrix until you add a
            rule.
          </p>
        </div>
      ) : (
        <div
          className="divide-y border rounded-[4px]"
          style={{ borderColor: 'var(--ext-hairline-strong)' }}
        >
          {config.alertRules.map((rule, rIdx) => {
            const rootGroup = getRootGroup(rule);
            const actionPreset = actionToPresetKey(rule.action);
            return (
              <div
                key={rule.id}
                data-testid={`alert-rule-${String(rIdx)}`}
                className="p-3.5 space-y-3"
                style={{
                  background: 'var(--ext-surface)',
                  opacity: rule.enabled ? 1 : 0.65,
                }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      aria-label={`Enable rule ${rule.name}`}
                      onChange={(e) => {
                        updateRule(rIdx, (curr) => ({ ...curr, enabled: e.target.checked }));
                      }}
                      className="cursor-pointer"
                    />
                    <input
                      type="text"
                      aria-label={`Rule name (${String(rIdx + 1)})`}
                      value={rule.name}
                      onChange={(e) => {
                        updateRule(rIdx, (curr) => ({ ...curr, name: e.target.value }));
                      }}
                      className="text-xs font-semibold px-2 py-1 rounded-[4px] border outline-none min-w-[180px] flex-1 max-w-sm"
                      style={{
                        background: 'var(--ext-input)',
                        borderColor: 'var(--ext-hairline)',
                        color: 'var(--ext-fg)',
                      }}
                    />
                  </div>

                  <div className="flex items-center gap-1.5">
                    <select
                      aria-label={`Rule action (${rule.name})`}
                      value={actionPreset}
                      onChange={(e) => {
                        const preset = e.target.value as ActionPresetKey;
                        updateRule(rIdx, (curr) => ({
                          ...curr,
                          action: presetKeyToAction(preset),
                        }));
                      }}
                      className="px-2 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                      style={{
                        background: 'var(--ext-input)',
                        borderColor: 'var(--ext-hairline-strong)',
                        color: 'var(--ext-fg)',
                      }}
                    >
                      {ACTION_PRESETS.map((a) => (
                        <option key={a.key} value={a.key}>
                          {a.label}
                        </option>
                      ))}
                    </select>

                    <button
                      type="button"
                      disabled={rIdx === 0}
                      aria-label={`Move rule ${rule.name} up`}
                      onClick={() => {
                        moveRule(rIdx, -1);
                      }}
                      className="px-1.5 py-1 rounded-[4px] border text-xs cursor-pointer disabled:opacity-40"
                      style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
                    >
                      ↑
                    </button>
                    <button
                      type="button"
                      disabled={rIdx === config.alertRules.length - 1}
                      aria-label={`Move rule ${rule.name} down`}
                      onClick={() => {
                        moveRule(rIdx, 1);
                      }}
                      className="px-1.5 py-1 rounded-[4px] border text-xs cursor-pointer disabled:opacity-40"
                      style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
                    >
                      ↓
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        deleteRule(rIdx);
                      }}
                      aria-label={`Delete rule ${rule.name}`}
                      className="px-2 py-1 rounded-[4px] border text-xs cursor-pointer"
                      style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
                    >
                      Delete
                    </button>
                  </div>
                </div>

                <RuleGroupEditor
                  group={rootGroup}
                  ruleIndex={rIdx}
                  depth={0}
                  pathPrefix={`rule-${String(rIdx)}`}
                  onChangeGroup={(nextGroup) => {
                    updateRule(rIdx, (curr) => ({ ...curr, rootGroup: nextGroup }));
                  }}
                />
              </div>
            );
          })}
        </div>
      )}

      {/* Live Evaluation Preview */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2">
            <h3 className="text-xs font-semibold">Live Match Preview</h3>
            <span className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
              {usingSamples
                ? `Sample queue (${String(previewIncidents.length)})`
                : `Loaded queue (${String(previewIncidents.length)})`}
            </span>
            {loadedPreviewIncidents.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setForceSamplePreview((prev) => !prev);
                }}
                className="underline text-xs cursor-pointer"
                style={{ color: 'var(--ext-fg-2)' }}
              >
                {forceSamplePreview ? 'Use Loaded Incidents' : 'Use Sample Incidents'}
              </button>
            )}
          </div>
          <span
            data-testid="rule-preview-summary"
            className="font-mono-ops"
            style={{ color: 'var(--ext-muted)' }}
          >
            {String(matchedCount)}/{String(previewIncidents.length)} matched
          </span>
        </div>

        <div
          className="divide-y border rounded-[4px]"
          style={{ borderColor: 'var(--ext-hairline)' }}
        >
          {previewResults.map(({ incident, evaluation }) => {
            const matchedAction = evaluation.action;
            const presetLabel =
              evaluation.matched && matchedAction !== undefined
                ? (ACTION_PRESETS.find((p) => p.key === actionToPresetKey(matchedAction))?.label ??
                  matchedAction.type)
                : 'no rule match';

            return (
              <div
                key={incident.id}
                className="px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs font-mono-ops"
                style={{ opacity: evaluation.matched ? 1 : 0.55 }}
              >
                <span className="truncate">
                  P{String(incident.priority)} · {incident.displayId} · {incident.serviceLabel} ·{' '}
                  {incident.owner === '-' ? 'unowned' : `@${incident.owner}`}
                </span>
                <span
                  className="shrink-0"
                  style={{
                    color: evaluation.suppressed
                      ? 'var(--ext-warn)'
                      : evaluation.matched
                        ? 'var(--ext-ok)'
                        : 'var(--ext-muted)',
                  }}
                >
                  {evaluation.matched
                    ? `→ ${presetLabel} (${evaluation.ruleName ?? ''})`
                    : 'ignored (matrix fallback)'}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Stage 1 Server Syntax Validator: incident_filter & event_filter_1..5 */}
      <div className="pt-4 border-t space-y-4" style={{ borderColor: 'var(--ext-hairline)' }}>
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <label htmlFor="server-incident-filter" className="font-semibold">
              Stage 1 Server <code className="font-mono-ops">incident_filter</code>
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <span style={{ color: 'var(--ext-muted)' }}>
                IBM Swagger syntax check (no mixed AND/OR, no parentheses, spaces around operators)
              </span>
              <button
                type="button"
                aria-expanded={showAttrRef}
                onClick={() => {
                  setShowAttrRef((prev) => !prev);
                }}
                className="px-2 py-0.5 rounded-[4px] border text-xs cursor-pointer"
                style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
              >
                {showAttrRef ? 'Hide Attributes Reference' : 'Attributes Reference'}
              </button>
            </div>
          </div>

          {/* One-Click Presets */}
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span style={{ color: 'var(--ext-muted)' }}>Presets:</span>
            {INCIDENT_FILTER_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => {
                  setIbmFilterStatus(null);
                  onChangeConfig((prev) => ({ ...prev, serverIncidentFilter: preset.expression }));
                }}
                className="px-2 py-0.5 rounded-[4px] border font-mono-ops text-xs cursor-pointer"
                style={{
                  background: 'var(--ext-surface)',
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg-2)',
                }}
              >
                {preset.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              id="server-incident-filter"
              type="text"
              value={config.serverIncidentFilter}
              onChange={(e) => {
                const val = e.target.value;
                setIbmFilterStatus(null);
                onChangeConfig((prev) => ({ ...prev, serverIncidentFilter: val }));
              }}
              placeholder="state != 'closed' and state != 'resolved'"
              className="flex-1 min-w-[240px] px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
              style={{
                background: 'var(--ext-input)',
                borderColor: 'var(--ext-hairline-strong)',
                color: 'var(--ext-fg)',
              }}
            />
            <button
              type="button"
              disabled={isTestingIbmFilter}
              onClick={() => {
                void handleTestIncidentFilterOnIbm();
              }}
              className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-50"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              {isTestingIbmFilter ? 'Testing…' : 'Test Filter on IBM'}
            </button>
          </div>

          {showAttrRef && (
            <div
              data-testid="attributes-reference-panel"
              className="p-2.5 rounded-[4px] border space-y-1.5 text-xs"
              style={{
                background: 'var(--ext-surface)',
                borderColor: 'var(--ext-hairline-strong)',
              }}
            >
              <div className="flex items-center justify-between">
                <span className="font-medium">
                  IBM Incident Attributes (
                  {cachedIncidentAttributes.length > 0 ? 'synced' : 'default Swagger'})
                </span>
                <span className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                  Click attribute to append clause
                </span>
              </div>
              <div className="divide-y" style={{ borderColor: 'var(--ext-hairline)' }}>
                {referenceAttributes.map((spec) => (
                  <div
                    key={spec.name}
                    className="py-1.5 flex flex-wrap items-center justify-between gap-2"
                  >
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <button
                        type="button"
                        onClick={() => {
                          handleInsertAttributeClause(spec);
                        }}
                        className="px-1.5 py-0.5 rounded-[4px] border font-mono-ops text-xs font-medium cursor-pointer"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      >
                        {spec.name}
                      </button>
                      {spec.operators !== undefined && spec.operators.length > 0 && (
                        <span className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                          ops: {spec.operators.join(', ')}
                        </span>
                      )}
                    </div>
                    {spec.values !== undefined && spec.values.length > 0 && (
                      <span className="font-mono-ops truncate" style={{ color: 'var(--ext-fg-2)' }}>
                        values: {spec.values.join(', ')}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          <div
            data-testid="incident-filter-validation"
            role="status"
            className="text-xs font-mono-ops"
            style={{
              color: incidentFilterValidation.valid ? 'var(--ext-ok)' : 'var(--ext-urgent)',
            }}
          >
            {incidentFilterValidation.valid
              ? config.serverIncidentFilter.trim().length === 0
                ? 'Empty (server returns all incidents within lookback window)'
                : `Valid IBM Swagger 2.0 incident_filter (${String(incidentFilterValidation.clauses.length)} clause${incidentFilterValidation.clauses.length === 1 ? '' : 's'})`
              : `Invalid: ${incidentFilterValidation.errors.map((err) => err.message).join(' ')}`}
          </div>

          {ibmFilterStatus !== null && (
            <div
              data-testid="ibm-filter-test-result"
              role="status"
              className="text-xs font-mono-ops"
              style={{ color: ibmFilterStatus.ok ? 'var(--ext-ok)' : 'var(--ext-urgent)' }}
            >
              {ibmFilterStatus.message}
            </div>
          )}
        </div>

        {/* Event Filters 1..5 */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2">
              <span className="font-semibold">
                Stage 1 <code className="font-mono-ops">event_filter_1..5</code>
              </span>
              <label htmlFor="event-combiner-select" className="sr-only">
                Event filter combiner
              </label>
              <select
                id="event-combiner-select"
                value={config.eventCombiner}
                onChange={(e) => {
                  const combiner: EventCombiner = e.target.value === 'or' ? 'or' : 'and';
                  onChangeConfig((prev) => ({ ...prev, eventCombiner: combiner }));
                }}
                className="px-2 py-0.5 rounded-[4px] font-mono-ops text-xs border outline-none"
                style={{
                  background: 'var(--ext-input)',
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg)',
                }}
              >
                <option value="and">event_combiner: and</option>
                <option value="or">event_combiner: or</option>
              </select>
            </div>

            <button
              type="button"
              disabled={config.eventFilters.length >= MAX_EVENT_FILTERS}
              onClick={handleAddEventFilter}
              className="px-2 py-1 rounded-[4px] border text-xs cursor-pointer disabled:opacity-40"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
            >
              + Add Event Filter
            </button>
          </div>

          {config.eventFilters.length > 0 && (
            <div className="space-y-1.5">
              {config.eventFilters.map((expr, idx) => (
                <div key={idx} className="flex items-center gap-2">
                  <label
                    htmlFor={`event-filter-${String(idx)}`}
                    className="font-mono-ops text-xs shrink-0 w-28"
                    style={{ color: 'var(--ext-muted)' }}
                  >
                    event_filter_{String(idx + 1)}
                  </label>
                  <input
                    id={`event-filter-${String(idx)}`}
                    type="text"
                    value={expr}
                    placeholder="severity >= 80"
                    onChange={(e) => {
                      handleUpdateEventFilter(idx, e.target.value);
                    }}
                    className="flex-1 px-2.5 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                    style={{
                      background: 'var(--ext-input)',
                      borderColor: 'var(--ext-hairline-strong)',
                      color: 'var(--ext-fg)',
                    }}
                  />
                  <button
                    type="button"
                    aria-label={`Remove event_filter_${String(idx + 1)}`}
                    onClick={() => {
                      handleRemoveEventFilter(idx);
                    }}
                    className="px-1.5 py-1 rounded-[4px] text-xs cursor-pointer"
                    style={{ color: 'var(--ext-muted)' }}
                  >
                    ✕
                  </button>
                </div>
              ))}

              <div
                data-testid="event-filter-validation"
                role="status"
                className="text-xs font-mono-ops"
                style={{
                  color: eventFilterValidation.valid ? 'var(--ext-ok)' : 'var(--ext-urgent)',
                }}
              >
                {eventFilterValidation.valid
                  ? `Valid event filters (${String(eventFilterValidation.clauses.length)} clause${eventFilterValidation.clauses.length === 1 ? '' : 's'})`
                  : `Invalid: ${eventFilterValidation.errors.map((err) => err.message).join(' ')}`}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Team Group ID -> Friendly Alias Editor Table */}
      <div className="pt-4 border-t space-y-3" style={{ borderColor: 'var(--ext-hairline)' }}>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold">Team Group ID → Friendly Alias Map</h3>
            <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
              Resolve IBM OCM team UUIDs or legacy names (e.g.{' '}
              <code className="font-mono-ops">devops</code>) into readable team names for triage and
              rule matching.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              aria-expanded={showSyncedGroups}
              onClick={() => {
                setShowSyncedGroups((prev) => !prev);
              }}
              className="px-2.5 py-1 rounded-[4px] border text-xs font-mono-ops cursor-pointer"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
            >
              Synced IBM Groups ({String(cachedGroups.groups.length)})
            </button>
            <button
              type="button"
              disabled={isSyncingGroups}
              onClick={() => {
                void handleSyncGroupsFromIbm();
              }}
              className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-50"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              {isSyncingGroups ? 'Syncing…' : 'Sync Groups from IBM'}
            </button>
          </div>
        </div>

        {(syncGroupsFeedback !== null || cachedGroups.status !== 'idle') && (
          <div
            data-testid="sync-groups-status"
            role="status"
            className="text-xs font-mono-ops"
            style={{
              color:
                syncGroupsFeedback !== null
                  ? syncGroupsFeedback.ok
                    ? 'var(--ext-ok)'
                    : syncGroupsFeedback.warn === true
                      ? 'var(--ext-warn)'
                      : 'var(--ext-urgent)'
                  : cachedGroups.status === 'ok'
                    ? 'var(--ext-ok)'
                    : cachedGroups.status === 'forbidden'
                      ? 'var(--ext-warn)'
                      : 'var(--ext-urgent)',
            }}
          >
            {syncGroupsFeedback !== null
              ? syncGroupsFeedback.message
              : cachedGroups.status === 'ok'
                ? `Synced ${String(cachedGroups.groups.length)} groups`
                : cachedGroups.status === 'forbidden'
                  ? (cachedGroups.errorMessage ?? '403: enable public.groups scope on API key')
                  : `Error: ${cachedGroups.errorMessage ?? 'Group sync failed'}`}
          </div>
        )}

        {/* Collapsible Synced IBM Groups Table */}
        {showSyncedGroups && (
          <div
            data-testid="synced-groups-panel"
            className="border rounded-[4px] overflow-x-auto"
            style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline-strong)' }}
          >
            <table className="w-full text-xs border-collapse" aria-label="Synced IBM groups">
              <thead>
                <tr
                  className="border-b text-left"
                  style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-muted)' }}
                >
                  <th scope="col" className="py-2 px-3 font-medium">
                    Label / Name
                  </th>
                  <th scope="col" className="py-2 px-3 font-medium">
                    Group ID (UUID)
                  </th>
                  <th scope="col" className="py-2 px-3 font-medium">
                    Members
                  </th>
                  <th scope="col" className="py-2 px-3 font-medium text-right">
                    Action
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: 'var(--ext-hairline)' }}>
                {cachedGroups.groups.length === 0 ? (
                  <tr>
                    <td
                      colSpan={4}
                      className="py-3 px-3 text-xs"
                      style={{ color: 'var(--ext-muted)' }}
                    >
                      No IBM groups cached yet. Click Sync Groups from IBM.
                    </td>
                  </tr>
                ) : (
                  cachedGroups.groups.map((group) => {
                    const displayLabel = getGroupDisplayLabel(group);
                    const idValue =
                      group.id !== undefined && group.id.trim().length > 0
                        ? group.id.trim()
                        : group.name;
                    const memberCount = group.users?.length ?? 0;
                    return (
                      <tr key={idValue}>
                        <td className="py-2 px-3">
                          <div className="font-medium" style={{ color: 'var(--ext-fg)' }}>
                            {displayLabel}
                          </div>
                          {displayLabel !== group.name && (
                            <div className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                              {group.name}
                            </div>
                          )}
                        </td>
                        <td
                          className="py-2 px-3 font-mono-ops"
                          style={{ color: 'var(--ext-fg-2)' }}
                        >
                          {idValue}
                        </td>
                        <td
                          className="py-2 px-3 font-mono-ops"
                          style={{ color: 'var(--ext-muted)' }}
                        >
                          {String(memberCount)}
                        </td>
                        <td className="py-2 px-3 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => {
                              handleOverrideSyncedGroup(group);
                            }}
                            className="px-2 py-1 rounded-[4px] border text-xs cursor-pointer"
                            style={{
                              borderColor: 'var(--ext-hairline-strong)',
                              color: 'var(--ext-fg)',
                            }}
                          >
                            Override Alias
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}

        {/* Observed Teams Discovery Chips */}
        {observedTeams.unmapped.length > 0 && (
          <div
            data-testid="observed-teams-strip"
            className="p-2.5 rounded-[4px] border flex flex-wrap items-center gap-1.5 text-xs"
            style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
          >
            <span className="font-medium mr-1" style={{ color: 'var(--ext-muted)' }}>
              Observed in IBM Queue:
            </span>
            {observedTeams.unmapped.map((teamId) => {
              const count = observedTeams.counts.get(teamId) ?? 0;
              const resolved = resolvedLabelById.get(teamId);
              return (
                <button
                  key={teamId}
                  type="button"
                  onClick={() => {
                    handleQuickAddObservedTeam(teamId);
                  }}
                  className="px-2 py-0.5 rounded-[4px] border font-mono-ops text-xs cursor-pointer"
                  style={{
                    background: 'var(--ext-input)',
                    borderColor: 'var(--ext-hairline-strong)',
                    color: 'var(--ext-fg)',
                  }}
                >
                  + {teamId}
                  {resolved !== undefined && resolved !== teamId ? ` · ${resolved}` : ''}
                  {count > 0 ? ` (${String(count)})` : ''}
                </button>
              );
            })}
          </div>
        )}

        <table className="w-full text-xs border-collapse" aria-label="Team group aliases">
          <thead>
            <tr
              className="border-b text-left"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-muted)' }}
            >
              <th scope="col" className="py-2 pr-3 font-medium">
                Group ID / Legacy Name
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Friendly Alias
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Status
              </th>
              <th scope="col" className="py-2 font-medium text-right">
                Action
              </th>
            </tr>
          </thead>
          <tbody className="divide-y" style={{ borderColor: 'var(--ext-hairline)' }}>
            {aliasEntries.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-3 text-xs" style={{ color: 'var(--ext-muted)' }}>
                  No team aliases configured yet.
                </td>
              </tr>
            ) : (
              aliasEntries.map((row, idx) => {
                const trimmedId = row.groupId.trim();
                const kind = classifyGroupId(trimmedId);
                const observedCount = observedTeams.counts.get(trimmedId) ?? 0;
                const enumVerified = observedTeams.enumValues.has(trimmedId);
                const checkFeedback = getOwnRecordValue(groupCheckStatus, trimmedId);

                let verificationLabel = 'Unchecked';
                let verificationColor = 'var(--ext-muted)';
                if (kind === 'invalid') {
                  verificationLabel = 'Invalid';
                  verificationColor = 'var(--ext-urgent)';
                } else if (observedCount > 0) {
                  verificationLabel = `Verified · ${String(observedCount)} in queue`;
                  verificationColor = 'var(--ext-ok)';
                } else if (enumVerified) {
                  verificationLabel = 'Enum verified';
                  verificationColor = 'var(--ext-ok)';
                }

                return (
                  <tr key={idx}>
                    <td className="py-2 pr-3">
                      <input
                        type="text"
                        aria-label={`Team group ID row ${String(idx + 1)}`}
                        value={row.groupId}
                        onChange={(e) => {
                          const nextId = e.target.value;
                          const updated = aliasEntries.map((item, i) =>
                            i === idx ? { ...item, groupId: nextId } : item,
                          );
                          onChangeConfig((prev) => ({
                            ...prev,
                            teamAliases: aliasRowsToRecord(updated),
                          }));
                        }}
                        className="w-full px-2 py-1 rounded-[4px] text-xs font-mono-ops border outline-none"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor:
                            kind === 'invalid' ? 'var(--ext-urgent)' : 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      />
                    </td>
                    <td className="py-2 pr-3">
                      <input
                        type="text"
                        aria-label={`Friendly alias row ${String(idx + 1)}`}
                        value={row.alias}
                        onChange={(e) => {
                          const nextAlias = e.target.value;
                          const updated = aliasEntries.map((item, i) =>
                            i === idx ? { ...item, alias: nextAlias } : item,
                          );
                          onChangeConfig((prev) => ({
                            ...prev,
                            teamAliases: aliasRowsToRecord(updated),
                          }));
                        }}
                        className="w-full px-2 py-1 rounded-[4px] text-xs border outline-none"
                        style={{
                          background: 'var(--ext-input)',
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg)',
                        }}
                      />
                    </td>
                    <td className="py-2 pr-3 font-mono-ops whitespace-nowrap">
                      <div>
                        <span style={{ color: 'var(--ext-fg-2)' }}>{getGroupKindLabel(kind)}</span>
                        {' · '}
                        <span style={{ color: verificationColor }}>{verificationLabel}</span>
                      </div>
                      {checkFeedback?.message !== undefined && (
                        <div
                          className="mt-0.5"
                          style={{
                            color:
                              checkFeedback.ok === true ? 'var(--ext-ok)' : 'var(--ext-urgent)',
                          }}
                        >
                          {checkFeedback.message}
                        </div>
                      )}
                    </td>
                    <td className="py-2 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={kind === 'invalid' || checkFeedback?.loading === true}
                          onClick={() => {
                            void handleCheckGroupOnIbm(trimmedId);
                          }}
                          className="px-2 py-1 rounded-[4px] border text-xs cursor-pointer disabled:opacity-40"
                          style={{
                            borderColor: 'var(--ext-hairline-strong)',
                            color: 'var(--ext-fg-2)',
                          }}
                        >
                          {checkFeedback?.loading === true ? 'Checking…' : 'Check on IBM'}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            const updated = aliasEntries.filter((_, i) => i !== idx);
                            onChangeConfig((prev) => ({
                              ...prev,
                              teamAliases: aliasRowsToRecord(updated),
                            }));
                          }}
                          className="px-2 py-1 rounded-[4px] border text-xs cursor-pointer"
                          style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
                        >
                          Remove
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>

        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <input
              type="text"
              aria-label="New team group ID"
              value={newAliasGroupId}
              onChange={(e) => {
                handleNewGroupIdChange(e.target.value);
              }}
              placeholder="Group UUID or name (e.g. a4f98e10-... or payments-sre)"
              className="flex-1 min-w-[200px] px-2.5 py-1.5 rounded-[4px] text-xs font-mono-ops border outline-none"
              style={{
                background: 'var(--ext-input)',
                borderColor:
                  newAliasGroupId.trim().length > 0 &&
                  classifyGroupId(newAliasGroupId) === 'invalid'
                    ? 'var(--ext-urgent)'
                    : 'var(--ext-hairline-strong)',
                color: 'var(--ext-fg)',
              }}
            />
            <input
              type="text"
              aria-label="New team friendly alias"
              value={newAliasName}
              onChange={(e) => {
                handleNewAliasNameChange(e.target.value);
              }}
              placeholder="Friendly alias (auto-resolved from IBM)"
              className="flex-1 min-w-[160px] px-2.5 py-1.5 rounded-[4px] text-xs border outline-none"
              style={{
                background: 'var(--ext-input)',
                borderColor: 'var(--ext-hairline-strong)',
                color: 'var(--ext-fg)',
              }}
            />
            <button
              type="button"
              disabled={isResolvingAlias}
              onClick={() => {
                void handleAddTeamAlias();
              }}
              className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-50"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              {isResolvingAlias ? 'Resolving...' : '+ Add Alias'}
            </button>
            <button
              type="button"
              aria-expanded={showBulkImport}
              data-testid="toggle-bulk-group-import"
              onClick={() => {
                setShowBulkImport((prev) => !prev);
              }}
              className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
            >
              Bulk Import
            </button>
          </div>
          {newAliasGroupId.trim().length > 0 && classifyGroupId(newAliasGroupId) === 'invalid' && (
            <p
              data-testid="new-group-invalid-hint"
              className="text-xs font-mono-ops"
              style={{ color: 'var(--ext-urgent)' }}
            >
              Group ID / name cannot contain quotes or control characters.
            </p>
          )}
          {addAliasFeedback !== null && (
            <p
              data-testid="add-alias-feedback"
              role="status"
              className="text-xs font-mono-ops"
              style={{
                color:
                  addAliasFeedback.tone === 'ok'
                    ? 'var(--ext-ok)'
                    : addAliasFeedback.tone === 'warn'
                      ? 'var(--ext-warn)'
                      : 'var(--ext-urgent)',
              }}
            >
              {addAliasFeedback.message}
            </p>
          )}

          {showBulkImport && (
            <div
              data-testid="bulk-group-panel"
              className="mt-2 p-3 rounded-[4px] border space-y-2.5"
              style={{
                background: 'var(--ext-surface)',
                borderColor: 'var(--ext-hairline-strong)',
              }}
            >
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <label htmlFor="bulk-group-textarea" className="text-xs font-medium">
                  Multi-line Group Import (one per line; supports{' '}
                  <code className="font-mono-ops">#</code> /{' '}
                  <code className="font-mono-ops">//</code> comments &amp;{' '}
                  <code className="font-mono-ops">=&gt;</code> aliases)
                </label>
                <span
                  data-testid="bulk-parse-summary"
                  className="text-xs font-mono-ops"
                  style={{ color: 'var(--ext-muted)' }}
                >
                  {String(bulkParsed.entries.length)}{' '}
                  {bulkParsed.entries.length === 1 ? 'group' : 'groups'} ready ·{' '}
                  {String(bulkTotalComments)} {bulkTotalComments === 1 ? 'comment' : 'comments'}{' '}
                  ignored · {String(bulkParsed.duplicatesSkipped)}{' '}
                  {bulkParsed.duplicatesSkipped === 1 ? 'duplicate' : 'duplicates'} skipped
                </span>
              </div>

              <textarea
                id="bulk-group-textarea"
                aria-label="Bulk group import list"
                data-testid="bulk-group-textarea"
                rows={5}
                value={bulkGroupText}
                onChange={(e) => {
                  setBulkGroupText(e.target.value);
                  setBulkImportFeedback(null);
                }}
                placeholder={`# Production on-call queues\npayments-sre # inline comment\nnetwork-security => NetSec Team // custom alias\na4f98e10-771b-11ef-9c21-0242ac12c210`}
                className="w-full px-2.5 py-2 rounded-[4px] text-xs font-mono-ops border outline-none"
                style={{
                  background: 'var(--ext-input)',
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg)',
                }}
              />

              {bulkParsed.invalidLines.length > 0 && (
                <ul
                  data-testid="bulk-parse-errors"
                  className="space-y-0.5 text-xs font-mono-ops"
                  style={{ color: 'var(--ext-urgent)' }}
                >
                  {bulkParsed.invalidLines.map((err) => (
                    <li key={`${String(err.lineNumber)}-${err.raw}`}>
                      Line {String(err.lineNumber)}: {err.reason}
                    </li>
                  ))}
                </ul>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    data-testid="bulk-group-submit"
                    disabled={bulkParsed.entries.length === 0 || isBulkResolving}
                    onClick={() => {
                      void handleBulkResolveAndAdd();
                    }}
                    className="px-2.5 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer disabled:opacity-40"
                    style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
                  >
                    {isBulkResolving ? 'Resolving Groups…' : 'Resolve & Add All'}
                  </button>
                  <button
                    type="button"
                    disabled={bulkGroupText.length === 0 || isBulkResolving}
                    onClick={() => {
                      setBulkGroupText('');
                      setBulkImportFeedback(null);
                    }}
                    className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-40"
                    style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg-2)' }}
                  >
                    Clear
                  </button>
                </div>

                {bulkImportFeedback !== null && (
                  <span
                    data-testid="bulk-import-feedback"
                    role="status"
                    className="text-xs font-mono-ops"
                    style={{
                      color: bulkImportFeedback.tone === 'ok' ? 'var(--ext-ok)' : 'var(--ext-warn)',
                    }}
                  >
                    {bulkImportFeedback.message}
                  </span>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
