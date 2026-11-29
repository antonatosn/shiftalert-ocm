import type { ReactNode } from 'react';
import type {
  FuzzyFieldName,
  HighlightRange,
  SearchableIncidentLike,
} from '../../shared/fuzzy-search.js';
import type { Incident, LocalIncidentRecord, ProxyConfig } from '../../shared/types.js';
import { HighlightText } from './HighlightText.js';

export interface SearchableIncidentRecord extends SearchableIncidentLike {
  readonly record: LocalIncidentRecord;
  readonly displayLabel: string;
  readonly service: string;
  readonly teamAlias: string;
}

export interface IncidentRowProps {
  readonly item: SearchableIncidentRecord;
  readonly highlights?:
    Readonly<Partial<Record<FuzzyFieldName, readonly HighlightRange[]>>> | undefined;
  readonly rowIndex: number;
  readonly focused: boolean;
  readonly nowMs: number;
  readonly onSelect: (rowIndex: number) => void;
  readonly onAck?: ((incidentId: string) => void) | undefined;
  readonly onResolve?: ((incidentId: string) => void) | undefined;
  readonly onOpen: (incidentId: string) => void;
  readonly actionBusy?: boolean | undefined;
}

function firstNonEmpty(values: readonly (string | undefined)[]): string | undefined {
  for (const val of values) {
    const trimmed = val?.trim();
    if (trimmed !== undefined && trimmed.length > 0) {
      return trimmed;
    }
  }
  return undefined;
}

/**
 * Derives a compact service slug from incident resources, correlated events, or event sources.
 */
export function deriveServiceSlug(record: LocalIncidentRecord): string {
  const { incident, cachedEvents } = record;
  const fromResource = firstNonEmpty([
    incident.resource?.displayName,
    incident.resource?.name,
    incident.resource?.service,
    incident.resource?.application,
    incident.resource?.type,
  ]);
  if (fromResource !== undefined) {
    return fromResource;
  }

  if (cachedEvents !== undefined) {
    for (const event of cachedEvents) {
      const fromEvent = firstNonEmpty([
        event.resource?.displayName,
        event.resource?.name,
        event.resource?.service,
        event.resource?.application,
        event.sender?.displayName,
        event.sender?.name,
      ]);
      if (fromEvent !== undefined) {
        return fromEvent;
      }
    }
  }

  const fromSource = firstNonEmpty(incident.eventSources);
  return fromSource ?? 'ocm-service';
}

/**
 * Resolves a human-friendly team alias when configured, falling back to raw team or Default.
 */
export function resolveTeamDisplay(
  team: string,
  teamAliases: Readonly<Record<string, string>>,
): string {
  const alias = teamAliases[team]?.trim();
  if (alias !== undefined && alias.length > 0) {
    return alias;
  }
  const trimmed = team.trim();
  if (trimmed.length === 0 || trimmed === '-') {
    return 'Default';
  }
  return trimmed;
}

/**
 * Converts `incidentsById` into ranked searchable records for triage feeds.
 */
export function toSearchableIncidents(
  incidentsById: Readonly<Record<string, LocalIncidentRecord>>,
  teamAliases: Readonly<Record<string, string>>,
): readonly SearchableIncidentRecord[] {
  const records = Object.values(incidentsById);

  records.sort((a, b) => {
    if (a.incident.priority !== b.incident.priority) {
      return a.incident.priority - b.incident.priority;
    }
    const aEsc =
      a.incident.escalationTime !== undefined ? Date.parse(a.incident.escalationTime) : NaN;
    const bEsc =
      b.incident.escalationTime !== undefined ? Date.parse(b.incident.escalationTime) : NaN;
    if (!Number.isNaN(aEsc) && !Number.isNaN(bEsc) && aEsc !== bEsc) {
      return aEsc - bEsc;
    }
    const aTime = Date.parse(a.incident.createdTime);
    const bTime = Date.parse(b.incident.createdTime);
    if (!Number.isNaN(aTime) && !Number.isNaN(bTime) && aTime !== bTime) {
      return bTime - aTime;
    }
    return a.incident.id.localeCompare(b.incident.id);
  });

  return records.map((record) => {
    const { incident } = record;
    const displayLabel =
      incident.displayId.trim().length > 0 ? incident.displayId : incident.id.slice(0, 8);
    const service = deriveServiceSlug(record);
    const teamAlias = resolveTeamDisplay(incident.team, teamAliases);

    return {
      record,
      id: incident.id,
      displayId: incident.displayId,
      displayLabel,
      summary: incident.summary,
      team: incident.team,
      teamAlias,
      owner: incident.owner,
      state: incident.state,
      priority: incident.priority,
      eventSources: incident.eventSources,
      service,
      ...(incident.resource !== undefined ? { resource: incident.resource } : {}),
      ...(record.cachedEvents !== undefined ? { cachedEvents: record.cachedEvents } : {}),
    };
  });
}

/**
 * Formats seconds into `MM:SS` or `HH:MM:SS` using zero-padded tabular numerals.
 */
export function formatDurationSeconds(totalSeconds: number): string {
  const clamped = Math.max(0, Math.floor(totalSeconds));
  const hours = Math.floor(clamped / 3600);
  const minutes = Math.floor((clamped % 3600) / 60);
  const seconds = clamped % 60;
  const mm = String(minutes).padStart(2, '0');
  const ss = String(seconds).padStart(2, '0');
  if (hours > 0) {
    return `${String(hours).padStart(2, '0')}:${mm}:${ss}`;
  }
  return `${mm}:${ss}`;
}

/**
 * Formats compact relative duration like `11s`, `4m`, `2h`, `3d`.
 */
export function formatCompactAge(isoTime: string | null | undefined, nowMs: number): string {
  if (isoTime === null || isoTime === undefined || isoTime.length === 0) {
    return '--';
  }
  const parsed = Date.parse(isoTime);
  if (Number.isNaN(parsed)) {
    return '--';
  }
  const diffSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  if (diffSec < 60) {
    return `${String(diffSec)}s`;
  }
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) {
    return `${String(diffMin)}m`;
  }
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 24) {
    return `${String(diffHours)}h`;
  }
  const diffDays = Math.floor(diffHours / 24);
  return `${String(diffDays)}d`;
}

/**
 * Formats live escalation countdown or incident age for triggered rows.
 */
export function formatEscalationLabel(record: LocalIncidentRecord, nowMs: number): string {
  const { escalationTime, createdTime } = record.incident;
  if (escalationTime !== undefined && escalationTime.length > 0) {
    const escMs = Date.parse(escalationTime);
    if (!Number.isNaN(escMs)) {
      const remainingSec = Math.max(0, Math.floor((escMs - nowMs) / 1000));
      return `Escalates in ${formatDurationSeconds(remainingSec)}`;
    }
  }
  const age = formatCompactAge(createdTime, nowMs);
  return age === '--' ? 'Active' : `Open ${age}`;
}

/**
 * Formats concrete operational acknowledgement metadata (`Ack'd 4m ago by @nikos`).
 */
export function formatAckMetadata(record: LocalIncidentRecord, nowMs: number): string {
  const ackTimestamp =
    record.localAckedAt ??
    record.incident.firstInProgressTime ??
    record.incident.lastStateChange ??
    record.incident.lastChanged;
  const actorRaw = record.localAckedBy ?? record.incident.owner;
  const actorTrimmed = actorRaw.trim();
  const actor = actorTrimmed.length > 0 && actorTrimmed !== '-' ? actorTrimmed : undefined;

  let whenText = "Ack'd";
  if (ackTimestamp !== undefined && ackTimestamp.length > 0) {
    const parsed = Date.parse(ackTimestamp);
    if (!Number.isNaN(parsed)) {
      const diffSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
      whenText =
        diffSec < 60 ? "Ack'd just now" : `Ack'd ${formatCompactAge(ackTimestamp, nowMs)} ago`;
    }
  }

  return actor !== undefined ? `${whenText} by @${actor}` : whenText;
}

/**
 * Formats short proxy mode indicator for compact headers.
 */
export function formatProxyModeTag(proxyConfig: ProxyConfig): string {
  switch (proxyConfig.mode) {
    case 'system':
      return 'SYS';
    case 'scoped':
      return proxyConfig.scheme;
    case 'pac_url':
      return 'PAC';
    case 'reverse':
      return 'RELAY';
  }
}

/**
 * Safely returns an `http:` or `https:` URL, or `undefined` if invalid/unsafe.
 */
export function sanitizeExternalUrl(rawUrl: string | undefined): string | undefined {
  if (rawUrl === undefined || rawUrl.trim().length === 0) {
    return undefined;
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return undefined;
  } catch {
    return undefined;
  }
}

/**
 * Resolves the IBM OCM web console URL for an incident using `incidentWebUrlTemplate`
 * or `incident.incidentURL`.
 */
export function buildIncidentWebUrl(incident: Incident, template: string): string | undefined {
  const defaultTemplate = 'https://oncallmanager.ibm.com/incidents/{id}';
  const trimmedTemplate = template.trim();
  const directUrl = sanitizeExternalUrl(incident.incidentURL);
  if (
    directUrl !== undefined &&
    (trimmedTemplate.length === 0 || trimmedTemplate === defaultTemplate)
  ) {
    return directUrl;
  }

  const effectiveTemplate = trimmedTemplate.length > 0 ? trimmedTemplate : defaultTemplate;
  const displayValue = incident.displayId.trim().length > 0 ? incident.displayId : incident.id;
  const expanded = effectiveTemplate
    .replaceAll('{id}', encodeURIComponent(incident.id))
    .replaceAll('{displayId}', encodeURIComponent(displayValue));
  return sanitizeExternalUrl(expanded) ?? directUrl;
}

/**
 * Safely returns `globalThis.chrome` typed as `Partial<typeof chrome>` so runtime checks
 * remain resilient against partial extension API mocks in tests.
 */
export function getChromeApi(): Partial<typeof chrome> | undefined {
  if (typeof globalThis.chrome === 'undefined') {
    return undefined;
  }
  return globalThis.chrome;
}

/**
 * Opens an external `http(s)` URL via `chrome.tabs.create` when available, else `window.open`.
 */
export function openExternalUrl(url: string | undefined): void {
  const safe = sanitizeExternalUrl(url);
  if (safe === undefined) {
    return;
  }
  const chromeApi = getChromeApi();
  if (typeof chromeApi?.tabs?.create === 'function') {
    void chromeApi.tabs.create({ url: safe }).catch(() => {
      if (typeof window !== 'undefined') {
        window.open(safe, '_blank', 'noopener,noreferrer');
      }
    });
    return;
  }
  if (typeof window !== 'undefined') {
    window.open(safe, '_blank', 'noopener,noreferrer');
  }
}

/**
 * Opens the extension Options Studio page, optionally deep-linking to a hash tab (`#alerts`, `#proxy`, etc.).
 */
export function openExtensionOptionsPage(hash?: string): void {
  const chromeApi = getChromeApi();
  if (chromeApi === undefined) {
    return;
  }
  const normalizedHash = hash !== undefined && hash.length > 0 ? hash : '';
  if (
    normalizedHash.length > 0 &&
    typeof chromeApi.runtime?.getURL === 'function' &&
    typeof chromeApi.tabs?.create === 'function'
  ) {
    const url = `${chromeApi.runtime.getURL('src/ui/options/options.html')}${normalizedHash}`;
    void chromeApi.tabs.create({ url }).catch(() => undefined);
    return;
  }
  if (typeof chromeApi.runtime?.openOptionsPage === 'function') {
    void chromeApi.runtime.openOptionsPage();
  }
}

/**
 * Full-width utilitarian hairline-divided incident row for Popup triage feed.
 * Zero left-side color ribbons, zero drop-shadowed cards, zero redundant triple-signaling.
 */
export function IncidentRow({
  item,
  highlights,
  rowIndex,
  focused,
  nowMs,
  onSelect,
  onAck,
  onResolve,
  onOpen,
  actionBusy = false,
}: IncidentRowProps): ReactNode {
  const isTriggered = item.record.triageBucket === 'triggered';
  const teamLabel = item.teamAlias;
  const teamHighlightRanges = highlights?.teamAlias ?? highlights?.team;

  return (
    <li
      data-row-idx={rowIndex}
      data-inc-id={item.id}
      data-focused={focused ? 'true' : 'false'}
      className={`px-3 py-2.5 border-b flex items-start justify-between gap-2.5 transition-colors ${
        isTriggered ? 'ext-row ext-row-urgent' : 'ext-row'
      } ${focused ? 'ext-row-focused' : ''}`}
      style={{ borderColor: 'var(--ext-hairline)' }}
    >
      <button
        type="button"
        data-row-select={item.id}
        aria-current={focused ? 'true' : undefined}
        onClick={() => {
          onSelect(rowIndex);
        }}
        onDoubleClick={() => {
          onOpen(item.id);
        }}
        className="min-w-0 flex-1 text-left space-y-1 cursor-pointer bg-transparent border-0 p-0 focus-visible:outline-none"
      >
        {isTriggered ? (
          <>
            <span className="flex items-center gap-1.5 text-xs font-mono-ops min-w-0">
              <span
                className="w-1.5 h-1.5 rounded-full shrink-0"
                style={{ backgroundColor: 'var(--ext-urgent)' }}
                aria-hidden="true"
              />
              <HighlightText
                text={item.displayLabel}
                ranges={highlights?.displayId}
                className="font-semibold shrink-0"
              />
              <span style={{ color: 'var(--ext-muted)' }}>·</span>
              <span className="truncate" style={{ color: 'var(--ext-fg-2)' }}>
                <HighlightText text={item.service} ranges={highlights?.service} />
              </span>
            </span>

            <span
              className="block text-xs font-semibold leading-[1.35] line-clamp-2"
              style={{ color: 'var(--ext-fg)' }}
            >
              <HighlightText text={item.summary} ranges={highlights?.summary} />
            </span>

            <span className="flex items-center gap-1.5 text-xs font-mono-ops min-w-0">
              <span className="shrink-0" style={{ color: 'var(--ext-urgent)' }}>
                {formatEscalationLabel(item.record, nowMs)}
              </span>
              <span className="truncate" style={{ color: 'var(--ext-muted)' }}>
                · P{item.priority} · <HighlightText text={teamLabel} ranges={teamHighlightRanges} />
              </span>
            </span>
          </>
        ) : (
          <>
            <span
              className="flex items-center gap-1.5 text-xs font-mono-ops min-w-0"
              style={{ color: 'var(--ext-muted)' }}
            >
              <HighlightText
                text={item.displayLabel}
                ranges={highlights?.displayId}
                className="shrink-0"
              />
              <span>·</span>
              <span className="truncate">
                <HighlightText text={item.service} ranges={highlights?.service} />
              </span>
              <span className="shrink-0">· P{item.priority}</span>
            </span>

            <span
              className="block text-xs font-normal leading-[1.35] line-clamp-2"
              style={{ color: 'var(--ext-fg-2)' }}
            >
              <HighlightText text={item.summary} ranges={highlights?.summary} />
            </span>

            <span
              className="block text-xs font-mono-ops truncate"
              style={{ color: 'var(--ext-muted)' }}
            >
              {formatAckMetadata(item.record, nowMs)}
            </span>
          </>
        )}
      </button>

      {isTriggered ? (
        <button
          type="button"
          disabled={actionBusy}
          onClick={() => {
            onAck?.(item.id);
          }}
          title="Acknowledge (A)"
          aria-label={`Acknowledge ${item.displayLabel}`}
          className="shrink-0 mt-0.5 px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer transition-opacity hover:opacity-90 disabled:opacity-50"
          style={{
            backgroundColor: 'var(--ext-action-bg)',
            color: 'var(--ext-action-fg)',
          }}
        >
          Ack
        </button>
      ) : (
        <button
          type="button"
          disabled={actionBusy}
          onClick={() => {
            onResolve?.(item.id);
          }}
          title="Resolve (R)"
          aria-label={`Resolve ${item.displayLabel}`}
          className="shrink-0 mt-0.5 px-2 py-1 rounded-[4px] border text-xs font-medium cursor-pointer transition-colors disabled:opacity-50"
          style={{
            borderColor: 'var(--ext-hairline-strong)',
            color: 'var(--ext-fg-2)',
            backgroundColor: 'transparent',
          }}
        >
          Resolve
        </button>
      )}
    </li>
  );
}
