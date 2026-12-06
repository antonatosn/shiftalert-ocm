import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
  type SyntheticEvent,
} from 'react';
import { searchIncidents } from '../../shared/fuzzy-search.js';
import { buildEffectiveTeamAliases } from '../../shared/schemas.js';
import type {
  Event,
  ExtensionRequest,
  ExtensionResponse,
  ExtensionRuntimeState,
  LocalIncidentRecord,
  TimelineEntry,
} from '../../shared/types.js';
import { HighlightText } from '../components/HighlightText.js';
import {
  buildIncidentWebUrl,
  describeExternalLink,
  formatEscalationLabel,
  getChromeApi,
  getOwnRecordValue,
  openExtensionOptionsPage,
  openExternalUrl,
  sanitizeExternalUrl,
  toSearchableIncidents,
  type SearchableIncidentRecord,
} from '../components/IncidentRow.js';
import { AckFeedbackBanner, NotificationBanner } from '../components/NotificationBanner.js';
import {
  applyThemePreference,
  sendExtensionRequest,
  subscribeStateUpdates,
} from '../runtime-client.js';

export interface ActiveTabInfo {
  readonly url: string;
  readonly title?: string | undefined;
}

export interface SidePanelAppProps {
  readonly initialState?: ExtensionRuntimeState | undefined;
  readonly requestHandler?: ((req: ExtensionRequest) => Promise<ExtensionResponse>) | undefined;
  readonly onOpenOptions?: ((hash?: string) => void) | undefined;
  readonly onOpenUrl?: ((url: string) => void) | undefined;
  readonly initialTabsPermission?: boolean | undefined;
  readonly initialActiveTab?: ActiveTabInfo | null | undefined;
}

interface ContextualRunbookLink {
  readonly label: string;
  readonly url: string;
}

interface TabMatchResult {
  readonly hostname: string;
  readonly matchedService: string | null;
  readonly matchedIncidentId: string | null;
  readonly runbooks: readonly ContextualRunbookLink[];
}

interface IncidentDetailsCacheEntry {
  readonly events: readonly Event[];
  readonly timeline: readonly TimelineEntry[];
}

function extractRunbooksFromRecord(
  record: LocalIncidentRecord,
  eventsOverride?: readonly Event[],
): readonly ContextualRunbookLink[] {
  const seen = new Set<string>();
  const links: ContextualRunbookLink[] = [];

  const pushLink = (rawUrl: string | undefined, label: string | undefined): void => {
    const safeUrl = sanitizeExternalUrl(rawUrl);
    if (safeUrl === undefined || seen.has(safeUrl)) {
      return;
    }
    seen.add(safeUrl);
    links.push({
      label: label !== undefined && label.trim().length > 0 ? label.trim() : safeUrl,
      url: safeUrl,
    });
  };

  if (record.incident.urls !== undefined) {
    for (const u of record.incident.urls) {
      pushLink(u.url, u.description);
    }
  }

  const events = eventsOverride ?? record.cachedEvents ?? [];
  for (const event of events) {
    if (event.urls !== undefined) {
      for (const u of event.urls) {
        pushLink(u.url, u.description);
      }
    }
    if (typeof event.runbook === 'string') {
      pushLink(event.runbook, `Runbook (${event.resource?.name ?? record.incident.displayId})`);
    } else if (event.runbook !== undefined) {
      for (const rb of event.runbook) {
        pushLink(rb.url, rb.name ?? rb.description);
      }
    }
  }

  return links;
}

function tokenizeUrlContext(tab: ActiveTabInfo): {
  hostname: string;
  tokens: readonly string[];
} {
  try {
    const parsed = new URL(tab.url);
    const raw =
      `${parsed.hostname} ${parsed.pathname} ${parsed.search} ${tab.title ?? ''}`.toLowerCase();
    const parts = raw
      .split(/[^a-z0-9-]+/)
      .filter((tok) => tok.length >= 3 && tok !== 'https' && tok !== 'http' && tok !== 'www');
    return { hostname: parsed.hostname, tokens: Array.from(new Set(parts)) };
  } catch {
    return { hostname: tab.url, tokens: [] };
  }
}

function matchActiveTabContext(
  tab: ActiveTabInfo | null,
  items: readonly SearchableIncidentRecord[],
  detailsById: Readonly<Record<string, IncidentDetailsCacheEntry>>,
): TabMatchResult | null {
  if (tab === null || tab.url.trim().length === 0) {
    return null;
  }

  const { hostname, tokens } = tokenizeUrlContext(tab);
  if (tokens.length === 0) {
    return { hostname, matchedService: null, matchedIncidentId: null, runbooks: [] };
  }

  let bestScore = 0;
  let bestItem: SearchableIncidentRecord | null = null;

  for (const item of items) {
    const events =
      getOwnRecordValue(detailsById, item.id)?.events ?? item.record.cachedEvents ?? [];
    const haystack = [
      item.service,
      item.summary,
      item.displayId,
      item.teamAlias,
      ...item.eventSources,
      ...events.map(
        (e) => `${e.summary} ${e.resource?.name ?? ''} ${e.resource?.displayName ?? ''}`,
      ),
    ]
      .join(' ')
      .toLowerCase();

    let score = 0;
    const serviceLower = item.service.toLowerCase();
    for (const token of tokens) {
      if (serviceLower.includes(token)) {
        score += 4;
      } else if (haystack.includes(token)) {
        score += 1;
      }
    }
    if (score > bestScore) {
      bestScore = score;
      bestItem = item;
    }
  }

  if (bestItem === null) {
    return { hostname, matchedService: null, matchedIncidentId: null, runbooks: [] };
  }

  const runbooks = extractRunbooksFromRecord(
    bestItem.record,
    getOwnRecordValue(detailsById, bestItem.id)?.events,
  );

  return {
    hostname,
    matchedService: bestItem.service,
    matchedIncidentId: bestItem.id,
    runbooks,
  };
}

function formatUtcShort(isoString: string | undefined): string {
  if (isoString === undefined || isoString.length === 0) {
    return '--:--';
  }
  const ms = Date.parse(isoString);
  if (Number.isNaN(ms)) {
    return '--:--';
  }
  return new Date(ms).toISOString().slice(11, 19);
}

/**
 * Collapses newlines/tabs into single spaces and escapes inline Markdown metacharacters
 * so untrusted server strings cannot forge headings, phishing links, images, or tables.
 */
export function escapeMarkdownInline(raw: string): string {
  const collapsed = raw.replace(/[\r\n\t]+/g, ' ').trim();
  return collapsed.replace(/[\\`*_[()#>!|<~\]]/g, (ch) => `\\${ch}`);
}

function formatTimelineEntryText(
  entry: TimelineEntry,
  teamAliases: Readonly<Record<string, string>>,
  formatValue: (raw: string) => string = (raw) => raw,
): string {
  switch (entry.type) {
    case 'comment': {
      const author = entry.commentBy !== undefined ? `@${formatValue(entry.commentBy)}: ` : '';
      return `${author}${formatValue(entry.comment ?? entry.description ?? 'Comment added')}`;
    }
    case 'ownerchange': {
      const rawAlias =
        entry.team !== undefined && entry.team.length > 0
          ? getOwnRecordValue(teamAliases, entry.team)
          : undefined;
      const trimmedAlias = typeof rawAlias === 'string' ? rawAlias.trim() : '';
      const resolvedTeam =
        entry.team !== undefined && entry.team.length > 0
          ? trimmedAlias.length > 0
            ? trimmedAlias
            : entry.team
          : undefined;
      const cleanTeam =
        resolvedTeam !== undefined && resolvedTeam.trim().length > 0 && resolvedTeam.trim() !== '-'
          ? formatValue(resolvedTeam)
          : undefined;
      const cleanOwner =
        entry.owner !== undefined && entry.owner.trim().length > 0 && entry.owner.trim() !== '-'
          ? `@${formatValue(entry.owner)}`
          : undefined;
      const targetParts = [cleanTeam, cleanOwner].filter(
        (part): part is string => part !== undefined,
      );
      const target = targetParts.length > 0 ? targetParts.join(' / ') : 'queue';
      return entry.description !== undefined
        ? formatValue(entry.description)
        : `Assigned to ${target}`;
    }
    case 'statechange': {
      const transition =
        entry.newState !== undefined ? `State -> ${formatValue(entry.newState)}` : 'State updated';
      return entry.description !== undefined ? formatValue(entry.description) : transition;
    }
    case 'created':
    case 'instance': {
      const policy = entry.policyName !== undefined ? `[${formatValue(entry.policyName)}] ` : '';
      return `${policy}${formatValue(entry.description ?? entry.type)}`;
    }
  }
}

/**
 * Formats an incident, its correlated events, timeline, and local notes as escaped Markdown.
 */
export function buildIncidentMarkdownReport(
  item: SearchableIncidentRecord,
  events: readonly Event[],
  timeline: readonly TimelineEntry[],
  teamAliases: Readonly<Record<string, string>>,
): string {
  const esc = escapeMarkdownInline;
  const ownerDisplay = item.owner.trim() === '-' ? 'Unassigned' : `@${esc(item.owner)}`;
  const lines: string[] = [
    `## ${esc(item.displayLabel)} (P${String(item.priority)}) — ${esc(item.service)}`,
    `- **Summary:** ${esc(item.summary)}`,
  ];

  const rawDescription = item.record.incident.description;
  if (rawDescription !== undefined && rawDescription.trim().length > 0) {
    lines.push(`- **Description:** ${esc(rawDescription)}`);
  }

  lines.push(
    `- **State:** ${esc(item.record.triageBucket)} (${esc(item.state)})`,
    `- **Team / Owner:** ${esc(item.teamAlias)} / ${ownerDisplay}`,
  );

  if (events.length > 0) {
    lines.push('', '### Correlated Events');
    for (const ev of events) {
      const rawRes = ev.resource?.displayName ?? ev.resource?.name ?? '';
      const res = rawRes.length > 0 ? `${esc(rawRes)}: ` : '';
      const flap = ev.flapping === true ? ' [FLAPPING]' : '';
      lines.push(`- [sev ${String(ev.severity)}] ${res}${esc(ev.summary)}${flap}`);
    }
  }

  if (timeline.length > 0) {
    lines.push('', '### Escalation Timeline');
    for (const entry of timeline) {
      const ts = esc(formatUtcShort(entry.timestamp ?? entry.createdTime));
      lines.push(`- \`${ts}\` ${formatTimelineEntryText(entry, teamAliases, esc)}`);
    }
  }

  lines.push('', '### Notes');
  if (item.record.notes.length === 0) {
    lines.push('- No notes recorded.');
  } else {
    for (const note of item.record.notes) {
      lines.push(`- \`${esc(formatUtcShort(note.createdAt))}\` ${esc(note.text)}`);
    }
  }

  return lines.join('\n');
}

/**
 * Persistent Chrome Side Panel active debugging workspace.
 * Surfaces opt-in active-tab runbook matching, fuzzy incident filtering,
 * lazy `/events` & `/timeline` fetch, and local notes with Markdown export.
 */
export function SidePanelApp({
  initialState,
  requestHandler,
  onOpenOptions,
  onOpenUrl,
  initialTabsPermission,
  initialActiveTab,
}: SidePanelAppProps): ReactNode {
  const sendReq = requestHandler ?? sendExtensionRequest;
  const [runtimeState, setRuntimeState] = useState<ExtensionRuntimeState | null>(
    initialState ?? null,
  );
  const [isInitialLoading, setIsInitialLoading] = useState<boolean>(initialState === undefined);
  const [prevInitialState, setPrevInitialState] = useState<ExtensionRuntimeState | undefined>(
    initialState,
  );
  if (initialState !== prevInitialState) {
    setPrevInitialState(initialState);
    if (initialState !== undefined) {
      setRuntimeState(initialState);
      setIsInitialLoading(false);
    }
  }
  const [loadError, setLoadError] = useState<string | null>(null);
  const [ackError, setAckError] = useState<{
    readonly incidentId: string;
    readonly message: string;
  } | null>(null);
  const [ackWarning, setAckWarning] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detailsById, setDetailsById] = useState<Record<string, IncidentDetailsCacheEntry>>({});
  const [fetchingDetailsId, setFetchingDetailsId] = useState<string | null>(null);
  const [noteInput, setNoteInput] = useState<string>('');
  const [noteSaving, setNoteSaving] = useState<boolean>(false);
  const [copiedNotice, setCopiedNotice] = useState<boolean>(false);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [hasTabsPermission, setHasTabsPermission] = useState<boolean>(
    initialTabsPermission ?? false,
  );
  const [activeTab, setActiveTab] = useState<ActiveTabInfo | null>(initialActiveTab ?? null);
  const [notifBannerDismissed, setNotifBannerDismissed] = useState<boolean>(false);

  const fetchedIdsRef = useRef<Set<string>>(new Set());

  const fetchState = useCallback(async () => {
    const response = await sendReq({ type: 'GET_STATE' });
    if (response.ok && response.type === 'GET_STATE') {
      setRuntimeState(response.state);
      setLoadError(null);
      setIsInitialLoading(false);
      return;
    }
    if (!response.ok) {
      setLoadError(response.error);
      setIsInitialLoading(false);
    }
  }, [sendReq]);

  useEffect(() => {
    if (initialState !== undefined) {
      return;
    }
    let cancelled = false;
    void sendReq({ type: 'GET_STATE' }).then((response) => {
      if (cancelled) {
        return;
      }
      if (response.ok && response.type === 'GET_STATE') {
        setRuntimeState(response.state);
        setLoadError(null);
        setIsInitialLoading(false);
        return;
      }
      if (!response.ok) {
        setLoadError(response.error);
        setIsInitialLoading(false);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [initialState, sendReq]);

  useEffect(() => {
    const unsubscribe = subscribeStateUpdates(() => {
      void fetchState();
    });
    return unsubscribe;
  }, [fetchState]);

  useEffect(() => {
    applyThemePreference(runtimeState?.config.theme ?? 'system');
  }, [runtimeState?.config.theme]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, []);

  const queryCurrentActiveTab = useCallback(async () => {
    const chromeApi = getChromeApi();
    if (typeof chromeApi?.tabs?.query !== 'function') {
      return;
    }
    try {
      const tabs = await chromeApi.tabs.query({ active: true, currentWindow: true });
      const current = tabs[0];
      if (current?.url !== undefined && current.url.length > 0) {
        setActiveTab({
          url: current.url,
          ...(current.title !== undefined ? { title: current.title } : {}),
        });
      }
    } catch {
      // Ignore query errors if tab is restricted
    }
  }, []);

  useEffect(() => {
    const chromeApi = getChromeApi();
    let cancelled = false;

    const queryActiveTabSafe = (): void => {
      if (typeof chromeApi?.tabs?.query !== 'function') {
        return;
      }
      void chromeApi.tabs
        .query({ active: true, currentWindow: true })
        .then((tabs) => {
          const current = tabs[0];
          if (!cancelled && current?.url !== undefined && current.url.length > 0) {
            setActiveTab({
              url: current.url,
              ...(current.title !== undefined ? { title: current.title } : {}),
            });
          }
        })
        .catch(() => undefined);
    };

    if (initialTabsPermission !== undefined) {
      if (initialTabsPermission && initialActiveTab === undefined) {
        queryActiveTabSafe();
      }
      return () => {
        cancelled = true;
      };
    }
    if (typeof chromeApi?.permissions?.contains !== 'function') {
      return undefined;
    }
    void chromeApi.permissions
      .contains({ permissions: ['tabs'] })
      .then((granted) => {
        if (cancelled) {
          return;
        }
        setHasTabsPermission(granted);
        if (granted) {
          queryActiveTabSafe();
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [initialTabsPermission, initialActiveTab]);

  useEffect(() => {
    const chromeApi = getChromeApi();
    if (!hasTabsPermission || chromeApi?.tabs === undefined) {
      return;
    }
    const tabsApi = chromeApi.tabs;
    const onActivated = (): void => {
      void queryCurrentActiveTab();
    };
    const onUpdated = (
      _tabId: number,
      changeInfo: chrome.tabs.OnUpdatedInfo,
      tab: chrome.tabs.Tab,
    ): void => {
      if (tab.active && (changeInfo.url !== undefined || changeInfo.status === 'complete')) {
        void queryCurrentActiveTab();
      }
    };

    tabsApi.onActivated.addListener(onActivated);
    tabsApi.onUpdated.addListener(onUpdated);
    return () => {
      tabsApi.onActivated.removeListener(onActivated);
      tabsApi.onUpdated.removeListener(onUpdated);
    };
  }, [hasTabsPermission, queryCurrentActiveTab]);

  const handleRequestTabsPermission = useCallback(async () => {
    const chromeApi = getChromeApi();
    if (typeof chromeApi?.permissions?.request !== 'function') {
      return;
    }
    try {
      const granted = await chromeApi.permissions.request({ permissions: ['tabs'] });
      setHasTabsPermission(granted);
      if (granted) {
        await queryCurrentActiveTab();
      }
    } catch {
      // Permission request cancelled or denied
    }
  }, [queryCurrentActiveTab]);

  const effectiveTeamAliases = useMemo(
    () =>
      runtimeState === null
        ? {}
        : buildEffectiveTeamAliases(
            runtimeState.cachedGroups.groups,
            runtimeState.config.teamAliases,
          ),
    [runtimeState],
  );

  const openItems = useMemo(() => {
    if (runtimeState === null) {
      return [];
    }
    return toSearchableIncidents(runtimeState.incidentsById, effectiveTeamAliases).filter(
      (item) => item.record.triageBucket !== 'resolved',
    );
  }, [runtimeState, effectiveTeamAliases]);

  const allItems = useMemo(() => {
    if (runtimeState === null) {
      return [];
    }
    return toSearchableIncidents(runtimeState.incidentsById, effectiveTeamAliases);
  }, [runtimeState, effectiveTeamAliases]);

  const searchHits = useMemo(() => {
    if (runtimeState === null) {
      return [];
    }
    return searchIncidents(openItems, searchQuery, {
      teamAliases: effectiveTeamAliases,
    });
  }, [openItems, searchQuery, runtimeState, effectiveTeamAliases]);

  const selectedItem = useMemo(() => {
    if (selectedId !== null) {
      const explicit = allItems.find((item) => item.id === selectedId);
      if (explicit !== undefined) {
        return explicit;
      }
    }
    return searchHits[0]?.item ?? openItems[0] ?? allItems[0] ?? null;
  }, [selectedId, allItems, searchHits, openItems]);

  const loadIncidentDetails = useCallback(
    async (incidentId: string, forceRefresh = false) => {
      if (!forceRefresh && fetchedIdsRef.current.has(incidentId)) {
        return;
      }
      fetchedIdsRef.current.add(incidentId);
      setFetchingDetailsId(incidentId);
      const response = await sendReq({
        type: 'FETCH_INCIDENT_DETAILS',
        incidentId,
        ...(forceRefresh ? { forceRefresh: true } : {}),
      });
      setFetchingDetailsId((prev) => (prev === incidentId ? null : prev));
      if (response.ok && response.type === 'FETCH_INCIDENT_DETAILS') {
        setDetailsById((prev) => ({
          ...prev,
          [incidentId]: {
            events: response.events,
            timeline: response.timeline,
          },
        }));
      }
    },
    [sendReq],
  );

  useEffect(() => {
    if (selectedItem === null) {
      return;
    }
    const cachedAlready =
      getOwnRecordValue(detailsById, selectedItem.id) !== undefined ||
      (selectedItem.record.cachedEvents !== undefined &&
        selectedItem.record.cachedTimeline !== undefined);
    if (!cachedAlready && !fetchedIdsRef.current.has(selectedItem.id)) {
      void loadIncidentDetails(selectedItem.id);
    }
  }, [selectedItem, detailsById, loadIncidentDetails]);

  const selectedEvents: readonly Event[] = useMemo(() => {
    if (selectedItem === null) {
      return [];
    }
    return (
      getOwnRecordValue(detailsById, selectedItem.id)?.events ??
      selectedItem.record.cachedEvents ??
      []
    );
  }, [selectedItem, detailsById]);

  const selectedTimeline: readonly TimelineEntry[] = useMemo(() => {
    if (selectedItem === null) {
      return [];
    }
    return (
      getOwnRecordValue(detailsById, selectedItem.id)?.timeline ??
      selectedItem.record.cachedTimeline ??
      []
    );
  }, [selectedItem, detailsById]);

  const selectedRunbooks = useMemo(() => {
    if (selectedItem === null) {
      return [];
    }
    return extractRunbooksFromRecord(selectedItem.record, selectedEvents);
  }, [selectedItem, selectedEvents]);

  const tabMatch = useMemo(
    () => (hasTabsPermission ? matchActiveTabContext(activeTab, openItems, detailsById) : null),
    [hasTabsPermission, activeTab, openItems, detailsById],
  );

  const openOptions = useCallback(
    (hash?: string) => {
      if (onOpenOptions !== undefined) {
        onOpenOptions(hash);
        return;
      }
      openExtensionOptionsPage(hash);
    },
    [onOpenOptions],
  );

  const openUrl = useCallback(
    (url: string | undefined) => {
      const safe = sanitizeExternalUrl(url);
      if (safe === undefined) {
        return;
      }
      if (onOpenUrl !== undefined) {
        onOpenUrl(safe);
        return;
      }
      openExternalUrl(safe);
    },
    [onOpenUrl],
  );

  const handleAck = async (incidentId: string): Promise<void> => {
    setAckError(null);
    setAckWarning(null);
    const response = await sendReq({ type: 'ACK_INCIDENT', incidentId });
    if (response.ok && response.type === 'ACK_INCIDENT') {
      setRuntimeState(response.state);
      if (response.warning !== undefined) {
        setAckWarning(response.warning);
      }
    } else if (!response.ok) {
      setAckError({ incidentId, message: response.error });
    }
  };

  const handleResolve = async (incidentId: string): Promise<void> => {
    const response = await sendReq({ type: 'RESOLVE_INCIDENT', incidentId });
    if (response.ok && response.type === 'RESOLVE_INCIDENT') {
      setRuntimeState(response.state);
    }
  };

  const handleAddNote = async (event: SyntheticEvent): Promise<void> => {
    event.preventDefault();
    if (selectedItem === null) {
      return;
    }
    const trimmed = noteInput.trim();
    if (trimmed.length === 0) {
      return;
    }
    setNoteSaving(true);
    const response = await sendReq({
      type: 'ADD_INCIDENT_NOTE',
      incidentId: selectedItem.id,
      text: trimmed,
    });
    setNoteSaving(false);
    if (response.ok && response.type === 'ADD_INCIDENT_NOTE') {
      setNoteInput('');
      setRuntimeState((prev) => {
        if (prev === null) {
          return null;
        }
        const existing = getOwnRecordValue(prev.incidentsById, selectedItem.id);
        if (existing === undefined) {
          return prev;
        }
        return {
          ...prev,
          incidentsById: {
            ...prev.incidentsById,
            [selectedItem.id]: {
              ...existing,
              notes: [...existing.notes, response.note],
            },
          },
        };
      });
    }
  };

  const handleCopyMarkdown = async (): Promise<void> => {
    if (selectedItem === null) {
      return;
    }
    const markdown = buildIncidentMarkdownReport(
      selectedItem,
      selectedEvents,
      selectedTimeline,
      effectiveTeamAliases,
    );
    try {
      await navigator.clipboard.writeText(markdown);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
    setCopiedNotice(true);
    window.setTimeout(() => {
      setCopiedNotice(false);
    }, 1400);
  };

  const isSyncing =
    isInitialLoading || (runtimeState?.watchdog.isPolling ?? false) || fetchingDetailsId !== null;

  return (
    <div
      className="min-h-screen flex flex-col"
      style={{ backgroundColor: 'var(--ext-surface)', color: 'var(--ext-fg)' }}
    >
      {/* Top Bar */}
      <header
        className="px-3.5 py-2.5 border-b flex items-center justify-between gap-2 text-xs shrink-0"
        style={{ backgroundColor: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
      >
        <span className="font-semibold">Incident Workspace</span>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => {
              void sendReq({ type: 'POLL_NOW' }).then((res) => {
                if (res.ok && res.type === 'POLL_NOW') {
                  setRuntimeState(res.state);
                }
              });
            }}
            aria-label="Poll now"
            className="underline cursor-pointer bg-transparent border-0 p-0"
            style={{ color: 'var(--ext-fg-2)' }}
          >
            Sync
          </button>
          <button
            type="button"
            onClick={() => {
              openOptions();
            }}
            className="underline cursor-pointer bg-transparent border-0 p-0"
            style={{ color: 'var(--ext-fg-2)' }}
          >
            Options
          </button>
        </div>
      </header>

      {/* Thin 2px Sync Bar */}
      {isSyncing && (
        <div
          role="progressbar"
          aria-label="Loading workspace data"
          className="h-[2px] w-full overflow-hidden shrink-0"
          style={{ backgroundColor: 'var(--ext-surface-2)' }}
        >
          <div
            className="sync-progress h-full w-1/3"
            style={{ backgroundColor: 'var(--ext-ring)' }}
          />
        </div>
      )}

      {runtimeState !== null && !notifBannerDismissed && (
        <NotificationBanner
          health={runtimeState.notificationHealth}
          onOpenAlertsGuide={() => {
            openOptions('#alerts');
          }}
          onDismiss={() => {
            setNotifBannerDismissed(true);
          }}
        />
      )}

      <AckFeedbackBanner
        error={
          ackError !== null &&
          runtimeState !== null &&
          getOwnRecordValue(runtimeState.incidentsById, ackError.incidentId)?.triageBucket ===
            'triggered'
            ? ackError.message
            : null
        }
        warning={ackWarning}
        onDismissError={() => {
          setAckError(null);
        }}
        onDismissWarning={() => {
          setAckWarning(null);
        }}
      />

      <main className="flex-1 overflow-y-auto ext-scroll">
        {loadError !== null && runtimeState === null ? (
          <div className="px-4 py-10 text-center space-y-2 text-xs">
            <div style={{ color: 'var(--ext-urgent)' }}>{loadError}</div>
            <button
              type="button"
              onClick={() => {
                void fetchState();
              }}
              className="underline cursor-pointer bg-transparent border-0"
              style={{ color: 'var(--ext-fg)' }}
            >
              Retry
            </button>
          </div>
        ) : (
          <>
            {/* Active-Tab Contextual Runbooks Strip */}
            <section
              aria-label="Active tab context"
              className="px-3.5 py-2.5 border-b space-y-2"
              style={{ backgroundColor: 'var(--ext-bg)', borderColor: 'var(--ext-hairline)' }}
            >
              {!hasTabsPermission ? (
                <div className="flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                      TAB CONTEXT · OPT-IN
                    </div>
                    <div className="mt-0.5" style={{ color: 'var(--ext-fg-2)' }}>
                      Match active browser tab domain to service runbooks.
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      void handleRequestTabsPermission();
                    }}
                    className="px-2.5 py-1 rounded-[4px] text-xs font-medium shrink-0 cursor-pointer"
                    style={{
                      backgroundColor: 'var(--ext-action-bg)',
                      color: 'var(--ext-action-fg)',
                    }}
                  >
                    Enable Tab Context
                  </button>
                </div>
              ) : tabMatch !== null ? (
                <>
                  <div className="flex items-center justify-between text-xs font-mono-ops gap-2">
                    <span className="truncate" style={{ color: 'var(--ext-muted)' }}>
                      TAB CONTEXT · {tabMatch.matchedService ?? tabMatch.hostname}
                    </span>
                    <span
                      className="shrink-0"
                      style={{
                        color:
                          tabMatch.matchedService !== null ? 'var(--ext-ok)' : 'var(--ext-muted)',
                      }}
                    >
                      {tabMatch.matchedService !== null ? 'Matched' : 'No match'}
                    </span>
                  </div>
                  {tabMatch.runbooks.length > 0 ? (
                    <div className="space-y-1">
                      {tabMatch.runbooks.map((rb) => {
                        const linkInfo = describeExternalLink(
                          rb.url,
                          runtimeState?.config.apiBaseUrl,
                        );
                        return (
                          <a
                            key={rb.url}
                            href={rb.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            title={
                              linkInfo.isCrossOrigin
                                ? `External destination (${linkInfo.hostname}): ${rb.url}`
                                : rb.url
                            }
                            className="flex items-center justify-between gap-2 py-0.5 text-xs hover:underline"
                            style={{ color: 'var(--ext-fg)' }}
                          >
                            <span className="truncate">{rb.label}</span>
                            <span
                              className="font-mono-ops shrink-0"
                              style={{
                                color: linkInfo.isCrossOrigin
                                  ? 'var(--ext-warn)'
                                  : 'var(--ext-muted)',
                              }}
                            >
                              {linkInfo.hostname.length > 0 ? `${linkInfo.hostname} ` : ''}↗
                            </span>
                          </a>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="text-xs" style={{ color: 'var(--ext-muted)' }}>
                      Observing {tabMatch.hostname} · Select an incident for correlated runbooks.
                    </div>
                  )}
                </>
              ) : (
                <div className="text-xs font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                  TAB CONTEXT · Waiting for active tab
                </div>
              )}
            </section>

            {/* Fuzzy Search Input */}
            <div className="px-3.5 py-2 border-b" style={{ borderColor: 'var(--ext-hairline)' }}>
              <input
                type="text"
                value={searchQuery}
                onChange={(event) => {
                  setSearchQuery(event.target.value);
                }}
                placeholder="Fuzzy filter active incidents..."
                aria-label="Fuzzy search active incidents"
                className="w-full px-2.5 py-1 rounded-[4px] text-xs border outline-none"
                style={{
                  backgroundColor: 'var(--ext-input)',
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg)',
                }}
              />
            </div>

            {/* Active Incident Selector List */}
            {searchHits.length === 0 ? (
              <div
                className="px-3.5 py-4 border-b text-xs"
                style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
              >
                {openItems.length === 0
                  ? 'No active incidents in queue.'
                  : `No active incidents match "${searchQuery}".`}
              </div>
            ) : (
              <ul
                aria-label="Active incidents"
                className="m-0 p-0 list-none divide-y border-b"
                style={{ borderColor: 'var(--ext-hairline)' }}
              >
                {searchHits.map(({ item, highlights }) => {
                  const isSelected = selectedItem?.id === item.id;
                  const isTriggered = item.record.triageBucket === 'triggered';
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedId(item.id);
                        }}
                        aria-current={isSelected ? 'true' : undefined}
                        className={`w-full text-left px-3.5 py-2 text-xs cursor-pointer border-0 transition-colors ${
                          isTriggered ? 'ext-row ext-row-urgent' : 'ext-row'
                        }`}
                        style={isSelected ? { backgroundColor: 'var(--ext-focus-bg)' } : undefined}
                      >
                        <span className="flex items-center justify-between font-mono-ops gap-2">
                          <span className={`truncate ${isTriggered ? 'font-semibold' : ''}`}>
                            <HighlightText text={item.displayLabel} ranges={highlights.displayId} />{' '}
                            · <HighlightText text={item.service} ranges={highlights.service} />
                          </span>
                          <span
                            className="shrink-0"
                            style={{
                              color: isTriggered ? 'var(--ext-urgent)' : 'var(--ext-muted)',
                            }}
                          >
                            {isTriggered ? formatEscalationLabel(item.record, nowMs) : "Ack'd"}
                          </span>
                        </span>
                        <span
                          className="block line-clamp-1 mt-0.5"
                          style={{ color: 'var(--ext-fg-2)' }}
                        >
                          <HighlightText text={item.summary} ranges={highlights.summary} />
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}

            {/* Selected Incident Detail, Events, Timeline & Notes */}
            {selectedItem !== null && (
              <>
                {/* Selected Summary & Triage Actions */}
                <section
                  aria-label="Selected incident details"
                  className="px-3.5 py-3 border-b space-y-2"
                  style={{ backgroundColor: 'var(--ext-bg)', borderColor: 'var(--ext-hairline)' }}
                >
                  <div className="flex items-center justify-between gap-2 text-xs font-mono-ops">
                    <span className="font-semibold">
                      P{selectedItem.priority} · {selectedItem.displayLabel} ·{' '}
                      {selectedItem.service}
                    </span>
                    <span style={{ color: 'var(--ext-muted)' }}>{selectedItem.teamAlias}</span>
                  </div>
                  <div className="text-xs font-medium leading-snug">{selectedItem.summary}</div>
                  <div className="flex flex-wrap items-center gap-2 pt-0.5 text-xs">
                    {selectedItem.record.triageBucket === 'triggered' && (
                      <button
                        type="button"
                        onClick={() => {
                          void handleAck(selectedItem.id);
                        }}
                        className="px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer"
                        style={{
                          backgroundColor: 'var(--ext-action-bg)',
                          color: 'var(--ext-action-fg)',
                        }}
                      >
                        Acknowledge
                      </button>
                    )}
                    {selectedItem.record.triageBucket !== 'resolved' && (
                      <button
                        type="button"
                        onClick={() => {
                          void handleResolve(selectedItem.id);
                        }}
                        className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer bg-transparent"
                        style={{
                          borderColor: 'var(--ext-hairline-strong)',
                          color: 'var(--ext-fg-2)',
                        }}
                      >
                        Resolve
                      </button>
                    )}
                    {runtimeState !== null &&
                      (() => {
                        const resolvedUrl = buildIncidentWebUrl(
                          selectedItem.record.incident,
                          runtimeState.config.incidentWebUrlTemplate,
                          runtimeState.config.apiBaseUrl,
                        );
                        const linkInfo =
                          resolvedUrl !== undefined
                            ? describeExternalLink(resolvedUrl, runtimeState.config.apiBaseUrl)
                            : null;
                        return (
                          <button
                            type="button"
                            title={
                              resolvedUrl !== undefined
                                ? linkInfo?.isCrossOrigin === true
                                  ? `External link (${linkInfo.hostname}): ${resolvedUrl}`
                                  : resolvedUrl
                                : 'No incident web URL available'
                            }
                            onClick={() => {
                              if (resolvedUrl !== undefined) {
                                openUrl(resolvedUrl);
                              }
                            }}
                            className="px-2 py-1 rounded-[4px] border text-xs cursor-pointer bg-transparent"
                            style={{
                              borderColor: 'var(--ext-hairline)',
                              color:
                                linkInfo?.isCrossOrigin === true
                                  ? 'var(--ext-warn)'
                                  : 'var(--ext-fg-2)',
                            }}
                          >
                            Open Incident ↗
                          </button>
                        );
                      })()}
                    <button
                      type="button"
                      onClick={() => {
                        void loadIncidentDetails(selectedItem.id, true);
                      }}
                      className="ml-auto text-xs underline cursor-pointer bg-transparent border-0 p-0"
                      style={{ color: 'var(--ext-muted)' }}
                    >
                      Refresh details
                    </button>
                  </div>
                  {selectedRunbooks.length > 0 && (
                    <div
                      className="pt-2 border-t space-y-1"
                      style={{ borderColor: 'var(--ext-hairline)' }}
                    >
                      <div className="text-xs font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                        INCIDENT RUNBOOKS
                      </div>
                      {selectedRunbooks.map((rb) => {
                        const linkInfo = describeExternalLink(
                          rb.url,
                          runtimeState?.config.apiBaseUrl,
                        );
                        return (
                          <a
                            key={rb.url}
                            href={rb.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            title={
                              linkInfo.isCrossOrigin
                                ? `External destination (${linkInfo.hostname}): ${rb.url}`
                                : rb.url
                            }
                            className="flex items-center justify-between gap-2 text-xs hover:underline"
                            style={{ color: 'var(--ext-fg)' }}
                          >
                            <span className="truncate">{rb.label}</span>
                            <span
                              className="font-mono-ops shrink-0"
                              style={{
                                color: linkInfo.isCrossOrigin
                                  ? 'var(--ext-warn)'
                                  : 'var(--ext-muted)',
                              }}
                            >
                              {linkInfo.hostname.length > 0 ? `${linkInfo.hostname} ` : ''}↗
                            </span>
                          </a>
                        );
                      })}
                    </div>
                  )}
                </section>

                {/* Correlated Events */}
                <section
                  aria-label="Correlated events"
                  className="px-3.5 py-3 border-b space-y-2"
                  style={{ borderColor: 'var(--ext-hairline)' }}
                >
                  <div className="flex items-center justify-between text-xs font-mono-ops">
                    <span style={{ color: 'var(--ext-muted)' }}>
                      EVENTS ({selectedEvents.length})
                    </span>
                    {fetchingDetailsId === selectedItem.id && (
                      <span style={{ color: 'var(--ext-muted)' }}>Loading…</span>
                    )}
                  </div>
                  {selectedEvents.length === 0 ? (
                    <div className="text-xs" style={{ color: 'var(--ext-muted)' }}>
                      No correlated events loaded.
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      {selectedEvents.map((ev, index) => (
                        <div
                          key={ev.id ?? ev.instanceUuid ?? `${selectedItem.id}-ev-${String(index)}`}
                          className="text-xs space-y-0.5"
                        >
                          <div className="flex items-center justify-between gap-2 font-mono-ops">
                            <span className="truncate" style={{ color: 'var(--ext-fg-2)' }}>
                              {ev.resource?.displayName ?? ev.resource?.name ?? 'event'}
                            </span>
                            <span
                              className="shrink-0"
                              style={{
                                color:
                                  ev.flapping === true || ev.severity >= 80
                                    ? 'var(--ext-urgent)'
                                    : 'var(--ext-muted)',
                              }}
                            >
                              sev {ev.severity}
                              {ev.flapping === true ? ' · FLAPPING' : ''}
                            </span>
                          </div>
                          <div style={{ color: 'var(--ext-fg)' }}>{ev.summary}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </section>

                {/* Monospace Escalation Timeline */}
                <section
                  aria-label="Escalation timeline"
                  className="px-3.5 py-3 border-b space-y-2"
                  style={{ borderColor: 'var(--ext-hairline)' }}
                >
                  <div
                    className="flex items-center justify-between text-xs font-mono-ops"
                    style={{ color: 'var(--ext-muted)' }}
                  >
                    <span>TIMELINE · {selectedItem.displayLabel}</span>
                    <span>{selectedItem.teamAlias}</span>
                  </div>
                  {selectedTimeline.length === 0 ? (
                    <div className="text-xs" style={{ color: 'var(--ext-muted)' }}>
                      No timeline entries yet.
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      {selectedTimeline.map((entry, idx) => (
                        <div
                          key={
                            entry.id ?? entry.timelineUuid ?? `${selectedItem.id}-tl-${String(idx)}`
                          }
                          className="flex items-baseline gap-2.5 text-xs"
                        >
                          <span
                            className="font-mono-ops shrink-0"
                            style={{ color: 'var(--ext-muted)' }}
                          >
                            {formatUtcShort(entry.timestamp ?? entry.createdTime)}
                          </span>
                          <span style={{ color: 'var(--ext-fg-2)' }}>
                            {formatTimelineEntryText(entry, effectiveTeamAliases)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </section>

                {/* Lightweight Local Incident Notes */}
                <section aria-label="Local incident notes" className="px-3.5 py-3 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                      INCIDENT NOTES (LOCAL)
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        void handleCopyMarkdown();
                      }}
                      className="text-xs underline cursor-pointer bg-transparent border-0 p-0"
                      style={{ color: 'var(--ext-fg-2)' }}
                    >
                      {copiedNotice ? 'Copied!' : 'Copy Markdown'}
                    </button>
                  </div>

                  {selectedItem.record.notes.length === 0 ? (
                    <div className="text-xs" style={{ color: 'var(--ext-muted)' }}>
                      No notes recorded yet.
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      {selectedItem.record.notes.map((note) => (
                        <div key={note.id} className="flex items-baseline gap-2 text-xs">
                          <span
                            className="font-mono-ops shrink-0"
                            style={{ color: 'var(--ext-muted)' }}
                          >
                            {formatUtcShort(note.createdAt).slice(0, 5)}
                          </span>
                          <span style={{ color: 'var(--ext-fg-2)' }}>{note.text}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  <form
                    onSubmit={(event) => {
                      void handleAddNote(event);
                    }}
                    className="flex items-center gap-1.5 pt-1"
                  >
                    <input
                      type="text"
                      value={noteInput}
                      onChange={(event) => {
                        setNoteInput(event.target.value);
                      }}
                      placeholder="Add timestamped debugging note..."
                      aria-label="Add incident note"
                      className="flex-1 px-2.5 py-1 rounded-[4px] text-xs border outline-none"
                      style={{
                        backgroundColor: 'var(--ext-input)',
                        borderColor: 'var(--ext-hairline-strong)',
                        color: 'var(--ext-fg)',
                      }}
                    />
                    <button
                      type="submit"
                      disabled={noteSaving || noteInput.trim().length === 0}
                      className="px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer disabled:opacity-50"
                      style={{
                        backgroundColor: 'var(--ext-action-bg)',
                        color: 'var(--ext-action-fg)',
                      }}
                    >
                      Add
                    </button>
                  </form>
                </section>
              </>
            )}
          </>
        )}
      </main>
    </div>
  );
}
