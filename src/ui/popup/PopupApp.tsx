import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from 'react';
import { searchIncidents } from '../../shared/fuzzy-search.js';
import { buildEffectiveTeamAliases } from '../../shared/schemas.js';
import type {
  ErrorCategory,
  ExtensionRequest,
  ExtensionResponse,
  ExtensionRuntimeState,
  WatchdogState,
} from '../../shared/types.js';
import {
  buildIncidentWebUrl,
  formatCompactAge,
  formatProxyModeTag,
  getChromeApi,
  getOwnRecordValue,
  IncidentRow,
  openExtensionOptionsPage,
  openExternalUrl,
  toSearchableIncidents,
} from '../components/IncidentRow.js';
import { AckFeedbackBanner, NotificationBanner } from '../components/NotificationBanner.js';
import {
  applyThemePreference,
  sendExtensionRequest,
  subscribeStateUpdates,
} from '../runtime-client.js';

export interface PopupAppProps {
  readonly initialState?: ExtensionRuntimeState | undefined;
  readonly requestHandler?: ((req: ExtensionRequest) => Promise<ExtensionResponse>) | undefined;
  readonly onOpenOptions?: ((hash?: string) => void) | undefined;
  readonly onOpenSidePanel?: (() => void) | undefined;
  readonly onOpenUrl?: ((url: string) => void) | undefined;
}

interface WatchdogBannerMeta {
  readonly shortTag: string;
  readonly summary: string;
  readonly actionLabel: string;
  readonly targetHash: string;
  readonly isAuthError: boolean;
}

function getWatchdogBannerMeta(watchdog: WatchdogState, nowMs: number): WatchdogBannerMeta | null {
  if (watchdog.status === 'healthy') {
    return null;
  }

  const lastSync =
    watchdog.lastSuccessAt !== null
      ? `Last sync ${formatCompactAge(watchdog.lastSuccessAt, nowMs)} ago`
      : (watchdog.lastErrorMessage ?? 'Check extension settings');

  const category: ErrorCategory | null = watchdog.lastErrorCategory;
  if (category === 'proxy_auth') {
    return {
      shortTag: '407 Err',
      summary: `Proxy 407 · ${lastSync}`,
      actionLabel: 'Fix Proxy →',
      targetHash: '#proxy',
      isAuthError: false,
    };
  }
  if (category === 'proxy_unreachable') {
    return {
      shortTag: 'Proxy Err',
      summary: `Proxy unreachable · ${lastSync}`,
      actionLabel: 'Fix Proxy →',
      targetHash: '#proxy',
      isAuthError: false,
    };
  }
  if (watchdog.status === 'auth_error' || category === 'auth') {
    return {
      shortTag: '401 Err',
      summary: `Auth 401/403 · ${lastSync}`,
      actionLabel: 'Fix Auth →',
      targetHash: '#connection',
      isAuthError: true,
    };
  }
  if (category === 'filter_syntax') {
    return {
      shortTag: 'Filter Err',
      summary: `Invalid IBM filter · ${lastSync}`,
      actionLabel: 'Fix Filter →',
      targetHash: '#filters',
      isAuthError: false,
    };
  }

  const prefix =
    watchdog.status === 'offline'
      ? 'Monitor offline'
      : (watchdog.lastErrorMessage ?? 'Poll degraded');
  return {
    shortTag: watchdog.status === 'offline' ? 'Offline' : 'Err',
    summary: `${prefix} · ${lastSync}`,
    actionLabel: 'Diagnostics →',
    targetHash: '#diagnostics',
    isAuthError: false,
  };
}

function defaultOpenSidePanel(): void {
  const chromeApi = getChromeApi();
  if (chromeApi === undefined) {
    return;
  }
  const sidePanelApi = chromeApi.sidePanel as
    { open?: (options: { windowId: number }) => Promise<void> } | undefined;
  if (sidePanelApi?.open !== undefined && typeof chromeApi.windows?.getCurrent === 'function') {
    void chromeApi.windows
      .getCurrent()
      .then((win) => {
        if (win.id !== undefined) {
          return sidePanelApi.open?.({ windowId: win.id });
        }
        return undefined;
      })
      .catch(() => undefined);
  }
}

/**
 * Compact 380×520 keyboard-first on-call triage popup.
 * Enforces utilitarian anti-cliché design: flat hairline rows, triggered-first sorting,
 * tabular monospace operational readouts, zero card chrome or left color stripes.
 */
export function PopupApp({
  initialState,
  requestHandler,
  onOpenOptions,
  onOpenSidePanel,
  onOpenUrl,
}: PopupAppProps): ReactNode {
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
  const [ackError, setAckError] = useState<string | null>(null);
  const [ackWarning, setAckWarning] = useState<string | null>(null);
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [focusedIndex, setFocusedIndex] = useState<number>(0);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [announcement, setAnnouncement] = useState<string>('');
  const [notifBannerDismissed, setNotifBannerDismissed] = useState<boolean>(false);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const feedContainerRef = useRef<HTMLDivElement | null>(null);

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
    const theme = runtimeState?.config.theme ?? 'system';
    applyThemePreference(theme);
  }, [runtimeState?.config.theme]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, []);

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

  const allSearchableOpen = useMemo(() => {
    if (runtimeState === null) {
      return [];
    }
    return toSearchableIncidents(runtimeState.incidentsById, effectiveTeamAliases).filter(
      (item) => item.record.triageBucket !== 'resolved',
    );
  }, [runtimeState, effectiveTeamAliases]);

  const searchHits = useMemo(() => {
    if (runtimeState === null) {
      return [];
    }
    return searchIncidents(allSearchableOpen, searchQuery, {
      teamAliases: effectiveTeamAliases,
    });
  }, [allSearchableOpen, searchQuery, runtimeState, effectiveTeamAliases]);

  const triggeredHits = useMemo(
    () => searchHits.filter((hit) => hit.item.record.triageBucket === 'triggered'),
    [searchHits],
  );
  const ackedHits = useMemo(
    () => searchHits.filter((hit) => hit.item.record.triageBucket === 'acknowledged'),
    [searchHits],
  );
  const flatHits = useMemo(() => [...triggeredHits, ...ackedHits], [triggeredHits, ackedHits]);

  const effectiveFocusedIndex =
    flatHits.length === 0 ? 0 : Math.min(Math.max(0, focusedIndex), flatHits.length - 1);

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

  const openSidePanel = useCallback(() => {
    if (onOpenSidePanel !== undefined) {
      onOpenSidePanel();
      return;
    }
    defaultOpenSidePanel();
  }, [onOpenSidePanel]);

  const handleOpenIncident = useCallback(
    (incidentId: string) => {
      if (runtimeState === null) {
        return;
      }
      const record = getOwnRecordValue(runtimeState.incidentsById, incidentId);
      if (record === undefined) {
        return;
      }
      const url = buildIncidentWebUrl(
        record.incident,
        runtimeState.config.incidentWebUrlTemplate,
        runtimeState.config.apiBaseUrl,
      );
      if (url === undefined) {
        return;
      }
      if (onOpenUrl !== undefined) {
        onOpenUrl(url);
        return;
      }
      openExternalUrl(url);
    },
    [runtimeState, onOpenUrl],
  );

  const handleAck = useCallback(
    async (incidentId: string) => {
      setActionBusyId(incidentId);
      setAckError(null);
      setAckWarning(null);
      const response = await sendReq({ type: 'ACK_INCIDENT', incidentId });
      setActionBusyId(null);
      if (response.ok && response.type === 'ACK_INCIDENT') {
        setRuntimeState(response.state);
        const ackedRecord = getOwnRecordValue(response.state.incidentsById, incidentId);
        const label = ackedRecord?.incident.displayId ?? incidentId;
        setAnnouncement(`Acknowledged ${label}`);
        if (response.warning !== undefined) {
          setAckWarning(response.warning);
        }
      } else if (!response.ok) {
        setAckError(response.error);
      }
    },
    [sendReq],
  );

  const handleResolve = useCallback(
    async (incidentId: string) => {
      setActionBusyId(incidentId);
      const response = await sendReq({ type: 'RESOLVE_INCIDENT', incidentId });
      setActionBusyId(null);
      if (response.ok && response.type === 'RESOLVE_INCIDENT') {
        setRuntimeState(response.state);
        const resolvedRecord = getOwnRecordValue(response.state.incidentsById, incidentId);
        const label = resolvedRecord?.incident.displayId ?? incidentId;
        setAnnouncement(`Resolved ${label}`);
      } else if (!response.ok) {
        setLoadError(response.error);
      }
    },
    [sendReq],
  );

  const handleToggleLowUrgencyMute = useCallback(async () => {
    if (!runtimeState?.config.onDuty) {
      return;
    }
    const nextMuted = !runtimeState.config.lowUrgencyMuted;
    const response = await sendReq({ type: 'TOGGLE_LOW_URGENCY_MUTE', muted: nextMuted });
    if (response.ok && response.type === 'TOGGLE_LOW_URGENCY_MUTE') {
      setRuntimeState((prev) =>
        prev === null
          ? null
          : {
              ...prev,
              config: {
                ...prev.config,
                lowUrgencyMuted: response.lowUrgencyMuted,
              },
            },
      );
      setAnnouncement(
        response.lowUrgencyMuted ? 'Low urgency P3 to P5 muted' : 'Low urgency P3 to P5 unmuted',
      );
    }
  }, [runtimeState, sendReq]);

  const handleToggleShift = useCallback(
    async (onDuty: boolean) => {
      const response = await sendReq({ type: 'TOGGLE_SHIFT_STATUS', onDuty });
      if (response.ok && response.type === 'TOGGLE_SHIFT_STATUS') {
        setRuntimeState((prev) =>
          prev === null
            ? null
            : {
                ...prev,
                config: {
                  ...prev.config,
                  onDuty: response.onDuty,
                },
              },
        );
        setAnnouncement(response.onDuty ? 'Shift active: on-call' : 'Shift paused: off-shift');
      }
    },
    [sendReq],
  );

  useEffect(() => {
    const handleGlobalKeyDown = (event: globalThis.KeyboardEvent): void => {
      const activeElement = document.activeElement;
      const activeTag = activeElement?.tagName;
      const isSearchFocused = activeElement === searchInputRef.current;

      if (event.key === 'Escape') {
        if (isSearchFocused || searchQuery.length > 0) {
          event.preventDefault();
          setSearchQuery('');
          setFocusedIndex(0);
          searchInputRef.current?.blur();
        }
        return;
      }

      if (activeTag === 'INPUT' || activeTag === 'TEXTAREA' || activeTag === 'SELECT') {
        return;
      }

      if (event.key === '/') {
        event.preventDefault();
        searchInputRef.current?.focus();
        return;
      }

      if (flatHits.length === 0) {
        return;
      }

      if (event.key === 'j' || event.key === 'J' || event.key === 'ArrowDown') {
        event.preventDefault();
        setFocusedIndex((prev) => Math.min(flatHits.length - 1, prev + 1));
        return;
      }

      if (event.key === 'k' || event.key === 'K' || event.key === 'ArrowUp') {
        event.preventDefault();
        setFocusedIndex((prev) => Math.max(0, prev - 1));
        return;
      }

      const targetHit = flatHits[effectiveFocusedIndex];
      if (targetHit === undefined) {
        return;
      }

      if (event.key === 'a' || event.key === 'A') {
        if (targetHit.item.record.triageBucket === 'triggered') {
          event.preventDefault();
          void handleAck(targetHit.item.id);
        }
        return;
      }

      if (event.key === 'r' || event.key === 'R') {
        event.preventDefault();
        void handleResolve(targetHit.item.id);
        return;
      }

      if (event.key === 'Enter') {
        const isOtherInteractive =
          activeElement !== null &&
          (activeElement.tagName === 'BUTTON' || activeElement.tagName === 'A') &&
          !activeElement.hasAttribute('data-row-select');
        if (!isOtherInteractive) {
          event.preventDefault();
          handleOpenIncident(targetHit.item.id);
        }
      }
    };

    document.addEventListener('keydown', handleGlobalKeyDown);
    return () => {
      document.removeEventListener('keydown', handleGlobalKeyDown);
    };
  }, [searchQuery, flatHits, effectiveFocusedIndex, handleAck, handleResolve, handleOpenIncident]);

  const handleSearchKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>): void => {
    if (event.key === 'ArrowDown' && flatHits.length > 0) {
      event.preventDefault();
      event.stopPropagation();
      searchInputRef.current?.blur();
      setFocusedIndex(0);
    }
  };

  const watchdogMeta =
    runtimeState !== null ? getWatchdogBannerMeta(runtimeState.watchdog, nowMs) : null;
  const isSyncing = isInitialLoading || (runtimeState?.watchdog.isPolling ?? false);

  const syncReadout = useMemo(() => {
    if (isSyncing) {
      return 'Syncing…';
    }
    if (watchdogMeta !== null) {
      return watchdogMeta.shortTag;
    }
    if (runtimeState === null) {
      return 'Offline';
    }
    const proxyTag = formatProxyModeTag(runtimeState.config.proxyConfig);
    const age = formatCompactAge(
      runtimeState.watchdog.lastSuccessAt ?? runtimeState.watchdog.lastAttemptAt,
      nowMs,
    );
    return `${proxyTag} · ${age}`;
  }, [isSyncing, watchdogMeta, runtimeState, nowMs]);

  const onDuty = runtimeState?.config.onDuty ?? true;
  const lowUrgencyMuted = runtimeState?.config.lowUrgencyMuted ?? false;
  const shiftLabel = runtimeState?.config.shiftLabel ?? 'Primary until shift handoff';

  return (
    <div
      className="w-[380px] h-[520px] max-w-full flex flex-col overflow-hidden"
      style={{ backgroundColor: 'var(--ext-bg)', color: 'var(--ext-fg)' }}
    >
      {/* Top Compact Control Bar */}
      <header
        className="px-3 py-2 border-b flex items-center gap-2 shrink-0"
        style={{ backgroundColor: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
      >
        <div className="relative flex-1 min-w-0">
          <input
            ref={searchInputRef}
            type="text"
            value={searchQuery}
            onChange={(event) => {
              setSearchQuery(event.target.value);
              setFocusedIndex(0);
            }}
            onKeyDown={handleSearchKeyDown}
            placeholder="Filter (fuzzy)..."
            aria-label="Fuzzy search incidents"
            className="w-full pl-2.5 pr-7 py-1 rounded-[4px] text-xs border outline-none"
            style={{
              backgroundColor: 'var(--ext-input)',
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          />
          {searchQuery.length > 0 ? (
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setFocusedIndex(0);
                searchInputRef.current?.focus();
              }}
              aria-label="Clear search"
              className="font-mono-ops absolute right-1.5 top-1/2 -translate-y-1/2 text-xs px-1 rounded-[2px] cursor-pointer bg-transparent border-0"
              style={{ color: 'var(--ext-muted)' }}
            >
              ×
            </button>
          ) : (
            <kbd
              aria-hidden="true"
              className="font-mono-ops pointer-events-none absolute right-1.5 top-1/2 -translate-y-1/2 text-xs px-1 rounded-[2px]"
              style={{ color: 'var(--ext-muted)' }}
            >
              /
            </kbd>
          )}
        </div>

        <span
          className="font-mono-ops text-xs shrink-0"
          style={{ color: watchdogMeta !== null ? 'var(--ext-warn)' : 'var(--ext-muted)' }}
          title="Active proxy and last sync age"
        >
          {syncReadout}
        </span>

        <button
          type="button"
          onClick={openSidePanel}
          aria-label="Open Side Panel"
          title="Open Side Panel"
          className="p-1 rounded-[4px] border cursor-pointer bg-transparent"
          style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-fg-2)' }}
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            aria-hidden="true"
          >
            <rect x="3" y="3" width="18" height="18" rx="1" />
            <path d="M15 3v18" />
          </svg>
        </button>

        <button
          type="button"
          onClick={() => {
            openOptions();
          }}
          aria-label="Open Options"
          title="Options"
          className="p-1 rounded-[4px] border cursor-pointer bg-transparent"
          style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-fg-2)' }}
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            aria-hidden="true"
          >
            <circle cx="12" cy="12" r="3" />
            <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
          </svg>
        </button>
      </header>

      {/* Thin 2px Syncing Progress Hairline */}
      {isSyncing && (
        <div
          role="progressbar"
          aria-label="Syncing incidents"
          className="h-[2px] w-full overflow-hidden shrink-0"
          style={{ backgroundColor: 'var(--ext-surface-2)' }}
        >
          <div
            className="sync-progress h-full w-1/3"
            style={{ backgroundColor: 'var(--ext-ring)' }}
          />
        </div>
      )}

      {/* Restrained Single-Line Watchdog / Proxy Error Strip */}
      {watchdogMeta !== null && (
        <div
          role="alert"
          className="px-3 py-2 border-b flex items-center justify-between gap-2 text-xs shrink-0"
          style={{
            backgroundColor: watchdogMeta.isAuthError
              ? 'var(--ext-urgent-wash)'
              : 'var(--ext-warn-wash)',
            borderColor: 'var(--ext-hairline)',
          }}
        >
          <span
            className="font-mono-ops truncate"
            style={{ color: watchdogMeta.isAuthError ? 'var(--ext-urgent)' : 'var(--ext-warn)' }}
          >
            {watchdogMeta.summary}
          </span>
          <button
            type="button"
            onClick={() => {
              openOptions(watchdogMeta.targetHash);
            }}
            className="text-xs font-medium underline shrink-0 cursor-pointer bg-transparent border-0 p-0"
            style={{ color: 'var(--ext-fg)' }}
          >
            {watchdogMeta.actionLabel}
          </button>
        </div>
      )}

      {/* Load / Action Transport Error Strip */}
      {loadError !== null && (
        <div
          role="alert"
          className="px-3 py-2 border-b flex items-center justify-between gap-2 text-xs shrink-0"
          style={{
            backgroundColor: 'var(--ext-urgent-wash)',
            borderColor: 'var(--ext-hairline)',
          }}
        >
          <span className="font-mono-ops truncate" style={{ color: 'var(--ext-urgent)' }}>
            {loadError}
          </span>
          <button
            type="button"
            onClick={() => {
              void fetchState();
            }}
            className="text-xs font-medium underline shrink-0 cursor-pointer bg-transparent border-0 p-0"
            style={{ color: 'var(--ext-fg)' }}
          >
            Retry
          </button>
        </div>
      )}

      {/* Restrained Notification / DND Banner */}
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

      {/* IBM ACK Error / Fallback Warning Strip */}
      <AckFeedbackBanner
        error={ackError}
        warning={ackWarning}
        onDismissError={() => {
          setAckError(null);
        }}
        onDismissWarning={() => {
          setAckWarning(null);
        }}
      />

      {/* Accessible Live Region for Screen Readers */}
      <div className="sr-only" aria-live="assertive">
        {announcement}
      </div>

      {/* Main Flat Hairline-Divided Triage Feed */}
      <main
        ref={feedContainerRef}
        aria-label="On-call incident feed"
        className="flex-1 overflow-y-auto ext-scroll"
      >
        {runtimeState === null && isInitialLoading ? (
          <div aria-busy="true" aria-label="Loading incidents">
            {[0, 1, 2, 3].map((row) => (
              <div
                key={row}
                className="px-3 py-3 border-b space-y-2"
                style={{ borderColor: 'var(--ext-hairline)' }}
              >
                <div className="flex items-center justify-between gap-4">
                  <div
                    className="h-3 w-36 rounded-[2px]"
                    style={{ backgroundColor: 'var(--ext-surface-2)' }}
                  />
                  <div
                    className="h-3 w-16 rounded-[2px]"
                    style={{ backgroundColor: 'var(--ext-surface-2)' }}
                  />
                </div>
                <div
                  className="h-3.5 w-11/12 rounded-[2px]"
                  style={{ backgroundColor: 'var(--ext-surface-2)' }}
                />
              </div>
            ))}
            <div className="px-3 py-2 text-xs font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
              Polling IBM OCM queue…
            </div>
          </div>
        ) : runtimeState === null ? (
          <div className="px-4 py-14 text-center space-y-2">
            <div className="text-xs font-semibold">Unable to reach background monitor</div>
            <div className="text-xs font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
              {loadError ?? 'Service worker unavailable'}
            </div>
          </div>
        ) : (
          <>
            {/* Off-Shift Muted Banner */}
            {!onDuty && (
              <div
                className="px-3 py-2.5 border-b text-xs flex items-center justify-between gap-2"
                style={{
                  backgroundColor: 'var(--ext-surface)',
                  borderColor: 'var(--ext-hairline)',
                  color: 'var(--ext-muted)',
                }}
              >
                <span>Off-shift: audio &amp; notifications paused</span>
                <button
                  type="button"
                  onClick={() => {
                    void handleToggleShift(true);
                  }}
                  className="underline font-medium cursor-pointer bg-transparent border-0 p-0 shrink-0"
                  style={{ color: 'var(--ext-fg)' }}
                >
                  Go On-Call
                </button>
              </div>
            )}

            {allSearchableOpen.length === 0 ? (
              !onDuty ? (
                <div className="px-4 py-12 text-center space-y-1.5">
                  <div className="text-xs font-medium" style={{ color: 'var(--ext-fg-2)' }}>
                    Passive view only
                  </div>
                  <div className="text-xs font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                    {shiftLabel}
                  </div>
                </div>
              ) : (
                <div className="px-4 py-14 text-center space-y-1.5">
                  <div className="text-xs font-semibold">No active incidents</div>
                  <div className="text-xs font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                    Queue quiet · {shiftLabel}
                  </div>
                  <div className="text-xs pt-2" style={{ color: 'var(--ext-muted)' }}>
                    Polling active every {runtimeState.config.pollIntervalSeconds}s · Watchdog armed
                  </div>
                </div>
              )
            ) : flatHits.length === 0 ? (
              <div className="px-4 py-14 text-center space-y-1.5">
                <div className="text-xs font-medium">
                  No incidents match &ldquo;{searchQuery}&rdquo;
                </div>
                <div className="text-xs" style={{ color: 'var(--ext-muted)' }}>
                  Press Esc or clear search to return to active queue.
                </div>
              </div>
            ) : (
              <div>
                {triggeredHits.length > 0 && (
                  <section aria-label="Triggered incidents section">
                    <div
                      className="px-3 py-1.5 border-b flex items-center justify-between text-xs font-mono-ops"
                      style={{
                        backgroundColor: 'var(--ext-surface)',
                        borderColor: 'var(--ext-hairline)',
                        color: 'var(--ext-muted)',
                      }}
                    >
                      <span>TRIGGERED ({triggeredHits.length})</span>
                      <span>UNACKNOWLEDGED</span>
                    </div>
                    <ul className="m-0 p-0 list-none" aria-label="Triggered incidents">
                      {triggeredHits.map((hit, idx) => (
                        <IncidentRow
                          key={hit.item.id}
                          item={hit.item}
                          highlights={hit.highlights}
                          rowIndex={idx}
                          focused={idx === effectiveFocusedIndex}
                          nowMs={nowMs}
                          actionBusy={actionBusyId === hit.item.id}
                          onSelect={(rIdx) => {
                            setFocusedIndex(rIdx);
                          }}
                          onAck={(id) => {
                            void handleAck(id);
                          }}
                          onOpen={handleOpenIncident}
                        />
                      ))}
                    </ul>
                  </section>
                )}

                {ackedHits.length > 0 && (
                  <section aria-label="Acknowledged incidents section">
                    <div
                      className="px-3 py-1.5 border-b flex items-center justify-between text-xs font-mono-ops"
                      style={{
                        backgroundColor: 'var(--ext-surface)',
                        borderColor: 'var(--ext-hairline)',
                        color: 'var(--ext-muted)',
                      }}
                    >
                      <span>ACKNOWLEDGED ({ackedHits.length})</span>
                      <span>IN PROGRESS</span>
                    </div>
                    <ul className="m-0 p-0 list-none" aria-label="Acknowledged incidents">
                      {ackedHits.map((hit, idx) => {
                        const globalIndex = triggeredHits.length + idx;
                        return (
                          <IncidentRow
                            key={hit.item.id}
                            item={hit.item}
                            highlights={hit.highlights}
                            rowIndex={globalIndex}
                            focused={globalIndex === effectiveFocusedIndex}
                            nowMs={nowMs}
                            actionBusy={actionBusyId === hit.item.id}
                            onSelect={(rIdx) => {
                              setFocusedIndex(rIdx);
                            }}
                            onResolve={(id) => {
                              void handleResolve(id);
                            }}
                            onOpen={handleOpenIncident}
                          />
                        );
                      })}
                    </ul>
                  </section>
                )}
              </div>
            )}
          </>
        )}
      </main>

      {/* Bottom Single-Line Shift Footer */}
      <footer
        className="px-3 py-2 border-t flex items-center justify-between gap-2 text-xs shrink-0"
        style={{ backgroundColor: 'var(--ext-footer)', borderColor: 'var(--ext-hairline)' }}
      >
        <div className="flex items-center gap-1.5 min-w-0">
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{ backgroundColor: onDuty ? 'var(--ext-ok)' : 'var(--ext-muted)' }}
            aria-hidden="true"
          />
          <span className="truncate" style={{ color: 'var(--ext-fg-2)' }}>
            {onDuty ? `On-call • ${shiftLabel}` : `Off-call • ${shiftLabel}`}
          </span>
        </div>
        <button
          type="button"
          disabled={!onDuty || runtimeState === null}
          aria-pressed={onDuty ? lowUrgencyMuted : undefined}
          onClick={() => {
            void handleToggleLowUrgencyMute();
          }}
          className="px-2 py-0.5 rounded-[4px] border text-xs font-medium shrink-0 cursor-pointer transition-colors disabled:cursor-default"
          style={{
            borderColor: 'var(--ext-hairline-strong)',
            backgroundColor: !onDuty
              ? 'var(--ext-surface-2)'
              : lowUrgencyMuted
                ? 'var(--ext-warn-wash)'
                : 'transparent',
            color: !onDuty
              ? 'var(--ext-muted)'
              : lowUrgencyMuted
                ? 'var(--ext-warn)'
                : 'var(--ext-muted)',
          }}
        >
          {!onDuty ? 'Muted (Off-shift)' : lowUrgencyMuted ? 'Low-urg muted' : 'Mute P3–P5'}
        </button>
      </footer>
    </div>
  );
}
