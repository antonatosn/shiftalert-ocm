import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { buildEffectiveTeamAliases } from '../../shared/schemas.js';
import type {
  Event,
  ExtensionRequest,
  ExtensionResponse,
  ExtensionRuntimeState,
  LocalIncidentRecord,
} from '../../shared/types.js';
import {
  buildIncidentWebUrl,
  describeExternalLink,
  formatDurationSeconds,
  formatEscalationLabel,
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

export interface AlertAppProps {
  readonly initialState?: ExtensionRuntimeState | undefined;
  readonly initialFocusIncidentId?: string | undefined;
  readonly requestHandler?: ((req: ExtensionRequest) => Promise<ExtensionResponse>) | undefined;
  readonly onOpenOptions?: ((hash?: string) => void) | undefined;
  readonly onOpenUrl?: ((url: string) => void) | undefined;
  readonly onCloseWindow?: (() => void) | undefined;
}

interface RunbookLink {
  readonly label: string;
  readonly url: string;
}

function getFocusedIncidentIdFromUrl(): string | undefined {
  if (typeof window === 'undefined') {
    return undefined;
  }
  const params = new URLSearchParams(window.location.search);
  const id = params.get('incidentId')?.trim();
  return id !== undefined && id.length > 0 ? id : undefined;
}

function getCriticalRunbooks(
  record: LocalIncidentRecord,
  events: readonly Event[],
): readonly RunbookLink[] {
  const seen = new Set<string>();
  const links: RunbookLink[] = [];

  const add = (rawUrl: string | undefined, label: string | undefined): void => {
    const safe = sanitizeExternalUrl(rawUrl);
    if (safe === undefined || seen.has(safe)) {
      return;
    }
    seen.add(safe);
    links.push({
      label: label !== undefined && label.trim().length > 0 ? label.trim() : safe,
      url: safe,
    });
  };

  if (record.incident.urls !== undefined) {
    for (const u of record.incident.urls) {
      add(u.url, u.description);
    }
  }

  for (const event of events) {
    if (event.urls !== undefined) {
      for (const u of event.urls) {
        add(u.url, u.description);
      }
    }
    if (typeof event.runbook === 'string') {
      add(event.runbook, `Runbook (${event.resource?.name ?? record.incident.displayId})`);
    } else if (event.runbook !== undefined) {
      for (const rb of event.runbook) {
        add(rb.url, rb.name ?? rb.description);
      }
    }
  }

  return links;
}

function computeElapsedSeconds(record: LocalIncidentRecord, nowMs: number): number {
  const startIso = record.firstSeenAt.length > 0 ? record.firstSeenAt : record.incident.createdTime;
  const startMs = Date.parse(startIso);
  if (Number.isNaN(startMs)) {
    return 0;
  }
  return Math.max(0, Math.floor((nowMs - startMs) / 1000));
}

function computeCriticalItems(
  state: ExtensionRuntimeState,
  effectiveTeamAliases: Readonly<Record<string, string>>,
  focusIncidentId: string | undefined,
): readonly SearchableIncidentRecord[] {
  const alarmIds = new Set(state.watchdog.activeAlarmIncidentIds);
  const items = toSearchableIncidents(state.incidentsById, effectiveTeamAliases).filter(
    (item) =>
      item.record.triageBucket === 'triggered' &&
      (item.priority <= 2 || alarmIds.has(item.id) || item.id === focusIncidentId),
  );

  if (focusIncidentId !== undefined) {
    items.sort((a, b) => {
      if (a.id === focusIncidentId && b.id !== focusIncidentId) {
        return -1;
      }
      if (b.id === focusIncidentId && a.id !== focusIncidentId) {
        return 1;
      }
      return 0;
    });
  }
  return items;
}

/**
 * Focused utilitarian Critical Alert Window for unacknowledged P1/P2 pages.
 * Renders live elapsed time, live escalation countdown, top correlated event & runbooks,
 * and direct Acknowledge / Open Incident / Silence Siren actions.
 */
export function AlertApp({
  initialState,
  initialFocusIncidentId,
  requestHandler,
  onOpenOptions,
  onOpenUrl,
  onCloseWindow,
}: AlertAppProps): ReactNode {
  const sendReq = requestHandler ?? sendExtensionRequest;
  const focusIncidentId = initialFocusIncidentId ?? getFocusedIncidentIdFromUrl();

  const [runtimeState, setRuntimeState] = useState<ExtensionRuntimeState | null>(
    initialState ?? null,
  );
  const [isLoading, setIsLoading] = useState<boolean>(initialState === undefined);
  const [prevInitialState, setPrevInitialState] = useState<ExtensionRuntimeState | undefined>(
    initialState,
  );
  if (initialState !== prevInitialState) {
    setPrevInitialState(initialState);
    if (initialState !== undefined) {
      setRuntimeState(initialState);
      setIsLoading(false);
    }
  }
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [ackError, setAckError] = useState<{
    readonly incidentId: string;
    readonly message: string;
  } | null>(null);
  const [ackWarning, setAckWarning] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [silencing, setSilencing] = useState<boolean>(false);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [eventsByIncidentId, setEventsByIncidentId] = useState<Record<string, readonly Event[]>>(
    {},
  );
  const fetchedDetailsRef = useRef<Set<string>>(new Set());

  const fetchState = useCallback(async () => {
    const response = await sendReq({ type: 'GET_STATE' });
    if (response.ok && response.type === 'GET_STATE') {
      setRuntimeState(response.state);
      setErrorMessage(null);
      setIsLoading(false);
      return;
    }
    if (!response.ok) {
      setErrorMessage(response.error);
      setIsLoading(false);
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
        setErrorMessage(null);
        setIsLoading(false);
        return;
      }
      if (!response.ok) {
        setErrorMessage(response.error);
        setIsLoading(false);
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

  const criticalItems = useMemo(() => {
    if (runtimeState === null) {
      return [];
    }
    return computeCriticalItems(runtimeState, effectiveTeamAliases, focusIncidentId);
  }, [runtimeState, focusIncidentId, effectiveTeamAliases]);

  useEffect(() => {
    for (const item of criticalItems) {
      if (item.record.cachedEvents !== undefined || fetchedDetailsRef.current.has(item.id)) {
        continue;
      }
      fetchedDetailsRef.current.add(item.id);
      void sendReq({ type: 'FETCH_INCIDENT_DETAILS', incidentId: item.id }).then((res) => {
        if (res.ok && res.type === 'FETCH_INCIDENT_DETAILS') {
          setEventsByIncidentId((prev) => ({ ...prev, [item.id]: res.events }));
        }
      });
    }
  }, [criticalItems, sendReq]);

  const handleAck = async (incidentId: string): Promise<void> => {
    setBusyId(incidentId);
    setAckError(null);
    setAckWarning(null);
    const response = await sendReq({ type: 'ACK_INCIDENT', incidentId });
    setBusyId(null);
    if (response.ok && response.type === 'ACK_INCIDENT') {
      setRuntimeState(response.state);
      setErrorMessage(null);
      if (response.warning !== undefined) {
        setAckWarning(response.warning);
        return;
      }
      const nextAliases = buildEffectiveTeamAliases(
        response.state.cachedGroups.groups,
        response.state.config.teamAliases,
      );
      if (computeCriticalItems(response.state, nextAliases, focusIncidentId).length === 0) {
        handleClose();
      }
    } else if (!response.ok) {
      setAckError({ incidentId, message: response.error });
    }
  };

  const handleSilenceSiren = async (): Promise<void> => {
    setSilencing(true);
    const response = await sendReq({ type: 'SILENCE_ALARM' });
    setSilencing(false);
    if (response.ok && response.type === 'SILENCE_ALARM') {
      setRuntimeState(response.state);
      setErrorMessage(null);
    } else if (!response.ok) {
      setErrorMessage(response.error);
    }
  };

  const handleOpenIncident = (record: LocalIncidentRecord): void => {
    if (runtimeState === null) {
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
  };

  const handleOpenOptions = (hash?: string): void => {
    if (onOpenOptions !== undefined) {
      onOpenOptions(hash);
      return;
    }
    openExtensionOptionsPage(hash);
  };

  const handleClose = (): void => {
    if (onCloseWindow !== undefined) {
      onCloseWindow();
      return;
    }
    if (typeof window !== 'undefined') {
      window.close();
    }
  };

  const sirenPlaying = runtimeState?.watchdog.sirenPlaying ?? false;
  const visibleAckError =
    ackError !== null && criticalItems.some((item) => item.id === ackError.incidentId)
      ? ackError.message
      : null;

  return (
    <div
      className="min-h-screen flex flex-col"
      style={{ backgroundColor: 'var(--ext-bg)', color: 'var(--ext-fg)' }}
    >
      {/* Top Utilitarian Alert Header */}
      <header
        className="px-4 py-2.5 border-b flex items-center justify-between gap-3 shrink-0"
        style={{ backgroundColor: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
      >
        <div className="flex items-center gap-2 text-xs font-mono-ops min-w-0">
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{
              backgroundColor: criticalItems.length > 0 ? 'var(--ext-urgent)' : 'var(--ext-ok)',
            }}
            aria-hidden="true"
          />
          <span className="font-semibold">CRITICAL PAGE</span>
          <span style={{ color: 'var(--ext-muted)' }}>· {criticalItems.length} unacknowledged</span>
        </div>

        <button
          type="button"
          disabled={silencing}
          onClick={() => {
            void handleSilenceSiren();
          }}
          className="px-3 py-1 rounded-[4px] border text-xs font-medium cursor-pointer shrink-0 disabled:opacity-50"
          style={{
            borderColor: sirenPlaying ? 'var(--ext-urgent)' : 'var(--ext-hairline-strong)',
            backgroundColor: sirenPlaying ? 'var(--ext-urgent-wash)' : 'transparent',
            color: sirenPlaying ? 'var(--ext-urgent)' : 'var(--ext-fg)',
          }}
        >
          {sirenPlaying ? 'Silence Siren' : 'Siren Silenced'}
        </button>
      </header>

      {errorMessage !== null && (
        <div
          role="alert"
          className="px-4 py-2 border-b text-xs font-mono-ops"
          style={{
            backgroundColor: 'var(--ext-urgent-wash)',
            borderColor: 'var(--ext-hairline)',
            color: 'var(--ext-urgent)',
          }}
        >
          {errorMessage}
        </div>
      )}

      {runtimeState !== null && (
        <NotificationBanner
          health={runtimeState.notificationHealth}
          onOpenAlertsGuide={() => {
            handleOpenOptions('#alerts');
          }}
        />
      )}

      <AckFeedbackBanner
        error={visibleAckError}
        warning={ackWarning}
        onDismissError={() => {
          setAckError(null);
        }}
        onDismissWarning={() => {
          setAckWarning(null);
        }}
      />

      <main aria-label="Critical alert incidents" className="flex-1 overflow-y-auto ext-scroll">
        {isLoading && runtimeState === null ? (
          <div
            className="px-4 py-12 text-center text-xs font-mono-ops"
            style={{ color: 'var(--ext-muted)' }}
          >
            Loading active critical alerts…
          </div>
        ) : criticalItems.length === 0 ? (
          <div className="px-4 py-16 text-center space-y-2.5">
            <div className="text-sm font-semibold">All critical pages acknowledged</div>
            <div className="text-xs font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
              Siren silent · Monitoring armed
            </div>
            <div className="pt-2">
              <button
                type="button"
                onClick={handleClose}
                className="px-3 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer bg-transparent"
                style={{
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg)',
                }}
              >
                Close Window
              </button>
            </div>
          </div>
        ) : (
          <ul className="m-0 p-0 list-none">
            {criticalItems.map((item) => {
              const events =
                getOwnRecordValue(eventsByIncidentId, item.id) ?? item.record.cachedEvents ?? [];
              const topEvent = events[0];
              const runbooks = getCriticalRunbooks(item.record, events);
              const elapsedSec = computeElapsedSeconds(item.record, nowMs);

              return (
                <li
                  key={item.id}
                  data-inc-id={item.id}
                  className="ext-row-urgent px-4 py-3.5 border-b space-y-2.5"
                  style={{ borderColor: 'var(--ext-hairline)' }}
                >
                  {/* Meta & Timers */}
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono-ops">
                    <span className="font-semibold" style={{ color: 'var(--ext-fg)' }}>
                      P{item.priority} · {item.displayLabel} · {item.service} · {item.teamAlias}
                    </span>
                    <div className="flex items-center gap-2.5 shrink-0">
                      <span style={{ color: 'var(--ext-muted)' }}>
                        Elapsed {formatDurationSeconds(elapsedSec)}
                      </span>
                      <span style={{ color: 'var(--ext-urgent)' }}>
                        {formatEscalationLabel(item.record, nowMs)}
                      </span>
                    </div>
                  </div>

                  {/* Summary */}
                  <div
                    className="text-sm font-semibold leading-snug"
                    style={{ color: 'var(--ext-fg)' }}
                  >
                    {item.summary}
                  </div>

                  {/* Top Correlated Event */}
                  {topEvent !== undefined && (
                    <div
                      className="px-2.5 py-2 rounded-[4px] border text-xs space-y-0.5"
                      style={{
                        backgroundColor: 'var(--ext-surface)',
                        borderColor: 'var(--ext-hairline)',
                      }}
                    >
                      <div className="flex items-center justify-between gap-2 font-mono-ops">
                        <span style={{ color: 'var(--ext-muted)' }}>
                          TOP EVENT ·{' '}
                          {topEvent.resource?.displayName ?? topEvent.resource?.name ?? 'resource'}
                        </span>
                        <span
                          style={{
                            color:
                              topEvent.flapping === true || topEvent.severity >= 80
                                ? 'var(--ext-urgent)'
                                : 'var(--ext-muted)',
                          }}
                        >
                          sev {topEvent.severity}
                          {topEvent.flapping === true ? ' · FLAPPING' : ''}
                        </span>
                      </div>
                      <div style={{ color: 'var(--ext-fg-2)' }}>{topEvent.summary}</div>
                    </div>
                  )}

                  {/* Runbook Links */}
                  {runbooks.length > 0 && (
                    <div className="flex flex-wrap items-center gap-3 text-xs">
                      <span className="font-mono-ops" style={{ color: 'var(--ext-muted)' }}>
                        RUNBOOKS:
                      </span>
                      {runbooks.map((rb) => {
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
                            className="inline-flex items-center gap-1 underline hover:opacity-80"
                            style={{ color: 'var(--ext-fg)' }}
                          >
                            <span>{rb.label} ↗</span>
                            {linkInfo.hostname.length > 0 && (
                              <span
                                className="font-mono-ops no-underline text-[11px]"
                                style={{
                                  color: linkInfo.isCrossOrigin
                                    ? 'var(--ext-warn)'
                                    : 'var(--ext-muted)',
                                }}
                              >
                                ({linkInfo.hostname})
                              </span>
                            )}
                          </a>
                        );
                      })}
                    </div>
                  )}

                  {/* Actions */}
                  <div className="flex items-center gap-2 pt-0.5">
                    <button
                      type="button"
                      disabled={busyId === item.id}
                      onClick={() => {
                        void handleAck(item.id);
                      }}
                      aria-label={`Acknowledge ${item.displayLabel}`}
                      className="px-3 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer disabled:opacity-50"
                      style={{
                        backgroundColor: 'var(--ext-action-bg)',
                        color: 'var(--ext-action-fg)',
                      }}
                    >
                      Acknowledge
                    </button>
                    {(() => {
                      const incidentUrl =
                        runtimeState !== null
                          ? buildIncidentWebUrl(
                              item.record.incident,
                              runtimeState.config.incidentWebUrlTemplate,
                              runtimeState.config.apiBaseUrl,
                            )
                          : undefined;
                      const linkInfo =
                        incidentUrl !== undefined
                          ? describeExternalLink(incidentUrl, runtimeState?.config.apiBaseUrl)
                          : null;
                      return (
                        <button
                          type="button"
                          title={
                            incidentUrl !== undefined
                              ? linkInfo?.isCrossOrigin === true
                                ? `External link (${linkInfo.hostname}): ${incidentUrl}`
                                : incidentUrl
                              : undefined
                          }
                          onClick={() => {
                            handleOpenIncident(item.record);
                          }}
                          aria-label={`Open Incident ${item.displayLabel}`}
                          className="px-3 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer bg-transparent"
                          style={{
                            borderColor: 'var(--ext-hairline-strong)',
                            color:
                              linkInfo?.isCrossOrigin === true
                                ? 'var(--ext-warn)'
                                : 'var(--ext-fg)',
                          }}
                        >
                          Open Incident
                        </button>
                      );
                    })()}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </main>
    </div>
  );
}
