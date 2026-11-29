import { useMemo, useState } from 'react';
import { buildRedactedDiagnosticsExport } from '../../shared/redact.js';
import type { ExtensionConfig, ExtensionRuntimeState } from '../../shared/types.js';
import { sendExtensionRequest } from '../runtime-client.js';
import type { DraftSecretsState } from './OptionsApp.js';

export interface DiagnosticsTabProps {
  readonly config: ExtensionConfig;
  readonly draftSecrets: DraftSecretsState;
  readonly runtimeState: ExtensionRuntimeState;
  readonly onStateUpdated: (nextState: ExtensionRuntimeState) => void;
}

function formatUtcTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return `${parsed.toISOString().slice(11, 19)} UTC`;
}

/**
 * Diagnostics & Poll Telemetry Tab with secret-redacted JSON preview and download.
 */
export function DiagnosticsTab({
  config,
  draftSecrets,
  runtimeState,
  onStateUpdated,
}: DiagnosticsTabProps) {
  const [showJsonPreview, setShowJsonPreview] = useState<boolean>(false);
  const [isPolling, setIsPolling] = useState<boolean>(false);
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const redactedExportText = useMemo(() => {
    const records = Object.values(runtimeState.incidentsById);
    const incidentCounts = {
      total: records.length,
      triggered: records.filter((r) => r.triageBucket === 'triggered').length,
      acknowledged: records.filter((r) => r.triageBucket === 'acknowledged').length,
      resolved: records.filter((r) => r.triageBucket === 'resolved').length,
    };

    const payload = buildRedactedDiagnosticsExport({
      config,
      secrets: {
        apiKeyPassword:
          draftSecrets.apiKeyPassword.length > 0
            ? draftSecrets.apiKeyPassword
            : runtimeState.hasSecrets.apiKeyPassword
              ? '[CONFIGURED]'
              : '',
        proxyPassword:
          draftSecrets.proxyPassword.length > 0
            ? draftSecrets.proxyPassword
            : runtimeState.hasSecrets.proxyPassword
              ? '[CONFIGURED]'
              : '',
        reverseProxyHeaders: { ...draftSecrets.reverseProxyHeaders },
      },
      watchdog: runtimeState.watchdog,
      notificationHealth: runtimeState.notificationHealth,
      pollLogs: runtimeState.pollLogs,
      incidentCounts,
    });
    return JSON.stringify(payload, null, 2);
  }, [config, draftSecrets, runtimeState]);

  const handlePollNow = async (): Promise<void> => {
    setIsPolling(true);
    setExportStatus(null);
    try {
      const res = await sendExtensionRequest({ type: 'POLL_NOW' });
      if (!res.ok) {
        setExportStatus(`Poll failed: ${res.error}`);
        return;
      }
      if (res.type === 'POLL_NOW') {
        onStateUpdated(res.state);
        setExportStatus('Manual poll completed.');
      }
    } finally {
      setIsPolling(false);
    }
  };

  const handleDownloadJson = (): void => {
    if (typeof URL.createObjectURL !== 'function' || typeof document === 'undefined') {
      return;
    }
    const blob = new Blob([redactedExportText], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `shiftalert-diagnostics-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
    setExportStatus('Downloaded redacted diagnostics JSON.');
  };

  return (
    <section aria-labelledby="diagnostics-heading" className="space-y-5 max-w-4xl">
      <div
        className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b"
        style={{ borderColor: 'var(--ext-hairline)' }}
      >
        <div>
          <h2 id="diagnostics-heading" className="text-sm font-semibold">
            Poll Telemetry &amp; Diagnostics
          </h2>
          <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
            Ring buffer of recent polls (max 100). Credentials, Basic/Bearer headers, and tokens are
            automatically redacted before export.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={isPolling}
            onClick={() => {
              void handlePollNow();
            }}
            className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-50"
            style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
          >
            {isPolling ? 'Polling…' : 'Poll Now'}
          </button>

          <button
            type="button"
            onClick={() => {
              setShowJsonPreview((prev) => !prev);
            }}
            className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer"
            style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
          >
            {showJsonPreview ? 'Hide Redacted JSON' : 'Preview Redacted JSON'}
          </button>

          <button
            type="button"
            onClick={handleDownloadJson}
            className="px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer"
            style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
          >
            Download Redacted JSON
          </button>
        </div>
      </div>

      {/* Watchdog Summary Line */}
      <div
        className="px-3 py-2 rounded-[4px] border flex flex-wrap items-center justify-between gap-2 text-xs font-mono-ops"
        style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
      >
        <span>
          Watchdog: {runtimeState.watchdog.status} · Consecutive failures:{' '}
          {String(runtimeState.watchdog.consecutiveFailures)}/{String(config.watchdogThreshold)}
        </span>
        <span style={{ color: 'var(--ext-muted)' }}>
          Last success:{' '}
          {runtimeState.watchdog.lastSuccessAt !== null
            ? formatUtcTimestamp(runtimeState.watchdog.lastSuccessAt)
            : 'never'}
        </span>
      </div>

      {exportStatus !== null && (
        <div role="status" className="text-xs font-mono-ops" style={{ color: 'var(--ext-ok)' }}>
          {exportStatus}
        </div>
      )}

      {/* Telemetry Table */}
      <div className="overflow-x-auto">
        <table
          className="w-full text-xs font-mono-ops border-collapse"
          aria-label="Poll telemetry logs"
        >
          <thead>
            <tr
              className="border-b text-left"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-muted)' }}
            >
              <th scope="col" className="py-2 pr-3 font-medium">
                UTC Time
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Endpoint
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Proxy
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Status
              </th>
              <th scope="col" className="py-2 pr-3 font-medium">
                Latency
              </th>
              <th scope="col" className="py-2 font-medium text-right">
                Matched
              </th>
            </tr>
          </thead>
          <tbody className="divide-y" style={{ borderColor: 'var(--ext-hairline)' }}>
            {runtimeState.pollLogs.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-4 text-xs" style={{ color: 'var(--ext-muted)' }}>
                  No poll telemetry recorded yet. Click Poll Now to run a poll.
                </td>
              </tr>
            ) : (
              runtimeState.pollLogs.map((entry) => (
                <tr key={entry.id}>
                  <td className="py-2 pr-3 whitespace-nowrap" title={entry.timestamp}>
                    {formatUtcTimestamp(entry.timestamp)}
                  </td>
                  <td className="py-2 pr-3">{entry.endpoint}</td>
                  <td className="py-2 pr-3 uppercase">{entry.proxyMode}</td>
                  <td
                    className="py-2 pr-3 whitespace-nowrap"
                    style={{
                      color:
                        entry.notModified === true
                          ? 'var(--ext-muted)'
                          : entry.ok
                            ? 'var(--ext-ok)'
                            : entry.httpStatus === 407
                              ? 'var(--ext-warn)'
                              : 'var(--ext-urgent)',
                    }}
                  >
                    {entry.notModified === true
                      ? '304 Cached'
                      : `${entry.httpStatus !== null ? String(entry.httpStatus) : 'ERR'} ${entry.ok ? 'OK' : (entry.errorCategory ?? 'FAIL')}`}
                  </td>
                  <td className="py-2 pr-3 whitespace-nowrap">{String(entry.latencyMs)}ms</td>
                  <td className="py-2 text-right">{String(entry.incidentCount)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Redacted JSON Preview */}
      {showJsonPreview && (
        <pre
          data-testid="redacted-json-preview"
          className="p-3 rounded-[4px] border text-xs font-mono-ops overflow-x-auto max-h-96"
          style={{
            background: 'var(--ext-surface)',
            borderColor: 'var(--ext-hairline-strong)',
            color: 'var(--ext-fg-2)',
          }}
        >
          {redactedExportText}
        </pre>
      )}
    </section>
  );
}
