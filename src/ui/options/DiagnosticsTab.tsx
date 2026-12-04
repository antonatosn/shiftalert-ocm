import { type ChangeEvent, useCallback, useMemo, useState } from 'react';
import {
  applyImportedConfig,
  type ConfigImportMode,
  type ConfigImportParseSuccess,
  describeImportAckDiff,
  describeImportAlertingImpact,
  describeImportNetworkDiff,
  parseImportedConfigJson,
  serializeConfigExport,
} from '../../shared/config-transfer.js';
import { buildRedactedDiagnosticsExport } from '../../shared/redact.js';
import type { ExtensionConfig, ExtensionRuntimeState } from '../../shared/types.js';
import { sendExtensionRequest } from '../runtime-client.js';
import type { DraftSecretsState } from './OptionsApp.js';

export interface DiagnosticsTabProps {
  readonly config: ExtensionConfig;
  readonly draftSecrets: DraftSecretsState;
  readonly runtimeState: ExtensionRuntimeState;
  readonly onStateUpdated: (nextState: ExtensionRuntimeState) => void;
  readonly onImportConfig: (nextConfig: ExtensionConfig) => void;
}

function formatUtcTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return `${parsed.toISOString().slice(11, 19)} UTC`;
}

function triggerJsonDownload(jsonText: string, filename: string): boolean {
  if (typeof URL.createObjectURL !== 'function' || typeof document === 'undefined') {
    return false;
  }
  const blob = new Blob([jsonText], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
  return true;
}

async function readFileAsText(file: File): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text();
  }
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      resolve(typeof reader.result === 'string' ? reader.result : '');
    };
    reader.onerror = () => {
      reject(new Error('Failed to read configuration file.'));
    };
    reader.readAsText(file);
  });
}

/**
 * Diagnostics, Configuration Backup (Import / Export), & Poll Telemetry Tab
 * with service-worker-backed secret redaction and hardened config import previews.
 */
export function DiagnosticsTab({
  config,
  draftSecrets,
  runtimeState,
  onStateUpdated,
  onImportConfig,
}: DiagnosticsTabProps) {
  const [showJsonPreview, setShowJsonPreview] = useState<boolean>(false);
  const [serverRedactedJson, setServerRedactedJson] = useState<string | null>(null);
  const [isExportingDiagnostics, setIsExportingDiagnostics] = useState<boolean>(false);
  const [isPolling, setIsPolling] = useState<boolean>(false);
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  // Configuration Backup (Import / Export) state
  const [showExportNotice, setShowExportNotice] = useState<boolean>(false);
  const [showPasteImport, setShowPasteImport] = useState<boolean>(false);
  const [importRawText, setImportRawText] = useState<string>('');
  const [parsedImport, setParsedImport] = useState<ConfigImportParseSuccess | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importMode, setImportMode] = useState<ConfigImportMode>('replace');
  const [includeNetworkUrls, setIncludeNetworkUrls] = useState<boolean>(false);
  const [includeAckBehavior, setIncludeAckBehavior] = useState<boolean>(false);
  const [configTransferStatus, setConfigTransferStatus] = useState<{
    readonly ok: boolean;
    readonly message: string;
  } | null>(null);

  const networkDiff = useMemo(
    () => (parsedImport !== null ? describeImportNetworkDiff(config, parsedImport.config) : null),
    [config, parsedImport],
  );

  const ackDiff = useMemo(
    () => (parsedImport !== null ? describeImportAckDiff(config, parsedImport.config) : null),
    [config, parsedImport],
  );

  const alertingImpact = useMemo(
    () =>
      parsedImport !== null
        ? describeImportAlertingImpact(config, parsedImport.config, importMode)
        : null,
    [config, parsedImport, importMode],
  );

  const buildLocalFallbackDiagnosticsJson = useCallback((): string => {
    const records = Object.values(runtimeState.incidentsById);
    const incidentCounts = {
      total: records.length,
      triggered: records.filter((r) => r.triageBucket === 'triggered').length,
      acknowledged: records.filter((r) => r.triageBucket === 'acknowledged').length,
      resolved: records.filter((r) => r.triageBucket === 'resolved').length,
    };

    const extraSecrets: string[] = [];
    if (draftSecrets.apiKeyPasswordTouched && draftSecrets.apiKeyPassword.length > 0) {
      extraSecrets.push(draftSecrets.apiKeyPassword);
    }

    const payload = buildRedactedDiagnosticsExport({
      config,
      extraSecrets,
      watchdog: runtimeState.watchdog,
      notificationHealth: runtimeState.notificationHealth,
      pollLogs: runtimeState.pollLogs,
      incidentCounts,
    });
    return JSON.stringify(
      {
        ...payload,
        secretsSummary: {
          apiKeyPasswordConfigured:
            (draftSecrets.apiKeyPasswordTouched && draftSecrets.apiKeyPassword.length > 0) ||
            runtimeState.hasSecrets.apiKeyPassword,
        },
      },
      null,
      2,
    );
  }, [config, draftSecrets, runtimeState]);

  const fetchRedactedDiagnosticsJson = useCallback(async (): Promise<string> => {
    const res = await sendExtensionRequest({
      type: 'EXPORT_DIAGNOSTICS',
      configOverride: config,
      ...(draftSecrets.apiKeyPasswordTouched && draftSecrets.apiKeyPassword.length > 0
        ? { draftApiKeyPassword: draftSecrets.apiKeyPassword }
        : {}),
    });
    if (res.ok && res.type === 'EXPORT_DIAGNOSTICS') {
      setServerRedactedJson(res.diagnosticsJson);
      return res.diagnosticsJson;
    }
    const fallback = buildLocalFallbackDiagnosticsJson();
    setServerRedactedJson(fallback);
    return fallback;
  }, [config, draftSecrets, buildLocalFallbackDiagnosticsJson]);

  const handleTogglePreview = async (): Promise<void> => {
    if (showJsonPreview) {
      setShowJsonPreview(false);
      return;
    }
    setIsExportingDiagnostics(true);
    try {
      await fetchRedactedDiagnosticsJson();
      setShowJsonPreview(true);
    } finally {
      setIsExportingDiagnostics(false);
    }
  };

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
        setServerRedactedJson(null);
        setExportStatus('Manual poll completed.');
      }
    } finally {
      setIsPolling(false);
    }
  };

  const handleDownloadJson = async (): Promise<void> => {
    setIsExportingDiagnostics(true);
    try {
      const jsonText = await fetchRedactedDiagnosticsJson();
      const filename = `shiftalert-diagnostics-${new Date().toISOString().slice(0, 10)}.json`;
      if (!triggerJsonDownload(jsonText, filename)) {
        return;
      }
      setExportStatus('Downloaded redacted diagnostics JSON.');
    } finally {
      setIsExportingDiagnostics(false);
    }
  };

  const handleOpenExportNotice = (): void => {
    setConfigTransferStatus(null);
    setShowExportNotice(true);
  };

  const handleConfirmConfigExportDownload = (): void => {
    const serialized = serializeConfigExport(config);
    const filename = `shiftalert-config-${new Date().toISOString().slice(0, 10)}.json`;
    setShowExportNotice(false);
    if (!triggerJsonDownload(serialized, filename)) {
      setConfigTransferStatus({
        ok: false,
        message: 'Browser download API is unavailable in this environment.',
      });
      return;
    }
    setConfigTransferStatus({
      ok: true,
      message:
        'Downloaded credential-free configuration JSON (API keys, user IDs, and secrets excluded).',
    });
  };

  const handleConfirmConfigExportCopy = async (): Promise<void> => {
    const serialized = serializeConfigExport(config);
    setShowExportNotice(false);
    try {
      if (typeof navigator === 'undefined' || typeof navigator.clipboard.writeText !== 'function') {
        setConfigTransferStatus({
          ok: false,
          message: 'Clipboard API is unavailable in this environment.',
        });
        return;
      }
      await navigator.clipboard.writeText(serialized);
      setConfigTransferStatus({
        ok: true,
        message: 'Copied credential-free configuration JSON to clipboard.',
      });
    } catch {
      setConfigTransferStatus({
        ok: false,
        message: 'Failed to copy configuration JSON to clipboard.',
      });
    }
  };

  const processImportedText = (rawText: string, clearWhenEmpty: boolean): void => {
    setConfigTransferStatus(null);
    setIncludeNetworkUrls(false);
    setIncludeAckBehavior(false);
    if (clearWhenEmpty && rawText.length === 0) {
      setParsedImport(null);
      setImportError(null);
      return;
    }
    const result = parseImportedConfigJson(rawText);
    if (!result.ok) {
      setParsedImport(null);
      setImportError(result.error);
      return;
    }
    setImportError(null);
    setParsedImport(result);
  };

  const handleImportFileChange = async (e: ChangeEvent<HTMLInputElement>): Promise<void> => {
    const input = e.currentTarget;
    const file = input.files?.[0];
    if (file === undefined) {
      return;
    }
    try {
      const content = await readFileAsText(file);
      setImportRawText(content);
      processImportedText(content, false);
    } catch (err: unknown) {
      setParsedImport(null);
      setIncludeNetworkUrls(false);
      setIncludeAckBehavior(false);
      setImportError(err instanceof Error ? err.message : 'Failed to read configuration file.');
    } finally {
      input.value = '';
    }
  };

  const resetPendingImport = (): void => {
    setParsedImport(null);
    setImportError(null);
    setImportRawText('');
    setShowPasteImport(false);
    setImportMode('replace');
    setIncludeNetworkUrls(false);
    setIncludeAckBehavior(false);
  };

  const handleApplyImportedConfig = (): void => {
    if (parsedImport === null) {
      return;
    }
    const applyNetworkUrls = importMode === 'replace' && includeNetworkUrls;
    const applyAckBehavior = importMode === 'replace' && includeAckBehavior;
    const appliedNetDiff = describeImportNetworkDiff(config, parsedImport.config);
    const appliedAckDiff = describeImportAckDiff(config, parsedImport.config);
    const nextConfig = applyImportedConfig(config, parsedImport.config, importMode, {
      includeNetworkUrls: applyNetworkUrls,
      includeAckBehavior: applyAckBehavior,
    });
    onImportConfig(nextConfig);
    resetPendingImport();

    const notes: string[] = [];
    if (applyNetworkUrls && appliedNetDiff.apiBaseUrlChanged) {
      notes.push('API URL changed — re-enter credentials after saving');
    }
    if (applyAckBehavior && appliedAckDiff.hasAckChanges) {
      notes.push('server-side Ack behavior updated');
    }
    setConfigTransferStatus({
      ok: true,
      message:
        notes.length > 0
          ? `Imported configuration applied to draft (${notes.join('; ')}). Click Save Changes to persist.`
          : 'Imported configuration applied to draft (API URL, Ack behavior, & local credentials untouched). Click Save Changes to persist.',
    });
  };

  return (
    <div className="space-y-8 max-w-4xl">
      {/* Configuration Backup (Credential-Free Import / Export) */}
      <section aria-labelledby="config-backup-heading" className="space-y-4">
        <div
          className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b"
          style={{ borderColor: 'var(--ext-hairline)' }}
        >
          <div>
            <h2 id="config-backup-heading" className="text-sm font-semibold">
              Configuration Backup (Import / Export)
            </h2>
            <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
              Share alert rules and team aliases safely across browsers. Credentials, user IDs, and
              API keys are never exported.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="export-config-trigger"
              onClick={handleOpenExportNotice}
              className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              Download Config JSON
            </button>
          </div>
        </div>

        {/* Pre-Download Credentials Exclusion Notice */}
        {showExportNotice && (
          <div
            role="alertdialog"
            aria-labelledby="export-notice-title"
            aria-describedby="export-notice-desc"
            data-testid="export-credentials-notice"
            className="p-3.5 rounded-[4px] border space-y-2.5"
            style={{
              background: 'var(--ext-warn-wash)',
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg)',
            }}
          >
            <div className="space-y-1">
              <h3
                id="export-notice-title"
                className="text-xs font-semibold"
                style={{ color: 'var(--ext-warn)' }}
              >
                No credentials or API keys are stored in the exported config file
              </h3>
              <p id="export-notice-desc" className="text-xs" style={{ color: 'var(--ext-fg-2)' }}>
                For security, all secrets and account identifiers are automatically excluded from
                configuration exports and must be re-entered manually on any new browser or profile
                after importing:
              </p>
            </div>

            <ul
              className="list-disc pl-5 space-y-0.5 text-xs font-mono-ops"
              style={{ color: 'var(--ext-fg-2)' }}
            >
              <li>IBM API Key Name (apiKeyName)</li>
              <li>API Key Password (apiKeyPassword)</li>
              <li>Current IBM User ID (currentUserId)</li>
            </ul>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                data-testid="confirm-export-download"
                onClick={handleConfirmConfigExportDownload}
                className="px-2.5 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer"
                style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
              >
                Continue &amp; Download JSON
              </button>
              <button
                type="button"
                data-testid="confirm-export-copy"
                onClick={() => {
                  void handleConfirmConfigExportCopy();
                }}
                className="px-2.5 py-1.5 rounded-[4px] border text-xs font-medium cursor-pointer"
                style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
              >
                Continue &amp; Copy JSON
              </button>
              <button
                type="button"
                data-testid="cancel-export-download"
                onClick={() => {
                  setShowExportNotice(false);
                }}
                className="px-2.5 py-1.5 rounded-[4px] border text-xs cursor-pointer"
                style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {/* Import Controls */}
        <div
          className="p-3 rounded-[4px] border space-y-3"
          style={{ background: 'var(--ext-surface)', borderColor: 'var(--ext-hairline)' }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <label
                htmlFor="import-config-file"
                className="text-xs font-medium"
                style={{ color: 'var(--ext-fg-2)' }}
              >
                Import configuration JSON file
              </label>
              <input
                id="import-config-file"
                type="file"
                accept=".json,application/json"
                data-testid="import-config-file"
                onChange={(e) => {
                  void handleImportFileChange(e);
                }}
                className="text-xs font-mono-ops file:mr-2 file:px-2.5 file:py-1 file:rounded-[4px] file:border file:text-xs file:cursor-pointer"
                style={{ color: 'var(--ext-fg-2)' }}
              />
            </div>

            <button
              type="button"
              aria-expanded={showPasteImport}
              onClick={() => {
                setShowPasteImport((prev) => !prev);
              }}
              className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              {showPasteImport ? 'Hide Paste JSON' : 'Paste JSON'}
            </button>
          </div>

          {showPasteImport && (
            <div className="space-y-1.5">
              <label htmlFor="import-config-textarea" className="block text-xs font-medium">
                Paste configuration JSON
              </label>
              <textarea
                id="import-config-textarea"
                data-testid="import-config-textarea"
                rows={5}
                value={importRawText}
                onChange={(e) => {
                  const val = e.target.value;
                  setImportRawText(val);
                  processImportedText(val, true);
                }}
                placeholder='{"schemaVersion": 1, "app": "shiftalert-ocm", "config": { ... }}'
                className="w-full px-2.5 py-2 rounded-[4px] text-xs font-mono-ops border outline-none"
                style={{
                  background: 'var(--ext-input)',
                  borderColor: 'var(--ext-hairline-strong)',
                  color: 'var(--ext-fg)',
                }}
              />
            </div>
          )}

          {importError !== null && (
            <div
              role="alert"
              data-testid="import-config-error"
              className="text-xs font-mono-ops"
              style={{ color: 'var(--ext-urgent)' }}
            >
              {importError}
            </div>
          )}

          {parsedImport !== null && (
            <div
              data-testid="import-config-preview"
              className="p-3 rounded-[4px] border space-y-2.5"
              style={{
                background: 'var(--ext-bg)',
                borderColor: 'var(--ext-hairline-strong)',
              }}
            >
              <div className="text-xs font-semibold">Ready to Import</div>
              <div
                className="flex flex-wrap gap-x-4 gap-y-1 text-xs font-mono-ops"
                style={{ color: 'var(--ext-fg-2)' }}
              >
                <span>Rules: {String(parsedImport.config.alertRules.length)}</span>
                <span>
                  Team aliases: {String(Object.keys(parsedImport.config.teamAliases).length)}
                </span>
                <span>Poll interval: {String(parsedImport.config.pollIntervalSeconds)}s</span>
              </div>
              <p className="text-[11px]" style={{ color: 'var(--ext-muted)' }}>
                Local preferences (session-only secrets, on-duty toggle, low-urgency mute, siren
                volume, and current user ID) are always preserved during import.
              </p>

              {parsedImport.warnings.length > 0 && (
                <ul
                  data-testid="import-config-warnings"
                  className="list-disc pl-5 space-y-0.5 text-xs font-mono-ops"
                  style={{ color: 'var(--ext-warn)' }}
                >
                  {parsedImport.warnings.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              )}

              <fieldset className="space-y-1.5">
                <legend className="text-xs font-medium" style={{ color: 'var(--ext-muted)' }}>
                  Import mode
                </legend>
                <div className="flex flex-wrap items-center gap-4 text-xs">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="radio"
                      name="config-import-mode"
                      value="replace"
                      checked={importMode === 'replace'}
                      onChange={() => {
                        setImportMode('replace');
                      }}
                    />
                    <span>Replace settings (keep local credentials)</span>
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="radio"
                      name="config-import-mode"
                      value="merge_rules_aliases"
                      checked={importMode === 'merge_rules_aliases'}
                      onChange={() => {
                        setImportMode('merge_rules_aliases');
                      }}
                    />
                    <span>Merge Alert Rules &amp; Team Aliases only</span>
                  </label>
                </div>
              </fieldset>

              {/* M2: Alerting & Filter Impact Warning (shown in both replace and merge modes) */}
              {alertingImpact !== null && alertingImpact.hasImpact && (
                <div
                  data-testid="import-alerting-impact"
                  className="p-2.5 rounded-[4px] border space-y-1.5"
                  style={{
                    background: 'var(--ext-warn-wash)',
                    borderColor: 'var(--ext-hairline-strong)',
                  }}
                >
                  <div className="text-xs font-semibold" style={{ color: 'var(--ext-warn)' }}>
                    Alerting &amp; Filter Impact Detected
                  </div>
                  <ul
                    className="list-disc pl-5 space-y-0.5 text-xs font-mono-ops"
                    style={{ color: 'var(--ext-fg-2)' }}
                  >
                    {alertingImpact.enabledSuppressRuleNames.length > 0 && (
                      <li>
                        Enabled suppress rules (
                        {String(alertingImpact.enabledSuppressRuleNames.length)}):{' '}
                        {alertingImpact.enabledSuppressRuleNames.join(', ')}
                      </li>
                    )}
                    {alertingImpact.serverIncidentFilterChanged && (
                      <li>
                        Server incident filter:{' '}
                        {alertingImpact.currentServerIncidentFilter || '(empty)'} →{' '}
                        {alertingImpact.importedServerIncidentFilter || '(empty)'}
                      </li>
                    )}
                    {alertingImpact.eventFiltersChanged && (
                      <li>
                        Server event filters:{' '}
                        {alertingImpact.currentEventFilters.length > 0
                          ? alertingImpact.currentEventFilters.join('; ')
                          : '(none)'}{' '}
                        →{' '}
                        {alertingImpact.importedEventFilters.length > 0
                          ? alertingImpact.importedEventFilters.join('; ')
                          : '(none)'}
                      </li>
                    )}
                    {alertingImpact.priorityAlertReductions.length > 0 && (
                      <li>
                        Priority alerting reduced:{' '}
                        {alertingImpact.priorityAlertReductions.join(' · ')}
                      </li>
                    )}
                  </ul>
                </div>
              )}

              {/* Network URL Diff & Explicit Opt-In */}
              {importMode === 'replace' &&
                networkDiff !== null &&
                networkDiff.hasNetworkChanges && (
                  <div
                    data-testid="import-network-diff"
                    className="p-2.5 rounded-[4px] border space-y-2"
                    style={{
                      background: 'var(--ext-surface)',
                      borderColor: includeNetworkUrls
                        ? 'var(--ext-urgent)'
                        : 'var(--ext-hairline-strong)',
                    }}
                  >
                    <div className="text-xs font-semibold">API &amp; Web URL Changes Detected</div>
                    <ul
                      className="space-y-1 text-xs font-mono-ops"
                      style={{ color: 'var(--ext-fg-2)' }}
                    >
                      {networkDiff.apiBaseUrlChanged && (
                        <li>
                          API Base URL:{' '}
                          {networkDiff.currentApiBaseUrl.length > 0
                            ? networkDiff.currentApiBaseUrl
                            : '(blank)'}{' '}
                          →{' '}
                          {networkDiff.importedApiBaseUrl.length > 0
                            ? networkDiff.importedApiBaseUrl
                            : '(blank)'}
                        </li>
                      )}
                      {networkDiff.incidentWebUrlChanged && (
                        <li>
                          Incident Web URL:{' '}
                          {networkDiff.currentIncidentWebUrlTemplate.length > 0
                            ? networkDiff.currentIncidentWebUrlTemplate
                            : '(blank)'}{' '}
                          →{' '}
                          {networkDiff.importedIncidentWebUrlTemplate.length > 0
                            ? networkDiff.importedIncidentWebUrlTemplate
                            : '(blank)'}
                        </li>
                      )}
                    </ul>

                    <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                      <input
                        type="checkbox"
                        data-testid="import-include-network"
                        checked={includeNetworkUrls}
                        onChange={(e) => {
                          setIncludeNetworkUrls(e.target.checked);
                        }}
                      />
                      <span>Also apply imported API &amp; Incident Web URLs</span>
                    </label>

                    {includeNetworkUrls ? (
                      <p
                        data-testid="import-network-warning"
                        role="alert"
                        className="text-xs font-medium"
                        style={{ color: 'var(--ext-urgent)' }}
                      >
                        Warning: Applying a different API host will clear your stored API password
                        on Save. Only enable this for configs from a trusted source.
                      </p>
                    ) : (
                      <p className="text-xs" style={{ color: 'var(--ext-muted)' }}>
                        Current API Base URL and Incident Web URL will remain untouched.
                      </p>
                    )}
                  </div>
                )}

              {/* H1: Server-Side Acknowledge Behavior Diff & Separate Explicit Opt-In */}
              {importMode === 'replace' && ackDiff !== null && ackDiff.hasAckChanges && (
                <div
                  data-testid="import-ack-diff"
                  className="p-2.5 rounded-[4px] border space-y-2"
                  style={{
                    background: 'var(--ext-surface)',
                    borderColor: includeAckBehavior
                      ? 'var(--ext-urgent)'
                      : 'var(--ext-hairline-strong)',
                  }}
                >
                  <div className="text-xs font-semibold">
                    Acknowledge Button Behavior Changes Detected
                  </div>
                  <div className="text-xs font-mono-ops" style={{ color: 'var(--ext-fg-2)' }}>
                    Ack behavior: {ackDiff.currentAckSummary} → {ackDiff.importedAckSummary}
                  </div>

                  <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                    <input
                      type="checkbox"
                      data-testid="import-include-ack"
                      checked={includeAckBehavior}
                      onChange={(e) => {
                        setIncludeAckBehavior(e.target.checked);
                      }}
                    />
                    <span>Also apply imported Acknowledge button behavior</span>
                  </label>

                  {includeAckBehavior ? (
                    <p
                      data-testid="import-ack-warning"
                      role="alert"
                      className="text-xs font-medium"
                      style={{ color: 'var(--ext-urgent)' }}
                    >
                      {ackDiff.enablesServerWrites
                        ? 'Warning: Imported Acknowledge behavior enables live IBM OCM server writes (POST /api/incimgmt/v1/{id}) when you click Acknowledge. Verify target state, team, and owner settings carefully.'
                        : 'Imported Acknowledge behavior will overwrite your current setting on Save.'}
                    </p>
                  ) : (
                    <p className="text-xs" style={{ color: 'var(--ext-muted)' }}>
                      Current Acknowledge button behavior ({ackDiff.currentAckSummary}) will remain
                      untouched.
                    </p>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  data-testid="apply-import-config"
                  onClick={handleApplyImportedConfig}
                  className="px-2.5 py-1.5 rounded-[4px] text-xs font-medium cursor-pointer"
                  style={{ background: 'var(--ext-action-bg)', color: 'var(--ext-action-fg)' }}
                >
                  Apply Imported Config
                </button>
                <button
                  type="button"
                  onClick={resetPendingImport}
                  className="px-2.5 py-1.5 rounded-[4px] border text-xs cursor-pointer"
                  style={{ borderColor: 'var(--ext-hairline)', color: 'var(--ext-muted)' }}
                >
                  Clear Preview
                </button>
              </div>
            </div>
          )}

          {configTransferStatus !== null && (
            <div
              role="status"
              data-testid="config-transfer-status"
              className="text-xs font-mono-ops"
              style={{
                color: configTransferStatus.ok ? 'var(--ext-ok)' : 'var(--ext-urgent)',
              }}
            >
              {configTransferStatus.message}
            </div>
          )}
        </div>
      </section>

      {/* Poll Telemetry & Diagnostics */}
      <section aria-labelledby="diagnostics-heading" className="space-y-5">
        <div
          className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b"
          style={{ borderColor: 'var(--ext-hairline)' }}
        >
          <div>
            <h2 id="diagnostics-heading" className="text-sm font-semibold">
              Poll Telemetry &amp; Diagnostics
            </h2>
            <p className="text-xs mt-0.5" style={{ color: 'var(--ext-muted)' }}>
              Ring buffer of recent polls (max 100). Credentials, Basic/Bearer headers, and stored
              secrets are redacted by the background service worker before preview or export.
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
              disabled={isExportingDiagnostics}
              onClick={() => {
                void handleTogglePreview();
              }}
              className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer disabled:opacity-50"
              style={{ borderColor: 'var(--ext-hairline-strong)', color: 'var(--ext-fg)' }}
            >
              {showJsonPreview ? 'Hide Redacted JSON' : 'Preview Redacted JSON'}
            </button>

            <button
              type="button"
              disabled={isExportingDiagnostics}
              onClick={() => {
                void handleDownloadJson();
              }}
              className="px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer disabled:opacity-50"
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
                  <td colSpan={5} className="py-4 text-xs" style={{ color: 'var(--ext-muted)' }}>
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
                    <td
                      className="py-2 pr-3 whitespace-nowrap"
                      style={{
                        color:
                          entry.notModified === true
                            ? 'var(--ext-muted)'
                            : entry.ok
                              ? 'var(--ext-ok)'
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
            {serverRedactedJson ?? buildLocalFallbackDiagnosticsJson()}
          </pre>
        )}
      </section>
    </div>
  );
}
