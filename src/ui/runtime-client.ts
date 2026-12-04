import type { z } from 'zod';
import { ExtensionResponseSchema } from '../shared/schemas.js';
import type { ExtensionRequest, ExtensionResponse, ThemePreference } from '../shared/types.js';
import { assertNever } from '../shared/types.js';

type ParsedResponse = z.infer<typeof ExtensionResponseSchema>;

function coerceTypedResponse(parsed: ParsedResponse): ExtensionResponse {
  if (!parsed.ok) {
    return {
      ok: false,
      error: parsed.error,
      ...(parsed.code !== undefined ? { code: parsed.code } : {}),
    };
  }

  switch (parsed.type) {
    case 'GET_STATE':
    case 'POLL_NOW':
    case 'SILENCE_ALARM': {
      if (parsed.state === undefined) {
        return { ok: false, error: `Missing state payload for ${parsed.type}` };
      }
      return { ok: true, type: parsed.type, state: parsed.state };
    }
    case 'ACK_INCIDENT': {
      if (parsed.incidentId === undefined || parsed.state === undefined) {
        return { ok: false, error: `Missing payload for ${parsed.type}` };
      }
      return {
        ok: true,
        type: 'ACK_INCIDENT',
        incidentId: parsed.incidentId,
        state: parsed.state,
        ...(parsed.ibmUpdated !== undefined ? { ibmUpdated: parsed.ibmUpdated } : {}),
        ...(parsed.warning !== undefined ? { warning: parsed.warning } : {}),
      };
    }
    case 'RESOLVE_INCIDENT': {
      if (parsed.incidentId === undefined || parsed.state === undefined) {
        return { ok: false, error: `Missing payload for ${parsed.type}` };
      }
      return {
        ok: true,
        type: 'RESOLVE_INCIDENT',
        incidentId: parsed.incidentId,
        state: parsed.state,
      };
    }
    case 'SNOOZE_INCIDENT': {
      if (
        parsed.incidentId === undefined ||
        parsed.snoozedUntil === undefined ||
        parsed.state === undefined
      ) {
        return { ok: false, error: 'Missing payload for SNOOZE_INCIDENT' };
      }
      return {
        ok: true,
        type: 'SNOOZE_INCIDENT',
        incidentId: parsed.incidentId,
        snoozedUntil: parsed.snoozedUntil,
        state: parsed.state,
      };
    }
    case 'UPDATE_CONFIG': {
      if (parsed.config === undefined) {
        return { ok: false, error: 'Missing config payload for UPDATE_CONFIG' };
      }
      return {
        ok: true,
        type: 'UPDATE_CONFIG',
        config: parsed.config,
        ...(parsed.hasSecrets !== undefined ? { hasSecrets: parsed.hasSecrets } : {}),
      };
    }
    case 'UPDATE_SECRETS':
    case 'PLAY_SIREN':
    case 'STOP_SIREN':
    case 'OPEN_CHROME_NOTIFICATION_SETTINGS':
    case 'FAST_POLL_TICK':
      return { ok: true, type: parsed.type };
    case 'SET_FAST_POLL': {
      if (parsed.intervalMs === undefined) {
        return { ok: false, error: 'Missing intervalMs for SET_FAST_POLL' };
      }
      return { ok: true, type: 'SET_FAST_POLL', intervalMs: parsed.intervalMs };
    }
    case 'TEST_CONNECTION': {
      if (parsed.diagnostics === undefined) {
        return { ok: false, error: `Missing diagnostics payload for ${parsed.type}` };
      }
      return { ok: true, type: parsed.type, diagnostics: parsed.diagnostics };
    }
    case 'FETCH_INCIDENT_DETAILS': {
      if (parsed.incidentId === undefined) {
        return { ok: false, error: 'Missing incidentId payload for FETCH_INCIDENT_DETAILS' };
      }
      return {
        ok: true,
        type: 'FETCH_INCIDENT_DETAILS',
        incidentId: parsed.incidentId,
        ...(parsed.incident !== undefined ? { incident: parsed.incident } : {}),
        events: parsed.events ?? [],
        timeline: parsed.timeline ?? [],
      };
    }
    case 'ADD_INCIDENT_NOTE': {
      if (parsed.incidentId === undefined || parsed.note === undefined) {
        return { ok: false, error: 'Missing payload for ADD_INCIDENT_NOTE' };
      }
      return {
        ok: true,
        type: 'ADD_INCIDENT_NOTE',
        incidentId: parsed.incidentId,
        note: parsed.note,
      };
    }
    case 'TOGGLE_LOW_URGENCY_MUTE': {
      if (parsed.lowUrgencyMuted === undefined) {
        return { ok: false, error: 'Missing lowUrgencyMuted for TOGGLE_LOW_URGENCY_MUTE' };
      }
      return {
        ok: true,
        type: 'TOGGLE_LOW_URGENCY_MUTE',
        lowUrgencyMuted: parsed.lowUrgencyMuted,
      };
    }
    case 'TOGGLE_SHIFT_STATUS': {
      if (parsed.onDuty === undefined) {
        return { ok: false, error: 'Missing onDuty for TOGGLE_SHIFT_STATUS' };
      }
      return { ok: true, type: 'TOGGLE_SHIFT_STATUS', onDuty: parsed.onDuty };
    }
    case 'SIMULATE_ALERT': {
      if (parsed.incidentId === undefined) {
        return { ok: false, error: 'Missing incidentId for SIMULATE_ALERT' };
      }
      return { ok: true, type: 'SIMULATE_ALERT', incidentId: parsed.incidentId };
    }
    case 'CHECK_NOTIFICATION_HEALTH':
    case 'RECORD_DELIVERY_RESULT': {
      if (parsed.notificationHealth === undefined) {
        return { ok: false, error: `Missing notificationHealth for ${parsed.type}` };
      }
      return {
        ok: true,
        type: parsed.type,
        notificationHealth: parsed.notificationHealth,
      };
    }
    case 'RUN_DELIVERY_TEST': {
      if (parsed.notificationId === undefined || parsed.notificationHealth === undefined) {
        return { ok: false, error: 'Missing payload for RUN_DELIVERY_TEST' };
      }
      return {
        ok: true,
        type: 'RUN_DELIVERY_TEST',
        notificationId: parsed.notificationId,
        notificationHealth: parsed.notificationHealth,
      };
    }
    case 'VALIDATE_FILTER': {
      if (
        parsed.valid === undefined ||
        parsed.matchedCount === undefined ||
        parsed.latencyMs === undefined ||
        parsed.message === undefined
      ) {
        return { ok: false, error: 'Missing payload for VALIDATE_FILTER' };
      }
      return {
        ok: true,
        type: 'VALIDATE_FILTER',
        valid: parsed.valid,
        matchedCount: parsed.matchedCount,
        ...(parsed.hasMore !== undefined ? { hasMore: parsed.hasMore } : {}),
        latencyMs: parsed.latencyMs,
        ...(parsed.httpStatus !== undefined ? { httpStatus: parsed.httpStatus } : {}),
        message: parsed.message,
      };
    }
    case 'SYNC_GROUPS': {
      if (parsed.cachedGroups === undefined || parsed.latencyMs === undefined) {
        return { ok: false, error: 'Missing payload for SYNC_GROUPS' };
      }
      return {
        ok: true,
        type: 'SYNC_GROUPS',
        cachedGroups: parsed.cachedGroups,
        latencyMs: parsed.latencyMs,
      };
    }
    case 'RESOLVE_GROUP': {
      if (
        parsed.found === undefined ||
        parsed.latencyMs === undefined ||
        parsed.httpStatus === undefined ||
        parsed.message === undefined
      ) {
        return { ok: false, error: 'Missing payload for RESOLVE_GROUP' };
      }
      return {
        ok: true,
        type: 'RESOLVE_GROUP',
        found: parsed.found,
        ...(parsed.group !== undefined ? { group: parsed.group } : {}),
        latencyMs: parsed.latencyMs,
        httpStatus: parsed.httpStatus,
        message: parsed.message,
      };
    }
    case 'SYNC_USERS': {
      if (parsed.cachedUsers === undefined || parsed.latencyMs === undefined) {
        return { ok: false, error: 'Missing payload for SYNC_USERS' };
      }
      return {
        ok: true,
        type: 'SYNC_USERS',
        cachedUsers: parsed.cachedUsers,
        latencyMs: parsed.latencyMs,
      };
    }
    case 'EXPORT_DIAGNOSTICS': {
      if (parsed.diagnosticsJson === undefined) {
        return { ok: false, error: 'Missing diagnosticsJson for EXPORT_DIAGNOSTICS' };
      }
      return {
        ok: true,
        type: 'EXPORT_DIAGNOSTICS',
        diagnosticsJson: parsed.diagnosticsJson,
      };
    }
    default:
      return assertNever(parsed.type);
  }
}

function getChromeRuntime(): typeof chrome.runtime | undefined {
  const maybeChrome = (globalThis as { readonly chrome?: Partial<typeof chrome> }).chrome;
  return maybeChrome?.runtime;
}

function getChromeStorageOnChanged(): typeof chrome.storage.onChanged | undefined {
  const maybeChrome = (globalThis as { readonly chrome?: Partial<typeof chrome> }).chrome;
  const maybeStorage = maybeChrome?.storage as Partial<typeof chrome.storage> | undefined;
  return maybeStorage?.onChanged;
}

/**
 * Sends a typed `ExtensionRequest` to the background service worker and validates
 * the response via `ExtensionResponseSchema`, wrapping runtime transport errors cleanly.
 */
export async function sendExtensionRequest(req: ExtensionRequest): Promise<ExtensionResponse> {
  const runtime = getChromeRuntime();
  if (runtime === undefined || typeof runtime.sendMessage !== 'function') {
    return { ok: false, error: 'Chrome runtime messaging is not available' };
  }

  try {
    const raw: unknown = await runtime.sendMessage(req);
    const parsed = ExtensionResponseSchema.safeParse(raw);
    if (!parsed.success) {
      return {
        ok: false,
        error: `Malformed response from background service worker: ${parsed.error.issues[0]?.message ?? 'schema mismatch'}`,
      };
    }
    return coerceTypedResponse(parsed.data);
  } catch (err: unknown) {
    const message =
      err instanceof Error ? err.message : 'Failed to communicate with background worker';
    return { ok: false, error: message };
  }
}

/**
 * Subscribes to `chrome.storage.onChanged` events for persistent `local` state changes,
 * ignoring transient `session` heartbeat updates so open UIs do not wastefully re-render
 * on steady-state 5s no-op polls. Returns a cleanup unsubscribe function.
 */
export function subscribeStateUpdates(cb: () => void): () => void {
  const onChanged = getChromeStorageOnChanged();
  if (onChanged === undefined || typeof onChanged.addListener !== 'function') {
    return () => undefined;
  }

  const listener = (
    _changes: Record<string, chrome.storage.StorageChange>,
    areaName: string,
  ): void => {
    if (areaName === 'local') {
      cb();
    }
  };

  onChanged.addListener(listener);
  return () => {
    onChanged.removeListener(listener);
  };
}

/**
 * Resolves `'system' | 'dark' | 'light'` theme preference and applies `data-theme`
 * on `document.documentElement`.
 */
export function applyThemePreference(theme: ThemePreference): 'dark' | 'light' {
  let resolved: 'dark' | 'light';
  if (theme === 'dark' || theme === 'light') {
    resolved = theme;
  } else if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    resolved = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  } else {
    resolved = 'dark';
  }

  if (typeof document !== 'undefined') {
    document.documentElement.dataset['theme'] = resolved;
  }

  return resolved;
}
