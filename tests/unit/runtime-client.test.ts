import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createDefaultCachedGroups,
  createDefaultCachedUsers,
  createDefaultConfig,
  createDefaultNotificationHealth,
  createDefaultWatchdogState,
} from '../../src/shared/schemas.js';
import type { ExtensionRuntimeState } from '../../src/shared/types.js';
import {
  applyThemePreference,
  sendExtensionRequest,
  subscribeStateUpdates,
} from '../../src/ui/runtime-client.js';

function createSampleRuntimeState(): ExtensionRuntimeState {
  return {
    config: createDefaultConfig(),
    hasSecrets: { apiKeyPassword: true },
    incidentsById: {},
    watchdog: createDefaultWatchdogState(),
    notificationHealth: createDefaultNotificationHealth(),
    pollLogs: [],
    cachedIncidentAttributes: [],
    cachedEventAttributes: [],
    cachedGroups: createDefaultCachedGroups(),
    cachedUsers: createDefaultCachedUsers(),
  };
}

describe('runtime-client', () => {
  const originalChrome = (globalThis as { chrome?: typeof chrome }).chrome;
  const originalMatchMedia = window.matchMedia.bind(window);

  afterEach(() => {
    if (originalChrome === undefined) {
      delete (globalThis as { chrome?: unknown }).chrome;
    } else {
      (globalThis as { chrome?: typeof chrome }).chrome = originalChrome;
    }
    window.matchMedia = originalMatchMedia;
    delete document.documentElement.dataset['theme'];
    vi.restoreAllMocks();
  });

  it('returns error response cleanly when chrome runtime is unavailable or rejects', async () => {
    delete (globalThis as { chrome?: unknown }).chrome;
    const unavailable = await sendExtensionRequest({ type: 'GET_STATE' });
    expect(unavailable.ok).toBe(false);

    (globalThis as { chrome?: unknown }).chrome = {
      runtime: {
        sendMessage: vi.fn().mockRejectedValue(new Error('Service worker asleep')),
      },
    };
    const rejected = await sendExtensionRequest({ type: 'GET_STATE' });
    expect(rejected).toEqual({ ok: false, error: 'Service worker asleep' });
  });

  it('validates responses across ExtensionResponse variants and rejects malformed payloads', async () => {
    const sampleState = createSampleRuntimeState();
    const health = createDefaultNotificationHealth();
    const sendMessage = vi.fn();

    (globalThis as { chrome?: unknown }).chrome = {
      runtime: { sendMessage },
    };

    sendMessage.mockResolvedValueOnce({ invalid: true });
    const badSchema = await sendExtensionRequest({ type: 'GET_STATE' });
    expect(badSchema.ok).toBe(false);

    sendMessage.mockResolvedValueOnce({ ok: true, type: 'GET_STATE' });
    const missingState = await sendExtensionRequest({ type: 'GET_STATE' });
    expect(missingState).toEqual({ ok: false, error: 'Missing state payload for GET_STATE' });

    sendMessage.mockResolvedValueOnce({ ok: true, type: 'GET_STATE', state: sampleState });
    const stateRes = await sendExtensionRequest({ type: 'GET_STATE' });
    expect(stateRes.ok).toBe(true);

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'ACK_INCIDENT',
      incidentId: 'inc-1',
      state: sampleState,
    });
    expect((await sendExtensionRequest({ type: 'ACK_INCIDENT', incidentId: 'inc-1' })).ok).toBe(
      true,
    );

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'SNOOZE_INCIDENT',
      incidentId: 'inc-1',
      snoozedUntil: '2026-11-29T18:00:00.000Z',
      state: sampleState,
    });
    expect(
      (await sendExtensionRequest({ type: 'SNOOZE_INCIDENT', incidentId: 'inc-1', minutes: 15 }))
        .ok,
    ).toBe(true);

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'UPDATE_CONFIG',
      config: sampleState.config,
      hasSecrets: { apiKeyPassword: false },
    });
    expect(
      await sendExtensionRequest({ type: 'UPDATE_CONFIG', config: sampleState.config }),
    ).toEqual({
      ok: true,
      type: 'UPDATE_CONFIG',
      config: sampleState.config,
      hasSecrets: { apiKeyPassword: false },
    });

    sendMessage.mockResolvedValueOnce({ ok: true, type: 'UPDATE_SECRETS' });
    expect((await sendExtensionRequest({ type: 'UPDATE_SECRETS', secrets: {} })).ok).toBe(true);

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'TEST_CONNECTION',
      diagnostics: {
        ok: true,
        latencyMs: 42,
        httpStatus: 200,
        endpoint: '/incidentquery/v2',
        message: 'Connected',
      },
    });
    expect((await sendExtensionRequest({ type: 'TEST_CONNECTION' })).ok).toBe(true);

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'FETCH_INCIDENT_DETAILS',
      incidentId: 'inc-1',
      events: [],
      timeline: [],
    });
    expect(
      (await sendExtensionRequest({ type: 'FETCH_INCIDENT_DETAILS', incidentId: 'inc-1' })).ok,
    ).toBe(true);

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'ADD_INCIDENT_NOTE',
      incidentId: 'inc-1',
      note: { id: 'n1', createdAt: '2026-11-29T17:00:00.000Z', text: 'Note' },
    });
    expect(
      (await sendExtensionRequest({ type: 'ADD_INCIDENT_NOTE', incidentId: 'inc-1', text: 'Note' }))
        .ok,
    ).toBe(true);

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'TOGGLE_LOW_URGENCY_MUTE',
      lowUrgencyMuted: true,
    });
    expect((await sendExtensionRequest({ type: 'TOGGLE_LOW_URGENCY_MUTE', muted: true })).ok).toBe(
      true,
    );

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'TOGGLE_SHIFT_STATUS',
      onDuty: false,
    });
    expect((await sendExtensionRequest({ type: 'TOGGLE_SHIFT_STATUS', onDuty: false })).ok).toBe(
      true,
    );

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'SIMULATE_ALERT',
      incidentId: 'inc-sim',
    });
    expect((await sendExtensionRequest({ type: 'SIMULATE_ALERT', priority: 1 })).ok).toBe(true);

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'CHECK_NOTIFICATION_HEALTH',
      notificationHealth: health,
    });
    expect((await sendExtensionRequest({ type: 'CHECK_NOTIFICATION_HEALTH' })).ok).toBe(true);

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'RUN_DELIVERY_TEST',
      notificationId: 'delivery-test-1',
      notificationHealth: health,
    });
    expect((await sendExtensionRequest({ type: 'RUN_DELIVERY_TEST' })).ok).toBe(true);

    sendMessage.mockResolvedValueOnce({ ok: true, type: 'FAST_POLL_TICK' });
    expect((await sendExtensionRequest({ type: 'FAST_POLL_TICK' })).ok).toBe(true);

    sendMessage.mockResolvedValueOnce({ ok: true, type: 'SET_FAST_POLL', intervalMs: 5000 });
    expect(await sendExtensionRequest({ type: 'SET_FAST_POLL', intervalMs: 5000 })).toEqual({
      ok: true,
      type: 'SET_FAST_POLL',
      intervalMs: 5000,
    });

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'VALIDATE_FILTER',
      valid: true,
      matchedCount: 3,
      hasMore: true,
      latencyMs: 44,
      httpStatus: 200,
      message: 'Valid',
    });
    expect(
      await sendExtensionRequest({
        type: 'VALIDATE_FILTER',
        incidentFilter: "state != 'closed'",
      }),
    ).toEqual({
      ok: true,
      type: 'VALIDATE_FILTER',
      valid: true,
      matchedCount: 3,
      hasMore: true,
      latencyMs: 44,
      httpStatus: 200,
      message: 'Valid',
    });

    const cachedGroups = createDefaultCachedGroups();
    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'SYNC_GROUPS',
      cachedGroups,
      latencyMs: 31,
    });
    expect(await sendExtensionRequest({ type: 'SYNC_GROUPS' })).toEqual({
      ok: true,
      type: 'SYNC_GROUPS',
      cachedGroups,
      latencyMs: 31,
    });

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'RESOLVE_GROUP',
      found: true,
      group: { id: 'g1', name: 'payments-sre', label: 'Payments SRE' },
      latencyMs: 19,
      httpStatus: 200,
      message: 'Found',
    });
    expect(await sendExtensionRequest({ type: 'RESOLVE_GROUP', query: 'g1', byId: true })).toEqual({
      ok: true,
      type: 'RESOLVE_GROUP',
      found: true,
      group: { id: 'g1', name: 'payments-sre', label: 'Payments SRE' },
      latencyMs: 19,
      httpStatus: 200,
      message: 'Found',
    });

    const cachedUsers = createDefaultCachedUsers();
    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'SYNC_USERS',
      cachedUsers,
      latencyMs: 22,
    });
    expect(await sendExtensionRequest({ type: 'SYNC_USERS' })).toEqual({
      ok: true,
      type: 'SYNC_USERS',
      cachedUsers,
      latencyMs: 22,
    });

    sendMessage.mockResolvedValueOnce({
      ok: true,
      type: 'EXPORT_DIAGNOSTICS',
      diagnosticsJson: '{"exportedAt":"2026-12-04T00:00:00.000Z"}',
    });
    expect(await sendExtensionRequest({ type: 'EXPORT_DIAGNOSTICS' })).toEqual({
      ok: true,
      type: 'EXPORT_DIAGNOSTICS',
      diagnosticsJson: '{"exportedAt":"2026-12-04T00:00:00.000Z"}',
    });

    sendMessage.mockResolvedValueOnce({
      ok: false,
      error: 'Auth failed',
      code: 'auth',
    });
    expect(await sendExtensionRequest({ type: 'TEST_CONNECTION' })).toEqual({
      ok: false,
      error: 'Auth failed',
      code: 'auth',
    });

    // Missing required fields on specific response types
    for (const [badType, req] of [
      ['ACK_INCIDENT', { type: 'ACK_INCIDENT', incidentId: 'i1' }],
      ['SNOOZE_INCIDENT', { type: 'SNOOZE_INCIDENT', incidentId: 'i1', minutes: 5 }],
      ['UPDATE_CONFIG', { type: 'UPDATE_CONFIG', config: sampleState.config }],
      ['TEST_CONNECTION', { type: 'TEST_CONNECTION' }],
      ['FETCH_INCIDENT_DETAILS', { type: 'FETCH_INCIDENT_DETAILS', incidentId: 'i1' }],
      ['ADD_INCIDENT_NOTE', { type: 'ADD_INCIDENT_NOTE', incidentId: 'i1', text: 'x' }],
      ['TOGGLE_LOW_URGENCY_MUTE', { type: 'TOGGLE_LOW_URGENCY_MUTE' }],
      ['TOGGLE_SHIFT_STATUS', { type: 'TOGGLE_SHIFT_STATUS' }],
      ['SIMULATE_ALERT', { type: 'SIMULATE_ALERT' }],
      ['CHECK_NOTIFICATION_HEALTH', { type: 'CHECK_NOTIFICATION_HEALTH' }],
      ['RUN_DELIVERY_TEST', { type: 'RUN_DELIVERY_TEST' }],
      ['SET_FAST_POLL', { type: 'SET_FAST_POLL', intervalMs: 5000 }],
      ['VALIDATE_FILTER', { type: 'VALIDATE_FILTER', incidentFilter: "state != 'closed'" }],
      ['SYNC_GROUPS', { type: 'SYNC_GROUPS' }],
      ['RESOLVE_GROUP', { type: 'RESOLVE_GROUP', query: 'payments-sre' }],
      ['SYNC_USERS', { type: 'SYNC_USERS' }],
      ['EXPORT_DIAGNOSTICS', { type: 'EXPORT_DIAGNOSTICS' }],
    ] as const) {
      sendMessage.mockResolvedValueOnce({ ok: true, type: badType });
      expect((await sendExtensionRequest(req)).ok).toBe(false);
    }
  });

  it('subscribes to chrome.storage.onChanged for persistent local changes only and cleans up cleanly', () => {
    delete (globalThis as { chrome?: unknown }).chrome;
    const noopUnsub = subscribeStateUpdates(vi.fn());
    expect(() => {
      noopUnsub();
    }).not.toThrow();

    let registeredListener:
      | ((changes: Record<string, chrome.storage.StorageChange>, areaName: string) => void)
      | undefined;
    const removeListener = vi.fn();

    (globalThis as { chrome?: unknown }).chrome = {
      storage: {
        onChanged: {
          addListener: vi.fn(
            (
              fn: (changes: Record<string, chrome.storage.StorageChange>, areaName: string) => void,
            ) => {
              registeredListener = fn;
            },
          ),
          removeListener,
        },
      },
    };

    const onUpdate = vi.fn();
    const unsubscribe = subscribeStateUpdates(onUpdate);
    registeredListener?.({}, 'sync');
    registeredListener?.({}, 'session');
    expect(onUpdate).not.toHaveBeenCalled();

    registeredListener?.({}, 'local');
    expect(onUpdate).toHaveBeenCalledTimes(1);

    unsubscribe();
    expect(removeListener).toHaveBeenCalledTimes(1);
  });

  it('applies dark, light, and system theme preferences onto document.documentElement', () => {
    expect(applyThemePreference('light')).toBe('light');
    expect(document.documentElement.dataset['theme']).toBe('light');

    expect(applyThemePreference('dark')).toBe('dark');
    expect(document.documentElement.dataset['theme']).toBe('dark');

    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: query.includes('dark'),
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));
    expect(applyThemePreference('system')).toBe('dark');
    expect(document.documentElement.dataset['theme']).toBe('dark');

    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));
    expect(applyThemePreference('system')).toBe('light');
    expect(document.documentElement.dataset['theme']).toBe('light');
  });
});
