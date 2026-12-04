import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createOffscreenAudioController,
  registerOffscreenMessageListener,
  type AudioContextLike,
  type AudioGainLike,
  type AudioOscillatorLike,
} from '../../src/offscreen/offscreen.js';

function createMockAudioContext() {
  const oscillators: {
    osc: AudioOscillatorLike;
    startMock: ReturnType<typeof vi.fn>;
    stopMock: ReturnType<typeof vi.fn>;
    freqSetMock: ReturnType<typeof vi.fn>;
    freqLinearRampMock: ReturnType<typeof vi.fn>;
  }[] = [];
  const gains: {
    gain: AudioGainLike;
    setMock: ReturnType<typeof vi.fn>;
    linearRampMock: ReturnType<typeof vi.fn>;
  }[] = [];
  let state: AudioContextState = 'suspended';

  const resumeMock = vi.fn(() => {
    state = 'running';
    return Promise.resolve();
  });
  const closeMock = vi.fn(() => {
    state = 'closed';
    return Promise.resolve();
  });

  const ctx: AudioContextLike = {
    get currentTime() {
      return 10;
    },
    get state() {
      return state;
    },
    destination: {} as AudioDestinationNode,
    resume: resumeMock,
    close: closeMock,
    createOscillator: () => {
      const startMock = vi.fn();
      const stopMock = vi.fn();
      const freqSetMock = vi.fn();
      const freqLinearRampMock = vi.fn();
      const osc: AudioOscillatorLike = {
        type: 'sine',
        frequency: {
          setValueAtTime: freqSetMock,
          linearRampToValueAtTime: freqLinearRampMock,
        },
        connect: vi.fn(),
        start: startMock,
        stop: stopMock,
        disconnect: vi.fn(),
      };
      oscillators.push({ osc, startMock, stopMock, freqSetMock, freqLinearRampMock });
      return osc;
    },
    createGain: () => {
      const setMock = vi.fn();
      const linearRampMock = vi.fn();
      const gain: AudioGainLike = {
        gain: {
          setValueAtTime: setMock,
          linearRampToValueAtTime: linearRampMock,
          exponentialRampToValueAtTime: vi.fn(),
        },
        connect: vi.fn(),
        disconnect: vi.fn(),
      };
      gains.push({ gain, setMock, linearRampMock });
      return gain;
    },
  };

  return { ctx, oscillators, gains, resumeMock, closeMock };
}

describe('offscreen audio controller', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('synthesizes looping P1 siren, P2 3x chime, and P3 double chime with volume control and clean stop', async () => {
    vi.useFakeTimers();
    let mockCtx = createMockAudioContext();
    const controller = createOffscreenAudioController(() => {
      mockCtx = createMockAudioContext();
      return mockCtx.ctx;
    });

    // P1 looping two-tone siren (4 steps per cycle)
    await controller.play(1, 0.8, true);
    expect(controller.isPlaying()).toBe(true);
    expect(controller.getCurrentPriority()).toBe(1);
    expect(mockCtx.resumeMock).toHaveBeenCalledTimes(1);
    expect(mockCtx.oscillators).toHaveLength(4);
    expect(mockCtx.oscillators[0]?.osc.type).toBe('sawtooth');
    expect(mockCtx.oscillators[0]?.freqSetMock).toHaveBeenCalledWith(880, 10);
    expect(mockCtx.oscillators[1]?.freqSetMock).toHaveBeenCalledWith(660, 10.24);
    expect(mockCtx.gains[0]?.linearRampMock).toHaveBeenCalledWith(
      expect.closeTo(0.8 * 0.35, 5),
      expect.any(Number),
    );

    // Loop cycle schedules next burst
    await vi.advanceTimersByTimeAsync(1050);
    expect(mockCtx.oscillators.length).toBeGreaterThanOrEqual(8);

    // Stop cleans up timers, oscillators, and closes AudioContext
    await controller.stop();
    expect(controller.isPlaying()).toBe(false);
    expect(controller.getCurrentPriority()).toBeNull();
    expect(mockCtx.closeMock).toHaveBeenCalledTimes(1);

    // P2 3-note chime
    await controller.play(2, 0.5, false);
    expect(mockCtx.oscillators).toHaveLength(3);
    expect(mockCtx.oscillators[0]?.osc.type).toBe('triangle');
    await vi.advanceTimersByTimeAsync(2000);
    expect(controller.isPlaying()).toBe(false);

    // P3 double chime
    await controller.play(3, 1.0, false);
    expect(mockCtx.oscillators).toHaveLength(2);
    expect(mockCtx.oscillators[0]?.osc.type).toBe('sine');
    await controller.stop();

    // Volume 0 stays silent
    await controller.play(1, 0, true);
    expect(controller.isPlaying()).toBe(false);

    // P5 subtle ping
    await controller.play(5, 0.4, false);
    expect(controller.getCurrentPriority()).toBe(5);
    await controller.stop();
  });

  it('handles PLAY_SIREN / STOP_SIREN runtime messages, errors, and ignores unrelated requests', async () => {
    const mockCtx = createMockAudioContext();
    const controller = createOffscreenAudioController(() => mockCtx.ctx);

    const playRes = await controller.handleMessage({
      type: 'PLAY_SIREN',
      priority: 4,
      volume: 0.6,
      loop: false,
    });
    expect(playRes).toEqual({ ok: true, type: 'PLAY_SIREN' });
    expect(controller.isPlaying()).toBe(true);

    const stopRes = await controller.handleMessage({ type: 'STOP_SIREN' });
    expect(stopRes).toEqual({ ok: true, type: 'STOP_SIREN' });
    expect(controller.isPlaying()).toBe(false);

    expect(await controller.handleMessage({ type: 'GET_STATE' })).toBeUndefined();
    expect(await controller.handleMessage({ invalid: true })).toBeUndefined();

    // Verify registerOffscreenMessageListener wiring
    type MsgListener = (
      message: unknown,
      sender: chrome.runtime.MessageSender,
      sendResponse: (res: unknown) => void,
    ) => boolean;
    let capturedListener: MsgListener | undefined;
    const removeListenerSpy = vi.fn();
    const fakeEvent = {
      addListener: vi.fn((fn: MsgListener) => {
        capturedListener = fn;
      }),
      removeListener: removeListenerSpy,
    } as unknown as typeof chrome.runtime.onMessage;

    const unregister = registerOffscreenMessageListener(
      controller,
      fakeEvent,
      'test-ext-id',
      'chrome-extension://test-ext-id/',
    );
    expect(capturedListener).toBeDefined();

    const validSender = {
      id: 'test-ext-id',
      url: 'chrome-extension://test-ext-id/service-worker.js',
    } as chrome.runtime.MessageSender;

    // Ignores non-audio messages synchronously
    const sendRespIgnored = vi.fn();
    expect(capturedListener?.({ type: 'POLL_NOW' }, validSender, sendRespIgnored)).toBe(false);

    // Handles STOP_SIREN asynchronously
    const sendRespStop = vi.fn();
    const keepChannel = capturedListener?.({ type: 'STOP_SIREN' }, validSender, sendRespStop);
    expect(keepChannel).toBe(true);
    await vi.waitFor(() => {
      expect(sendRespStop).toHaveBeenCalledWith({ ok: true, type: 'STOP_SIREN' });
    });

    unregister();
    expect(removeListenerSpy).toHaveBeenCalled();

    // Error propagation inside listener when AudioContext is unavailable
    const throwingController = createOffscreenAudioController(() => {
      throw new Error('No audio hardware');
    });
    let errListener: MsgListener | undefined;
    const errEvent = {
      addListener: vi.fn((fn: MsgListener) => {
        errListener = fn;
      }),
      removeListener: vi.fn(),
    } as unknown as typeof chrome.runtime.onMessage;
    registerOffscreenMessageListener(
      throwingController,
      errEvent,
      'test-ext-id',
      'chrome-extension://test-ext-id/',
    );
    const sendErrResp = vi.fn();
    errListener?.({ type: 'PLAY_SIREN', priority: 1, volume: 0.8 }, validSender, sendErrResp);
    await vi.waitFor(() => {
      expect(sendErrResp).toHaveBeenCalledWith({
        ok: false,
        error: 'No audio hardware',
      });
    });

    // Top-level auto-registration when chrome.runtime.onMessage exists
    const addListenerSpy = vi.fn();
    vi.resetModules();
    vi.stubGlobal('chrome', {
      runtime: {
        onMessage: { addListener: addListenerSpy, removeListener: vi.fn() },
      },
    });
    await import('../../src/offscreen/offscreen.js');
    expect(addListenerSpy).toHaveBeenCalledTimes(1);
    vi.unstubAllGlobals();
  });

  it('runs independent SET_FAST_POLL timer without interfering with audio and disposes cleanly', async () => {
    vi.useFakeTimers();
    const mockCtx = createMockAudioContext();
    const tickSpy = vi.fn(() => Promise.resolve());
    const controller = createOffscreenAudioController(() => mockCtx.ctx, {
      onFastPollTick: tickSpy,
    });

    const startRes = await controller.handleMessage({ type: 'SET_FAST_POLL', intervalMs: 5000 });
    expect(startRes).toEqual({ ok: true, type: 'SET_FAST_POLL', intervalMs: 5000 });
    expect(controller.getFastPollIntervalMs()).toBe(5000);
    expect(controller.isIdle()).toBe(false);

    // Same interval is idempotent
    expect(controller.setFastPoll(5000)).toBe(5000);

    await vi.advanceTimersByTimeAsync(15_100);
    expect(tickSpy).toHaveBeenCalledTimes(3);

    // Starting & stopping siren does NOT cancel fast-poll timer
    await controller.play(1, 0.8, true);
    await controller.stop();
    expect(controller.isPlaying()).toBe(false);
    expect(controller.getFastPollIntervalMs()).toBe(5000);
    expect(controller.isIdle()).toBe(false);

    await vi.advanceTimersByTimeAsync(5000);
    expect(tickSpy).toHaveBeenCalledTimes(4);

    // Stopping fast-poll returns controller to idle
    const stopRes = await controller.handleMessage({ type: 'SET_FAST_POLL', intervalMs: null });
    expect(stopRes).toEqual({ ok: true, type: 'SET_FAST_POLL', intervalMs: null });
    expect(controller.getFastPollIntervalMs()).toBeNull();
    expect(controller.isIdle()).toBe(true);

    // Register listener also forwards SET_FAST_POLL
    type MsgListener = (
      message: unknown,
      sender: chrome.runtime.MessageSender,
      sendResponse: (res: unknown) => void,
    ) => boolean;
    let captured: MsgListener | undefined;
    const fakeEvent = {
      addListener: vi.fn((fn: MsgListener) => {
        captured = fn;
      }),
      removeListener: vi.fn(),
    } as unknown as typeof chrome.runtime.onMessage;
    registerOffscreenMessageListener(
      controller,
      fakeEvent,
      'test-ext-id',
      'chrome-extension://test-ext-id/',
    );
    const sendResp = vi.fn();
    expect(
      captured?.(
        { type: 'SET_FAST_POLL', intervalMs: 5000 },
        { id: 'test-ext-id', url: 'chrome-extension://test-ext-id/service-worker.js' },
        sendResp,
      ),
    ).toBe(true);
    await vi.waitFor(() => {
      expect(sendResp).toHaveBeenCalledWith({
        ok: true,
        type: 'SET_FAST_POLL',
        intervalMs: 5000,
      });
    });

    await controller.dispose();
    expect(controller.isIdle()).toBe(true);
  });

  it('synthesizes all 6 new sirens, supports frequency ramps and gain scaling, tracks getCurrentProfile, and stops on none', async () => {
    let mockCtx = createMockAudioContext();
    const controller = createOffscreenAudioController(() => {
      mockCtx = createMockAudioContext();
      return mockCtx.ctx;
    });

    // 1. siren_klaxon: 2x dual-harmonic dive blasts (220->185Hz & 440->370Hz, gainScale 0.65)
    await controller.play(1, 0.8, true, 'siren_klaxon');
    expect(controller.isPlaying()).toBe(true);
    expect(controller.getCurrentProfile()).toBe('siren_klaxon');
    expect(mockCtx.oscillators).toHaveLength(4);
    expect(mockCtx.oscillators[0]?.freqSetMock).toHaveBeenCalledWith(220, 10);
    expect(mockCtx.oscillators[0]?.freqLinearRampMock).toHaveBeenCalledWith(185, 10.42);
    expect(mockCtx.oscillators[1]?.freqSetMock).toHaveBeenCalledWith(440, 10);
    expect(mockCtx.gains[0]?.linearRampMock).toHaveBeenCalledWith(
      expect.closeTo(0.8 * 0.35 * 0.65, 5),
      expect.any(Number),
    );

    // 2. siren_european: Hi-Lo square cadence (770 / 580 Hz)
    await controller.play(1, 0.7, false, 'siren_european');
    expect(controller.getCurrentProfile()).toBe('siren_european');
    expect(mockCtx.oscillators).toHaveLength(4);
    expect(mockCtx.oscillators[0]?.osc.type).toBe('square');
    expect(mockCtx.oscillators[0]?.freqSetMock).toHaveBeenCalledWith(770, 10);
    expect(mockCtx.oscillators[1]?.freqSetMock).toHaveBeenCalledWith(580, 10.3);

    // 3. siren_wail: pitch sweep 440->1180->480 Hz via linearRampToValueAtTime
    await controller.play(1, 0.9, false, 'siren_wail');
    expect(controller.getCurrentProfile()).toBe('siren_wail');
    expect(mockCtx.oscillators).toHaveLength(2);
    expect(mockCtx.oscillators[0]?.freqSetMock).toHaveBeenCalledWith(440, 10);
    expect(mockCtx.oscillators[0]?.freqLinearRampMock).toHaveBeenCalledWith(1180, 10.72);
    expect(mockCtx.oscillators[1]?.freqLinearRampMock).toHaveBeenCalledWith(480, 11.5);

    // 4. siren_pager_beep: 4x 2048Hz square micro-beeps
    await controller.play(1, 0.6, false, 'siren_pager_beep');
    expect(controller.getCurrentProfile()).toBe('siren_pager_beep');
    expect(mockCtx.oscillators).toHaveLength(4);
    expect(mockCtx.oscillators[0]?.osc.type).toBe('square');
    expect(mockCtx.oscillators[3]?.freqSetMock).toHaveBeenCalledWith(2048, 10.42);

    // 5. siren_radar_pulse: 3 ascending swept steps
    await controller.play(1, 0.6, false, 'siren_radar_pulse');
    expect(controller.getCurrentProfile()).toBe('siren_radar_pulse');
    expect(mockCtx.oscillators).toHaveLength(3);
    expect(mockCtx.oscillators[0]?.osc.type).toBe('triangle');
    expect(mockCtx.oscillators[2]?.freqSetMock).toHaveBeenCalledWith(1046, 10.56);
    expect(mockCtx.oscillators[2]?.freqLinearRampMock).toHaveBeenCalledWith(
      1318,
      expect.closeTo(10.86, 5),
    );

    // 6. siren_airhorn: 3 blasts x 3 stacked chord voices (415/523/622Hz) with gainScale 0.45
    await controller.play(1, 1.0, false, 'siren_airhorn');
    expect(controller.getCurrentProfile()).toBe('siren_airhorn');
    expect(mockCtx.oscillators).toHaveLength(9);
    expect(mockCtx.oscillators[0]?.freqSetMock).toHaveBeenCalledWith(415, 10);
    expect(mockCtx.oscillators[1]?.freqSetMock).toHaveBeenCalledWith(523, 10);
    expect(mockCtx.oscillators[2]?.freqSetMock).toHaveBeenCalledWith(622, 10);
    expect(mockCtx.gains[0]?.linearRampMock).toHaveBeenCalledWith(
      expect.closeTo(1.0 * 0.35 * 0.45, 5),
      expect.any(Number),
    );

    // handleMessage forwards soundProfile and updates getCurrentProfile()
    await controller.handleMessage({
      type: 'PLAY_SIREN',
      priority: 1,
      soundProfile: 'siren_pager_beep',
      volume: 0.75,
      loop: false,
    });
    expect(controller.isPlaying()).toBe(true);
    expect(controller.getCurrentProfile()).toBe('siren_pager_beep');

    // 'none' stops active audio and clears currentProfile cleanly
    await controller.play(1, 0.8, true, 'none');
    expect(controller.isPlaying()).toBe(false);
    expect(controller.getCurrentProfile()).toBeNull();
    expect(controller.getCurrentPriority()).toBeNull();
  });

  it('strictly verifies runtime message sender ID, URL prefix, and tab origin (L6)', async () => {
    const mockCtx = createMockAudioContext();
    const controller = createOffscreenAudioController(() => mockCtx.ctx);
    type MsgListener = (
      message: unknown,
      sender: chrome.runtime.MessageSender,
      sendResponse: (res: unknown) => void,
    ) => boolean;
    let listener: MsgListener | undefined;
    const fakeEvent = {
      addListener: vi.fn((fn: MsgListener) => {
        listener = fn;
      }),
      removeListener: vi.fn(),
    } as unknown as typeof chrome.runtime.onMessage;

    registerOffscreenMessageListener(
      controller,
      fakeEvent,
      'self-extension-id',
      'chrome-extension://self-extension-id/',
    );

    const rejectedResp = vi.fn();
    for (const badSender of [
      {},
      { id: 'foreign-extension-id', url: 'chrome-extension://foreign-extension-id/bg.js' },
      { id: 'self-extension-id', url: 'https://evil.example.com/page.html' },
      {
        id: 'self-extension-id',
        url: 'chrome-extension://self-extension-id/src/ui/options/options.html',
        tab: { id: 1, url: 'https://evil.example.com/' } as chrome.tabs.Tab,
      },
    ]) {
      expect(
        listener?.(
          { type: 'PLAY_SIREN', priority: 1, volume: 0.9, loop: true },
          badSender,
          rejectedResp,
        ),
      ).toBe(false);
    }
    expect(rejectedResp).not.toHaveBeenCalled();
    expect(controller.isPlaying()).toBe(false);

    // Extension-origin Options tab is allowed to preview/stop sirens
    const optionsTabResp = vi.fn();
    expect(
      listener?.(
        { type: 'STOP_SIREN' },
        {
          id: 'self-extension-id',
          url: 'chrome-extension://self-extension-id/src/ui/options/options.html',
          tab: {
            id: 2,
            url: 'chrome-extension://self-extension-id/src/ui/options/options.html',
          } as chrome.tabs.Tab,
        },
        optionsTabResp,
      ),
    ).toBe(true);
    await vi.waitFor(() => {
      expect(optionsTabResp).toHaveBeenCalledWith({ ok: true, type: 'STOP_SIREN' });
    });

    const selfResp = vi.fn();
    expect(
      listener?.(
        { type: 'STOP_SIREN' },
        { id: 'self-extension-id', url: 'chrome-extension://self-extension-id/service-worker.js' },
        selfResp,
      ),
    ).toBe(true);
    await vi.waitFor(() => {
      expect(selfResp).toHaveBeenCalledWith({ ok: true, type: 'STOP_SIREN' });
    });
  });
});
