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
      const osc: AudioOscillatorLike = {
        type: 'sine',
        frequency: { setValueAtTime: freqSetMock },
        connect: vi.fn(),
        start: startMock,
        stop: stopMock,
        disconnect: vi.fn(),
      };
      oscillators.push({ osc, startMock, stopMock, freqSetMock });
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
    } as unknown as chrome.runtime.ExtensionMessageEvent;

    const unregister = registerOffscreenMessageListener(controller, fakeEvent);
    expect(capturedListener).toBeDefined();

    // Ignores non-audio messages synchronously
    const sendRespIgnored = vi.fn();
    expect(capturedListener?.({ type: 'POLL_NOW' }, {}, sendRespIgnored)).toBe(false);

    // Handles STOP_SIREN asynchronously
    const sendRespStop = vi.fn();
    const keepChannel = capturedListener?.({ type: 'STOP_SIREN' }, {}, sendRespStop);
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
    } as unknown as chrome.runtime.ExtensionMessageEvent;
    registerOffscreenMessageListener(throwingController, errEvent);
    const sendErrResp = vi.fn();
    errListener?.({ type: 'PLAY_SIREN', priority: 1, volume: 0.8 }, {}, sendErrResp);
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
    } as unknown as chrome.runtime.ExtensionMessageEvent;
    registerOffscreenMessageListener(controller, fakeEvent);
    const sendResp = vi.fn();
    expect(captured?.({ type: 'SET_FAST_POLL', intervalMs: 5000 }, {}, sendResp)).toBe(true);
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
});
