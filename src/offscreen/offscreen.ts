import { ExtensionRequestSchema } from '../shared/schemas.js';
import type { ExtensionResponse, Priority } from '../shared/types.js';

export interface AudioOscillatorLike {
  type: OscillatorType;
  readonly frequency: {
    setValueAtTime(value: number, startTime: number): unknown;
  };
  connect(destination: AudioNode): unknown;
  start(when?: number): void;
  stop(when?: number): void;
  disconnect(): void;
}

export interface AudioGainLike {
  readonly gain: {
    setValueAtTime(value: number, startTime: number): unknown;
    linearRampToValueAtTime?(value: number, endTime: number): unknown;
    exponentialRampToValueAtTime?(value: number, endTime: number): unknown;
  };
  connect(destination: AudioNode): unknown;
  disconnect(): void;
}

export interface AudioContextLike {
  readonly currentTime: number;
  readonly state: AudioContextState;
  readonly destination: AudioDestinationNode;
  resume(): Promise<void>;
  close(): Promise<void>;
  createOscillator(): AudioOscillatorLike;
  createGain(): AudioGainLike;
}

export type AudioContextFactory = () => AudioContextLike;

export const MIN_FAST_POLL_INTERVAL_MS = 1000;

export interface OffscreenControllerOptions {
  readonly onFastPollTick?: (() => Promise<void> | void) | undefined;
}

export interface OffscreenAudioController {
  play(priority: Priority, volume: number, loop?: boolean): Promise<void>;
  stop(): Promise<void>;
  setFastPoll(intervalMs: number | null): number | null;
  getFastPollIntervalMs(): number | null;
  isIdle(): boolean;
  dispose(): Promise<void>;
  isPlaying(): boolean;
  getCurrentPriority(): Priority | null;
  handleMessage(message: unknown): Promise<ExtensionResponse | undefined>;
}

interface ToneStep {
  readonly freqHz: number;
  readonly offsetSec: number;
  readonly durationSec: number;
  readonly wave: OscillatorType;
}

interface SoundProfileSpec {
  readonly steps: readonly ToneStep[];
  readonly cycleDurationMs: number;
  readonly defaultLoop: boolean;
}

const SOUND_PROFILES: Readonly<Record<Priority, SoundProfileSpec>> = {
  1: {
    // Urgent alternating two-tone siren (high-low-high-low)
    steps: [
      { freqHz: 880, offsetSec: 0, durationSec: 0.22, wave: 'sawtooth' },
      { freqHz: 660, offsetSec: 0.24, durationSec: 0.22, wave: 'sawtooth' },
      { freqHz: 880, offsetSec: 0.48, durationSec: 0.22, wave: 'sawtooth' },
      { freqHz: 660, offsetSec: 0.72, durationSec: 0.22, wave: 'sawtooth' },
    ],
    cycleDurationMs: 1000,
    defaultLoop: true,
  },
  2: {
    // Urgent 3-note ascending chime
    steps: [
      { freqHz: 784, offsetSec: 0, durationSec: 0.16, wave: 'triangle' },
      { freqHz: 988, offsetSec: 0.18, durationSec: 0.16, wave: 'triangle' },
      { freqHz: 1175, offsetSec: 0.36, durationSec: 0.28, wave: 'triangle' },
    ],
    cycleDurationMs: 1800,
    defaultLoop: true,
  },
  3: {
    // Double chime
    steps: [
      { freqHz: 659, offsetSec: 0, durationSec: 0.18, wave: 'sine' },
      { freqHz: 880, offsetSec: 0.22, durationSec: 0.26, wave: 'sine' },
    ],
    cycleDurationMs: 2500,
    defaultLoop: false,
  },
  4: {
    // Single crisp ping
    steps: [{ freqHz: 587, offsetSec: 0, durationSec: 0.22, wave: 'sine' }],
    cycleDurationMs: 2500,
    defaultLoop: false,
  },
  5: {
    // Subtle low ping
    steps: [{ freqHz: 440, offsetSec: 0, durationSec: 0.18, wave: 'sine' }],
    cycleDurationMs: 2500,
    defaultLoop: false,
  },
};

function defaultAudioContextFactory(): AudioContextLike {
  if (typeof globalThis.AudioContext !== 'function') {
    throw new Error('Web Audio API AudioContext is unavailable in this environment.');
  }
  return new globalThis.AudioContext();
}

function clampVolume(volume: number): number {
  if (!Number.isFinite(volume)) {
    return 0.8;
  }
  return Math.min(1, Math.max(0, volume));
}

async function defaultFastPollTickSender(): Promise<void> {
  const maybeChrome = globalThis.chrome as typeof chrome | undefined;
  if (maybeChrome?.runtime !== undefined && 'sendMessage' in maybeChrome.runtime) {
    await maybeChrome.runtime.sendMessage({ type: 'FAST_POLL_TICK' });
  }
}

/**
 * Creates a deterministic Web Audio tone & siren synthesizer + fast-poll timer controller
 * for the MV3 offscreen document.
 */
export function createOffscreenAudioController(
  audioContextFactory: AudioContextFactory = defaultAudioContextFactory,
  options?: OffscreenControllerOptions,
): OffscreenAudioController {
  let ctx: AudioContextLike | null = null;
  let loopTimer: ReturnType<typeof setInterval> | null = null;
  let oneShotTimer: ReturnType<typeof setTimeout> | null = null;
  let fastPollTimer: ReturnType<typeof setInterval> | null = null;
  let fastPollIntervalMs: number | null = null;
  let playing = false;
  let currentPriority: Priority | null = null;
  const activeOscillators = new Set<AudioOscillatorLike>();
  const activeGains = new Set<AudioGainLike>();
  const sendFastPollTick = options?.onFastPollTick ?? defaultFastPollTickSender;

  const clearTimers = (): void => {
    if (loopTimer !== null) {
      clearInterval(loopTimer);
      loopTimer = null;
    }
    if (oneShotTimer !== null) {
      clearTimeout(oneShotTimer);
      oneShotTimer = null;
    }
  };

  const stopActiveNodes = (): void => {
    for (const osc of activeOscillators) {
      try {
        osc.stop();
      } catch {
        // Ignore already-stopped oscillator.
      }
      try {
        osc.disconnect();
      } catch {
        // Ignore disconnect failures.
      }
    }
    activeOscillators.clear();

    for (const gain of activeGains) {
      try {
        gain.disconnect();
      } catch {
        // Ignore disconnect failures.
      }
    }
    activeGains.clear();
  };

  const stop = async (): Promise<void> => {
    clearTimers();
    stopActiveNodes();
    playing = false;
    currentPriority = null;

    if (ctx !== null) {
      const toClose = ctx;
      ctx = null;
      if (toClose.state !== 'closed') {
        try {
          await toClose.close();
        } catch {
          // Ignore close errors if context already closed.
        }
      }
    }
  };

  const scheduleBurst = (
    context: AudioContextLike,
    spec: SoundProfileSpec,
    gainLevel: number,
  ): void => {
    stopActiveNodes();
    const baseTime = context.currentTime;
    const peakGain = Math.max(0.0001, gainLevel * 0.35);

    for (const step of spec.steps) {
      const startTime = baseTime + step.offsetSec;
      const stopTime = startTime + step.durationSec;

      const osc = context.createOscillator();
      const gainNode = context.createGain();
      osc.type = step.wave;
      osc.frequency.setValueAtTime(step.freqHz, startTime);

      gainNode.gain.setValueAtTime(0.0001, startTime);
      if (typeof gainNode.gain.linearRampToValueAtTime === 'function') {
        gainNode.gain.linearRampToValueAtTime(peakGain, startTime + 0.015);
      } else {
        gainNode.gain.setValueAtTime(peakGain, startTime);
      }
      if (typeof gainNode.gain.exponentialRampToValueAtTime === 'function') {
        gainNode.gain.exponentialRampToValueAtTime(0.0001, stopTime);
      } else {
        gainNode.gain.setValueAtTime(0.0001, stopTime);
      }

      osc.connect(gainNode as unknown as AudioNode);
      gainNode.connect(context.destination);

      activeOscillators.add(osc);
      activeGains.add(gainNode);

      osc.start(startTime);
      osc.stop(stopTime);
    }
  };

  const play = async (priority: Priority, volume: number, loop?: boolean): Promise<void> => {
    const normalizedVolume = clampVolume(volume);
    await stop();

    if (normalizedVolume <= 0) {
      return;
    }

    const context = audioContextFactory();
    ctx = context;
    if (context.state === 'suspended') {
      await context.resume();
    }

    const spec = SOUND_PROFILES[priority];
    const shouldLoop = loop ?? spec.defaultLoop;

    playing = true;
    currentPriority = priority;
    scheduleBurst(context, spec, normalizedVolume);

    if (shouldLoop) {
      loopTimer = setInterval(() => {
        if (ctx !== null && playing) {
          scheduleBurst(ctx, spec, normalizedVolume);
        }
      }, spec.cycleDurationMs);
    } else {
      oneShotTimer = setTimeout(() => {
        void stop();
      }, spec.cycleDurationMs);
    }
  };

  const clearFastPollTimer = (): void => {
    if (fastPollTimer !== null) {
      clearInterval(fastPollTimer);
      fastPollTimer = null;
    }
  };

  const setFastPoll = (intervalMs: number | null): number | null => {
    if (intervalMs === null || !Number.isFinite(intervalMs) || intervalMs <= 0) {
      clearFastPollTimer();
      fastPollIntervalMs = null;
      return null;
    }

    const safeMs = Math.max(MIN_FAST_POLL_INTERVAL_MS, Math.floor(intervalMs));
    if (fastPollIntervalMs === safeMs && fastPollTimer !== null) {
      return fastPollIntervalMs;
    }

    clearFastPollTimer();
    fastPollIntervalMs = safeMs;
    fastPollTimer = setInterval(() => {
      try {
        const res = sendFastPollTick();
        if (res instanceof Promise) {
          void res.catch(() => undefined);
        }
      } catch {
        // Ignore transient messaging errors while service worker wakes/restarts.
      }
    }, safeMs);
    return fastPollIntervalMs;
  };

  const dispose = async (): Promise<void> => {
    setFastPoll(null);
    await stop();
  };

  const handleMessage = async (message: unknown): Promise<ExtensionResponse | undefined> => {
    const parsed = ExtensionRequestSchema.safeParse(message);
    if (!parsed.success) {
      return undefined;
    }

    const req = parsed.data;
    if (req.type === 'PLAY_SIREN') {
      await play(req.priority, req.volume, req.loop);
      return { ok: true, type: 'PLAY_SIREN' };
    }
    if (req.type === 'STOP_SIREN') {
      await stop();
      return { ok: true, type: 'STOP_SIREN' };
    }
    if (req.type === 'SET_FAST_POLL') {
      const activeMs = setFastPoll(req.intervalMs);
      return { ok: true, type: 'SET_FAST_POLL', intervalMs: activeMs };
    }
    return undefined;
  };

  return {
    play,
    stop,
    setFastPoll,
    getFastPollIntervalMs: () => fastPollIntervalMs,
    isIdle: () => !playing && fastPollTimer === null,
    dispose,
    isPlaying: () => playing,
    getCurrentPriority: () => currentPriority,
    handleMessage,
  };
}

/**
 * Registers the MV3 `chrome.runtime.onMessage` listener for offscreen audio & fast-poll control.
 */
export function registerOffscreenMessageListener(
  controller: OffscreenAudioController,
  runtimeOnMessage: chrome.runtime.ExtensionMessageEvent,
): () => void {
  const listener = (
    message: unknown,
    _sender: chrome.runtime.MessageSender,
    sendResponse: (response: ExtensionResponse) => void,
  ): boolean => {
    const parsed = ExtensionRequestSchema.safeParse(message);
    if (
      !parsed.success ||
      (parsed.data.type !== 'PLAY_SIREN' &&
        parsed.data.type !== 'STOP_SIREN' &&
        parsed.data.type !== 'SET_FAST_POLL')
    ) {
      return false;
    }

    void controller
      .handleMessage(parsed.data)
      .then((res) => {
        if (res !== undefined) {
          sendResponse(res);
        }
      })
      .catch((err: unknown) => {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      });
    return true;
  };

  runtimeOnMessage.addListener(listener);
  return () => {
    runtimeOnMessage.removeListener(listener);
  };
}

const maybeChrome = globalThis.chrome as typeof chrome | undefined;
if (maybeChrome?.runtime !== undefined && 'onMessage' in maybeChrome.runtime) {
  const controller = createOffscreenAudioController();
  registerOffscreenMessageListener(controller, maybeChrome.runtime.onMessage);
}
