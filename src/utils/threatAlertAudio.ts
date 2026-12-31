const AUDIO_PREF_KEY = 'cg_critical_alert_audio_v1';

let sharedCtx: AudioContext | null = null;
let lastCueAtMs = 0;

function getAudioContext(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const Ctor =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!Ctor) return null;
  if (!sharedCtx) {
    try {
      sharedCtx = new Ctor();
    } catch {
      return null;
    }
  }
  if (sharedCtx.state === 'suspended') {
    void sharedCtx.resume().catch(() => {
      // Autoplay restriction — will unlock on the next user gesture
    });
  }
  return sharedCtx;
}

export function loadAlertAudioEnabled(): boolean {
  try {
    return window.localStorage.getItem(AUDIO_PREF_KEY) === 'true';
  } catch {
    return false;
  }
}

export function saveAlertAudioEnabled(enabled: boolean): void {
  try {
    window.localStorage.setItem(AUDIO_PREF_KEY, enabled ? 'true' : 'false');
  } catch {
    // Ignore storage failures in restricted contexts
  }
}

/**
 * Unlocks AudioContext on a user gesture and plays a short crisp confirmation tone.
 */
export function playAudioEnabledChime(): void {
  const ctx = getAudioContext();
  if (!ctx) return;

  const now = ctx.currentTime;

  const master = ctx.createGain();
  master.gain.setValueAtTime(0.0001, now);
  master.gain.exponentialRampToValueAtTime(0.11, now + 0.015);
  master.gain.exponentialRampToValueAtTime(0.0001, now + 0.24);
  master.connect(ctx.destination);

  const osc1 = ctx.createOscillator();
  osc1.type = 'sine';
  osc1.frequency.setValueAtTime(523.25, now); // C5
  osc1.frequency.exponentialRampToValueAtTime(783.99, now + 0.1); // G5
  osc1.connect(master);
  osc1.start(now);
  osc1.stop(now + 0.26);

  const osc2 = ctx.createOscillator();
  osc2.type = 'triangle';
  osc2.frequency.setValueAtTime(1046.5, now + 0.06); // C6 harmonic
  osc2.connect(master);
  osc2.start(now + 0.06);
  osc2.stop(now + 0.24);
}

/**
 * Synthesizes a futuristic cyber alert cue for new threat notifications.
 * Throttled by cooldownMs so simultaneous burst alerts play a single clean cue.
 */
export function playCriticalThreatCue(options?: {
  severity?: 'critical' | 'high' | 'medium';
  cooldownMs?: number;
  bypassThrottle?: boolean;
}): void {
  const severity = options?.severity ?? 'critical';
  const cooldownMs = Math.max(500, options?.cooldownMs ?? 1800);
  const nowWall = Date.now();
  if (!options?.bypassThrottle && nowWall - lastCueAtMs < cooldownMs) return;
  lastCueAtMs = nowWall;

  const ctx = getAudioContext();
  if (!ctx) return;

  const now = ctx.currentTime;

  // Master output envelope
  const master = ctx.createGain();
  master.gain.setValueAtTime(0.0001, now);
  master.gain.linearRampToValueAtTime(severity === 'critical' ? 0.22 : 0.14, now + 0.02);
  master.gain.exponentialRampToValueAtTime(0.0001, now + (severity === 'critical' ? 0.72 : 0.45));
  master.connect(ctx.destination);

  // Subtle low-end cyber pulse thump for critical/high alerts
  if (severity !== 'medium') {
    const sub = ctx.createOscillator();
    const subGain = ctx.createGain();
    sub.type = 'sine';
    sub.frequency.setValueAtTime(150, now);
    sub.frequency.exponentialRampToValueAtTime(58, now + 0.22);
    subGain.gain.setValueAtTime(severity === 'critical' ? 0.55 : 0.35, now);
    subGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.24);
    sub.connect(subGain);
    subGain.connect(master);
    sub.start(now);
    sub.stop(now + 0.25);
  }

  // Resonant high-tech alert pings
  const filter = ctx.createBiquadFilter();
  filter.type = 'bandpass';
  filter.frequency.setValueAtTime(severity === 'critical' ? 1320 : 1040, now);
  filter.Q.setValueAtTime(2.6, now);
  filter.connect(master);

  const pulseOffsets = severity === 'critical' ? [0, 0.22] : [0];
  pulseOffsets.forEach((offset, idx) => {
    const start = now + offset;
    const osc = ctx.createOscillator();
    const env = ctx.createGain();
    osc.type = severity === 'medium' ? 'triangle' : 'sawtooth';
    const baseFreq =
      severity === 'critical' ? (idx === 0 ? 880 : 1174.66) : severity === 'high' ? 783.99 : 659.25;
    osc.frequency.setValueAtTime(baseFreq, start);
    osc.frequency.exponentialRampToValueAtTime(baseFreq * 0.92, start + 0.16);

    env.gain.setValueAtTime(0.0001, start);
    env.gain.linearRampToValueAtTime(0.45, start + 0.012);
    env.gain.exponentialRampToValueAtTime(0.0001, start + 0.18);

    osc.connect(env);
    env.connect(filter);
    osc.start(start);
    osc.stop(start + 0.19);
  });

  // High crystalline telemetry glint on critical alerts
  if (severity === 'critical') {
    const glint = ctx.createOscillator();
    const glintGain = ctx.createGain();
    glint.type = 'sine';
    glint.frequency.setValueAtTime(1760, now + 0.24);
    glint.frequency.exponentialRampToValueAtTime(2093, now + 0.42);
    glintGain.gain.setValueAtTime(0.0001, now + 0.24);
    glintGain.gain.linearRampToValueAtTime(0.16, now + 0.26);
    glintGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.52);
    glint.connect(glintGain);
    glintGain.connect(master);
    glint.start(now + 0.24);
    glint.stop(now + 0.54);
  }
}
