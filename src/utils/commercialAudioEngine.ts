import {
  COMMERCIAL_LANGUAGE_MAP,
  type CommercialLanguageCode,
} from './commercialLanguages';

export const COMMERCIAL_DURATION_SEC = 60;

/**
 * Pure Web Audio API futuristic synth & SFX engine for the 60s CyberGuard AI commercial.
 * Generates ambient cyber pulse, shield-lock transitions, threat alerts, and outro swell
 * without requiring external audio files.
 */
export class CommercialAudioEngine {
  private ctx: AudioContext | null = null;
  private masterGain: GainNode | null = null;
  private droneGain: GainNode | null = null;
  private droneOscA: OscillatorNode | null = null;
  private droneOscB: OscillatorNode | null = null;
  private pulseTimer: ReturnType<typeof setInterval> | null = null;
  private muted = false;
  private running = false;
  private pulseStep = 0;

  private ensureContext(): AudioContext | null {
    if (typeof window === 'undefined') return null;
    if (!this.ctx) {
      const AudioCtor =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!AudioCtor) return null;
      this.ctx = new AudioCtor();
      this.masterGain = this.ctx.createGain();
      this.masterGain.gain.value = this.muted ? 0 : 0.36;
      this.masterGain.connect(this.ctx.destination);
    }
    return this.ctx;
  }

  public getState(): AudioContextState | 'unsupported' {
    if (!this.ctx) return 'suspended';
    return this.ctx.state;
  }

  public async unlock(): Promise<boolean> {
    const ctx = this.ensureContext();
    if (!ctx) return false;
    if (ctx.state === 'suspended') {
      try {
        await ctx.resume();
      } catch {
        return false;
      }
    }
    return ctx.state === 'running';
  }

  public setMuted(muted: boolean): void {
    this.muted = muted;
    if (this.masterGain && this.ctx) {
      const now = this.ctx.currentTime;
      this.masterGain.gain.cancelScheduledValues(now);
      this.masterGain.gain.setTargetAtTime(muted ? 0 : 0.36, now, 0.04);
    }
  }

  public isMuted(): boolean {
    return this.muted;
  }

  public start(): void {
    if (this.running) return;
    const ctx = this.ensureContext();
    if (!ctx || !this.masterGain) return;
    this.running = true;

    // Warm dark cyber sub-drone
    const filter = ctx.createBiquadFilter();
    filter.type = 'lowpass';
    filter.frequency.value = 180;
    filter.Q.value = 2.4;

    const droneGain = ctx.createGain();
    droneGain.gain.value = 0.001;
    droneGain.gain.linearRampToValueAtTime(0.18, ctx.currentTime + 0.6);

    const oscA = ctx.createOscillator();
    oscA.type = 'sawtooth';
    oscA.frequency.value = 55; // A1

    const oscB = ctx.createOscillator();
    oscB.type = 'triangle';
    oscB.frequency.value = 110.35; // Slight chorus detune

    oscA.connect(filter);
    oscB.connect(filter);
    filter.connect(droneGain);
    droneGain.connect(this.masterGain);

    oscA.start();
    oscB.start();

    this.droneOscA = oscA;
    this.droneOscB = oscB;
    this.droneGain = droneGain;

    // Subtle rhythmic cyber pulse every 500ms (120 BPM)
    this.pulseStep = 0;
    this.pulseTimer = setInterval(() => {
      if (!this.running || this.muted || !this.ctx || this.ctx.state !== 'running') return;
      this.playBeatPulse(this.pulseStep);
      this.pulseStep += 1;
    }, 500);
  }

  public pause(): void {
    this.running = false;
    if (this.pulseTimer) {
      clearInterval(this.pulseTimer);
      this.pulseTimer = null;
    }
    if (this.droneGain && this.ctx) {
      const now = this.ctx.currentTime;
      this.droneGain.gain.cancelScheduledValues(now);
      this.droneGain.gain.setTargetAtTime(0.0001, now, 0.08);
    }
    this.stopDroneOscs();
  }

  private stopDroneOscs(): void {
    const oscA = this.droneOscA;
    const oscB = this.droneOscB;
    this.droneOscA = null;
    this.droneOscB = null;
    this.droneGain = null;
    if (oscA) {
      try {
        oscA.stop();
        oscA.disconnect();
      } catch {
        // Already stopped
      }
    }
    if (oscB) {
      try {
        oscB.stop();
        oscB.disconnect();
      } catch {
        // Already stopped
      }
    }
  }

  private playBeatPulse(step: number): void {
    const ctx = this.ctx;
    const dest = this.masterGain;
    if (!ctx || !dest) return;
    const now = ctx.currentTime;

    // Tight sub kick on even beats
    if (step % 2 === 0) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(98, now);
      osc.frequency.exponentialRampToValueAtTime(38, now + 0.16);
      gain.gain.setValueAtTime(0.2, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.19);
      osc.connect(gain);
      gain.connect(dest);
      osc.start(now);
      osc.stop(now + 0.2);
    }

    // Crisp hi-tech synth arpeggio blip
    const notes = [220, 261.63, 329.63, 392, 329.63, 293.66, 440, 329.63];
    const freq = notes[step % notes.length];
    const blip = ctx.createOscillator();
    const blipGain = ctx.createGain();
    const bp = ctx.createBiquadFilter();
    bp.type = 'bandpass';
    bp.frequency.value = freq * 2;
    bp.Q.value = 3;

    blip.type = 'triangle';
    blip.frequency.setValueAtTime(freq, now);
    blipGain.gain.setValueAtTime(0.045, now);
    blipGain.gain.exponentialRampToValueAtTime(0.0008, now + 0.22);

    blip.connect(bp);
    bp.connect(blipGain);
    blipGain.connect(dest);
    blip.start(now);
    blip.stop(now + 0.24);
  }

  /** Plays a sharp crimson alert blip (used in intro 0–2s). */
  public playThreatAlert(): void {
    const ctx = this.ensureContext();
    const dest = this.masterGain;
    if (!ctx || !dest || this.muted || ctx.state !== 'running') return;
    const now = ctx.currentTime;

    [0, 0.22].forEach((offset) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(660, now + offset);
      osc.frequency.linearRampToValueAtTime(420, now + offset + 0.16);
      const filter = ctx.createBiquadFilter();
      filter.type = 'lowpass';
      filter.frequency.value = 1800;

      gain.gain.setValueAtTime(0.11, now + offset);
      gain.gain.exponentialRampToValueAtTime(0.001, now + offset + 0.18);

      osc.connect(filter);
      filter.connect(gain);
      gain.connect(dest);
      osc.start(now + offset);
      osc.stop(now + offset + 0.2);
    });
  }

  /** Plays a glowing cyan shield-lock deflection impact. */
  public playShieldLock(intensity = 1): void {
    const ctx = this.ensureContext();
    const dest = this.masterGain;
    if (!ctx || !dest || this.muted || ctx.state !== 'running') return;
    const now = ctx.currentTime;

    // Deep lock impact
    const sub = ctx.createOscillator();
    const subGain = ctx.createGain();
    sub.type = 'sine';
    sub.frequency.setValueAtTime(140, now);
    sub.frequency.exponentialRampToValueAtTime(34, now + 0.35);
    subGain.gain.setValueAtTime(0.32 * intensity, now);
    subGain.gain.exponentialRampToValueAtTime(0.001, now + 0.38);
    sub.connect(subGain);
    subGain.connect(dest);
    sub.start(now);
    sub.stop(now + 0.4);

    // Emerald/cyan harmonic shimmer
    [523.25, 659.25, 1046.5].forEach((f, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(f, now + idx * 0.035);
      gain.gain.setValueAtTime(0.065 * intensity, now + idx * 0.035);
      gain.gain.exponentialRampToValueAtTime(0.0008, now + idx * 0.035 + 0.45);
      osc.connect(gain);
      gain.connect(dest);
      osc.start(now + idx * 0.035);
      osc.stop(now + idx * 0.035 + 0.48);
    });
  }

  /** Plays futuristic transition whoosh + ascending chime per product index (0..11). */
  public playSceneTransition(sceneIndex: number): void {
    const ctx = this.ensureContext();
    const dest = this.masterGain;
    if (!ctx || !dest || this.muted || ctx.state !== 'running') return;
    const now = ctx.currentTime;

    if (sceneIndex === 0) {
      this.playThreatAlert();
      return;
    }

    if (sceneIndex === 11) {
      this.playOutroChord();
      return;
    }

    // Filtered noise whoosh
    const bufferSize = Math.floor(ctx.sampleRate * 0.32);
    const noiseBuffer = ctx.createBuffer(1, bufferSize, ctx.sampleRate);
    const output = noiseBuffer.getChannelData(0);
    for (let i = 0; i < bufferSize; i += 1) {
      output[i] = Math.random() * 2 - 1;
    }
    const noise = ctx.createBufferSource();
    noise.buffer = noiseBuffer;

    const filter = ctx.createBiquadFilter();
    filter.type = 'bandpass';
    filter.frequency.setValueAtTime(280, now);
    filter.frequency.exponentialRampToValueAtTime(2600, now + 0.16);
    filter.frequency.exponentialRampToValueAtTime(520, now + 0.32);
    filter.Q.value = 1.8;

    const nGain = ctx.createGain();
    nGain.gain.setValueAtTime(0.001, now);
    nGain.gain.linearRampToValueAtTime(0.11, now + 0.09);
    nGain.gain.exponentialRampToValueAtTime(0.001, now + 0.32);

    noise.connect(filter);
    filter.connect(nGain);
    nGain.connect(dest);
    noise.start(now);
    noise.stop(now + 0.33);

    // Ascending synth cue scaled across the 10 products
    const scale = [261.63, 293.66, 329.63, 392.0, 440.0, 493.88, 523.25, 587.33, 659.25, 783.99];
    const baseFreq = scale[(sceneIndex - 1) % scale.length];

    const osc = ctx.createOscillator();
    const oscGain = ctx.createGain();
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(baseFreq, now);
    osc.frequency.exponentialRampToValueAtTime(baseFreq * 1.5, now + 0.22);
    oscGain.gain.setValueAtTime(0.12, now);
    oscGain.gain.exponentialRampToValueAtTime(0.001, now + 0.38);

    osc.connect(oscGain);
    oscGain.connect(dest);
    osc.start(now);
    osc.stop(now + 0.4);
  }

  /** Plays heroic futuristic convergence chord for the 55–60s outro. */
  public playOutroChord(): void {
    const ctx = this.ensureContext();
    const dest = this.masterGain;
    if (!ctx || !dest || this.muted || ctx.state !== 'running') return;
    const now = ctx.currentTime;

    const chord = [130.81, 196.0, 261.63, 329.63, 392.0, 523.25];
    chord.forEach((freq, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = idx < 2 ? 'sawtooth' : 'triangle';
      const filter = ctx.createBiquadFilter();
      filter.type = 'lowpass';
      filter.frequency.setValueAtTime(420, now);
      filter.frequency.exponentialRampToValueAtTime(2400, now + 0.9);
      filter.frequency.exponentialRampToValueAtTime(900, now + 3.8);

      osc.frequency.setValueAtTime(freq, now);
      gain.gain.setValueAtTime(0.001, now);
      gain.gain.linearRampToValueAtTime(idx < 2 ? 0.08 : 0.06, now + 0.35);
      gain.gain.exponentialRampToValueAtTime(0.0008, now + 4.2);

      osc.connect(filter);
      filter.connect(gain);
      gain.connect(dest);
      osc.start(now);
      osc.stop(now + 4.3);
    });

    this.playShieldLock(1.1);
  }

  public dispose(): void {
    this.pause();
    if (this.ctx) {
      try {
        void this.ctx.close();
      } catch {
        // Ignore close errors
      }
      this.ctx = null;
      this.masterGain = null;
    }
  }
}

const EXCLUDED_MALE_VOICE_PATTERN =
  /\b(male|david|mark|george|daniel|alex|oliver|arthur|thomas|lee|andrew|brian|christopher|guy|ryan|eric|steffan|fred|ralph|bruce|aaron|james|richard|william|paul|jorge|diego|pablo|henri|stefan|hans|hamed|otoya|ichiro)\b/i;

/**
 * Browser SpeechSynthesis multilingual female voiceover controller synchronized with the 60s commercial.
 */
export class CommercialVoiceover {
  private selectedVoice: SpeechSynthesisVoice | null = null;
  private language: CommercialLanguageCode = 'en';
  private muted = false;
  private readonly handleVoicesChanged: () => void;
  private readyResolvers: Array<() => void> = [];

  constructor(initialLanguage: CommercialLanguageCode = 'en') {
    this.language = initialLanguage;
    this.handleVoicesChanged = () => {
      this.pickVoice();
      if (this.readyResolvers.length > 0) {
        const pending = this.readyResolvers.splice(0, this.readyResolvers.length);
        pending.forEach((resolve) => resolve());
      }
    };
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      this.pickVoice();
      window.speechSynthesis.addEventListener?.('voiceschanged', this.handleVoicesChanged);
    }
  }

  public setLanguage(language: CommercialLanguageCode): void {
    this.language = language;
    this.pickVoice();
  }

  public getLanguage(): CommercialLanguageCode {
    return this.language;
  }

  public getVoiceLabel(): string {
    if (!this.selectedVoice) return COMMERCIAL_LANGUAGE_MAP[this.language].speechLang;
    return `${this.selectedVoice.name} (${this.selectedVoice.lang})`;
  }

  private pickVoice(): void {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;
    const voices = window.speechSynthesis.getVoices();
    if (!voices || voices.length === 0) return;

    const config = COMMERCIAL_LANGUAGE_MAP[this.language];
    const langVoices = voices.filter((v) =>
      new RegExp(`^${config.langPrefix}([-_]|$)`, 'i').test(v.lang),
    );
    const pool = langVoices;

    // 1. Strict priority match across preferred female voices for the selected language
    for (const pattern of config.preferredFemalePatterns) {
      const match = pool.find(
        (v) =>
          pattern.test(v.name) &&
          !(/\bmale\b/i.test(v.name) && !/female/i.test(v.name)),
      );
      if (match) {
        this.selectedVoice = match;
        return;
      }
    }

    // 2. Fallback strictly excluding known male voice names within the target language
    const nonMaleInLang = pool.filter((v) => !EXCLUDED_MALE_VOICE_PATTERN.test(v.name));
    if (nonMaleInLang.length > 0) {
      this.selectedVoice =
        nonMaleInLang.find((v) => v.lang.toLowerCase() === config.speechLang.toLowerCase()) ??
        nonMaleInLang[0];
      return;
    }

    // 3. Any matching language voice if no female-labeled voice exists in the OS/browser
    if (pool.length > 0 && this.language !== 'en') {
      this.selectedVoice = pool[0];
      return;
    }

    // 4. For English, leave null rather than forcing a male voice
    this.selectedVoice = null;
  }

  private waitForVoicesIfNeeded(): Promise<void> {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) {
      return Promise.resolve();
    }
    const current = window.speechSynthesis.getVoices();
    if (current && current.length > 0) {
      this.pickVoice();
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        this.pickVoice();
        resolve();
      };
      this.readyResolvers.push(done);
      window.setTimeout(done, 450);
    });
  }

  public setMuted(muted: boolean): void {
    this.muted = muted;
    if (muted) {
      this.stop();
    }
  }

  public isMuted(): boolean {
    return this.muted;
  }

  private speakNow(text: string): void {
    if (this.muted || !text.trim()) return;
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;

    this.pickVoice();
    const config = COMMERCIAL_LANGUAGE_MAP[this.language];
    try {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(text);
      if (this.selectedVoice) {
        utterance.voice = this.selectedVoice;
        utterance.lang = this.selectedVoice.lang || config.speechLang;
      } else {
        utterance.lang = config.speechLang;
      }
      utterance.rate = 1.02;
      utterance.pitch = 1.05;
      utterance.volume = 1;
      window.speechSynthesis.speak(utterance);
    } catch {
      // Ignore synthesis errors in restricted contexts
    }
  }

  public speak(text: string): void {
    if (this.muted || !text.trim()) return;
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;

    const voices = window.speechSynthesis.getVoices();
    if (!voices || voices.length === 0) {
      void this.waitForVoicesIfNeeded().then(() => {
        this.speakNow(text);
      });
      return;
    }

    this.speakNow(text);
  }

  public stop(): void {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;
    try {
      window.speechSynthesis.cancel();
    } catch {
      // Ignore cancel errors
    }
  }

  public dispose(): void {
    this.stop();
    this.readyResolvers = [];
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.removeEventListener?.('voiceschanged', this.handleVoicesChanged);
    }
  }
}

