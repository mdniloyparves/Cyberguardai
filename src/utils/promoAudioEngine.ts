export type PromoSegmentId = 'act1' | 'act2' | 'act3';

export interface VoiceoverCue {
  id: PromoSegmentId;
  startTime: number;
  label: string;
  defaultText: string;
}

export const PROMO_DURATION_SEC = 30;
export const TRANSITION_SEC = 12;

export const VOICEOVER_CUES: VoiceoverCue[] = [
  {
    id: 'act1',
    startTime: 0.45,
    label: 'Act 1 · The Threat (0:00–0:11)',
    defaultText:
      "Digital threats don't wait. Deepfakes deceive. Phishing strikes in seconds. One breach can compromise everything.",
  },
  {
    id: 'act2',
    startTime: 12.45,
    label: 'Act 2 · CyberGuard AI (0:12–0:24)',
    defaultText:
      'Meet CyberGuard AI. Real-time image and video verification, intelligent phishing defense, and digital shields built for zero compromise on security.',
  },
  {
    id: 'act3',
    startTime: 25.35,
    label: 'Act 3 · Call to Action (0:25–0:30)',
    defaultText: 'CyberGuard AI. Try it free today.',
  },
];

function createNoiseBuffer(ctx: BaseAudioContext, durationSec: number): AudioBuffer {
  const sampleRate = ctx.sampleRate;
  const length = Math.ceil(sampleRate * durationSec);
  const buffer = ctx.createBuffer(2, length, sampleRate);
  for (let ch = 0; ch < 2; ch++) {
    const data = buffer.getChannelData(ch);
    let seed = ch === 0 ? 1337 : 9001;
    for (let i = 0; i < length; i++) {
      seed = (seed * 16807) % 2147483647;
      data[i] = (seed / 1073741823.5) - 1;
    }
  }
  return buffer;
}

/**
 * Renders a 30-second stereo dual-mood soundtrack offline:
 * - 0:00–12:00: Tense, suspenseful dark synth drone, heartbeat pulses, warning pings, riser
 * - 12:00: Dramatic cinematic impact & bright cyan harmonic sweep transition
 * - 12:00–30:00: Bright, confident futuristic corporate-tech pulse, wide pads, shimmering arps
 */
export async function renderDualMoodSoundtrack(sampleRate = 44100): Promise<AudioBuffer> {
  const offline = new OfflineAudioContext(2, Math.ceil(sampleRate * PROMO_DURATION_SEC), sampleRate);
  const master = offline.createGain();
  master.gain.setValueAtTime(0.82, 0);
  master.gain.setValueAtTime(0.82, 28.6);
  master.gain.linearRampToValueAtTime(0.0001, 30);

  const comp = offline.createDynamicsCompressor();
  comp.threshold.value = -14;
  comp.knee.value = 18;
  comp.ratio.value = 4;
  comp.attack.value = 0.008;
  comp.release.value = 0.22;

  master.connect(comp);
  comp.connect(offline.destination);

  const noiseBuf = createNoiseBuffer(offline, PROMO_DURATION_SEC);

  // ---------------- ACT 1: TENSE / MOODY / SUSPENSEFUL (0–12s) ----------------
  const act1Bus = offline.createGain();
  act1Bus.gain.setValueAtTime(0.001, 0);
  act1Bus.gain.linearRampToValueAtTime(0.88, 0.7);
  act1Bus.gain.setValueAtTime(0.95, 11.4);
  act1Bus.gain.exponentialRampToValueAtTime(0.0001, 12.18);
  act1Bus.connect(master);

  // Dark ominous sub-bass drone (D1 = 36.71 Hz with slight detune beat)
  const subNotes = [36.71, 36.92, 55.0];
  subNotes.forEach((freq, idx) => {
    const osc = offline.createOscillator();
    osc.type = idx === 2 ? 'sawtooth' : 'triangle';
    osc.frequency.setValueAtTime(freq, 0);
    osc.frequency.linearRampToValueAtTime(freq * 0.985, 8.0);
    osc.frequency.linearRampToValueAtTime(freq * 1.06, 11.95);

    const filter = offline.createBiquadFilter();
    filter.type = 'lowpass';
    filter.frequency.setValueAtTime(idx === 2 ? 170 : 120, 0);
    filter.frequency.exponentialRampToValueAtTime(idx === 2 ? 520 : 210, 11.8);
    filter.Q.value = 2.8;

    const g = offline.createGain();
    g.gain.setValueAtTime(idx === 2 ? 0.14 : 0.32, 0);
    osc.connect(filter);
    filter.connect(g);
    g.connect(act1Bus);
    osc.start(0);
    osc.stop(12.25);
  });

  // Tense minor second pad (D3 + Eb3 + A3)
  [146.83, 155.56, 220.0].forEach((freq, idx) => {
    const osc = offline.createOscillator();
    osc.type = 'sawtooth';
    osc.frequency.setValueAtTime(freq, 0);
    osc.detune.value = (idx - 1) * 9;

    const filter = offline.createBiquadFilter();
    filter.type = 'bandpass';
    filter.frequency.setValueAtTime(340, 0);
    filter.frequency.exponentialRampToValueAtTime(980, 11.9);
    filter.Q.value = 2.2;

    const g = offline.createGain();
    g.gain.setValueAtTime(0.001, 0);
    g.gain.linearRampToValueAtTime(0.075, 2.2);
    g.gain.linearRampToValueAtTime(0.14, 11.6);
    osc.connect(filter);
    filter.connect(g);
    g.connect(act1Bus);
    osc.start(0);
    osc.stop(12.2);
  });

  // Accelerating tense heartbeat kick & sonar ticks (0–11.8s)
  const pulseTimes: number[] = [];
  for (let t = 0.5; t < 6.0; t += 0.95) pulseTimes.push(t);
  for (let t = 6.0; t < 9.5; t += 0.65) pulseTimes.push(t);
  for (let t = 9.5; t < 11.85; t += 0.38) pulseTimes.push(t);

  pulseTimes.forEach((t, i) => {
    // Low thump
    const kick = offline.createOscillator();
    kick.type = 'sine';
    kick.frequency.setValueAtTime(98, t);
    kick.frequency.exponentialRampToValueAtTime(34, t + 0.19);
    const kg = offline.createGain();
    const intensity = Math.min(0.46, 0.24 + (t / 12) * 0.22);
    kg.gain.setValueAtTime(0.001, t);
    kg.gain.linearRampToValueAtTime(intensity, t + 0.012);
    kg.gain.exponentialRampToValueAtTime(0.0001, t + 0.28);
    kick.connect(kg);
    kg.connect(act1Bus);
    kick.start(t);
    kick.stop(t + 0.32);

    // Subtle red-warning metallic tick
    if (i % 2 === 0 || t > 8.0) {
      const tick = offline.createOscillator();
      tick.type = 'square';
      tick.frequency.setValueAtTime(t > 8.0 ? 880 : 587.33, t);
      const tf = offline.createBiquadFilter();
      tf.type = 'highpass';
      tf.frequency.value = 1400;
      const tg = offline.createGain();
      tg.gain.setValueAtTime(0.04, t);
      tg.gain.exponentialRampToValueAtTime(0.0001, t + 0.07);
      tick.connect(tf);
      tf.connect(tg);
      tg.connect(act1Bus);
      tick.start(t);
      tick.stop(t + 0.09);
    }
  });

  // Dramatic filtered noise riser building to the 12.0s transition
  const riser = offline.createBufferSource();
  riser.buffer = noiseBuf;
  const riserFilter = offline.createBiquadFilter();
  riserFilter.type = 'bandpass';
  riserFilter.frequency.setValueAtTime(220, 7.2);
  riserFilter.frequency.exponentialRampToValueAtTime(4800, 11.98);
  riserFilter.Q.value = 3.2;
  const riserGain = offline.createGain();
  riserGain.gain.setValueAtTime(0.0001, 7.2);
  riserGain.gain.exponentialRampToValueAtTime(0.32, 11.95);
  riserGain.gain.exponentialRampToValueAtTime(0.0001, 12.18);
  riser.connect(riserFilter);
  riserFilter.connect(riserGain);
  riserGain.connect(master);
  riser.start(7.2, 0, 5.1);

  // ---------------- 12.0s CINEMATIC TRANSITION DROP ----------------
  const impact = offline.createOscillator();
  impact.type = 'sine';
  impact.frequency.setValueAtTime(160, 12.0);
  impact.frequency.exponentialRampToValueAtTime(38, 12.9);
  const ig = offline.createGain();
  ig.gain.setValueAtTime(0.001, 11.98);
  ig.gain.linearRampToValueAtTime(0.62, 12.01);
  ig.gain.exponentialRampToValueAtTime(0.0001, 13.4);
  impact.connect(ig);
  ig.connect(master);
  impact.start(11.98);
  impact.stop(13.5);

  const sweep = offline.createBufferSource();
  sweep.buffer = noiseBuf;
  const sweepFilter = offline.createBiquadFilter();
  sweepFilter.type = 'highpass';
  sweepFilter.frequency.setValueAtTime(6500, 12.0);
  sweepFilter.frequency.exponentialRampToValueAtTime(420, 13.2);
  const sweepGain = offline.createGain();
  sweepGain.gain.setValueAtTime(0.26, 12.0);
  sweepGain.gain.exponentialRampToValueAtTime(0.0001, 13.3);
  sweep.connect(sweepFilter);
  sweepFilter.connect(sweepGain);
  sweepGain.connect(master);
  sweep.start(12.0, 2, 1.4);

  // ---------------- ACT 2 & 3: BRIGHT FUTURISTIC CYAN / CONFIDENT TECH (12–30s) ----------------
  const act2Bus = offline.createGain();
  act2Bus.gain.setValueAtTime(0.001, 11.95);
  act2Bus.gain.linearRampToValueAtTime(0.86, 12.35);
  act2Bus.gain.setValueAtTime(0.86, 28.2);
  act2Bus.gain.linearRampToValueAtTime(0.001, 30.0);
  act2Bus.connect(master);

  // Confident uplifting chord progression (120 BPM = 0.5s beat, 2s per bar)
  const chords: Array<{ start: number; dur: number; freqs: number[]; bass: number }> = [
    { start: 12.0, dur: 3.4, freqs: [261.63, 329.63, 392.0, 493.88], bass: 65.41 }, // Cmaj7
    { start: 15.4, dur: 3.3, freqs: [220.0, 261.63, 329.63, 392.0], bass: 55.0 },   // Am7
    { start: 18.7, dur: 3.3, freqs: [174.61, 220.0, 261.63, 329.63], bass: 87.31 }, // Fmaj7
    { start: 22.0, dur: 3.2, freqs: [196.0, 246.94, 293.66, 392.0], bass: 98.0 },   // G
    { start: 25.2, dur: 4.8, freqs: [261.63, 329.63, 392.0, 493.88, 587.33], bass: 65.41 }, // Cmaj9 finale
  ];

  chords.forEach((chord) => {
    // Wide warm tech pad
    chord.freqs.forEach((freq, i) => {
      const osc = offline.createOscillator();
      osc.type = i % 2 === 0 ? 'triangle' : 'sawtooth';
      osc.frequency.setValueAtTime(freq, chord.start);
      osc.detune.value = (i - 1.5) * 6;

      const filter = offline.createBiquadFilter();
      filter.type = 'lowpass';
      filter.frequency.setValueAtTime(1150, chord.start);
      filter.frequency.linearRampToValueAtTime(2150, chord.start + chord.dur * 0.45);
      filter.frequency.linearRampToValueAtTime(1350, chord.start + chord.dur);

      const g = offline.createGain();
      g.gain.setValueAtTime(0.001, chord.start);
      g.gain.linearRampToValueAtTime(0.068, chord.start + 0.35);
      g.gain.setValueAtTime(0.064, chord.start + chord.dur - 0.55);
      g.gain.linearRampToValueAtTime(0.0001, chord.start + chord.dur);

      osc.connect(filter);
      filter.connect(g);
      g.connect(act2Bus);
      osc.start(chord.start);
      osc.stop(chord.start + chord.dur + 0.05);
    });

    // Clean supportive corporate bass line
    const bassOsc = offline.createOscillator();
    bassOsc.type = 'sawtooth';
    bassOsc.frequency.setValueAtTime(chord.bass, chord.start);
    const bf = offline.createBiquadFilter();
    bf.type = 'lowpass';
    bf.frequency.setValueAtTime(280, chord.start);
    const bg = offline.createGain();
    bg.gain.setValueAtTime(0.001, chord.start);
    bg.gain.linearRampToValueAtTime(0.22, chord.start + 0.12);
    bg.gain.setValueAtTime(0.18, chord.start + chord.dur - 0.25);
    bg.gain.linearRampToValueAtTime(0.0001, chord.start + chord.dur);
    bassOsc.connect(bf);
    bf.connect(bg);
    bg.connect(act2Bus);
    bassOsc.start(chord.start);
    bassOsc.stop(chord.start + chord.dur + 0.05);
  });

  // Crisp 120 BPM four-on-the-floor corporate tech pulse + hats (12.0–25.2s)
  for (let t = 12.0; t < 25.2; t += 0.5) {
    const kick = offline.createOscillator();
    kick.type = 'sine';
    kick.frequency.setValueAtTime(125, t);
    kick.frequency.exponentialRampToValueAtTime(46, t + 0.11);
    const kg = offline.createGain();
    kg.gain.setValueAtTime(0.28, t);
    kg.gain.exponentialRampToValueAtTime(0.0001, t + 0.19);
    kick.connect(kg);
    kg.connect(act2Bus);
    kick.start(t);
    kick.stop(t + 0.21);

    // Offbeat airy shaker/hi-hat
    const hatTime = t + 0.25;
    if (hatTime < 25.2) {
      const hat = offline.createBufferSource();
      hat.buffer = noiseBuf;
      const hf = offline.createBiquadFilter();
      hf.type = 'highpass';
      hf.frequency.value = 7200;
      const hg = offline.createGain();
      hg.gain.setValueAtTime(0.045, hatTime);
      hg.gain.exponentialRampToValueAtTime(0.0001, hatTime + 0.045);
      hat.connect(hf);
      hf.connect(hg);
      hg.connect(act2Bus);
      hat.start(hatTime, (hatTime * 0.7) % 5, 0.06);
    }
  }

  // Sparkling cyan futuristic arp plucks (12.25–28.2s)
  for (let t = 12.25; t < 28.0; t += 0.25) {
    const chord =
      chords.find((c) => t >= c.start && t < c.start + c.dur) || chords[chords.length - 1];
    const step = Math.floor((t - 12.0) / 0.25);
    const note = chord.freqs[step % chord.freqs.length] * (step % 8 >= 4 ? 2 : 1);

    const osc = offline.createOscillator();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(note, t);

    const g = offline.createGain();
    const fadeOut = t > 25.2 ? Math.max(0.015, 0.075 * (1 - (t - 25.2) / 3.4)) : 0.075;
    g.gain.setValueAtTime(0.001, t);
    g.gain.linearRampToValueAtTime(fadeOut, t + 0.012);
    g.gain.exponentialRampToValueAtTime(0.0001, t + 0.24);

    osc.connect(g);
    g.connect(act2Bus);
    osc.start(t);
    osc.stop(t + 0.26);
  }

  // Crystalline verification chimes on key feature reveals (17.0s, 19.6s, 22.4s, 25.25s)
  [
    { t: 17.0, f: 1046.5 },
    { t: 19.6, f: 1174.66 },
    { t: 22.4, f: 1318.51 },
    { t: 25.25, f: 1567.98 },
  ].forEach(({ t, f }) => {
    const chime = offline.createOscillator();
    chime.type = 'triangle';
    chime.frequency.setValueAtTime(f, t);
    const cg = offline.createGain();
    cg.gain.setValueAtTime(0.001, t);
    cg.gain.linearRampToValueAtTime(0.11, t + 0.02);
    cg.gain.exponentialRampToValueAtTime(0.0001, t + 0.9);
    chime.connect(cg);
    cg.connect(act2Bus);
    chime.start(t);
    chime.stop(t + 0.95);
  });

  return offline.startRendering();
}

/**
 * Manages live playback, seeking, muting, music ducking, and MediaStream export
 * for the dual-mood soundtrack + decoded Gemini TTS voiceover segments.
 */
export class PromoAudioMixer {
  private ctx: AudioContext | null = null;
  private musicBuffer: AudioBuffer | null = null;
  private voiceBuffers: Partial<Record<PromoSegmentId, AudioBuffer>> = {};
  private musicGain: GainNode | null = null;
  private voiceGain: GainNode | null = null;
  private exportDest: MediaStreamAudioDestinationNode | null = null;
  private activeSources: AudioBufferSourceNode[] = [];
  private musicMuted = false;
  private voiceMuted = false;
  private startedAtCtxTime = 0;
  private offsetSec = 0;
  private playing = false;

  async ensureContext(): Promise<AudioContext> {
    if (!this.ctx) {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      this.ctx = new AudioCtx();
      this.musicGain = this.ctx.createGain();
      this.voiceGain = this.ctx.createGain();
      this.exportDest = this.ctx.createMediaStreamDestination();

      this.musicGain.gain.value = this.musicMuted ? 0 : 0.62;
      this.voiceGain.gain.value = this.voiceMuted ? 0 : 1.0;

      this.musicGain.connect(this.ctx.destination);
      this.musicGain.connect(this.exportDest);
      this.voiceGain.connect(this.ctx.destination);
      this.voiceGain.connect(this.exportDest);
    }
    if (this.ctx.state === 'suspended') {
      await this.ctx.resume();
    }
    return this.ctx;
  }

  async ensureMusicLoaded(): Promise<AudioBuffer> {
    const ctx = await this.ensureContext();
    if (!this.musicBuffer) {
      this.musicBuffer = await renderDualMoodSoundtrack(ctx.sampleRate);
    }
    return this.musicBuffer;
  }

  async decodeVoiceoverSegment(segment: PromoSegmentId, wavBytes: ArrayBuffer): Promise<number> {
    const ctx = await this.ensureContext();
    const decoded = await ctx.decodeAudioData(wavBytes.slice(0));
    this.voiceBuffers[segment] = decoded;
    return decoded.duration;
  }

  hasVoiceover(): boolean {
    return Boolean(this.voiceBuffers.act1 || this.voiceBuffers.act2 || this.voiceBuffers.act3);
  }

  getVoiceDuration(segment: PromoSegmentId): number | null {
    return this.voiceBuffers[segment]?.duration ?? null;
  }

  setMusicMuted(muted: boolean) {
    this.musicMuted = muted;
    if (this.musicGain && this.ctx) {
      this.musicGain.gain.cancelScheduledValues(this.ctx.currentTime);
      this.musicGain.gain.setValueAtTime(muted ? 0 : 0.62, this.ctx.currentTime);
    }
  }

  setVoiceMuted(muted: boolean) {
    this.voiceMuted = muted;
    if (this.voiceGain && this.ctx) {
      this.voiceGain.gain.setValueAtTime(muted ? 0 : 1.0, this.ctx.currentTime);
    }
  }

  getExportAudioStream(): MediaStream | null {
    return this.exportDest?.stream ?? null;
  }

  stop() {
    for (const src of this.activeSources) {
      try {
        src.stop();
        src.disconnect();
      } catch {
        // Ignore already-stopped nodes
      }
    }
    this.activeSources = [];
    if (this.musicGain && this.ctx) {
      this.musicGain.gain.cancelScheduledValues(this.ctx.currentTime);
      this.musicGain.gain.setValueAtTime(this.musicMuted ? 0 : 0.62, this.ctx.currentTime);
    }
    this.playing = false;
  }

  async playFrom(startSec: number) {
    const ctx = await this.ensureContext();
    await this.ensureMusicLoaded();
    this.stop();

    const clampedStart = Math.max(0, Math.min(PROMO_DURATION_SEC - 0.05, startSec));
    const now = ctx.currentTime + 0.03;
    this.startedAtCtxTime = now;
    this.offsetSec = clampedStart;
    this.playing = true;

    // Schedule music bed with gentle ducking under voiceover segments
    if (this.musicBuffer && this.musicGain) {
      const mSrc = ctx.createBufferSource();
      mSrc.buffer = this.musicBuffer;
      mSrc.connect(this.musicGain);
      const remaining = Math.max(0.05, this.musicBuffer.duration - clampedStart);
      mSrc.start(now, clampedStart, remaining);
      this.activeSources.push(mSrc);

      const mg = this.musicGain.gain;
      mg.cancelScheduledValues(now);
      const baseLevel = this.musicMuted ? 0 : 0.62;
      const duckLevel = this.musicMuted ? 0 : 0.28;
      mg.setValueAtTime(baseLevel, now);

      if (!this.musicMuted && !this.voiceMuted) {
        for (const cue of VOICEOVER_CUES) {
          const buf = this.voiceBuffers[cue.id];
          if (!buf) continue;
          const cueEnd = cue.startTime + buf.duration;
          if (cueEnd <= clampedStart) continue;
          const relStart = Math.max(0, cue.startTime - clampedStart);
          const relEnd = Math.max(0.05, cueEnd - clampedStart);
          mg.setValueAtTime(baseLevel, now + Math.max(0, relStart - 0.15));
          mg.linearRampToValueAtTime(duckLevel, now + relStart + 0.08);
          mg.setValueAtTime(duckLevel, now + Math.max(relStart + 0.1, relEnd - 0.12));
          mg.linearRampToValueAtTime(baseLevel, now + relEnd + 0.3);
        }
      }
    }

    // Schedule each decoded voiceover segment at its exact cue time
    if (this.voiceGain) {
      for (const cue of VOICEOVER_CUES) {
        const buf = this.voiceBuffers[cue.id];
        if (!buf) continue;
        const cueEnd = cue.startTime + buf.duration;
        if (cueEnd <= clampedStart) continue;

        const vSrc = ctx.createBufferSource();
        vSrc.buffer = buf;
        vSrc.connect(this.voiceGain);

        if (clampedStart <= cue.startTime) {
          const delay = cue.startTime - clampedStart;
          vSrc.start(now + delay, 0);
        } else {
          const innerOffset = clampedStart - cue.startTime;
          vSrc.start(now, innerOffset);
        }
        this.activeSources.push(vSrc);
      }
    }
  }

  getCurrentTime(): number {
    if (!this.playing || !this.ctx) return this.offsetSec;
    return Math.min(PROMO_DURATION_SEC, this.offsetSec + Math.max(0, this.ctx.currentTime - this.startedAtCtxTime));
  }

  dispose() {
    this.stop();
    if (this.ctx) {
      this.ctx.close().catch(() => {});
      this.ctx = null;
    }
  }
}
