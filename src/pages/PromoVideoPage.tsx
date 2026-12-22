import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Download,
  Loader2,
  Mic,
  Music,
  Pause,
  Play,
  RotateCcw,
  Sparkles,
  Volume2,
  VolumeX,
} from 'lucide-react';
import type { PublicRoute } from '../components/PublicLayout';
import {
  PROMO_DURATION_SEC,
  PromoAudioMixer,
  TRANSITION_SEC,
  VOICEOVER_CUES,
  type PromoSegmentId,
} from '../utils/promoAudioEngine';
import { PROMO_CHAPTERS, renderPromoFrame } from '../utils/promoCanvasRenderer';

const LOGO_SRC = '/assets/aistudio/Cyber_guard_acccc523.jpg';

type VoiceId = 'Charon' | 'Fenrir';

type SegmentState = 'idle' | 'loading' | 'ready' | 'error';

function formatTime(sec: number): string {
  const clamped = Math.max(0, Math.min(PROMO_DURATION_SEC, sec));
  const whole = Math.floor(clamped);
  const tenths = Math.floor((clamped - whole) * 10);
  return `00:${String(whole).padStart(2, '0')}.${tenths}`;
}

export function PromoVideoPage({
  onNavigate,
}: {
  onNavigate: (route: PublicRoute | 'dashboard') => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const logoRef = useRef<HTMLImageElement | null>(null);
  const mixerRef = useRef<PromoAudioMixer | null>(null);
  const rafRef = useRef<number | null>(null);
  const playingRef = useRef(false);
  const exportingRef = useRef(false);

  const [currentTime, setCurrentTime] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [musicMuted, setMusicMuted] = useState(false);
  const [voiceMuted, setVoiceMuted] = useState(false);
  const [musicReady, setMusicReady] = useState(false);

  const [voice, setVoice] = useState<VoiceId>('Charon');
  const [scripts, setScripts] = useState<Record<PromoSegmentId, string>>({
    act1: VOICEOVER_CUES[0].defaultText,
    act2: VOICEOVER_CUES[1].defaultText,
    act3: VOICEOVER_CUES[2].defaultText,
  });
  const [segmentStatus, setSegmentStatus] = useState<Record<PromoSegmentId, SegmentState>>({
    act1: 'idle',
    act2: 'idle',
    act3: 'idle',
  });
  const [segmentDurations, setSegmentDurations] = useState<
    Partial<Record<PromoSegmentId, number>>
  >({});
  const [voiceError, setVoiceError] = useState<string | null>(null);
  const [isGeneratingAll, setIsGeneratingAll] = useState(false);

  const [isExporting, setIsExporting] = useState(false);
  const [exportProgress, setExportProgress] = useState(0);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportSuccess, setExportSuccess] = useState(false);

  const drawAt = useCallback((t: number) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    renderPromoFrame(ctx, t, logoRef.current);
  }, []);

  // Initialize logo asset, audio mixer, and initial poster frame (bright transition teaser frame at 14.2s)
  useEffect(() => {
    const mixer = new PromoAudioMixer();
    mixerRef.current = mixer;

    const img = new Image();
    img.crossOrigin = 'anonymous';
    img.src = LOGO_SRC;
    img.onload = () => {
      logoRef.current = img;
      if (!playingRef.current) drawAt(currentTime || 14.2);
    };
    img.onerror = () => {
      logoRef.current = null;
      if (!playingRef.current) drawAt(currentTime || 14.2);
    };

    // Draw initial attractive frame showing the cyan CyberGuard AI reveal
    drawAt(14.2);
    setCurrentTime(14.2);

    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      mixer.dispose();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const stopLoop = useCallback(() => {
    if (rafRef.current) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    playingRef.current = false;
    setIsPlaying(false);
  }, []);

  const runPlaybackLoop = useCallback(() => {
    const mixer = mixerRef.current;
    if (!mixer) return;

    const tick = () => {
      if (!playingRef.current) return;
      const t = mixer.getCurrentTime();
      drawAt(t);
      setCurrentTime(t);
      if (exportingRef.current) {
        setExportProgress(Math.min(100, (t / PROMO_DURATION_SEC) * 100));
      }
      if (t >= PROMO_DURATION_SEC) {
        mixer.stop();
        stopLoop();
        setCurrentTime(PROMO_DURATION_SEC);
        drawAt(PROMO_DURATION_SEC);
        return;
      }
      rafRef.current = requestAnimationFrame(tick);
    };
    rafRef.current = requestAnimationFrame(tick);
  }, [drawAt, stopLoop]);

  const handlePlayFrom = useCallback(
    async (startSec: number) => {
      const mixer = mixerRef.current;
      if (!mixer) return;
      setExportError(null);
      await mixer.ensureMusicLoaded();
      setMusicReady(true);
      await mixer.playFrom(startSec);
      playingRef.current = true;
      setIsPlaying(true);
      runPlaybackLoop();
    },
    [runPlaybackLoop],
  );

  const handleTogglePlay = async () => {
    const mixer = mixerRef.current;
    if (!mixer) return;
    if (isPlaying) {
      mixer.stop();
      stopLoop();
      return;
    }
    const startAt = currentTime >= PROMO_DURATION_SEC - 0.1 || Math.abs(currentTime - 14.2) < 0.05 ? 0 : currentTime;
    await handlePlayFrom(startAt);
  };

  const handleRestart = async () => {
    await handlePlayFrom(0);
  };

  const handleScrub = (nextSec: number) => {
    const clamped = Math.max(0, Math.min(PROMO_DURATION_SEC, nextSec));
    setCurrentTime(clamped);
    drawAt(clamped);
    if (isPlaying) {
      void handlePlayFrom(clamped);
    }
  };

  const toggleMusicMute = () => {
    const next = !musicMuted;
    setMusicMuted(next);
    mixerRef.current?.setMusicMuted(next);
  };

  const toggleVoiceMute = () => {
    const next = !voiceMuted;
    setVoiceMuted(next);
    mixerRef.current?.setVoiceMuted(next);
  };

  const generateSegment = async (segmentId: PromoSegmentId): Promise<boolean> => {
    const mixer = mixerRef.current;
    if (!mixer) return false;
    setSegmentStatus((prev) => ({ ...prev, [segmentId]: 'loading' }));
    setVoiceError(null);
    try {
      const resp = await fetch('/api/promo/voiceover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          segment: segmentId,
          voice,
          text: scripts[segmentId],
        }),
      });
      if (!resp.ok) {
        let message = `Voiceover generation failed (HTTP ${resp.status}).`;
        try {
          const data = (await resp.json()) as { error?: string };
          if (data?.error) message = data.error;
        } catch {
          // ignore non-JSON body
        }
        setSegmentStatus((prev) => ({ ...prev, [segmentId]: 'error' }));
        setVoiceError(message);
        return false;
      }
      const wavBytes = await resp.arrayBuffer();
      const duration = await mixer.decodeVoiceoverSegment(segmentId, wavBytes);
      setSegmentDurations((prev) => ({ ...prev, [segmentId]: duration }));
      setSegmentStatus((prev) => ({ ...prev, [segmentId]: 'ready' }));
      return true;
    } catch (err) {
      setSegmentStatus((prev) => ({ ...prev, [segmentId]: 'error' }));
      setVoiceError(err instanceof Error ? err.message : 'Unable to reach the voiceover endpoint.');
      return false;
    }
  };

  const handleGenerateAllVoiceover = async () => {
    setIsGeneratingAll(true);
    setVoiceError(null);
    try {
      for (const cue of VOICEOVER_CUES) {
        const ok = await generateSegment(cue.id);
        if (!ok) break;
      }
    } finally {
      setIsGeneratingAll(false);
    }
  };

  const handleExportVideo = async () => {
    const canvas = canvasRef.current;
    const mixer = mixerRef.current;
    if (!canvas || !mixer || isExporting) return;

    if (typeof MediaRecorder === 'undefined' || !canvas.captureStream) {
      setExportError('Your browser does not support client-side WebM video export.');
      return;
    }

    setExportError(null);
    setExportSuccess(false);
    setExportProgress(0);
    setIsExporting(true);
    exportingRef.current = true;

    try {
      await mixer.ensureMusicLoaded();
      setMusicReady(true);

      const videoStream = canvas.captureStream(30);
      const audioStream = mixer.getExportAudioStream();
      const combined = new MediaStream([
        ...videoStream.getVideoTracks(),
        ...(audioStream ? audioStream.getAudioTracks() : []),
      ]);

      const preferredTypes = [
        'video/webm;codecs=vp9,opus',
        'video/webm;codecs=vp8,opus',
        'video/webm',
      ];
      const mimeType = preferredTypes.find((t) => MediaRecorder.isTypeSupported(t)) || '';
      const recorder = new MediaRecorder(
        combined,
        mimeType ? { mimeType, videoBitsPerSecond: 4_500_000 } : undefined,
      );

      const chunks: BlobPart[] = [];
      recorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) chunks.push(ev.data);
      };

      const done = new Promise<void>((resolve, reject) => {
        recorder.onstop = () => resolve();
        recorder.onerror = () => reject(new Error('MediaRecorder failed while exporting the video.'));
      });

      drawAt(0);
      setCurrentTime(0);
      recorder.start(250);
      await mixer.playFrom(0);
      playingRef.current = true;
      setIsPlaying(true);

      // Drive 30-second export cleanly via animation frames
      await new Promise<void>((resolve) => {
        const step = () => {
          const t = mixer.getCurrentTime();
          drawAt(t);
          setCurrentTime(t);
          setExportProgress(Math.min(100, (t / PROMO_DURATION_SEC) * 100));
          if (t >= PROMO_DURATION_SEC || !exportingRef.current) {
            resolve();
            return;
          }
          rafRef.current = requestAnimationFrame(step);
        };
        rafRef.current = requestAnimationFrame(step);
      });

      mixer.stop();
      stopLoop();
      recorder.stop();
      await done;

      const blob = new Blob(chunks, { type: mimeType || 'video/webm' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'cyberguard-ai-promo-30s.webm';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      setExportProgress(100);
      setExportSuccess(true);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Unable to export promo video.');
      mixer.stop();
      stopLoop();
    } finally {
      exportingRef.current = false;
      setIsExporting(false);
    }
  };

  const activeChapter =
    PROMO_CHAPTERS.find((c) => currentTime >= c.start && currentTime < c.end) ||
    PROMO_CHAPTERS[PROMO_CHAPTERS.length - 1];
  const anyVoiceReady = Object.values(segmentStatus).some((s) => s === 'ready');

  return (
    <div className="max-w-7xl mx-auto px-6 py-12 space-y-8">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-medium tracking-wide text-cyan-400 mb-2">
            30-Second Commercial Advertisement · 1280×720 HD
          </p>
          <h1 className="text-3xl md:text-4xl font-semibold tracking-tight text-white">
            CyberGuard AI Promo Video Studio
          </h1>
          <p className="text-sm text-slate-300 mt-2 max-w-2xl">
            Watch the full 30-second ad featuring the red-to-cyan transition at 0:12, dual-mood
            soundtrack, bold captions, AI deepfake scanning visuals, and deep male voiceover
            generation with one-click WebM export.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('register')}
          className="px-5 py-2.5 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Try CyberGuard AI Free
        </button>
      </div>

      {/* Main 16:9 Video Stage */}
      <div className="bg-[#070f1f] border border-[#1a2f4d] rounded-xl overflow-hidden shadow-2xl">
        <div className="relative aspect-video bg-[#040812]">
          <canvas
            ref={canvasRef}
            width={1280}
            height={720}
            className="w-full h-full block"
          />

          {/* Top overlay mood indicator */}
          <div className="absolute top-3 left-3 right-3 flex items-center justify-between pointer-events-none">
            <span
              className={`px-2.5 py-1 rounded text-[11px] font-mono font-semibold border backdrop-blur-sm ${
                currentTime < TRANSITION_SEC
                  ? 'bg-red-950/75 border-red-500/60 text-red-200'
                  : 'bg-cyan-950/75 border-cyan-400/60 text-cyan-200'
              }`}
            >
              {activeChapter.label}
            </span>
            <span className="px-2.5 py-1 rounded text-[11px] font-mono bg-black/65 border border-white/15 text-slate-200">
              {formatTime(currentTime)} / 00:30.0
            </span>
          </div>

          {/* Center play button when paused and not exporting */}
          {!isPlaying && !isExporting && (
            <button
              type="button"
              onClick={handleTogglePlay}
              aria-label="Play 30-second promo video"
              className="absolute inset-0 flex items-center justify-center bg-black/20 hover:bg-black/10 transition-colors cursor-pointer group"
            >
              <span className="w-20 h-20 rounded-full bg-cyan-500/90 group-hover:bg-cyan-400 text-slate-950 flex items-center justify-center shadow-[0_0_40px_rgba(34,211,238,0.55)] transition-transform group-hover:scale-105">
                <Play className="w-9 h-9 ml-1 fill-current" />
              </span>
            </button>
          )}
        </div>

        {/* Timeline & Playback Controls */}
        <div className="p-4 md:p-5 bg-[#091326] border-t border-[#1a2f4d] space-y-4">
          {/* Scrub slider with 12s transition marker */}
          <div className="relative pt-1">
            <input
              type="range"
              min={0}
              max={PROMO_DURATION_SEC}
              step={0.05}
              value={currentTime}
              onChange={(e) => handleScrub(parseFloat(e.target.value))}
              disabled={isExporting}
              aria-label="Video timeline"
              className="w-full accent-cyan-400 cursor-pointer"
            />
            <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 mt-1">
              <span className="text-red-300">0:00 Tense Threats</span>
              <span className="text-cyan-300">0:12 Cyan Transition</span>
              <span className="text-sky-300">0:25 CTA End Card</span>
            </div>
          </div>

          {/* Transport buttons */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleTogglePlay}
                disabled={isExporting}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 rounded-md transition-colors cursor-pointer"
              >
                {isPlaying ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
                <span>{isPlaying ? 'Pause' : 'Play Ad'}</span>
              </button>
              <button
                type="button"
                onClick={handleRestart}
                disabled={isExporting}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium bg-[#12223d] hover:bg-[#1a3055] disabled:opacity-50 text-slate-200 border border-[#243d66] rounded-md transition-colors cursor-pointer"
              >
                <RotateCcw className="w-4 h-4" />
                <span>Restart</span>
              </button>
              <button
                type="button"
                onClick={toggleMusicMute}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#12223d] hover:bg-[#1a3055] text-slate-200 border border-[#243d66] rounded-md transition-colors cursor-pointer"
                title="Toggle background music"
              >
                <Music className="w-3.5 h-3.5 text-cyan-400" />
                <span>{musicMuted ? 'Music Off' : 'Music On'}</span>
              </button>
              <button
                type="button"
                onClick={toggleVoiceMute}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#12223d] hover:bg-[#1a3055] text-slate-200 border border-[#243d66] rounded-md transition-colors cursor-pointer"
                title="Toggle voiceover audio"
              >
                {voiceMuted ? (
                  <VolumeX className="w-3.5 h-3.5 text-slate-400" />
                ) : (
                  <Volume2 className="w-3.5 h-3.5 text-cyan-400" />
                )}
                <span>{voiceMuted ? 'Voice Off' : 'Voice On'}</span>
              </button>
            </div>

            <button
              type="button"
              onClick={handleExportVideo}
              disabled={isExporting}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white rounded-md transition-colors cursor-pointer"
            >
              {isExporting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Recording {Math.round(exportProgress)}%</span>
                </>
              ) : (
                <>
                  <Download className="w-4 h-4" />
                  <span>Export 30s Video (WebM)</span>
                </>
              )}
            </button>
          </div>

          {/* Chapter jump strip */}
          <div className="flex flex-wrap gap-2 pt-1">
            {PROMO_CHAPTERS.map((ch) => {
              const active = activeChapter.id === ch.id;
              return (
                <button
                  key={ch.id}
                  type="button"
                  disabled={isExporting}
                  onClick={() => handleScrub(ch.start)}
                  className={`px-2.5 py-1 text-xs font-mono rounded border transition-colors cursor-pointer ${
                    active
                      ? ch.mood === 'threat'
                        ? 'bg-red-500/20 border-red-400/70 text-red-200'
                        : 'bg-cyan-500/20 border-cyan-400/70 text-cyan-200'
                      : 'bg-[#0d1930] border-[#1f3457] text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {ch.label}
                </button>
              );
            })}
          </div>

          {exportError && (
            <div className="flex items-start gap-2.5 text-xs p-3 rounded-md border bg-red-950/40 border-red-800/70 text-red-200">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{exportError}</span>
            </div>
          )}
          {exportSuccess && (
            <div className="flex items-center gap-2 text-xs p-3 rounded-md border bg-emerald-950/40 border-emerald-700/60 text-emerald-200">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>
                Export complete — <strong>cyberguard-ai-promo-30s.webm</strong> downloaded with
                mixed soundtrack{anyVoiceReady ? ' and generated voiceover' : ''}.
              </span>
            </div>
          )}
        </div>
      </div>

      {/* Deep Male Voiceover Studio (Gemini 3.8 Flash Lite TTS) */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-xl p-6 space-y-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-lg bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center shrink-0">
              <Mic className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-white">
                Deep Male Voiceover Track
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Generates 3 cue-synced WAV narrations aligned to 0:00 (Threat), 0:12 (Cyan Reveal),
                and 0:25 (CTA) with automatic music ducking.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={voice}
              onChange={(e) => setVoice(e.target.value as VoiceId)}
              aria-label="Narrator voice"
              className="px-3 py-2 text-xs bg-[#050a14] border border-[#243859] rounded-md text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              <option value="Charon">Charon — Deep Authoritative Male</option>
              <option value="Fenrir">Fenrir — Commanding Baritone Male</option>
            </select>

            <button
              type="button"
              onClick={handleGenerateAllVoiceover}
              disabled={isGeneratingAll || isExporting}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 rounded-md transition-colors cursor-pointer"
            >
              {isGeneratingAll ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Generating Voiceover...</span>
                </>
              ) : (
                <>
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Generate Full Voiceover</span>
                </>
              )}
            </button>
          </div>
        </div>

        {voiceError && (
          <div className="flex items-start gap-2.5 text-xs p-3.5 rounded-md border bg-red-950/40 border-red-800/70 text-red-200">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{voiceError}</span>
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {VOICEOVER_CUES.map((cue) => {
            const st = segmentStatus[cue.id];
            const dur = segmentDurations[cue.id];
            return (
              <div
                key={cue.id}
                className="bg-[#060d1a] border border-[#1a2b47] rounded-lg p-4 flex flex-col gap-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`text-xs font-semibold ${
                      cue.id === 'act1' ? 'text-red-300' : 'text-cyan-300'
                    }`}
                  >
                    {cue.label}
                  </span>
                  {st === 'ready' && (
                    <span className="text-[11px] font-mono text-emerald-300">
                      Ready{typeof dur === 'number' ? ` · ${dur.toFixed(1)}s` : ''}
                    </span>
                  )}
                  {st === 'loading' && (
                    <span className="text-[11px] font-mono text-cyan-300">Generating…</span>
                  )}
                  {st === 'error' && (
                    <span className="text-[11px] font-mono text-red-300">Error</span>
                  )}
                </div>

                <textarea
                  rows={4}
                  maxLength={360}
                  value={scripts[cue.id]}
                  onChange={(e) =>
                    setScripts((prev) => ({ ...prev, [cue.id]: e.target.value }))
                  }
                  className="w-full px-3 py-2 text-xs leading-relaxed bg-[#040812] border border-[#243859] rounded-md text-slate-200 focus:outline-none focus:border-cyan-500 resize-none"
                />

                <div className="flex items-center justify-between gap-2 mt-auto">
                  <span className="text-[11px] font-mono text-slate-500">
                    Cue @{cue.startTime.toFixed(2)}s
                  </span>
                  <button
                    type="button"
                    onClick={() => void generateSegment(cue.id)}
                    disabled={st === 'loading' || isGeneratingAll}
                    className="px-2.5 py-1 text-xs font-medium bg-[#122038] hover:bg-[#1a2e50] disabled:opacity-50 text-slate-200 border border-[#243859] rounded cursor-pointer"
                  >
                    {st === 'ready' ? 'Regenerate' : 'Generate Act'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        <p className="text-[11px] text-slate-500">
          {musicReady
            ? 'Dual-mood 30-second Web Audio soundtrack ready (0:00–0:12 suspenseful crimson synth → 0:12–0:30 bright cyan corporate tech score).'
            : 'Press Play Ad or Export to synthesize the 30-second dual-mood soundtrack automatically in your browser.'}
        </p>
      </div>
    </div>
  );
}
