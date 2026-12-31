import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  Cloud,
  Code2,
  Cpu,
  Eye,
  Globe,
  Lock,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  Radar,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Volume2,
  VolumeX,
  Wrench,
} from 'lucide-react';
import { CommercialCanvasBackdrop } from './CommercialCanvasBackdrop';
import {
  COMMERCIAL_DURATION_SEC,
  CommercialAudioEngine,
  CommercialVoiceover,
} from '../utils/commercialAudioEngine';
import {
  COMMERCIAL_LANGUAGES,
  COMMERCIAL_SCRIPTS_BY_LANG,
  type CommercialLanguageCode,
  type CommercialSceneId,
} from '../utils/commercialLanguages';

const LOGO_SRC = '/assets/aistudio/Cyber_guard_acccc523.jpg';

export interface CommercialScene {
  id: CommercialSceneId;
  startSec: number;
  endSec: number;
  badge: string;
  title: string;
  caption: string;
  voiceoverScript: string;
  accent: 'cyan' | 'red' | 'emerald';
  icon?: React.ComponentType<{ className?: string; style?: React.CSSProperties }>;
  telemetry?: string[];
}

export const COMMERCIAL_SCENES: CommercialScene[] = [
  {
    id: 'intro',
    startSec: 0,
    endSec: 5,
    badge: 'SYSTEM ALERT · INTERCEPT',
    title: 'CyberGuard AI',
    caption: 'CyberGuard AI — 10 Security Engines. One Unified Shield.',
    voiceoverScript:
      'Cyber threats evolve every second. Meet CyberGuard AI—ten autonomous security engines in one unified shield.',
    accent: 'red',
  },
  {
    id: 'agentshield',
    startSec: 5,
    endSec: 10,
    badge: 'ENGINE 01 / 10',
    title: 'AgentShieldAI',
    caption: 'Sandboxing & permission control for autonomous AI agents.',
    voiceoverScript:
      'AgentShieldAI. Sandboxing and permission control for autonomous AI agents.',
    accent: 'cyan',
    icon: Cpu,
    telemetry: ['policy: least-privilege', 'tool-call: issue_refund [DENIED]', 'sandbox: isolated'],
  },
  {
    id: 'code-audit',
    startSec: 10,
    endSec: 15,
    badge: 'ENGINE 02 / 10',
    title: 'Code Audit',
    caption: 'AI source-code scanning to fix vulnerabilities before deployment.',
    voiceoverScript:
      'Code Audit. Deep AI source-code scanning to fix vulnerabilities before deployment.',
    accent: 'emerald',
    icon: Code2,
    telemetry: ['AST scan: 14,820 LOC', 'SQLi / XSS / Secrets: 0 unpatched', 'PR gate: PASSED'],
  },
  {
    id: 'cloudguard',
    startSec: 15,
    endSec: 20,
    badge: 'ENGINE 03 / 10',
    title: 'CloudGuardAI',
    caption: 'Real-time multi-cloud security & misconfiguration alerts.',
    voiceoverScript:
      'CloudGuardAI. Real-time multi-cloud security and misconfiguration alerts.',
    accent: 'cyan',
    icon: Cloud,
    telemetry: ['AWS · Azure · GCP synced', 'IAM drift: auto-flagged', 'S3 exposure: BLOCKED'],
  },
  {
    id: 'vibe-code',
    startSec: 20,
    endSec: 25,
    badge: 'ENGINE 04 / 10',
    title: 'Vibe-Code Maintenance & Security',
    caption: 'Continuous patching & hardening for AI-built apps.',
    voiceoverScript:
      'Vibe-Code Maintenance and Security. Continuous patching and hardening for AI-built apps.',
    accent: 'emerald',
    icon: Wrench,
    telemetry: ['CVE watch: live', 'auto-patch diff: READY', 'runtime guard: ACTIVE'],
  },
  {
    id: 'phishguard',
    startSec: 25,
    endSec: 30,
    badge: 'ENGINE 05 / 10',
    title: 'PhishGuardAI',
    caption: 'Stopping AI phishing, spoofing & deepfake scams.',
    voiceoverScript:
      'PhishGuardAI. Stopping AI phishing, spoofing, and deepfake scams.',
    accent: 'red',
    icon: ShieldAlert,
    telemetry: ['SPF / DKIM / DMARC: verified', 'lookalike domain: BLOCKED', 'deepfake check: CLEAR'],
  },
  {
    id: 'promptguard',
    startSec: 30,
    endSec: 35,
    badge: 'ENGINE 06 / 10',
    title: 'PromptGuardAI',
    caption: 'Defending LLMs against prompt injection & data leaks.',
    voiceoverScript:
      'PromptGuardAI. Defending your LLMs against prompt injection and data leaks.',
    accent: 'cyan',
    icon: ShieldBan,
    telemetry: ['jailbreak pattern: DROPPED', 'PII redaction: ENABLED', 'latency: 8 ms'],
  },
  {
    id: 'webguard',
    startSec: 35,
    endSec: 40,
    badge: 'ENGINE 07 / 10',
    title: 'WebGuardAI',
    caption: '24/7 intelligent WAF blocking SQLi, XSS & zero-day attacks.',
    voiceoverScript:
      'WebGuardAI. Twenty-four-seven intelligent firewall blocking zero-day attacks.',
    accent: 'cyan',
    icon: Shield,
    telemetry: ['SQLi payload: 403 BLOCKED', 'XSS filter: ARMED', 'OWASP Top 10: ACTIVE'],
  },
  {
    id: 'attacksurface',
    startSec: 40,
    endSec: 45,
    badge: 'ENGINE 08 / 10',
    title: 'AttackSurfaceAI',
    caption: 'Continuous external asset discovery & exposure monitoring.',
    voiceoverScript:
      'AttackSurfaceAI. Continuous external asset discovery and exposure monitoring.',
    accent: 'cyan',
    icon: Radar,
    telemetry: ['subdomains mapped: 128', 'exposed ports: monitored', 'shadow IT: DETECTED'],
  },
  {
    id: 'botblocker',
    startSec: 45,
    endSec: 50,
    badge: 'ENGINE 09 / 10',
    title: 'BotBlockerAI',
    caption: 'Stopping malicious scrapers, credential stuffing & DDoS bots.',
    voiceoverScript:
      'BotBlockerAI. Stopping malicious scrapers, credential stuffing, and DDoS bots.',
    accent: 'emerald',
    icon: Bot,
    telemetry: ['credential stuffing: 4,982 blocked', 'JS challenge: LIVE', 'human pass: 99.8%'],
  },
  {
    id: 'darkweb',
    startSec: 50,
    endSec: 55,
    badge: 'ENGINE 10 / 10',
    title: 'DarkWeb Watchdog',
    caption: '24/7 dark web monitoring for leaked passwords & data.',
    voiceoverScript:
      'DarkWeb Watchdog. Twenty-four-seven dark web monitoring for leaked passwords and data.',
    accent: 'red',
    icon: Eye,
    telemetry: ['stealer logs: indexed', 'masked secret: pa****24', 'executive alert: SENT'],
  },
  {
    id: 'outro',
    startSec: 55,
    endSec: 60,
    badge: 'UNIFIED DEFENSE READY',
    title: 'CyberGuard AI',
    caption: 'Start Your Free Trial Today — CyberGuard AI',
    voiceoverScript:
      'One platform. Total defense. Start your free trial today with CyberGuard AI.',
    accent: 'emerald',
  },
];

const PRODUCT_SCENES = COMMERCIAL_SCENES.slice(1, 11);

function formatTimecode(sec: number): string {
  const clamped = Math.max(0, Math.min(COMMERCIAL_DURATION_SEC, sec));
  const mins = Math.floor(clamped / 60);
  const rem = clamped % 60;
  const whole = Math.floor(rem);
  const tenths = Math.floor((rem - whole) * 10);
  return `${String(mins).padStart(2, '0')}:${String(whole).padStart(2, '0')}.${tenths}`;
}

export interface CyberGuardCommercialPlayerProps {
  variant?: 'full' | 'embedded';
  onStartTrial?: () => void;
  onExpand?: () => void;
  showStoryboard?: boolean;
}

export function CyberGuardCommercialPlayer({
  variant = 'full',
  onStartTrial,
  onExpand,
  showStoryboard = false,
}: CyberGuardCommercialPlayerProps) {
  const embedded = variant === 'embedded';
  const stageRef = useRef<HTMLDivElement | null>(null);
  const audioRef = useRef<CommercialAudioEngine | null>(null);
  const voiceRef = useRef<CommercialVoiceover | null>(null);
  const rafRef = useRef<number | null>(null);
  const currentTimeRef = useRef(0);
  const sceneIndexRef = useRef(0);
  const isPlayingRef = useRef(true);
  const lastFrameRef = useRef<number | null>(null);
  const introShieldCuePlayedRef = useRef(false);

  const [displayTime, setDisplayTime] = useState(0);
  const [sceneIndex, setSceneIndex] = useState(0);
  const [isPlaying, setIsPlaying] = useState(true);
  const [isCompleted, setIsCompleted] = useState(false);
  const [isMuted, setIsMuted] = useState(embedded);
  const [language, setLanguage] = useState<CommercialLanguageCode>('en');
  const languageRef = useRef<CommercialLanguageCode>('en');
  const [audioBlocked, setAudioBlocked] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [logoFailed, setLogoFailed] = useState(false);

  const getSceneScript = useCallback((idx: number, lang: CommercialLanguageCode = languageRef.current): string => {
    const scene = COMMERCIAL_SCENES[idx];
    if (!scene) return '';
    return COMMERCIAL_SCRIPTS_BY_LANG[lang][scene.id] ?? scene.voiceoverScript;
  }, []);

  const syncScene = useCallback((t: number, allowAudioCue: boolean) => {
    const nextIdx = Math.min(11, Math.max(0, Math.floor(t / 5)));
    if (nextIdx !== sceneIndexRef.current) {
      sceneIndexRef.current = nextIdx;
      setSceneIndex(nextIdx);
      if (allowAudioCue) {
        audioRef.current?.playSceneTransition(nextIdx);
        if (isPlayingRef.current) {
          voiceRef.current?.speak(getSceneScript(nextIdx));
        }
      }
    }
    if (nextIdx === 0 && t >= 1.65 && !introShieldCuePlayedRef.current) {
      introShieldCuePlayedRef.current = true;
      if (allowAudioCue) {
        audioRef.current?.playShieldLock(1.0);
      }
    }
  }, [getSceneScript]);

  useEffect(() => {
    const engine = new CommercialAudioEngine();
    engine.setMuted(embedded);
    audioRef.current = engine;

    const voice = new CommercialVoiceover(languageRef.current);
    voice.setMuted(embedded);
    voiceRef.current = voice;

    if (!embedded) {
      const tryStartAudio = async () => {
        const ok = await engine.unlock();
        if (ok) {
          setAudioBlocked(false);
          engine.start();
          engine.playSceneTransition(0);
          voice.speak(getSceneScript(0));
        } else {
          setAudioBlocked(true);
        }
      };
      void tryStartAudio();
    }

    const unlockOnGesture = () => {
      if (
        audioRef.current &&
        !audioRef.current.isMuted() &&
        audioRef.current.getState() !== 'running'
      ) {
        void audioRef.current.unlock().then((ok) => {
          if (ok) {
            setAudioBlocked(false);
            if (isPlayingRef.current) {
              audioRef.current?.start();
              voiceRef.current?.speak(getSceneScript(sceneIndexRef.current));
            }
          }
        });
      }
    };
    window.addEventListener('pointerdown', unlockOnGesture, { once: true });
    window.addEventListener('keydown', unlockOnGesture, { once: true });

    let lastUiCommit = 0;
    const step = (now: number) => {
      if (isPlayingRef.current) {
        if (lastFrameRef.current === null) lastFrameRef.current = now;
        const delta = Math.min(0.1, (now - lastFrameRef.current) / 1000);
        lastFrameRef.current = now;

        const nextTime = Math.min(COMMERCIAL_DURATION_SEC, currentTimeRef.current + delta);
        currentTimeRef.current = nextTime;
        syncScene(nextTime, true);

        if (nextTime >= COMMERCIAL_DURATION_SEC) {
          if (embedded) {
            currentTimeRef.current = 0;
            sceneIndexRef.current = 0;
            introShieldCuePlayedRef.current = false;
            setSceneIndex(0);
            setDisplayTime(0);
            if (!audioRef.current?.isMuted()) {
              voiceRef.current?.speak(COMMERCIAL_SCENES[0].voiceoverScript);
            }
          } else {
            isPlayingRef.current = false;
            setIsPlaying(false);
            setIsCompleted(true);
            setDisplayTime(COMMERCIAL_DURATION_SEC);
            audioRef.current?.pause();
            voiceRef.current?.stop();
          }
        } else if (now - lastUiCommit >= 50) {
          lastUiCommit = now;
          setDisplayTime(nextTime);
        }
      } else {
        lastFrameRef.current = now;
      }
      rafRef.current = requestAnimationFrame(step);
    };

    rafRef.current = requestAnimationFrame(step);

    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      window.removeEventListener('pointerdown', unlockOnGesture);
      window.removeEventListener('keydown', unlockOnGesture);
      voice.dispose();
      engine.dispose();
    };
  }, [embedded, syncScene]);

  useEffect(() => {
    const onFsChange = () => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  const handleRestart = async () => {
    currentTimeRef.current = 0;
    sceneIndexRef.current = 0;
    introShieldCuePlayedRef.current = false;
    lastFrameRef.current = null;
    isPlayingRef.current = true;
    setDisplayTime(0);
    setSceneIndex(0);
    setIsCompleted(false);
    setIsPlaying(true);

    // Ensure voiceover & synth unmute cleanly on explicit Play/Restart click
    const shouldUnmute = isMuted;
    if (shouldUnmute) {
      setIsMuted(false);
    }

    const engine = audioRef.current;
    const voice = voiceRef.current;
    if (engine) {
      engine.setMuted(false);
      const ok = await engine.unlock();
      if (ok) {
        setAudioBlocked(false);
        engine.start();
        engine.playSceneTransition(0);
      }
    }
    if (voice) {
      voice.setMuted(false);
      voice.speak(getSceneScript(0));
    }
  };

  const handleTogglePlay = async () => {
    if (isCompleted || currentTimeRef.current >= COMMERCIAL_DURATION_SEC) {
      await handleRestart();
      return;
    }
    const next = !isPlayingRef.current;
    isPlayingRef.current = next;
    lastFrameRef.current = null;
    setIsPlaying(next);

    const engine = audioRef.current;
    const voice = voiceRef.current;
    if (next && !isMuted) {
      if (engine) {
        const ok = await engine.unlock();
        if (ok) {
          setAudioBlocked(false);
          engine.start();
        }
      }
      voice?.speak(getSceneScript(sceneIndexRef.current));
    } else if (!next) {
      engine?.pause();
      voice?.stop();
    }
  };

  const handleLanguageChange = async (nextLang: CommercialLanguageCode) => {
    languageRef.current = nextLang;
    setLanguage(nextLang);
    const voice = voiceRef.current;
    voice?.setLanguage(nextLang);

    // If audio is currently active and playing, immediately preview the new language on the active scene
    if (!isMuted && isPlayingRef.current) {
      voice?.speak(getSceneScript(sceneIndexRef.current, nextLang));
    }
  };

  const handleToggleMute = async () => {
    const nextMuted = !isMuted;
    setIsMuted(nextMuted);
    const engine = audioRef.current;
    const voice = voiceRef.current;

    if (voice) {
      voice.setMuted(nextMuted);
    }
    if (!engine) return;
    engine.setMuted(nextMuted);

    if (nextMuted) {
      voice?.stop();
      return;
    }

    const ok = await engine.unlock();
    if (ok) {
      setAudioBlocked(false);
      if (isPlayingRef.current) {
        engine.start();
        engine.playShieldLock(0.7);
      }
    }
    if (isPlayingRef.current) {
      voice?.speak(getSceneScript(sceneIndexRef.current));
    }
  };

  const handleSeek = async (sec: number) => {
    const clamped = Math.max(0, Math.min(COMMERCIAL_DURATION_SEC, sec));
    currentTimeRef.current = clamped;
    lastFrameRef.current = null;
    setDisplayTime(clamped);
    setIsCompleted(clamped >= COMMERCIAL_DURATION_SEC);
    introShieldCuePlayedRef.current = clamped >= 1.65;

    const prevSceneIdx = sceneIndexRef.current;
    const engine = audioRef.current;
    if (engine && !isMuted) {
      const ok = await engine.unlock();
      if (ok) {
        setAudioBlocked(false);
        if (isPlayingRef.current) engine.start();
      }
    }
    syncScene(clamped, !isMuted);
    const nextIdx = Math.min(11, Math.max(0, Math.floor(clamped / 5)));
    if (!isMuted && isPlayingRef.current && nextIdx === prevSceneIdx) {
      voiceRef.current?.speak(getSceneScript(nextIdx));
    }
  };

  const handleProgressClick = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0) return;
    const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    void handleSeek(ratio * COMMERCIAL_DURATION_SEC);
  };

  const handleToggleFullscreen = async () => {
    if (embedded && onExpand) {
      onExpand();
      return;
    }
    const el = stageRef.current;
    if (!el) return;
    try {
      if (!document.fullscreenElement) {
        await el.requestFullscreen();
      } else {
        await document.exitFullscreen();
      }
    } catch {
      // Fullscreen unavailable in restricted iframe
    }
  };

  const activeScene = COMMERCIAL_SCENES[sceneIndex] ?? COMMERCIAL_SCENES[0];
  const localProgress = Math.max(0, Math.min(5, displayTime - activeScene.startSec));
  const introBlocked = sceneIndex === 0 && localProgress >= 1.65;
  const progressPct = Math.max(0, Math.min(100, (displayTime / COMMERCIAL_DURATION_SEC) * 100));

  return (
    <div className={embedded ? 'h-full w-full' : 'space-y-6'}>
      <div
        ref={stageRef}
        className={`relative w-full overflow-hidden border border-[#00F0FF]/35 bg-[#070B14] flex flex-col justify-between select-none ${
          embedded
            ? 'h-full min-h-[340px] lg:min-h-[420px] rounded-lg shadow-[0_0_40px_rgba(0,240,255,0.14)]'
            : 'aspect-video min-h-[380px] rounded-2xl shadow-[0_0_60px_rgba(0,240,255,0.14)]'
        }`}
      >
        <CommercialCanvasBackdrop
          currentTimeRef={currentTimeRef}
          sceneIndexRef={sceneIndexRef}
          isPlayingRef={isPlayingRef}
        />

        {/* Top HUD */}
        <div
          className={`relative z-10 flex items-center justify-between gap-2 ${
            embedded ? 'px-4 pt-3.5' : 'px-5 sm:px-8 pt-4 sm:pt-6'
          }`}
        >
          <div className="flex items-center gap-2 min-w-0">
            <span
              className={`inline-flex items-center gap-1.5 rounded font-mono uppercase tracking-[0.14em] border backdrop-blur-sm whitespace-nowrap ${
                embedded ? 'px-2 py-0.5 text-[9.5px]' : 'px-2.5 py-1 text-[10px] sm:text-[11px]'
              } ${
                activeScene.accent === 'red' && !introBlocked
                  ? 'border-[#FF2A55]/60 bg-[#FF2A55]/15 text-[#FF2A55] shadow-[0_0_16px_rgba(255,42,85,0.3)]'
                  : activeScene.accent === 'emerald'
                    ? 'border-[#10B981]/60 bg-[#10B981]/15 text-[#10B981] shadow-[0_0_16px_rgba(16,185,129,0.28)]'
                    : 'border-[#00F0FF]/55 bg-[#00F0FF]/10 text-[#00F0FF] shadow-[0_0_16px_rgba(0,240,255,0.25)]'
              }`}
            >
              {activeScene.badge}
            </span>
            {!embedded && audioBlocked && !isMuted && (
              <button
                type="button"
                onClick={async () => {
                  const ok = await audioRef.current?.unlock();
                  if (ok) {
                    setAudioBlocked(false);
                    audioRef.current?.start();
                    audioRef.current?.playShieldLock(0.8);
                  }
                }}
                className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-mono border border-[#00F0FF]/40 bg-[#070B14]/80 text-[#00F0FF] hover:bg-[#00F0FF]/15 cursor-pointer"
              >
                <Volume2 className="w-3 h-3" />
                Tap to enable synth audio
              </button>
            )}
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <label
              className={`inline-flex items-center gap-1 bg-[#070B14]/80 border border-slate-700/80 hover:border-[#00F0FF]/50 rounded backdrop-blur-sm transition-colors ${
                embedded ? 'px-1.5 py-0.5' : 'px-2 py-1'
              }`}
              title="Voiceover language"
            >
              <Globe className={`${embedded ? 'w-3 h-3' : 'w-3.5 h-3.5'} text-[#00F0FF] shrink-0`} />
              <select
                aria-label="Voiceover language"
                value={language}
                onChange={(e) => void handleLanguageChange(e.target.value as CommercialLanguageCode)}
                className={`bg-transparent text-slate-200 font-mono outline-none cursor-pointer ${
                  embedded ? 'text-[10px]' : 'text-[11px]'
                }`}
              >
                {COMMERCIAL_LANGUAGES.map((lang) => (
                  <option key={lang.code} value={lang.code} className="bg-[#070B14] text-slate-100">
                    {lang.nativeLabel}
                  </option>
                ))}
              </select>
            </label>
            <span
              className={`font-mono text-slate-300 bg-[#070B14]/75 border border-slate-700/80 rounded tabular-nums backdrop-blur-sm ${
                embedded ? 'hidden sm:inline text-[10px] px-2 py-0.5' : 'text-[11px] sm:text-xs px-2.5 py-1'
              }`}
            >
              {formatTimecode(displayTime)} / 01:00.0
            </span>
            <button
              type="button"
              aria-label={isMuted ? 'Enable synth sound' : 'Mute synth sound'}
              onClick={() => void handleToggleMute()}
              className={`rounded bg-[#070B14]/75 border border-slate-700/80 text-slate-200 hover:text-[#00F0FF] hover:border-[#00F0FF]/50 transition-colors cursor-pointer backdrop-blur-sm ${
                embedded ? 'p-1' : 'p-1.5'
              }`}
              title={isMuted ? 'Unmute synth SFX' : 'Mute synth SFX'}
            >
              {isMuted ? (
                <VolumeX className={`${embedded ? 'w-3.5 h-3.5' : 'w-4 h-4'} text-[#FF2A55]`} />
              ) : (
                <Volume2 className={`${embedded ? 'w-3.5 h-3.5' : 'w-4 h-4'} text-[#00F0FF]`} />
              )}
            </button>
            <button
              type="button"
              aria-label={embedded ? 'Open full 60s commercial' : isFullscreen ? 'Exit fullscreen' : 'Enter fullscreen'}
              onClick={() => void handleToggleFullscreen()}
              className={`rounded bg-[#070B14]/75 border border-slate-700/80 text-slate-200 hover:text-[#00F0FF] hover:border-[#00F0FF]/50 transition-colors cursor-pointer backdrop-blur-sm ${
                embedded ? 'p-1' : 'p-1.5'
              }`}
              title={embedded ? 'Expand 60s Commercial' : isFullscreen ? 'Exit fullscreen' : 'Fullscreen'}
            >
              {isFullscreen && !embedded ? (
                <Minimize2 className={embedded ? 'w-3.5 h-3.5' : 'w-4 h-4'} />
              ) : (
                <Maximize2 className={embedded ? 'w-3.5 h-3.5' : 'w-4 h-4'} />
              )}
            </button>
          </div>
        </div>

        {/* Center Animated Stage */}
        <div
          className={`relative z-10 flex-1 flex items-center justify-center ${
            embedded ? 'px-5 py-2' : 'px-6 sm:px-12 py-4'
          }`}
        >
          <AnimatePresence mode="wait">
            {sceneIndex === 0 && (
              <motion.div
                key="scene-intro"
                initial={{ opacity: 0, scale: 0.92 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 1.08, filter: 'blur(6px)' }}
                transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
                className={`flex flex-col items-center text-center ${
                  embedded ? 'max-w-md space-y-3' : 'max-w-3xl space-y-5'
                }`}
              >
                <div
                  className={`relative flex items-center justify-center ${
                    embedded ? 'w-20 h-20' : 'w-32 h-32 sm:w-40 sm:h-40'
                  }`}
                >
                  <motion.div
                    animate={
                      introBlocked
                        ? { scale: 1.55, opacity: 0 }
                        : { scale: [0.9, 1.25, 0.9], opacity: [0.45, 0.95, 0.45] }
                    }
                    transition={
                      introBlocked
                        ? { duration: 0.5, ease: 'easeOut' }
                        : { duration: 0.85, repeat: Infinity, ease: 'easeInOut' }
                    }
                    className="absolute inset-0 rounded-full border-2 border-[#FF2A55] shadow-[0_0_32px_rgba(255,42,85,0.6)]"
                  />
                  <motion.div
                    animate={introBlocked ? { scale: 0.6, opacity: 0 } : { scale: 1, opacity: 1 }}
                    transition={{ duration: 0.3 }}
                    className="flex items-center justify-center"
                  >
                    <AlertTriangle
                      className={`${
                        embedded ? 'w-11 h-11' : 'w-16 h-16 sm:w-20 sm:h-20'
                      } text-[#FF2A55] drop-shadow-[0_0_24px_rgba(255,42,85,0.9)]`}
                    />
                  </motion.div>
                  <motion.div
                    initial={{ scale: 1.9, opacity: 0 }}
                    animate={introBlocked ? { scale: 1, opacity: 1 } : { scale: 1.8, opacity: 0 }}
                    transition={{ duration: 0.4, ease: [0.16, 1, 0.3, 1] }}
                    className="absolute inset-0 flex items-center justify-center"
                  >
                    <div
                      className={`relative flex items-center justify-center rounded-2xl border-2 border-[#00F0FF] bg-[#00F0FF]/12 shadow-[0_0_50px_rgba(0,240,255,0.65)] backdrop-blur-sm ${
                        embedded ? 'w-18 h-18' : 'w-28 h-28 sm:w-32 sm:h-32'
                      }`}
                    >
                      <ShieldCheck
                        className={`${
                          embedded ? 'w-9 h-9' : 'w-14 h-14 sm:w-16 sm:h-16'
                        } text-[#00F0FF] drop-shadow-[0_0_22px_rgba(0,240,255,0.9)]`}
                      />
                    </div>
                  </motion.div>
                </div>

                <div className="space-y-1.5">
                  <p
                    className={`font-mono uppercase tracking-[0.2em] transition-colors ${
                      embedded ? 'text-[9.5px]' : 'text-[11px] sm:text-xs'
                    } ${introBlocked ? 'text-[#10B981]' : 'text-[#FF2A55]'}`}
                  >
                    {introBlocked ? 'THREAT NEUTRALIZED · SHIELD LOCKED' : 'INCOMING CYBER ALERT DETECTED'}
                  </p>
                  <h2
                    className={`font-semibold tracking-tight text-white leading-tight drop-shadow-[0_0_24px_rgba(0,240,255,0.3)] [text-wrap:balance] ${
                      embedded ? 'text-xl sm:text-2xl' : 'text-2xl sm:text-4xl lg:text-5xl'
                    }`}
                  >
                    CyberGuard AI — 10 Security Engines. One Unified Shield.
                  </h2>
                </div>
              </motion.div>
            )}

            {sceneIndex >= 1 &&
              sceneIndex <= 10 &&
              (() => {
                const Icon = activeScene.icon ?? Shield;
                const locked = localProgress >= 2.2;
                const accentHex =
                  activeScene.accent === 'red'
                    ? '#FF2A55'
                    : activeScene.accent === 'emerald'
                      ? '#10B981'
                      : '#00F0FF';

                return (
                  <motion.div
                    key={activeScene.id}
                    initial={{ opacity: 0, y: 24, scale: 0.96 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: -24, scale: 0.96 }}
                    transition={{ duration: 0.42, ease: [0.16, 1, 0.3, 1] }}
                    className={`w-full flex flex-col items-center text-center ${
                      embedded ? 'space-y-3 max-w-lg px-2' : 'space-y-5 max-w-4xl px-4'
                    }`}
                  >
                    <div
                      className={`relative flex items-center justify-center ${
                        embedded ? 'w-20 h-20' : 'w-32 h-32 sm:w-36 sm:h-36'
                      }`}
                    >
                      <motion.div
                        animate={{ rotate: 360 }}
                        transition={{ duration: 10, repeat: Infinity, ease: 'linear' }}
                        style={{ borderColor: `${accentHex}66` }}
                        className="absolute inset-0 rounded-full border border-dashed"
                      />
                      <motion.div
                        animate={{ rotate: -360 }}
                        transition={{ duration: 14, repeat: Infinity, ease: 'linear' }}
                        style={{
                          borderColor: locked ? 'rgba(16,185,129,0.75)' : `${accentHex}55`,
                        }}
                        className={`absolute rounded-2xl border ${embedded ? 'inset-2' : 'inset-3'}`}
                      />
                      <motion.div
                        animate={{ scale: locked ? [1, 1.07, 1] : 1 }}
                        transition={{ duration: 1.2, repeat: locked ? Infinity : 0 }}
                        style={{
                          borderColor: locked ? '#10B981' : accentHex,
                          boxShadow: locked
                            ? '0 0 38px rgba(16,185,129,0.45)'
                            : `0 0 36px ${accentHex}66`,
                        }}
                        className={`relative rounded-2xl bg-[#070B14]/90 border-2 flex items-center justify-center backdrop-blur-sm ${
                          embedded ? 'w-12 h-12' : 'w-20 h-20 sm:w-22 sm:h-22'
                        }`}
                      >
                        <Icon
                          className={embedded ? 'w-6 h-6' : 'w-10 h-10 sm:w-11 sm:h-11'}
                          style={{ color: locked ? '#10B981' : accentHex }}
                        />
                      </motion.div>
                    </div>

                    <div
                      className={`w-full rounded-xl bg-[#070B14]/45 backdrop-blur-[2px] flex flex-col items-center ${
                        embedded ? 'px-3 py-2 space-y-2' : 'px-6 py-4 space-y-3'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-center gap-2">
                        <span
                          className={`font-mono uppercase tracking-[0.18em] ${
                            embedded ? 'text-[10.5px]' : 'text-xs'
                          }`}
                          style={{ color: accentHex }}
                        >
                          {activeScene.badge}
                        </span>
                        <motion.span
                          initial={{ opacity: 0, scale: 0.85 }}
                          animate={{ opacity: locked ? 1 : 0.3, scale: locked ? 1 : 0.92 }}
                          transition={{ duration: 0.25 }}
                          className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider px-2 py-0.5 rounded border border-[#10B981]/50 bg-[#10B981]/15 text-[#10B981]"
                        >
                          <Lock className="w-2.5 h-2.5" />
                          {locked ? 'Shield Locked' : 'Engaging'}
                        </motion.span>
                      </div>

                      <h2
                        className={`font-bold text-white tracking-tight leading-[1.1] drop-shadow-[0_0_24px_rgba(0,240,255,0.28)] [text-wrap:balance] ${
                          embedded
                            ? 'text-2xl sm:text-3xl'
                            : 'text-3xl sm:text-5xl lg:text-[54px]'
                        }`}
                      >
                        {activeScene.title}
                      </h2>

                      <p
                        className={`text-slate-100 font-medium leading-relaxed [text-wrap:balance] ${
                          embedded
                            ? 'text-sm sm:text-base max-w-md'
                            : 'text-base sm:text-xl lg:text-[22px] max-w-3xl'
                        }`}
                      >
                        {activeScene.caption}
                      </p>

                      {activeScene.telemetry && !embedded && (
                        <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                          {activeScene.telemetry.map((chip, idx) => (
                            <motion.span
                              key={chip}
                              initial={{ opacity: 0, y: 6 }}
                              animate={{ opacity: 1, y: 0 }}
                              transition={{ delay: 0.18 + idx * 0.14, duration: 0.3 }}
                              className="font-mono text-[11px] px-2.5 py-1 rounded bg-[#070B14]/85 border border-slate-700/80 text-slate-200 backdrop-blur-sm"
                            >
                              {chip}
                            </motion.span>
                          ))}
                        </div>
                      )}
                    </div>
                  </motion.div>
                );
              })()}

            {sceneIndex === 11 && (
              <motion.div
                key="scene-outro"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.4 }}
                className={`flex flex-col items-center text-center ${
                  embedded ? 'space-y-3 max-w-md' : 'space-y-5 max-w-3xl'
                }`}
              >
                <div
                  className={`relative flex items-center justify-center ${
                    embedded ? 'w-40 h-24' : 'w-56 h-36 sm:w-64 sm:h-40'
                  }`}
                >
                  {PRODUCT_SCENES.map((prod, idx) => {
                    const ProdIcon = prod.icon ?? Shield;
                    const angle = (idx / PRODUCT_SCENES.length) * Math.PI * 2 - Math.PI / 2;
                    const rx = embedded ? 96 : 145;
                    const ry = embedded ? 58 : 90;

                    return (
                      <motion.div
                        key={prod.id}
                        initial={{
                          x: Math.cos(angle) * rx,
                          y: Math.sin(angle) * ry,
                          scale: 0.9,
                          opacity: 1,
                        }}
                        animate={{ x: 0, y: 0, scale: 0.2, opacity: 0 }}
                        transition={{
                          duration: 1.45,
                          delay: idx * 0.04,
                          ease: [0.22, 1, 0.36, 1],
                        }}
                        className="absolute p-1.5 rounded-lg border border-[#00F0FF]/50 bg-[#070B14]/90 text-[#00F0FF] shadow-[0_0_16px_rgba(0,240,255,0.45)]"
                      >
                        <ProdIcon className={embedded ? 'w-3.5 h-3.5' : 'w-5 h-5'} />
                      </motion.div>
                    );
                  })}

                  <motion.div
                    initial={{ scale: 0.5, opacity: 0 }}
                    animate={{ scale: 1, opacity: 1 }}
                    transition={{ delay: 0.85, duration: 0.6, ease: [0.16, 1, 0.3, 1] }}
                    className={`relative rounded-2xl overflow-hidden border-2 border-[#00F0FF] bg-[#070B14] shadow-[0_0_55px_rgba(0,240,255,0.55)] flex items-center justify-center ${
                      embedded ? 'w-16 h-16' : 'w-24 h-24 sm:w-28 sm:h-28'
                    }`}
                  >
                    {!logoFailed ? (
                      <img
                        src={LOGO_SRC}
                        alt="CyberGuard AI Logo"
                        onError={() => setLogoFailed(true)}
                        className="w-full h-full object-cover"
                      />
                    ) : (
                      <ShieldCheck className={embedded ? 'w-8 h-8 text-[#00F0FF]' : 'w-12 h-12 text-[#00F0FF]'} />
                    )}
                    <motion.div
                      animate={{ opacity: [0.2, 0.65, 0.2] }}
                      transition={{ duration: 1.8, repeat: Infinity }}
                      className="absolute inset-0 ring-2 ring-inset ring-[#10B981]/60 pointer-events-none"
                    />
                  </motion.div>
                </div>

                <motion.div
                  initial={{ opacity: 0, y: 12 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: 1.0, duration: 0.5 }}
                  className={embedded ? 'space-y-2.5' : 'space-y-4'}
                >
                  <h2
                    className={`font-semibold text-white tracking-tight drop-shadow-[0_0_24px_rgba(0,240,255,0.3)] [text-wrap:balance] ${
                      embedded ? 'text-lg sm:text-xl' : 'text-2xl sm:text-4xl lg:text-5xl'
                    }`}
                  >
                    Start Your Free Trial Today — CyberGuard AI
                  </h2>
                  {onStartTrial && (
                    <div className="flex flex-wrap items-center justify-center gap-2.5">
                      <button
                        type="button"
                        onClick={onStartTrial}
                        className={`inline-flex items-center gap-2 font-semibold bg-[#00F0FF] hover:bg-cyan-300 text-[#070B14] rounded-md shadow-[0_0_24px_rgba(0,240,255,0.45)] transition-all cursor-pointer whitespace-nowrap ${
                          embedded ? 'px-4 py-1.5 text-xs' : 'px-6 py-2.5 text-sm'
                        }`}
                      >
                        <span>Start Free Trial</span>
                        <ArrowRight className={embedded ? 'w-3.5 h-3.5' : 'w-4 h-4'} />
                      </button>
                      {!embedded && (
                        <button
                          type="button"
                          onClick={() => void handleRestart()}
                          className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-[#10B981] hover:text-white border border-[#10B981]/50 hover:border-[#10B981] bg-[#10B981]/10 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                        >
                          <RotateCcw className="w-4 h-4" />
                          <span>Play / Restart</span>
                        </button>
                      )}
                    </div>
                  )}
                </motion.div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Bottom Controls & Progress Bar */}
        <div
          className={`relative z-10 bg-gradient-to-t from-[#070B14]/95 via-[#070B14]/70 to-transparent ${
            embedded ? 'px-4 pb-3 pt-4 space-y-2' : 'px-5 sm:px-8 pb-4 sm:pb-6 pt-6 space-y-3'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void handleTogglePlay()}
                className={`inline-flex items-center gap-1.5 font-semibold bg-[#00F0FF] hover:bg-cyan-300 text-[#070B14] rounded-md shadow-[0_0_16px_rgba(0,240,255,0.35)] transition-all cursor-pointer whitespace-nowrap ${
                  embedded ? 'px-2.5 py-1 text-[11px]' : 'px-4 py-1.5 text-xs'
                }`}
              >
                {isCompleted ? (
                  <>
                    <RotateCcw className={embedded ? 'w-3 h-3' : 'w-3.5 h-3.5'} />
                    <span>Play/Restart</span>
                  </>
                ) : isPlaying ? (
                  <>
                    <Pause className={embedded ? 'w-3 h-3' : 'w-3.5 h-3.5'} />
                    <span>Pause</span>
                  </>
                ) : (
                  <>
                    <Play className={embedded ? 'w-3 h-3' : 'w-3.5 h-3.5'} />
                    <span>Play</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() => void handleRestart()}
                className={`inline-flex items-center gap-1 font-medium text-slate-200 hover:text-[#00F0FF] border border-slate-700 hover:border-[#00F0FF]/50 bg-[#070B14]/80 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  embedded ? 'px-2.5 py-1 text-[11px]' : 'px-3 py-1.5 text-xs'
                }`}
              >
                <RotateCcw className={embedded ? 'w-3 h-3' : 'w-3.5 h-3.5'} />
                <span>Play/Restart</span>
              </button>
            </div>
            <span className="font-mono text-[10.5px] text-slate-400 truncate">
              {activeScene.title}
            </span>
          </div>

          <div
            role="slider"
            aria-label="Commercial timeline progress"
            aria-valuemin={0}
            aria-valuemax={COMMERCIAL_DURATION_SEC}
            aria-valuenow={Math.round(displayTime)}
            tabIndex={0}
            onClick={handleProgressClick}
            onKeyDown={(e) => {
              if (e.key === 'ArrowRight') void handleSeek(displayTime + 5);
              if (e.key === 'ArrowLeft') void handleSeek(displayTime - 5);
            }}
            className={`relative w-full rounded-full bg-slate-800/90 border border-slate-700/80 cursor-pointer overflow-hidden ${
              embedded ? 'h-2' : 'h-2.5'
            }`}
          >
            <div
              className="h-full bg-gradient-to-r from-[#FF2A55] via-[#00F0FF] to-[#10B981] transition-[width] duration-75 ease-linear"
              style={{ width: `${progressPct}%` }}
            />
            {Array.from({ length: 11 }, (_, idx) => (
              <span
                key={idx}
                aria-hidden="true"
                className="absolute top-0 bottom-0 w-px bg-[#070B14]/75 pointer-events-none"
                style={{ left: `${((idx + 1) / 12) * 100}%` }}
              />
            ))}
          </div>
        </div>
      </div>

      {showStoryboard && (
        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-2.5">
          {COMMERCIAL_SCENES.map((scene, idx) => {
            const active = idx === sceneIndex;
            const passed = idx < sceneIndex;
            return (
              <button
                key={scene.id}
                type="button"
                onClick={() => void handleSeek(scene.startSec)}
                className={`text-left px-3 py-2 rounded-lg border transition-all cursor-pointer ${
                  active
                    ? 'bg-[#00F0FF]/12 border-[#00F0FF] shadow-[0_0_14px_rgba(0,240,255,0.2)]'
                    : passed
                      ? 'bg-[#0c1424] border-[#10B981]/35 hover:border-[#10B981]/70'
                      : 'bg-[#0c1424]/70 border-slate-800 hover:border-slate-600'
                }`}
              >
                <p className="font-mono text-[10px] text-slate-400">
                  {scene.startSec}–{scene.endSec}s
                </p>
                <p
                  className={`text-xs font-medium truncate mt-0.5 ${
                    active ? 'text-[#00F0FF]' : 'text-slate-200'
                  }`}
                >
                  {idx === 0 ? 'Intro' : idx === 11 ? 'Outro' : scene.title}
                </p>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
