import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  collection,
  limit,
  onSnapshot,
  query,
  where,
  type Timestamp,
  type Unsubscribe,
} from 'firebase/firestore';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import {
  AlertTriangle,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  SlidersHorizontal,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { db, isFirestoreOfflineError } from '../lib/firebase';
import type { DashboardRoute } from '../pages/DashboardLayout';
import { playCriticalThreatCue } from '../utils/threatAlertAudio';
import {
  DEFAULT_THREAT_ALERT_SETTINGS,
  meetsAudioThreshold,
  meetsSeverityThreshold,
  type AlertSeverityLevel,
  type ThreatAlertSettings,
} from '../utils/threatAlertSettings';

interface ThreatAlertEvent {
  id: string;
  sourceKey: 'agentShield' | 'threatCenter' | 'coreScans' | 'attackSurface';
  source: string;
  severity: AlertSeverityLevel;
  title: string;
  summary: string;
  route: DashboardRoute;
  timestampMs: number;
  riskScore?: number;
  exposureCount?: number;
}

interface CriticalThreatToastBarProps {
  onNavigate: (route: DashboardRoute) => void;
  audioEnabled?: boolean;
  onToggleAudio?: () => void;
  settings?: ThreatAlertSettings;
  onOpenSettings?: () => void;
}

const DISMISSED_STORAGE_PREFIX = 'cg_dismissed_critical_alerts_v1_';
const QUERY_LIMIT = 15;

const SEVERITY_RANK: Record<AlertSeverityLevel, number> = {
  medium: 1,
  high: 2,
  critical: 3,
};

function normalizeSeverity(raw: unknown): AlertSeverityLevel | null {
  if (raw === 'critical' || raw === 'high' || raw === 'medium') return raw;
  return null;
}

function toMillis(value: unknown): number {
  if (value && typeof value === 'object' && 'toMillis' in value) {
    const fn = (value as Timestamp).toMillis;
    if (typeof fn === 'function') {
      try {
        return fn.call(value);
      } catch {
        return 0;
      }
    }
  }
  return 0;
}

function formatRelativeTime(timestampMs: number, nowMs: number): string {
  if (!timestampMs) return 'Active';
  const diffSec = Math.max(0, Math.floor((nowMs - timestampMs) / 1000));
  if (diffSec < 60) return 'Just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

function mapScanTypeMeta(scanType: unknown): { source: string; route: DashboardRoute } {
  switch (scanType) {
    case 'url_scan':
      return { source: 'URL Scanner', route: 'url-scanner' };
    case 'phishing_scan':
      return { source: 'Phishing Detector', route: 'phishing-detector' };
    case 'malware_scan':
      return { source: 'Malware Scanner', route: 'malware-scanner' };
    case 'deepfake_video':
      return { source: 'Video Detector', route: 'video-detector' };
    case 'deepfake_image':
      return { source: 'Image Detector', route: 'image-detector' };
    default:
      return { source: 'Scan Engine', route: 'scan-history' };
  }
}

function matchesSettings(evt: ThreatAlertEvent, settings: ThreatAlertSettings): boolean {
  if (!settings.enabledSources[evt.sourceKey]) return false;
  if (!meetsSeverityThreshold(evt.severity, settings.notificationMinSeverity)) return false;

  if (evt.sourceKey === 'attackSurface') {
    if (typeof evt.exposureCount === 'number' && evt.exposureCount < settings.minExposureCount) {
      return false;
    }
    if (typeof evt.riskScore === 'number' && evt.riskScore < settings.minRiskScore) {
      return false;
    }
  }
  return true;
}

function loadDismissedIds(uid: string): Set<string> {
  try {
    const raw = window.sessionStorage.getItem(`${DISMISSED_STORAGE_PREFIX}${uid}`);
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return new Set(parsed.filter((item): item is string => typeof item === 'string'));
    }
  } catch {
    // Ignore storage read failures in restricted environments
  }
  return new Set();
}

function saveDismissedIds(uid: string, ids: Set<string>): void {
  try {
    const trimmed = Array.from(ids).slice(-100);
    window.sessionStorage.setItem(`${DISMISSED_STORAGE_PREFIX}${uid}`, JSON.stringify(trimmed));
  } catch {
    // Ignore storage write failures
  }
}

function handleListenerError(source: string, err: unknown): void {
  if (isFirestoreOfflineError(err)) return;
  const code =
    err && typeof err === 'object' && 'code' in err
      ? String((err as { code?: unknown }).code || '')
      : '';
  if (code === 'permission-denied' || code === 'failed-precondition') return;
  console.warn(`Threat alert listener (${source}) paused:`, err);
}

const SEVERITY_STYLES: Record<
  AlertSeverityLevel,
  {
    bar: string;
    line: string;
    beaconBox: string;
    beaconPing: string;
    label: string;
    cta: string;
    navBorder: string;
    subtleText: string;
  }
> = {
  critical: {
    bar: 'bg-gradient-to-r from-[#2c0d14] via-[#3d111b] to-[#290e15] border-rose-500/45 shadow-[0_8px_24px_rgba(244,63,94,0.16)]',
    line: 'via-rose-400/80',
    beaconBox: 'bg-rose-500/20 border-rose-400/40 text-rose-300',
    beaconPing: 'bg-rose-500/35',
    label: 'text-rose-300',
    cta: 'bg-rose-500 hover:bg-rose-400 text-white',
    navBorder: 'border-rose-400/25',
    subtleText: 'text-rose-100/80',
  },
  high: {
    bar: 'bg-gradient-to-r from-[#2b1a0a] via-[#3a220c] to-[#26160a] border-amber-500/45 shadow-[0_8px_24px_rgba(245,158,11,0.14)]',
    line: 'via-amber-400/80',
    beaconBox: 'bg-amber-500/20 border-amber-400/40 text-amber-300',
    beaconPing: 'bg-amber-500/30',
    label: 'text-amber-300',
    cta: 'bg-amber-500 hover:bg-amber-400 text-slate-950',
    navBorder: 'border-amber-400/25',
    subtleText: 'text-amber-100/80',
  },
  medium: {
    bar: 'bg-gradient-to-r from-[#09202e] via-[#0b2a3b] to-[#081b28] border-cyan-500/40 shadow-[0_8px_24px_rgba(6,182,212,0.14)]',
    line: 'via-cyan-400/80',
    beaconBox: 'bg-cyan-500/20 border-cyan-400/40 text-cyan-300',
    beaconPing: 'bg-cyan-500/25',
    label: 'text-cyan-300',
    cta: 'bg-cyan-500 hover:bg-cyan-400 text-slate-950',
    navBorder: 'border-cyan-400/25',
    subtleText: 'text-cyan-100/80',
  },
};

export function CriticalThreatToastBar({
  onNavigate,
  audioEnabled = false,
  onToggleAudio,
  settings = DEFAULT_THREAT_ALERT_SETTINGS,
  onOpenSettings,
}: CriticalThreatToastBarProps) {
  const { user } = useAuth();
  const uid = user?.uid ?? null;
  const prefersReducedMotion = useReducedMotion();

  const [agentAlerts, setAgentAlerts] = useState<ThreatAlertEvent[]>([]);
  const [iocAlerts, setIocAlerts] = useState<ThreatAlertEvent[]>([]);
  const [scanAlerts, setScanAlerts] = useState<ThreatAlertEvent[]>([]);
  const [surfaceAlerts, setSurfaceAlerts] = useState<ThreatAlertEvent[]>([]);
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(() =>
    uid ? loadDismissedIds(uid) : new Set(),
  );
  const [activeIndex, setActiveIndex] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const audioEnabledRef = useRef(audioEnabled);
  const settingsRef = useRef(settings);
  const dismissedIdsRef = useRef(dismissedIds);
  const seenIdsRef = useRef<Set<string>>(new Set());
  const initializedSourcesRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    audioEnabledRef.current = audioEnabled;
  }, [audioEnabled]);

  useEffect(() => {
    settingsRef.current = settings;
  }, [settings]);

  useEffect(() => {
    dismissedIdsRef.current = dismissedIds;
  }, [dismissedIds]);

  useEffect(() => {
    setDismissedIds(uid ? loadDismissedIds(uid) : new Set());
    seenIdsRef.current = new Set();
    initializedSourcesRef.current = new Set();
    setActiveIndex(0);
  }, [uid]);

  const registerIncomingAlerts = (sourceKey: string, items: ThreatAlertEvent[]) => {
    if (!initializedSourcesRef.current.has(sourceKey)) {
      initializedSourcesRef.current.add(sourceKey);
      items.forEach((item) => seenIdsRef.current.add(item.id));
      return;
    }

    const currentSettings = settingsRef.current;
    let highestNewAudioSeverity: AlertSeverityLevel | null = null;

    items.forEach((item) => {
      if (!seenIdsRef.current.has(item.id)) {
        seenIdsRef.current.add(item.id);
        if (dismissedIdsRef.current.has(item.id)) return;
        if (!matchesSettings(item, currentSettings)) return;
        if (!meetsAudioThreshold(item.severity, currentSettings.audioMinSeverity)) return;
        if (
          !highestNewAudioSeverity ||
          SEVERITY_RANK[item.severity] > SEVERITY_RANK[highestNewAudioSeverity]
        ) {
          highestNewAudioSeverity = item.severity;
        }
      }
    });

    if (highestNewAudioSeverity && audioEnabledRef.current) {
      playCriticalThreatCue({
        severity: highestNewAudioSeverity,
        cooldownMs: currentSettings.audioCooldownSeconds * 1000,
      });
    }
  };

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 30_000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!uid) {
      setAgentAlerts([]);
      setIocAlerts([]);
      setScanAlerts([]);
      setSurfaceAlerts([]);
      return;
    }

    const unsubs: Unsubscribe[] = [];

    // 1. AgentShield AI open/investigating alerts
    unsubs.push(
      onSnapshot(
        query(collection(db, 'agent_shield_alerts'), where('ownerId', '==', uid), limit(QUERY_LIMIT)),
        (snap) => {
          const items: ThreatAlertEvent[] = [];
          snap.forEach((docSnap) => {
            const data = docSnap.data();
            const severity = normalizeSeverity(data.severity);
            const isActive = data.status === 'open' || data.status === 'investigating';
            if (!severity || !isActive) return;
            const agentName = typeof data.agentName === 'string' ? data.agentName : 'AI Agent';
            items.push({
              id: `agent:${docSnap.id}`,
              sourceKey: 'agentShield',
              source: 'AgentShield AI',
              severity,
              title:
                typeof data.title === 'string' && data.title.trim()
                  ? data.title.trim()
                  : `${severity.toUpperCase()} alert on ${agentName}`,
              summary:
                typeof data.summary === 'string'
                  ? data.summary.trim()
                  : `Autonomous agent "${agentName}" triggered a guardrail alert.`,
              route: 'agentshield',
              timestampMs: toMillis(data.updatedAt) || toMillis(data.createdAt),
            });
          });
          registerIncomingAlerts('agent_shield_alerts', items);
          setAgentAlerts(items);
        },
        (err) => {
          handleListenerError('agent_shield_alerts', err);
          setAgentAlerts([]);
        },
      ),
    );

    // 2. Threat Center IOCs
    unsubs.push(
      onSnapshot(
        query(collection(db, 'threat_indicators'), where('ownerId', '==', uid), limit(QUERY_LIMIT)),
        (snap) => {
          const items: ThreatAlertEvent[] = [];
          snap.forEach((docSnap) => {
            const data = docSnap.data();
            const severity = normalizeSeverity(data.severity);
            if (!severity) return;
            const value = typeof data.value === 'string' ? data.value : 'Unknown indicator';
            const typeLabel =
              typeof data.indicatorType === 'string' ? data.indicatorType.toUpperCase() : 'IOC';
            const category =
              typeof data.category === 'string' ? data.category.replace(/_/g, ' ') : 'threat';
            items.push({
              id: `ioc:${docSnap.id}`,
              sourceKey: 'threatCenter',
              source: 'Threat Center',
              severity,
              title: `${severity.charAt(0).toUpperCase() + severity.slice(1)} ${typeLabel}: ${value}`,
              summary:
                typeof data.notes === 'string' && data.notes.trim()
                  ? data.notes.trim()
                  : `Flagged as ${severity} ${category} indicator in your intelligence feed.`,
              route: 'threat-center',
              timestampMs: toMillis(data.updatedAt) || toMillis(data.createdAt),
            });
          });
          registerIncomingAlerts('threat_indicators', items);
          setIocAlerts(items);
        },
        (err) => {
          handleListenerError('threat_indicators', err);
          setIocAlerts([]);
        },
      ),
    );

    // 3. Core detection scans
    unsubs.push(
      onSnapshot(
        query(collection(db, 'scans'), where('ownerId', '==', uid), limit(QUERY_LIMIT)),
        (snap) => {
          const items: ThreatAlertEvent[] = [];
          snap.forEach((docSnap) => {
            const data = docSnap.data();
            const severity = normalizeSeverity(data.riskLevel);
            if (!severity) return;
            const meta = mapScanTypeMeta(data.scanType);
            const target = typeof data.targetLabel === 'string' ? data.targetLabel : 'target';
            items.push({
              id: `scan:${docSnap.id}`,
              sourceKey: 'coreScans',
              source: meta.source,
              severity,
              title: `${severity.charAt(0).toUpperCase() + severity.slice(1)} detection: ${target}`,
              summary:
                typeof data.summary === 'string' && data.summary.trim()
                  ? data.summary.trim()
                  : `Automated analysis returned a ${severity} risk verdict.`,
              route: meta.route,
              timestampMs: toMillis(data.createdAt),
            });
          });
          registerIncomingAlerts('scans', items);
          setScanAlerts(items);
        },
        (err) => {
          handleListenerError('scans', err);
          setScanAlerts([]);
        },
      ),
    );

    // 4. AttackSurface AI exposure scans
    unsubs.push(
      onSnapshot(
        query(collection(db, 'attacksurface_scans'), where('ownerId', '==', uid), limit(QUERY_LIMIT)),
        (snap) => {
          const items: ThreatAlertEvent[] = [];
          snap.forEach((docSnap) => {
            const data = docSnap.data();
            const criticalCount = typeof data.criticalCount === 'number' ? data.criticalCount : 0;
            const highCount = typeof data.highCount === 'number' ? data.highCount : 0;
            const score =
              typeof data.overallRiskScore === 'number' ? data.overallRiskScore : undefined;
            const exposureCount = criticalCount > 0 ? criticalCount : highCount;
            if (exposureCount <= 0) return;

            const severity: AlertSeverityLevel =
              criticalCount > 0 ? 'critical' : highCount > 0 ? 'high' : 'medium';
            const domain =
              typeof data.rootDomain === 'string' ? data.rootDomain : 'monitored domain';
            items.push({
              id: `eas:${docSnap.id}`,
              sourceKey: 'attackSurface',
              source: 'AttackSurface AI',
              severity,
              title: `${exposureCount} ${severity} exposure${exposureCount === 1 ? '' : 's'} on ${domain}`,
              summary:
                score !== undefined
                  ? `External asset scan recorded risk score ${score}/100 with unresolved findings.`
                  : 'External asset discovery flagged exposure findings.',
              route: 'attacksurface-ai',
              timestampMs: toMillis(data.createdAt),
              riskScore: score,
              exposureCount,
            });
          });
          registerIncomingAlerts('attacksurface_scans', items);
          setSurfaceAlerts(items);
        },
        (err) => {
          handleListenerError('attacksurface_scans', err);
          setSurfaceAlerts([]);
        },
      ),
    );

    return () => {
      unsubs.forEach((unsub) => unsub());
    };
  }, [uid]);

  const visibleAlerts = useMemo(() => {
    const merged = [...agentAlerts, ...iocAlerts, ...scanAlerts, ...surfaceAlerts];
    merged.sort((a, b) => {
      const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (rankDiff !== 0) return rankDiff;
      return b.timestampMs - a.timestampMs;
    });
    return merged.filter((item) => !dismissedIds.has(item.id) && matchesSettings(item, settings));
  }, [agentAlerts, iocAlerts, scanAlerts, surfaceAlerts, dismissedIds, settings]);

  useEffect(() => {
    if (visibleAlerts.length === 0) {
      setActiveIndex(0);
    } else if (activeIndex >= visibleAlerts.length) {
      setActiveIndex(0);
    }
  }, [visibleAlerts.length, activeIndex]);

  const activeAlert = visibleAlerts[activeIndex] ?? null;
  const styles = activeAlert ? SEVERITY_STYLES[activeAlert.severity] : SEVERITY_STYLES.critical;

  const handleDismiss = (id: string) => {
    if (!uid) return;
    setDismissedIds((prev) => {
      const next = new Set(prev);
      next.add(id);
      saveDismissedIds(uid, next);
      return next;
    });
  };

  const handleDismissAll = () => {
    if (!uid) return;
    setDismissedIds((prev) => {
      const next = new Set(prev);
      visibleAlerts.forEach((alert) => next.add(alert.id));
      saveDismissedIds(uid, next);
      return next;
    });
  };

  const handlePrev = () => {
    if (visibleAlerts.length <= 1) return;
    setActiveIndex((prev) => (prev - 1 + visibleAlerts.length) % visibleAlerts.length);
  };

  const handleNext = () => {
    if (visibleAlerts.length <= 1) return;
    setActiveIndex((prev) => (prev + 1) % visibleAlerts.length);
  };

  return (
    <AnimatePresence initial={false}>
      {activeAlert && (
        <motion.div
          key="critical-threat-toast-bar"
          role="alert"
          aria-live="assertive"
          aria-atomic="true"
          initial={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, y: -14 }}
          animate={prefersReducedMotion ? { opacity: 1 } : { opacity: 1, y: 0 }}
          exit={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, y: -14 }}
          transition={{ duration: prefersReducedMotion ? 0.12 : 0.24, ease: [0.16, 1, 0.3, 1] }}
          className={`relative z-20 overflow-hidden border-b px-4 lg:px-8 py-2.5 no-print ${styles.bar}`}
        >
          <div
            aria-hidden="true"
            className={`pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent to-transparent ${styles.line}`}
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0 flex-1">
              <div
                className={`relative flex h-7 w-7 shrink-0 items-center justify-center rounded-md border ${styles.beaconBox}`}
              >
                {!prefersReducedMotion && activeAlert.severity === 'critical' && (
                  <span
                    aria-hidden="true"
                    className={`absolute inset-0 rounded-md animate-ping ${styles.beaconPing}`}
                  />
                )}
                <AlertTriangle className="relative w-4 h-4" />
              </div>

              <AnimatePresence mode="wait" initial={false}>
                <motion.div
                  key={activeAlert.id}
                  initial={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, y: 6 }}
                  animate={prefersReducedMotion ? { opacity: 1 } : { opacity: 1, y: 0 }}
                  exit={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, y: -6 }}
                  transition={{ duration: prefersReducedMotion ? 0.1 : 0.18 }}
                  className="min-w-0 flex-1"
                >
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] leading-none mb-1">
                    <span className={`font-mono font-semibold uppercase tracking-wider ${styles.label}`}>
                      {activeAlert.severity} Threat
                    </span>
                    <span className="text-slate-500">•</span>
                    <span className="font-medium text-slate-100">{activeAlert.source}</span>
                    <span className="text-slate-500">•</span>
                    <span className="font-mono tabular-nums text-slate-300/80">
                      {formatRelativeTime(activeAlert.timestampMs, nowMs)}
                    </span>
                  </div>
                  <p className="text-xs sm:text-[13px] text-white font-medium truncate">
                    {activeAlert.title}
                    <span className={`hidden md:inline font-normal ${styles.subtleText}`}>
                      {' '}— {activeAlert.summary}
                    </span>
                  </p>
                </motion.div>
              </AnimatePresence>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {visibleAlerts.length > 1 && (
                <div
                  className={`flex items-center gap-1 rounded-md border bg-black/25 px-1 py-0.5 text-[11px] font-mono tabular-nums text-slate-100 ${styles.navBorder}`}
                >
                  <button
                    type="button"
                    aria-label="Previous threat alert"
                    onClick={handlePrev}
                    className="p-0.5 text-slate-200/80 hover:text-white cursor-pointer"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                  </button>
                  <span className="px-1">
                    {activeIndex + 1}/{visibleAlerts.length}
                  </span>
                  <button
                    type="button"
                    aria-label="Next threat alert"
                    onClick={handleNext}
                    className="p-0.5 text-slate-200/80 hover:text-white cursor-pointer"
                  >
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}

              <button
                type="button"
                onClick={() => onNavigate(activeAlert.route)}
                className={`inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold rounded-md transition-colors cursor-pointer whitespace-nowrap ${styles.cta}`}
              >
                <span>Investigate</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>

              {visibleAlerts.length > 1 && (
                <button
                  type="button"
                  onClick={handleDismissAll}
                  className="hidden sm:inline-flex px-2 py-1 text-[11px] font-medium text-slate-200/85 hover:text-white underline underline-offset-2 cursor-pointer whitespace-nowrap"
                >
                  Clear all
                </button>
              )}

              {onToggleAudio && (
                <button
                  type="button"
                  aria-label={audioEnabled ? 'Mute alert sounds' : 'Enable alert sounds'}
                  title={audioEnabled ? 'Alert sounds enabled' : 'Enable alert sounds'}
                  onClick={onToggleAudio}
                  className={`p-1 rounded transition-colors cursor-pointer ${
                    audioEnabled
                      ? 'text-cyan-300 bg-cyan-500/15 hover:bg-cyan-500/25'
                      : 'text-slate-200/80 hover:text-white hover:bg-white/10'
                  }`}
                >
                  {audioEnabled ? <Volume2 className="w-4 h-4" /> : <VolumeX className="w-4 h-4" />}
                </button>
              )}

              {onOpenSettings && (
                <button
                  type="button"
                  aria-label="Configure alert thresholds"
                  title="Alert thresholds"
                  onClick={onOpenSettings}
                  className="p-1 text-slate-200/80 hover:text-white hover:bg-white/10 rounded transition-colors cursor-pointer"
                >
                  <SlidersHorizontal className="w-4 h-4" />
                </button>
              )}

              <button
                type="button"
                aria-label="Dismiss threat alert"
                title="Dismiss alert"
                onClick={() => handleDismiss(activeAlert.id)}
                className="p-1 text-slate-200/80 hover:text-white hover:bg-white/10 rounded transition-colors cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
