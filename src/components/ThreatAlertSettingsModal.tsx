import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import { RotateCcw, SlidersHorizontal, Volume2, X } from 'lucide-react';
import { playCriticalThreatCue } from '../utils/threatAlertAudio';
import {
  DEFAULT_THREAT_ALERT_SETTINGS,
  type AlertSeverityLevel,
  type AudioThresholdLevel,
  type ThreatAlertSettings,
  type ThreatAlertSources,
} from '../utils/threatAlertSettings';

interface ThreatAlertSettingsModalProps {
  open: boolean;
  settings: ThreatAlertSettings;
  audioEnabled: boolean;
  onClose: () => void;
  onSave: (next: ThreatAlertSettings, enableAudio?: boolean) => void;
}

const NOTIFICATION_LEVELS: Array<{ id: AlertSeverityLevel; label: string }> = [
  { id: 'critical', label: 'Critical only' },
  { id: 'high', label: 'High & above' },
  { id: 'medium', label: 'Medium & above' },
];

const AUDIO_LEVELS: Array<{ id: AudioThresholdLevel; label: string }> = [
  { id: 'critical', label: 'Critical only' },
  { id: 'high', label: 'High & above' },
  { id: 'medium', label: 'Medium & above' },
  { id: 'off', label: 'Muted' },
];

const SOURCE_OPTIONS: Array<{
  key: keyof ThreatAlertSources;
  label: string;
  description: string;
}> = [
  {
    key: 'agentShield',
    label: 'AgentShield AI',
    description: 'Open & investigating AI agent guardrail alerts',
  },
  {
    key: 'threatCenter',
    label: 'Threat Center (IOCs)',
    description: 'Domains, IPs, URLs, and hashes flagged in your feed',
  },
  {
    key: 'coreScans',
    label: 'Core Detection Scans',
    description: 'URL, phishing, malware, image, and video verdicts',
  },
  {
    key: 'attackSurface',
    label: 'AttackSurface AI',
    description: 'External exposure scans exceeding score & count limits',
  },
];

export function ThreatAlertSettingsModal({
  open,
  settings,
  audioEnabled,
  onClose,
  onSave,
}: ThreatAlertSettingsModalProps) {
  const prefersReducedMotion = useReducedMotion();
  const [draft, setDraft] = useState<ThreatAlertSettings>(settings);

  useEffect(() => {
    if (open) {
      setDraft({
        ...settings,
        audioMinSeverity: audioEnabled ? settings.audioMinSeverity : 'off',
        enabledSources: { ...settings.enabledSources },
      });
    }
  }, [open, settings, audioEnabled]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  const handleToggleSource = (key: keyof ThreatAlertSources) => {
    setDraft((prev) => ({
      ...prev,
      enabledSources: {
        ...prev.enabledSources,
        [key]: !prev.enabledSources[key],
      },
    }));
  };

  const handleTestSound = () => {
    const level = draft.audioMinSeverity === 'off' ? 'critical' : draft.audioMinSeverity;
    playCriticalThreatCue({ severity: level, bypassThrottle: true });
  };

  const handleReset = () => {
    setDraft({
      ...DEFAULT_THREAT_ALERT_SETTINGS,
      enabledSources: { ...DEFAULT_THREAT_ALERT_SETTINGS.enabledSources },
    });
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const shouldEnableAudio = draft.audioMinSeverity !== 'off';
    onSave(draft, shouldEnableAudio);
    onClose();
  };

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="threat-alert-settings-title"
        >
          {/* Backdrop */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: prefersReducedMotion ? 0.08 : 0.18 }}
            onClick={onClose}
            className="absolute inset-0 bg-black/70 backdrop-blur-xs"
            aria-hidden="true"
          />

          {/* Modal Dialog */}
          <motion.form
            onSubmit={handleSubmit}
            initial={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, scale: 0.96, y: 8 }}
            animate={prefersReducedMotion ? { opacity: 1 } : { opacity: 1, scale: 1, y: 0 }}
            exit={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, scale: 0.96, y: 8 }}
            transition={{ duration: prefersReducedMotion ? 0.1 : 0.2, ease: [0.16, 1, 0.3, 1] }}
            className="relative z-10 w-full max-w-xl bg-[#0a1222] border border-[#1f3354] rounded-xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
          >
            {/* Header */}
            <div className="px-6 py-4 border-b border-[#16243d] flex items-center justify-between gap-4 shrink-0">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 flex items-center justify-center shrink-0">
                  <SlidersHorizontal className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <h2
                    id="threat-alert-settings-title"
                    className="text-base font-semibold text-white truncate"
                  >
                    Threat Alert Thresholds
                  </h2>
                  <p className="text-xs text-slate-400 truncate">
                    Configure notification bar triggers and futuristic audio cue limits.
                  </p>
                </div>
              </div>
              <button
                type="button"
                aria-label="Close alert settings"
                onClick={onClose}
                className="p-1.5 text-slate-400 hover:text-white hover:bg-white/10 rounded-md transition-colors cursor-pointer shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Body */}
            <div className="px-6 py-5 space-y-6 overflow-y-auto">
              {/* Notification Bar Severity Threshold */}
              <div className="space-y-2.5">
                <div>
                  <label className="text-xs font-semibold text-slate-200 block">
                    Notification Bar Minimum Severity
                  </label>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    Show threat events at or above this severity in the top banner.
                  </p>
                </div>
                <div className="grid grid-cols-3 gap-1.5 p-1 bg-[#060c18] border border-[#16243d] rounded-lg">
                  {NOTIFICATION_LEVELS.map((opt) => {
                    const active = draft.notificationMinSeverity === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() =>
                          setDraft((prev) => ({ ...prev, notificationMinSeverity: opt.id }))
                        }
                        className={`px-2.5 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                          active
                            ? opt.id === 'critical'
                              ? 'bg-rose-600 text-white'
                              : opt.id === 'high'
                                ? 'bg-amber-600 text-white'
                                : 'bg-cyan-600 text-white'
                            : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Audio Alert Severity Threshold */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <label className="text-xs font-semibold text-slate-200 block">
                      Audio Alert Cue Threshold
                    </label>
                    <p className="text-[11px] text-slate-400 mt-0.5">
                      Trigger sound cues for newly arriving threats matching this level.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleTestSound}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-cyan-200 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    <Volume2 className="w-3.5 h-3.5" />
                    <span>Test sound</span>
                  </button>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 p-1 bg-[#060c18] border border-[#16243d] rounded-lg">
                  {AUDIO_LEVELS.map((opt) => {
                    const active = draft.audioMinSeverity === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() =>
                          setDraft((prev) => ({ ...prev, audioMinSeverity: opt.id }))
                        }
                        className={`px-2 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                          active
                            ? opt.id === 'off'
                              ? 'bg-slate-700 text-white'
                              : 'bg-cyan-600 text-white'
                            : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Numeric Threshold Sliders */}
              <div className="pt-4 border-t border-[#16243d] space-y-4">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <label htmlFor="threshold-risk-score" className="font-medium text-slate-200">
                      Minimum AttackSurface Risk Score
                    </label>
                    <span className="font-mono tabular-nums text-cyan-300 font-semibold">
                      {draft.minRiskScore} / 100
                    </span>
                  </div>
                  <input
                    id="threshold-risk-score"
                    type="range"
                    min={0}
                    max={100}
                    step={5}
                    value={draft.minRiskScore}
                    onChange={(e) =>
                      setDraft((prev) => ({ ...prev, minRiskScore: Number(e.target.value) }))
                    }
                    className="w-full accent-cyan-400 cursor-pointer"
                  />
                  <p className="text-[11px] text-slate-500">
                    Ignore AttackSurface scans scoring below this threshold.
                  </p>
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <label htmlFor="threshold-exposures" className="font-medium text-slate-200">
                      Minimum Exposure Count
                    </label>
                    <span className="font-mono tabular-nums text-cyan-300 font-semibold">
                      {draft.minExposureCount} finding{draft.minExposureCount === 1 ? '' : 's'}
                    </span>
                  </div>
                  <input
                    id="threshold-exposures"
                    type="range"
                    min={1}
                    max={20}
                    step={1}
                    value={draft.minExposureCount}
                    onChange={(e) =>
                      setDraft((prev) => ({ ...prev, minExposureCount: Number(e.target.value) }))
                    }
                    className="w-full accent-cyan-400 cursor-pointer"
                  />
                  <p className="text-[11px] text-slate-500">
                    Minimum flagged exposures required on a domain scan to trigger an alert.
                  </p>
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <label htmlFor="threshold-cooldown" className="font-medium text-slate-200">
                      Audio Alert Cooldown
                    </label>
                    <span className="font-mono tabular-nums text-cyan-300 font-semibold">
                      {draft.audioCooldownSeconds}s
                    </span>
                  </div>
                  <input
                    id="threshold-cooldown"
                    type="range"
                    min={1}
                    max={60}
                    step={1}
                    value={draft.audioCooldownSeconds}
                    onChange={(e) =>
                      setDraft((prev) => ({
                        ...prev,
                        audioCooldownSeconds: Number(e.target.value),
                      }))
                    }
                    className="w-full accent-cyan-400 cursor-pointer"
                  />
                  <p className="text-[11px] text-slate-500">
                    Minimum delay between consecutive sound cues during rapid alert bursts.
                  </p>
                </div>
              </div>

              {/* Active Threat Sources */}
              <div className="pt-4 border-t border-[#16243d] space-y-2.5">
                <p className="text-xs font-semibold text-slate-200">Monitored Alert Sources</p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {SOURCE_OPTIONS.map((src) => {
                    const checked = draft.enabledSources[src.key];
                    return (
                      <button
                        key={src.key}
                        type="button"
                        aria-pressed={checked}
                        onClick={() => handleToggleSource(src.key)}
                        className={`text-left p-3 rounded-lg border transition-colors cursor-pointer ${
                          checked
                            ? 'bg-cyan-500/10 border-cyan-500/35 text-white'
                            : 'bg-[#060c18] border-[#16243d] text-slate-400 hover:border-[#243859]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-medium">{src.label}</span>
                          <span
                            className={`text-[10px] font-mono uppercase ${
                              checked ? 'text-cyan-300' : 'text-slate-500'
                            }`}
                          >
                            {checked ? 'On' : 'Off'}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-400 mt-1 leading-snug">
                          {src.description}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Footer */}
            <div className="px-6 py-4 border-t border-[#16243d] bg-[#080f1d] flex flex-wrap items-center justify-between gap-3 shrink-0">
              <button
                type="button"
                onClick={handleReset}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-400 hover:text-white transition-colors cursor-pointer whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Reset defaults</span>
              </button>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-white border border-[#243859] rounded-md transition-colors cursor-pointer whitespace-nowrap"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                >
                  Save settings
                </button>
              </div>
            </div>
          </motion.form>
        </div>
      )}
    </AnimatePresence>
  );
}
