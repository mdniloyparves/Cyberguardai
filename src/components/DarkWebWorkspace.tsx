import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import { motion, useReducedMotion } from 'framer-motion';
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  EyeOff,
  Globe,
  KeyRound,
  Mail,
  Play,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Users,
} from 'lucide-react';
import {
  buildSampleDomainIntel,
  createDefaultDarkWebAlertChannels,
  createSeedWatchlist,
  extractDomainFromDarkWebTarget,
  normalizeDarkWebTarget,
  runDarkWebScan,
  type DarkWebAlertChannels,
  type DarkWebBreachRecord,
  type DarkWebDomainIntel,
  type DarkWebScanSummary,
  type DarkWebSeverity,
  type DarkWebWatchItem,
  type DarkWebWatchItemType,
} from '../../shared/darkWeb';
import { DarkWebDomainIntelWidget } from './DarkWebDomainIntelWidget';
import { DarkWebTrendsChart } from './DarkWebTrendsChart';
import { useAuth } from '../contexts/AuthContext';
import {
  getDarkWebAuthHeader,
  getDarkWebWatchlistConfig,
  saveDarkWebWatchlistConfig,
  writeDarkWebAuditLog,
} from '../services/darkWebService';

export interface DarkWebWorkspaceProps {
  mode: 'demo' | 'live';
  planLabel?: string;
  limitLabel?: string;
  autoDemoOnMount?: boolean;
}

const SCAN_STAGES = [
  'Querying RedLine, LummaC2 & Raccoon stealer log indexes...',
  'Scanning dark web paste sites and underground combo lists...',
  'Inspecting Telegram leak channels for API keys & VIP credentials...',
  'Computing exposure risk score & masking discovered secrets...',
];

const SEVERITY_TEXT: Record<DarkWebSeverity, string> = {
  Critical: 'text-[#EF4444]',
  High: 'text-amber-400',
  Medium: 'text-[#06B6D4]',
};

function ExposureRiskGauge({
  score,
  label,
  criticalCount = 0,
  scanning = false,
}: {
  score: number;
  label: string;
  criticalCount?: number;
  scanning?: boolean;
}) {
  const reducedMotion = useReducedMotion();
  const uid = useId().replace(/:/g, '');
  const gradId = `dw-gauge-grad-${uid}`;
  const glowId = `dw-gauge-glow-${uid}`;

  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = 58;
  const cx = 75;
  const cy = 78;
  const circumference = Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const isCritical = !scanning && (clamped >= 80 || criticalCount > 0);
  const strokeColor =
    clamped >= 80 ? '#EF4444' : clamped >= 60 ? '#F59E0B' : clamped >= 40 ? '#8B5CF6' : '#06B6D4';
  const gradStart =
    clamped >= 80 ? '#F59E0B' : clamped >= 60 ? '#8B5CF6' : clamped >= 40 ? '#06B6D4' : '#10B981';
  const gradEnd =
    clamped >= 80 ? '#DC2626' : clamped >= 60 ? '#F59E0B' : clamped >= 40 ? '#8B5CF6' : '#06B6D4';

  const [displayScore, setDisplayScore] = useState(clamped);
  const prevScoreRef = useRef(0);

  useEffect(() => {
    if (reducedMotion || scanning) {
      setDisplayScore(clamped);
      prevScoreRef.current = clamped;
      return;
    }
    const startVal = prevScoreRef.current;
    const delta = clamped - startVal;
    const duration = 900;
    const startTime = performance.now();
    let rafId = 0;

    const tick = (now: number) => {
      const progress = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplayScore(Math.round(startVal + delta * eased));
      if (progress < 1) {
        rafId = requestAnimationFrame(tick);
      } else {
        prevScoreRef.current = clamped;
      }
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [clamped, reducedMotion, scanning]);

  // Synchronized tip position along the semicircle arc
  const activeRatio = scanning ? 0.35 : displayScore / 100;
  const theta = Math.PI * (1 - Math.max(0, Math.min(1, activeRatio)));
  const tipX = cx + radius * Math.cos(theta);
  const tipY = cy - radius * Math.sin(theta);

  // Subtle precision tick marks at 0, 25, 50, 75, 100
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((t) => {
    const a = Math.PI * (1 - t);
    return {
      key: t,
      x1: cx + (radius - 10) * Math.cos(a),
      y1: cy - (radius - 10) * Math.sin(a),
      x2: cx + (radius - 7) * Math.cos(a),
      y2: cy - (radius - 7) * Math.sin(a),
    };
  });

  const arcPath = `M 17 78 A 58 58 0 0 1 133 78`;

  return (
    <div className="relative flex flex-col items-center justify-center gap-2 py-1">
      {/* Ambient pulsing glow halo when critical leaks are detected */}
      {isCritical && !reducedMotion && (
        <motion.div
          aria-hidden="true"
          className="pointer-events-none absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-44 h-24 rounded-full bg-[#EF4444]/20 blur-2xl"
          animate={{ opacity: [0.35, 0.8, 0.35], scale: [0.95, 1.08, 0.95] }}
          transition={{ duration: 2.1, repeat: Infinity, ease: 'easeInOut' }}
        />
      )}

      <svg
        viewBox="0 0 150 98"
        className="relative w-full max-w-[220px] overflow-visible"
        aria-label={`Exposure risk score ${clamped} out of 100${criticalCount > 0 ? `, ${criticalCount} critical leaks detected` : ''}`}
      >
        <defs>
          <linearGradient id={gradId} x1="0%" y1="100%" x2="100%" y2="0%">
            <stop offset="0%" stopColor={gradStart} />
            <stop offset="100%" stopColor={gradEnd} />
          </linearGradient>
          <filter id={glowId} x="-35%" y="-35%" width="170%" height="170%">
            <feGaussianBlur stdDeviation="3.2" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Base track */}
        <path
          d={arcPath}
          fill="none"
          stroke="#1E293B"
          strokeWidth="12"
          strokeLinecap="round"
        />

        {/* Subtle inner tick marks */}
        {ticks.map((tk) => (
          <line
            key={tk.key}
            x1={tk.x1}
            y1={tk.y1}
            x2={tk.x2}
            y2={tk.y2}
            stroke="#334155"
            strokeWidth="1.25"
            strokeLinecap="round"
          />
        ))}

        {/* Pulsing outer glow arc when critical leaks are active */}
        {isCritical && !reducedMotion && (
          <motion.path
            d={arcPath}
            fill="none"
            stroke="#EF4444"
            strokeWidth="15"
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: circumference, opacity: 0 }}
            animate={{
              strokeDashoffset: offset,
              opacity: [0.18, 0.52, 0.18],
            }}
            transition={{
              strokeDashoffset: { duration: 0.95, ease: [0.16, 1, 0.3, 1] },
              opacity: { duration: 1.9, repeat: Infinity, ease: 'easeInOut' },
            }}
            style={{ filter: `url(#${glowId})` }}
          />
        )}

        {/* Primary animated gradient stroke */}
        <motion.path
          d={arcPath}
          fill="none"
          stroke={`url(#${gradId})`}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={
            scanning && !reducedMotion
              ? {
                  strokeDashoffset: [
                    circumference * 0.82,
                    circumference * 0.25,
                    circumference * 0.82,
                  ],
                }
              : { strokeDashoffset: offset }
          }
          transition={
            scanning && !reducedMotion
              ? { duration: 1.5, repeat: Infinity, ease: 'easeInOut' }
              : reducedMotion
                ? { duration: 0 }
                : { duration: 0.95, ease: [0.16, 1, 0.3, 1] }
          }
          style={isCritical ? { filter: `url(#${glowId})` } : undefined}
        />

        {/* Animated tip beacon & expanding critical pulse ring */}
        {!scanning && (
          <g>
            {isCritical && !reducedMotion && (
              <motion.circle
                cx={tipX}
                cy={tipY}
                r={5.5}
                fill="none"
                stroke="#EF4444"
                strokeWidth="2"
                initial={{ r: 5, opacity: 0.85 }}
                animate={{ r: [5, 13], opacity: [0.85, 0] }}
                transition={{ duration: 1.5, repeat: Infinity, ease: 'easeOut' }}
              />
            )}
            <circle
              cx={tipX}
              cy={tipY}
              r={4}
              fill="#070B14"
              stroke={strokeColor}
              strokeWidth="2.5"
            />
          </g>
        )}

        {/* Score readout */}
        <text
          x={cx}
          y={63}
          textAnchor="middle"
          className="fill-white font-mono text-[28px] font-semibold tabular-nums"
        >
          {scanning ? '—' : displayScore}
        </text>
        <text
          x={cx}
          y={82}
          textAnchor="middle"
          style={{ fill: scanning ? '#06B6D4' : strokeColor }}
          className="font-mono text-[10.5px] font-medium uppercase tracking-wider"
        >
          {scanning ? 'Scanning...' : `${label} Risk`}
        </text>
      </svg>

      {isCritical && (
        <motion.div
          animate={reducedMotion ? undefined : { opacity: [0.8, 1, 0.8] }}
          transition={
            reducedMotion ? undefined : { duration: 1.8, repeat: Infinity, ease: 'easeInOut' }
          }
          className="relative inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#EF4444]/40 bg-[#EF4444]/12 text-[10.5px] font-mono uppercase tracking-wider text-red-300"
        >
          <span className="relative flex h-2 w-2" aria-hidden="true">
            {!reducedMotion && (
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#EF4444] opacity-75" />
            )}
            <span className="relative inline-flex rounded-full h-2 w-2 bg-[#EF4444]" />
          </span>
          <span>
            {criticalCount > 0
              ? `${criticalCount} Critical ${criticalCount === 1 ? 'Leak' : 'Leaks'} Open`
              : 'Critical Exposure Detected'}
          </span>
        </motion.div>
      )}
    </div>
  );
}

export function DarkWebWorkspace({
  mode,
  planLabel = 'Live Demo',
  limitLabel,
  autoDemoOnMount = false,
}: DarkWebWorkspaceProps) {
  const { user } = useAuth();
  const [queryInput, setQueryInput] = useState('acme-corp.io');
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanStageIdx, setScanStageIdx] = useState(0);
  const [summary, setSummary] = useState<DarkWebScanSummary>(() => runDarkWebScan('acme-corp.io'));
  const [domainIntel, setDomainIntel] = useState<DarkWebDomainIntel>(() =>
    buildSampleDomainIntel('acme-corp.io'),
  );
  const [whoisLoading, setWhoisLoading] = useState(false);
  const [whoisError, setWhoisError] = useState<string | null>(null);

  const [tableSearch, setTableSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'All' | DarkWebSeverity>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | DarkWebBreachRecord['status']>('All');

  const [watchlist, setWatchlist] = useState<DarkWebWatchItem[]>(() => createSeedWatchlist());
  const [alertChannels, setAlertChannels] = useState<DarkWebAlertChannels>(() =>
    createDefaultDarkWebAlertChannels(),
  );
  const [newWatchType, setNewWatchType] = useState<DarkWebWatchItemType>('domain');
  const [newWatchValue, setNewWatchValue] = useState('');
  const [watchNotice, setWatchNotice] = useState<string | null>(null);

  const autoRanRef = useRef(false);

  useEffect(() => {
    if (mode !== 'live' || !user?.uid) return;
    let cancelled = false;
    void getDarkWebWatchlistConfig(user.uid).then((loaded) => {
      if (!cancelled) {
        setWatchlist(loaded.items);
        setAlertChannels(loaded.alertChannels);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [mode, user?.uid]);

  const fetchDomainIntel = async (rawTarget: string) => {
    const domain = extractDomainFromDarkWebTarget(rawTarget) ?? 'acme-corp.io';
    setWhoisError(null);

    if (mode !== 'live' || !user?.uid || domain === 'acme-corp.io') {
      setWhoisLoading(true);
      await new Promise((r) => window.setTimeout(r, 180));
      setDomainIntel(buildSampleDomainIntel(domain));
      setWhoisLoading(false);
      return;
    }

    setWhoisLoading(true);
    try {
      const authHeader = await getDarkWebAuthHeader();
      const res = await fetch('/api/darkweb/whois', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeader },
        body: JSON.stringify({ target: domain }),
      });
      if (!res.ok) {
        const fallback = buildSampleDomainIntel(domain);
        setDomainIntel(fallback);
        setWhoisError('Live WHOIS lookup unavailable right now — showing sandbox preview.');
        return;
      }
      const data = (await res.json()) as { intel?: DarkWebDomainIntel };
      if (data.intel) {
        setDomainIntel(data.intel);
      } else {
        setDomainIntel(buildSampleDomainIntel(domain));
      }
    } catch {
      setDomainIntel(buildSampleDomainIntel(domain));
      setWhoisError('Unable to reach WHOIS service — showing sandbox preview.');
    } finally {
      setWhoisLoading(false);
    }
  };

  const executeScan = async (rawTarget: string) => {
    const check = normalizeDarkWebTarget(rawTarget);
    if (!check.ok) {
      setScanError(check.error);
      return;
    }

    setScanError(null);
    setQueryInput(check.target);
    setScanning(true);
    setScanStageIdx(0);

    const whoisPromise = fetchDomainIntel(check.target);

    for (let i = 1; i < SCAN_STAGES.length; i += 1) {
      await new Promise((r) => window.setTimeout(r, 260));
      setScanStageIdx(i);
    }

    let result = runDarkWebScan(check.target);
    if (mode === 'live' && user?.uid) {
      try {
        const authHeader = await getDarkWebAuthHeader();
        const res = await fetch('/api/darkweb/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...authHeader },
          body: JSON.stringify({ target: check.target }),
        });
        if (res.ok) {
          const data = (await res.json()) as { result?: DarkWebScanSummary };
          if (data.result) result = data.result;
        }
      } catch {
        // Fallback already computed deterministically
      }
      void writeDarkWebAuditLog({
        ownerId: user.uid,
        actorEmail: user.email || '',
        eventType: 'darkweb_scan_executed',
        targetResource: check.target,
        details: `Scanned ${check.targetType} ${check.target} (riskScore=${result.riskScore}, breaches=${result.breaches.length}).`,
      });
    }

    await Promise.all([whoisPromise, new Promise((r) => window.setTimeout(r, 200))]);
    setSummary(result);
    setScanning(false);
  };

  useEffect(() => {
    if (autoDemoOnMount && !autoRanRef.current) {
      autoRanRef.current = true;
      void executeScan('acme-corp.io');
    }
  }, [autoDemoOnMount]);

  const handleToggleBreachStatus = (breachId: string) => {
    setSummary((prev) => {
      const nextBreaches = prev.breaches.map((b) =>
        b.id === breachId
          ? {
              ...b,
              status:
                b.status === 'Resolved'
                  ? ('Password Reset Required' as const)
                  : ('Resolved' as const),
            }
          : b,
      );
      const target = nextBreaches.find((b) => b.id === breachId);
      if (mode === 'live' && user?.uid && target) {
        void writeDarkWebAuditLog({
          ownerId: user.uid,
          actorEmail: user.email || '',
          eventType: 'darkweb_breach_resolved',
          targetResource: target.employeeEmail,
          details: `Marked ${target.source} finding as ${target.status}.`,
        });
      }
      return { ...prev, breaches: nextBreaches };
    });
  };

  const persistWatchlist = async (
    nextItems: DarkWebWatchItem[],
    nextChannels: DarkWebAlertChannels,
    details: string,
  ) => {
    setWatchlist(nextItems);
    setAlertChannels(nextChannels);
    setWatchNotice(details);
    if (mode === 'live' && user?.uid) {
      try {
        await saveDarkWebWatchlistConfig({
          uid: user.uid,
          email: user.email || '',
          items: nextItems,
          alertChannels: nextChannels,
          details,
        });
      } catch {
        setWatchNotice(`${details} (saved locally; verify session to sync).`);
      }
    }
  };

  const handleAddWatchItem = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newWatchValue.trim();
    if (!clean) {
      setWatchNotice('Enter a domain, executive email, or brand keyword to monitor.');
      return;
    }
    if (newWatchType === 'domain' || newWatchType === 'email') {
      const check = normalizeDarkWebTarget(clean);
      if (!check.ok || check.targetType !== newWatchType) {
        setWatchNotice(
          newWatchType === 'email'
            ? 'Enter a valid executive email address.'
            : 'Enter a valid corporate domain name.',
        );
        return;
      }
    }
    if (watchlist.some((w) => w.value.toLowerCase() === clean.toLowerCase())) {
      setWatchNotice(`"${clean}" is already on your watchlist.`);
      return;
    }
    const item: DarkWebWatchItem = {
      id: `dw-w-${Date.now()}`,
      type: newWatchType,
      value: clean,
      addedAtIso: new Date().toISOString(),
      lastCheckedLabel: 'Just added',
      hitsCount: 0,
    };
    setNewWatchValue('');
    await persistWatchlist(
      [item, ...watchlist].slice(0, 30),
      alertChannels,
      `Added ${newWatchType} "${clean}" to 24/7 watchlist.`,
    );
  };

  const handleRemoveWatchItem = async (item: DarkWebWatchItem) => {
    await persistWatchlist(
      watchlist.filter((w) => w.id !== item.id),
      alertChannels,
      `Removed "${item.value}" from watchlist.`,
    );
  };

  const handleToggleChannel = async (key: keyof DarkWebAlertChannels, label: string) => {
    const next = { ...alertChannels, [key]: !alertChannels[key] };
    await persistWatchlist(
      watchlist,
      next,
      `${label} ${next[key] ? 'enabled' : 'disabled'}.`,
    );
  };

  const filteredBreaches = useMemo(() => {
    const q = tableSearch.trim().toLowerCase();
    return summary.breaches.filter((row) => {
      if (severityFilter !== 'All' && row.severity !== severityFilter) return false;
      if (statusFilter !== 'All' && row.status !== statusFilter) return false;
      if (!q) return true;
      return (
        row.source.toLowerCase().includes(q) ||
        row.employeeEmail.toLowerCase().includes(q) ||
        row.forumChannel.toLowerCase().includes(q) ||
        row.exposedDataTypes.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [summary.breaches, tableSearch, severityFilter, statusFilter]);

  return (
    <div className="space-y-6 text-slate-100">
      {/* Instant Breach Scanner Bar */}
      <div className="bg-[#111827] border border-purple-500/35 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <p className="text-xs font-mono text-[#8B5CF6]">
              Instant Breach Scanner &middot; {planLabel}
            </p>
            <h2 className="text-lg font-semibold text-white">
              Search stealer logs, paste sites &amp; dark web forums
            </h2>
            <p className="text-xs text-slate-400">
              Enter any corporate domain or employee email to reveal masked leaked passwords,
              exposed API keys, and remediation steps.
            </p>
          </div>
          <button
            type="button"
            disabled={scanning}
            onClick={() => void executeScan('acme-corp.io')}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold bg-[#8B5CF6] hover:bg-violet-500 text-white rounded-lg transition-colors cursor-pointer shrink-0 disabled:opacity-60 whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{scanning ? 'Scanning...' : 'Try Live Demo'}</span>
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void executeScan(queryInput);
          }}
          className="flex flex-col sm:flex-row gap-2.5"
        >
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              aria-label="Corporate domain or email address"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="company.com or executive@company.com"
              className="w-full pl-10 pr-4 py-2.5 text-sm bg-[#070B14] border border-slate-700 rounded-lg text-white font-mono outline-none focus:border-[#8B5CF6]"
            />
          </div>
          <button
            type="submit"
            disabled={scanning}
            className="px-6 py-2.5 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#070B14] rounded-lg transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            {scanning ? 'Scanning Dark Web...' : 'Scan Now'}
          </button>
        </form>

        {scanError && (
          <p className="text-xs text-[#EF4444] flex items-center gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            <span>{scanError}</span>
          </p>
        )}

        {scanning && (
          <div className="p-3.5 rounded-lg bg-[#070B14] border border-purple-500/40 space-y-2">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-[#06B6D4]">{SCAN_STAGES[scanStageIdx]}</span>
              <span className="text-[#8B5CF6] tabular-nums">
                {Math.round(((scanStageIdx + 1) / SCAN_STAGES.length) * 100)}%
              </span>
            </div>
            <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-[#8B5CF6] to-[#06B6D4] transition-all duration-300"
                style={{ width: `${((scanStageIdx + 1) / SCAN_STAGES.length) * 100}%` }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Exposure Risk Score Gauge & 4 KPI Cards */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {(() => {
          const openCriticalCount = summary.breaches.filter(
            (b) => b.severity === 'Critical' && b.status !== 'Resolved',
          ).length;
          const cardCritical = !scanning && (openCriticalCount > 0 || summary.riskScore >= 80);
          return (
            <div
              className={`xl:col-span-4 bg-[#111827] border rounded-xl p-5 flex flex-col justify-between gap-3 transition-shadow duration-500 ${
                cardCritical
                  ? 'border-[#EF4444]/45 shadow-[0_0_24px_rgba(239,68,68,0.12)]'
                  : 'border-slate-800'
              }`}
            >
              <div>
                <p className="text-xs font-mono text-[#8B5CF6]">Exposure Risk Score</p>
                <p className="text-sm font-semibold text-white truncate">{summary.target}</p>
                <p className="text-[11px] text-slate-400">
                  {summary.targetType === 'domain' ? 'Corporate Domain' : 'Email Address'} &middot;{' '}
                  {summary.breaches.length} exposures indexed
                </p>
              </div>
              <ExposureRiskGauge
                score={summary.riskScore}
                label={summary.riskLabel}
                criticalCount={openCriticalCount}
                scanning={scanning}
              />
            </div>
          );
        })()}

        <div className="xl:col-span-8 grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Total Compromised Accounts</span>
              <Users className="w-4 h-4 text-[#EF4444]" />
            </div>
            <p className="text-2xl font-semibold text-[#EF4444] font-mono tabular-nums">
              {summary.totalCompromisedAccounts}
            </p>
            <p className="text-[11px] text-slate-400 font-mono">
              {limitLabel ?? 'Active breach intelligence window'}
            </p>
          </div>

          <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Leaked Passwords</span>
              <EyeOff className="w-4 h-4 text-[#8B5CF6]" />
            </div>
            <p className="text-2xl font-semibold text-white font-mono tabular-nums">
              {summary.leakedPasswords}
            </p>
            <p className="text-[11px] text-slate-400 font-mono">
              Masked preview: <span className="text-[#8B5CF6]">pa****24</span>
            </p>
          </div>

          <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Exposed API Keys</span>
              <KeyRound className="w-4 h-4 text-[#06B6D4]" />
            </div>
            <p className="text-2xl font-semibold text-[#06B6D4] font-mono tabular-nums">
              {summary.exposedApiKeys}
            </p>
            <p className="text-[11px] text-slate-400 font-mono">
              Paste sites &amp; stealer logs checked
            </p>
          </div>

          <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Credit Card / PII Leaks</span>
              <ShieldAlert className="w-4 h-4 text-amber-400" />
            </div>
            <p className="text-2xl font-semibold text-amber-400 font-mono tabular-nums">
              {summary.piiCardLeaks}
            </p>
            <p className="text-[11px] text-slate-400 font-mono">
              BIN lists, phone &amp; billing records
            </p>
          </div>
        </div>
      </div>

      {/* WHOIS & Domain Intelligence Lookup Widget */}
      <DarkWebDomainIntelWidget
        intel={domainIntel}
        loading={whoisLoading}
        error={whoisError}
        onRefresh={() => void fetchDomainIntel(summary.target)}
      />

      {/* 30-Day Breach Trends & Credential Leak Volume */}
      <DarkWebTrendsChart summary={summary} />

      {/* Breach Timeline & Source Intelligence Table */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Breach Timeline &amp; Source Intelligence ({filteredBreaches.length})
            </h3>
            <p className="text-xs text-slate-400">
              Secrets are strictly masked. Click any row status button to mark remediation progress.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              aria-label="Search breach records"
              value={tableSearch}
              onChange={(e) => setTableSearch(e.target.value)}
              placeholder="Filter email or source..."
              className="px-3 py-1.5 text-xs bg-[#070B14] border border-slate-700 rounded-md text-white outline-none focus:border-[#8B5CF6]"
            />
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as 'All' | DarkWebSeverity)}
              className="px-2.5 py-1.5 text-xs bg-[#070B14] border border-slate-700 rounded-md text-slate-200 outline-none focus:border-[#8B5CF6]"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
            </select>
            <select
              aria-label="Filter by action status"
              value={statusFilter}
              onChange={(e) =>
                setStatusFilter(e.target.value as 'All' | DarkWebBreachRecord['status'])
              }
              className="px-2.5 py-1.5 text-xs bg-[#070B14] border border-slate-700 rounded-md text-slate-200 outline-none focus:border-[#8B5CF6]"
            >
              <option value="All">All Statuses</option>
              <option value="Password Reset Required">Reset Required</option>
              <option value="Resolved">Resolved</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Breach Source</th>
                <th className="py-2.5 pr-4 font-medium">Compromised Email</th>
                <th className="py-2.5 pr-4 font-medium">Exposed Data &amp; Secret</th>
                <th className="py-2.5 pr-4 font-medium">Discovered</th>
                <th className="py-2.5 pr-4 font-medium">Severity</th>
                <th className="py-2.5 text-right font-medium">Action Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredBreaches.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-400">
                    No breach records match the active filters.
                  </td>
                </tr>
              ) : (
                filteredBreaches.map((row) => (
                  <tr key={row.id} className="hover:bg-[#070B14]/70 transition-colors">
                    <td className="py-3 pr-4">
                      <p className="text-white font-medium">{row.source}</p>
                      <p className="text-[11px] font-mono text-slate-400">{row.forumChannel}</p>
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-200 whitespace-nowrap">
                      {row.employeeEmail}
                    </td>
                    <td className="py-3 pr-4">
                      <p className="text-slate-300 text-[11px]">
                        {row.exposedDataTypes.join(' · ')}
                      </p>
                      <p className="font-mono text-[11px] text-[#8B5CF6]">{row.maskedSecret}</p>
                    </td>
                    <td className="py-3 pr-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {row.discoveredDate}
                    </td>
                    <td
                      className={`py-3 pr-4 font-mono font-medium whitespace-nowrap ${SEVERITY_TEXT[row.severity]}`}
                    >
                      {row.severity}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleToggleBreachStatus(row.id)}
                        className={`text-[11px] font-medium px-2.5 py-1 rounded border transition-colors cursor-pointer ${
                          row.status === 'Resolved'
                            ? 'text-[#06B6D4] border-[#06B6D4]/40 hover:bg-cyan-500/10'
                            : 'text-[#EF4444] border-[#EF4444]/40 hover:bg-red-500/10'
                        }`}
                      >
                        {row.status === 'Resolved' ? 'Resolved' : 'Password Reset Required'}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Remediation Guide + Continuous Watchlist & Real-Time Alerts */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Remediation Checklist */}
        <div className="xl:col-span-5 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-[#06B6D4]">
              <ShieldCheck className="w-4 h-4" />
              <h3 className="text-sm font-semibold text-white">Remediation Playbook</h3>
            </div>
            <p className="text-xs text-slate-400">
              Prioritized actions for {summary.target} based on discovered exposures.
            </p>
          </div>
          <ol className="space-y-3">
            {summary.remediationSteps.map((step, i) => (
              <li key={step} className="flex items-start gap-3 text-xs text-slate-200 leading-relaxed">
                <span className="font-mono text-[11px] text-[#8B5CF6] font-semibold mt-0.5 tabular-nums shrink-0">
                  0{i + 1}.
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </div>

        {/* Continuous Watchlist & Alert Channels */}
        <div className="xl:col-span-7 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="space-y-0.5">
              <div className="flex items-center gap-2 text-[#8B5CF6]">
                <Bell className="w-4 h-4" />
                <h3 className="text-sm font-semibold text-white">
                  Continuous Watchlist &amp; Real-Time Alerts ({watchlist.length})
                </h3>
              </div>
              <p className="text-xs text-slate-400">
                Monitor domains, VIP executive emails, and brand keywords around the clock.
              </p>
            </div>
          </div>

          {/* Add Watch Item Form */}
          <form onSubmit={(e) => void handleAddWatchItem(e)} className="flex flex-col sm:flex-row gap-2">
            <select
              aria-label="Watchlist item type"
              value={newWatchType}
              onChange={(e) => setNewWatchType(e.target.value as DarkWebWatchItemType)}
              className="px-3 py-2 text-xs bg-[#070B14] border border-slate-700 rounded-md text-slate-200 outline-none focus:border-[#8B5CF6]"
            >
              <option value="domain">Domain</option>
              <option value="email">Executive Email</option>
              <option value="keyword">Brand Keyword</option>
            </select>
            <input
              type="text"
              value={newWatchValue}
              onChange={(e) => setNewWatchValue(e.target.value)}
              placeholder={
                newWatchType === 'email'
                  ? 'ceo@company.com'
                  : newWatchType === 'keyword'
                    ? 'Company internal token'
                    : 'subsidiary.company.com'
              }
              className="flex-1 px-3 py-2 text-xs bg-[#070B14] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#8B5CF6]"
            />
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold bg-[#8B5CF6] hover:bg-violet-500 text-white rounded-md cursor-pointer shrink-0 whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Target</span>
            </button>
          </form>

          {/* Notification Channel Switches */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1">
            {(
              [
                { key: 'emailAlerts', label: 'Email Alerts', icon: Mail },
                { key: 'webhookAlerts', label: 'Webhook / Slack', icon: Globe },
                { key: 'telegramAlerts', label: 'Telegram Bot', icon: Bell },
              ] as const
            ).map(({ key, label, icon: Icon }) => {
              const on = alertChannels[key];
              return (
                <button
                  key={key}
                  type="button"
                  role="switch"
                  aria-checked={on}
                  onClick={() => void handleToggleChannel(key, label)}
                  className={`flex items-center justify-between gap-2 px-3 py-2 rounded-lg border text-xs transition-colors cursor-pointer ${
                    on
                      ? 'bg-[#070B14] border-[#06B6D4]/50 text-white'
                      : 'bg-[#070B14]/60 border-slate-800 text-slate-400'
                  }`}
                >
                  <span className="inline-flex items-center gap-1.5 truncate">
                    <Icon className="w-3.5 h-3.5 text-[#06B6D4] shrink-0" />
                    <span className="truncate">{label}</span>
                  </span>
                  <span className={`font-mono text-[10px] ${on ? 'text-[#06B6D4]' : 'text-slate-500'}`}>
                    {on ? 'ON' : 'OFF'}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Watchlist Items */}
          <div className="divide-y divide-slate-800/80 border-t border-slate-800">
            {watchlist.map((item) => (
              <div
                key={item.id}
                className="py-3 flex items-center justify-between gap-3 text-xs"
              >
                <div className="min-w-0">
                  <p className="font-mono text-white truncate">{item.value}</p>
                  <p className="text-[11px] text-slate-400">
                    {item.type === 'email'
                      ? 'Executive Email'
                      : item.type === 'keyword'
                        ? 'Brand Keyword'
                        : 'Domain'}{' '}
                    &middot; Checked {item.lastCheckedLabel} &middot;{' '}
                    <span className="tabular-nums text-[#8B5CF6]">{item.hitsCount} hits</span>
                  </p>
                </div>
                <button
                  type="button"
                  aria-label={`Remove ${item.value} from watchlist`}
                  onClick={() => void handleRemoveWatchItem(item)}
                  className="p-1.5 text-slate-400 hover:text-[#EF4444] cursor-pointer shrink-0"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>

          {watchNotice && (
            <p className="text-[11px] font-mono text-[#06B6D4] flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>{watchNotice}</span>
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
