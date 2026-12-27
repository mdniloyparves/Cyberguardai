import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  FileArchive,
  FileDown,
  FileSpreadsheet,
  GitBranch,
  History,
  Package,
  Play,
  RotateCcw,
  ScrollText,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ComposedChart,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  VIBE_CODE_RUNTIME_SERIES,
  VIBE_CODE_RUNTIME_SERVICES,
  VIBE_CODE_SAMPLE_DEPENDENCIES,
  VIBE_CODE_SAMPLE_SNIPPETS,
  applyVibeCodePatch,
  buildVibeCodeVulnerabilityCsv,
  isValidGitHubRepoUrl,
  scanVibeCodeSnippet,
  toSanitizedScanHistoryEntry,
  type VibeCodeAuditEventType,
  type VibeCodeAuditLogEntry,
  type VibeCodeScanHistoryEntry,
  type VibeCodeScanResult,
  type VibeCodeSeverity,
  type VibeCodeVulnerability,
} from '../../shared/vibeCode';
import { useAuth } from '../contexts/AuthContext';
import {
  subscribeVibeCodeAuditLogs,
  writeVibeCodeAuditLog,
} from '../services/vibeCodeService';
import { exportVibeCodeScanReportPdf } from '../services/vibeCodeReportPdf';
import { VibeCodeAuditLogViewer } from './VibeCodeAuditLogViewer';
import { VibeCodeScanHistoryPanel } from './VibeCodeScanHistoryPanel';

export interface VibeCodeWorkspaceProps {
  mode: 'demo' | 'workspace';
  activePlanName?: string | null;
}

type WorkspaceTab = 'scanner' | 'patch' | 'dependencies' | 'runtime' | 'history' | 'audit';

const SEVERITY_STYLES: Record<VibeCodeSeverity, string> = {
  critical: 'bg-red-500/15 text-red-300 border-red-500/40',
  high: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  medium: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  low: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
};

const MAX_UPLOAD_BYTES = 2 * 1024 * 1024; // 2 MB browser inspection limit

export function VibeCodeWorkspace({ mode, activePlanName = null }: VibeCodeWorkspaceProps) {
  const { user } = useAuth();
  const [tab, setTab] = useState<WorkspaceTab>('scanner');
  const [code, setCode] = useState<string>(VIBE_CODE_SAMPLE_SNIPPETS[0].code);
  const [sourceLabel, setSourceLabel] = useState<string>(VIBE_CODE_SAMPLE_SNIPPETS[0].label);
  const [repoUrl, setRepoUrl] = useState<string>('');
  const [repoFeedback, setRepoFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const [uploadFeedback, setUploadFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const [scanResult, setScanResult] = useState<VibeCodeScanResult>(() =>
    scanVibeCodeSnippet(VIBE_CODE_SAMPLE_SNIPPETS[0].code, VIBE_CODE_SAMPLE_SNIPPETS[0].label),
  );
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(() => {
    const initial = scanVibeCodeSnippet(
      VIBE_CODE_SAMPLE_SNIPPETS[0].code,
      VIBE_CODE_SAMPLE_SNIPPETS[0].label,
    );
    return initial.findings[0]?.id ?? null;
  });
  const [appliedCount, setAppliedCount] = useState<number>(0);
  const [lastPatchNote, setLastPatchNote] = useState<string | null>(null);
  const [ecosystemFilter, setEcosystemFilter] = useState<'all' | 'npm' | 'pip'>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Real-time audit log state
  const [remoteAuditLogs, setRemoteAuditLogs] = useState<VibeCodeAuditLogEntry[]>([]);
  const [sessionAuditLogs, setSessionAuditLogs] = useState<VibeCodeAuditLogEntry[]>(() => {
    const initial = scanVibeCodeSnippet(
      VIBE_CODE_SAMPLE_SNIPPETS[0].code,
      VIBE_CODE_SAMPLE_SNIPPETS[0].label,
    );
    return mode === 'demo'
      ? [
          {
            id: 'demo-init-scan',
            ownerId: 'demo-session',
            actorEmail: 'demo@cyberguard.local',
            eventType: 'vibecode_scan_executed',
            targetResource: VIBE_CODE_SAMPLE_SNIPPETS[0].label,
            details: `Initial sample scan completed (${initial.linesScanned} lines): ${initial.findings.length} finding(s), score ${initial.score}/100.`,
            createdAtIso: initial.scannedAtIso,
            source: 'session',
          },
        ]
      : [];
  });
  const [streamConnected, setStreamConnected] = useState(false);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [auditPaused, setAuditPaused] = useState(false);
  const pausedRef = useRef(false);
  const bufferedEntriesRef = useRef<VibeCodeAuditLogEntry[] | null>(null);
  const [pendingCount, setPendingCount] = useState(0);

  useEffect(() => {
    pausedRef.current = auditPaused;
  }, [auditPaused]);

  const mergeAuditEntries = useCallback(
    (remote: VibeCodeAuditLogEntry[], local: VibeCodeAuditLogEntry[]) => {
      const seenIds = new Set<string>();
      const combined: VibeCodeAuditLogEntry[] = [];
      for (const item of [...remote, ...local]) {
        if (seenIds.has(item.id)) continue;
        seenIds.add(item.id);
        combined.push(item);
      }
      return combined.sort((a, b) => b.createdAtIso.localeCompare(a.createdAtIso));
    },
    [],
  );

  useEffect(() => {
    if (mode !== 'workspace' || !user?.uid) {
      setStreamConnected(false);
      setStreamError(null);
      return;
    }
    setStreamError(null);
    const unsub = subscribeVibeCodeAuditLogs({
      uid: user.uid,
      maxRows: 100,
      onUpdate: (entries) => {
        setStreamConnected(true);
        setStreamError(null);
        if (pausedRef.current) {
          bufferedEntriesRef.current = entries;
          setPendingCount((prev) => prev + 1);
          return;
        }
        setRemoteAuditLogs(entries);
      },
      onError: (msg) => {
        setStreamConnected(false);
        setStreamError(msg);
      },
    });
    return () => {
      unsub();
    };
  }, [mode, user?.uid]);

  const auditEntries = useMemo(
    () => mergeAuditEntries(remoteAuditLogs, sessionAuditLogs),
    [mergeAuditEntries, remoteAuditLogs, sessionAuditLogs],
  );

  const handleToggleAuditPause = () => {
    setAuditPaused((prev) => {
      const next = !prev;
      if (!next && bufferedEntriesRef.current) {
        setRemoteAuditLogs(bufferedEntriesRef.current);
        bufferedEntriesRef.current = null;
        setPendingCount(0);
      }
      return next;
    });
  };

  const recordAuditEvent = useCallback(
    (eventType: VibeCodeAuditEventType, targetResource: string, details: string) => {
      const cleanTarget = targetResource.slice(0, 200);
      const cleanDetails = details.slice(0, 800);
      const actorEmail =
        mode === 'workspace' && user?.email ? user.email.toLowerCase() : 'demo@cyberguard.local';
      const ownerId = mode === 'workspace' && user?.uid ? user.uid : 'demo-session';

      if (mode === 'workspace' && user?.uid) {
        void writeVibeCodeAuditLog({
          ownerId: user.uid,
          actorEmail,
          eventType,
          targetResource: cleanTarget,
          details: cleanDetails,
        }).then((saved) => {
          if (saved && !pausedRef.current) {
            setSessionAuditLogs((prev) => [saved, ...prev.slice(0, 49)]);
          }
        });
        return;
      }

      const localEntry: VibeCodeAuditLogEntry = {
        id: `session-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        ownerId,
        actorEmail,
        eventType,
        targetResource: cleanTarget,
        details: cleanDetails,
        createdAtIso: new Date().toISOString(),
        source: 'session',
      };
      if (pausedRef.current) {
        setPendingCount((c) => c + 1);
      }
      setSessionAuditLogs((prev) => [localEntry, ...prev.slice(0, 99)]);
    },
    [mode, user?.email, user?.uid],
  );

  const storageKey = `cyberguard_vibecode_scan_history_v1_${mode === 'workspace' && user?.uid ? user.uid : 'demo'}`;

  const [scanHistory, setScanHistory] = useState<VibeCodeScanHistoryEntry[]>(() => {
    const initial = scanVibeCodeSnippet(
      VIBE_CODE_SAMPLE_SNIPPETS[0].code,
      VIBE_CODE_SAMPLE_SNIPPETS[0].label,
    );
    return [
      toSanitizedScanHistoryEntry(initial, {
        id: 'scan-initial',
        scanKind: 'preset',
      }),
    ];
  });
  const [activeScanHistoryId, setActiveScanHistoryId] = useState<string>('scan-initial');

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(storageKey);
      if (!raw) return;
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed) && parsed.length > 0) {
        const valid = parsed.filter(
          (item): item is VibeCodeScanHistoryEntry =>
            typeof item === 'object' &&
            item !== null &&
            typeof (item as VibeCodeScanHistoryEntry).id === 'string' &&
            Array.isArray((item as VibeCodeScanHistoryEntry).findings) &&
            Array.isArray((item as VibeCodeScanHistoryEntry).complianceControls),
        );
        if (valid.length > 0) {
          setScanHistory(valid.slice(0, 30));
          setActiveScanHistoryId(valid[0].id);
        }
      }
    } catch {
      // Ignore corrupt localStorage entries
    }
  }, [storageKey]);

  const persistHistory = useCallback(
    (next: VibeCodeScanHistoryEntry[]) => {
      try {
        window.localStorage.setItem(storageKey, JSON.stringify(next.slice(0, 30)));
      } catch {
        // Ignore storage quota errors
      }
    },
    [storageKey],
  );

  const pushHistoryEntry = useCallback(
    (result: VibeCodeScanResult, scanKind: 'preset' | 'snippet' | 'file') => {
      const id = `scan-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      const entry = toSanitizedScanHistoryEntry(result, { id, scanKind });
      setActiveScanHistoryId(id);
      setScanHistory((prev) => {
        const next = [entry, ...prev].slice(0, 30);
        persistHistory(next);
        return next;
      });
    },
    [persistHistory],
  );

  const updateActiveHistoryAfterPatch = useCallback(
    (result: VibeCodeScanResult, addedPatches: number) => {
      setScanHistory((prev) => {
        const idx = prev.findIndex((item) => item.id === activeScanHistoryId);
        if (idx === -1) return prev;
        const current = prev[idx];
        const updated = toSanitizedScanHistoryEntry(result, {
          id: current.id,
          scanKind: current.scanKind,
          initialScore: current.initialScore,
          patchesApplied: current.patchesApplied + addedPatches,
        });
        const next = [...prev];
        next[idx] = updated;
        persistHistory(next);
        return next;
      });
    },
    [activeScanHistoryId, persistHistory],
  );

  const runScan = (
    nextCode = code,
    nextSource = sourceLabel,
    scanKind: 'preset' | 'snippet' | 'file' = 'snippet',
  ) => {
    const result = scanVibeCodeSnippet(nextCode, nextSource);
    setScanResult(result);
    setSelectedFindingId(result.findings[0]?.id ?? null);
    setLastPatchNote(null);
    pushHistoryEntry(result, scanKind);
    const crit = result.findings.filter((f) => f.severity === 'critical').length;
    const high = result.findings.filter((f) => f.severity === 'high').length;
    recordAuditEvent(
      'vibecode_scan_executed',
      nextSource,
      `Scanned ${result.linesScanned} lines: ${result.findings.length} finding(s) (${crit} critical, ${high} high). Security score: ${result.score}/100.`,
    );
  };

  const handleLoadPreset = (presetId: string) => {
    const preset = VIBE_CODE_SAMPLE_SNIPPETS.find((s) => s.id === presetId);
    if (!preset) return;
    setCode(preset.code);
    setSourceLabel(preset.label);
    setUploadFeedback(null);
    setRepoFeedback(null);
    setAppliedCount(0);
    runScan(preset.code, preset.label, 'preset');
  };

  const handleValidateRepo = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = repoUrl.trim();
    if (!isValidGitHubRepoUrl(trimmed)) {
      setRepoFeedback({
        ok: false,
        text: 'Enter a valid HTTPS GitHub repository URL (e.g. https://github.com/owner/repo). Remote URLs are validated locally and never fetched by the browser.',
      });
      return;
    }
    setRepoFeedback({
      ok: true,
      text: `Repository URL format verified (${trimmed}). Zero-SSRF mode: connect a GitHub webhook on a paid workspace for automated PR scanning, or paste/upload files below for instant local checks.`,
    });
    const slug = trimmed.replace(/^https:\/\/github\.com\//i, '');
    setSourceLabel(`Validated repo: ${slug}`);
    recordAuditEvent(
      'vibecode_repo_validated',
      slug,
      `Validated HTTPS GitHub repository format (${trimmed}).`,
    );
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setUploadFeedback(null);

    if (file.size > MAX_UPLOAD_BYTES) {
      setUploadFeedback({
        ok: false,
        text: `File "${file.name}" exceeds the 2 MB browser inspection limit.`,
      });
      return;
    }

    const lowerName = file.name.toLowerCase();
    if (lowerName.endsWith('.zip')) {
      const buffer = new Uint8Array(await file.slice(0, 4).arrayBuffer());
      const isZipMagic =
        buffer.length === 4 &&
        buffer[0] === 0x50 &&
        buffer[1] === 0x4b &&
        (buffer[2] === 0x03 || buffer[2] === 0x05 || buffer[2] === 0x07);
      if (!isZipMagic) {
        setUploadFeedback({
          ok: false,
          text: `"${file.name}" does not have a valid ZIP archive header.`,
        });
        return;
      }
      setUploadFeedback({
        ok: true,
        text: `Verified ZIP archive "${file.name}" (${Math.max(1, Math.round(file.size / 1024))} KB). For browser safety, archives are never unpacked or executed client-side; upload individual source files (.ts, .js, .py, .sql, .env) to run instant line-level checks.`,
      });
      recordAuditEvent(
        'vibecode_zip_verified',
        file.name,
        `Verified ZIP magic header (${Math.max(1, Math.round(file.size / 1024))} KB). Archive not unpacked client-side.`,
      );
      return;
    }

    try {
      const text = await file.text();
      setCode(text);
      setSourceLabel(`Uploaded file: ${file.name}`);
      setAppliedCount(0);
      const next = scanVibeCodeSnippet(text, `Uploaded file: ${file.name}`);
      setScanResult(next);
      setSelectedFindingId(next.findings[0]?.id ?? null);
      pushHistoryEntry(next, 'file');
      setUploadFeedback({
        ok: true,
        text: `Scanned "${file.name}" (${next.linesScanned.toLocaleString()} lines) locally in your browser — found ${next.findings.length} issue${next.findings.length === 1 ? '' : 's'}.`,
      });
      recordAuditEvent(
        'vibecode_file_scanned',
        file.name,
        `Scanned uploaded file (${next.linesScanned} lines): ${next.findings.length} finding(s), score ${next.score}/100.`,
      );
    } catch {
      setUploadFeedback({
        ok: false,
        text: `Unable to read "${file.name}" as UTF-8 text.`,
      });
    }
  };

  const selectedFinding: VibeCodeVulnerability | null = useMemo(() => {
    if (!scanResult.findings.length) return null;
    return (
      scanResult.findings.find((f) => f.id === selectedFindingId) ??
      scanResult.findings[0]
    );
  }, [scanResult.findings, selectedFindingId]);

  const handleApplyFix = (finding: VibeCodeVulnerability) => {
    const previousScore = scanResult.score;
    const patched = applyVibeCodePatch(code, finding);
    const nextResult = scanVibeCodeSnippet(patched, sourceLabel);
    setCode(patched);
    setScanResult(nextResult);
    setSelectedFindingId(nextResult.findings[0]?.id ?? null);
    setAppliedCount((c) => c + 1);
    updateActiveHistoryAfterPatch(nextResult, 1);
    setLastPatchNote(
      `Applied patch for ${finding.ruleId} (line ${finding.lineNumber}). Security Score: ${previousScore} → ${nextResult.score}/100.`,
    );
    recordAuditEvent(
      'vibecode_patch_applied',
      `${sourceLabel} (L${finding.lineNumber})`,
      `Applied patch ${finding.ruleId} (${finding.severity.toUpperCase()} — ${finding.title}). Score: ${previousScore} → ${nextResult.score}/100.`,
    );
  };

  const handleApplyAllFixes = () => {
    if (!scanResult.findings.length) return;
    const previousScore = scanResult.score;
    let nextCode = code;
    let patchedCount = 0;

    // Safeguard against infinite loops (max 25 iterations)
    for (let i = 0; i < 25; i += 1) {
      const current = scanVibeCodeSnippet(nextCode, sourceLabel);
      if (!current.findings.length) break;
      const target = current.findings[0];
      const updated = applyVibeCodePatch(nextCode, target);
      if (updated === nextCode) break;
      nextCode = updated;
      patchedCount += 1;
    }

    const finalResult = scanVibeCodeSnippet(nextCode, sourceLabel);
    setCode(nextCode);
    setScanResult(finalResult);
    setSelectedFindingId(finalResult.findings[0]?.id ?? null);
    setAppliedCount((c) => c + patchedCount);
    if (patchedCount > 0) updateActiveHistoryAfterPatch(finalResult, patchedCount);
    setLastPatchNote(
      `Applied ${patchedCount} automated patch${patchedCount === 1 ? '' : 'es'}. Security Score: ${previousScore} → ${finalResult.score}/100.`,
    );
    recordAuditEvent(
      'vibecode_batch_patch_applied',
      sourceLabel,
      `Applied ${patchedCount} automated patch(es). Score: ${previousScore} → ${finalResult.score}/100 (${finalResult.findings.length} remaining).`,
    );
  };

  const handleCopyCommand = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => {
        setCopiedId((curr) => (curr === id ? null : curr));
      }, 1800);
    } catch {
      setCopiedId(null);
    }
  };

  const filteredDependencies = useMemo(() => {
    if (ecosystemFilter === 'all') return VIBE_CODE_SAMPLE_DEPENDENCIES;
    return VIBE_CODE_SAMPLE_DEPENDENCIES.filter((d) => d.ecosystem === ecosystemFilter);
  }, [ecosystemFilter]);

  const criticalCount = scanResult.findings.filter((f) => f.severity === 'critical').length;
  const highCount = scanResult.findings.filter((f) => f.severity === 'high').length;
  const scoreColor =
    scanResult.score >= 85
      ? 'text-emerald-400'
      : scanResult.score >= 60
        ? 'text-amber-300'
        : 'text-red-400';

  return (
    <div className="space-y-6">
      {/* Top KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-4">
          <p className="text-xs text-slate-400">Codebase Security Score</p>
          <p className={`text-2xl font-semibold font-mono tabular-nums mt-1 ${scoreColor}`}>
            {scanResult.score}
            <span className="text-xs text-slate-500 font-normal"> / 100</span>
          </p>
        </div>
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-4">
          <p className="text-xs text-slate-400">Active Findings</p>
          <p className="text-2xl font-semibold text-white font-mono tabular-nums mt-1">
            {scanResult.findings.length}
            <span className="text-[11px] font-sans font-normal text-red-300 ml-2">
              {criticalCount} crit · {highCount} high
            </span>
          </p>
        </div>
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-4">
          <p className="text-xs text-slate-400">Patches Applied</p>
          <p className="text-2xl font-semibold text-emerald-400 font-mono tabular-nums mt-1">
            {appliedCount}
          </p>
        </div>
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-4">
          <p className="text-xs text-slate-400">
            {mode === 'demo' ? 'Mode' : 'Workspace Tier'}
          </p>
          <p className="text-base font-semibold text-cyan-300 mt-1.5 truncate">
            {mode === 'demo'
              ? 'Interactive Demo'
              : activePlanName || 'Preview (Unactivated)'}
          </p>
        </div>
      </div>

      {/* 4-Tab Interactive Bar */}
      <div
        role="tablist"
        aria-label="Vibe-Code Maintenance & Security tools"
        className="flex flex-wrap items-center gap-2 border-b border-[#16243d] pb-3"
      >
        {(
          [
            { id: 'scanner', label: 'AI Codebase Scanner', icon: Code2 },
            { id: 'patch', label: '1-Click Auto-Patch', icon: Sparkles },
            { id: 'dependencies', label: 'Dependency & Drift', icon: Package },
            { id: 'runtime', label: 'Uptime & Runtime Guard', icon: Activity },
            { id: 'history', label: 'Scan History & Reports', icon: History },
            { id: 'audit', label: 'Real-Time Audit Log', icon: ScrollText },
          ] as const
        ).map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            role="tab"
            type="button"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
              tab === id
                ? 'bg-[#11203b] border-cyan-500/80 text-white'
                : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
            }`}
          >
            <Icon className={`w-3.5 h-3.5 ${tab === id ? 'text-cyan-400' : 'text-slate-500'}`} />
            <span>{label}</span>
            {id === 'history' && scanHistory.length > 0 && (
              <span className="ml-0.5 px-1.5 py-0.5 text-[10px] font-mono tabular-nums rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                {scanHistory.length}
              </span>
            )}
            {id === 'audit' && auditEntries.length > 0 && (
              <span className="ml-0.5 px-1.5 py-0.5 text-[10px] font-mono tabular-nums rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                {auditEntries.length}
              </span>
            )}
          </button>
        ))}
      </div>

      {lastPatchNote && (
        <div className="p-3.5 bg-emerald-950/40 border border-emerald-700/60 rounded-lg text-xs text-emerald-200 flex items-center gap-2.5">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{lastPatchNote}</span>
        </div>
      )}

      {/* TAB 1: AI Codebase Scanner */}
      {tab === 'scanner' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-7 space-y-4">
            <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-white">Paste Code or Load AI Sample</h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Detects exposed API keys, SQLi, XSS, insecure RLS policies, eval(), auth bypasses, and CORS drift.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => runScan()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>Run Security Scan</span>
                </button>
              </div>

              {/* Sample Preset Buttons */}
              <div className="flex flex-wrap gap-2">
                {VIBE_CODE_SAMPLE_SNIPPETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleLoadPreset(preset.id)}
                    className={`px-3 py-1.5 text-[11px] font-medium rounded-md border transition-colors cursor-pointer ${
                      sourceLabel === preset.label
                        ? 'bg-emerald-950/50 border-emerald-500/70 text-emerald-200'
                        : 'bg-[#050a14] border-[#1f3354] text-slate-300 hover:border-cyan-500/50'
                    }`}
                  >
                    {preset.sourceTool}
                  </button>
                ))}
              </div>

              <textarea
                aria-label="Code snippet to scan"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                rows={12}
                spellCheck={false}
                className="w-full p-4 bg-[#050a14] border border-[#1f3354] focus:border-cyan-500 rounded-lg text-xs font-mono text-slate-200 leading-relaxed outline-none resize-y"
              />

              {/* File / ZIP Upload + GitHub URL Input */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-[#16243d]">
                <div className="space-y-2">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".ts,.tsx,.js,.jsx,.py,.sql,.json,.env,.txt,.zip"
                    onChange={(e) => void handleFileUpload(e)}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
                  >
                    <Upload className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Upload File or ZIP (max 2 MB)</span>
                  </button>
                  {uploadFeedback && (
                    <p
                      className={`text-[11px] flex items-start gap-1.5 ${
                        uploadFeedback.ok ? 'text-emerald-300' : 'text-red-300'
                      }`}
                    >
                      <FileArchive className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      <span>{uploadFeedback.text}</span>
                    </p>
                  )}
                </div>

                <form onSubmit={handleValidateRepo} className="space-y-2">
                  <div className="flex gap-2">
                    <div className="relative flex-1 min-w-0">
                      <GitBranch className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="url"
                        value={repoUrl}
                        onChange={(e) => setRepoUrl(e.target.value)}
                        placeholder="https://github.com/org/repo"
                        aria-label="GitHub repository URL"
                        className="w-full pl-8 pr-2.5 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-white outline-none"
                      />
                    </div>
                    <button
                      type="submit"
                      className="px-3 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-cyan-300 border border-[#243859] rounded-md cursor-pointer shrink-0"
                    >
                      Verify
                    </button>
                  </div>
                  {repoFeedback && (
                    <p
                      className={`text-[11px] ${
                        repoFeedback.ok ? 'text-emerald-300' : 'text-amber-300'
                      }`}
                    >
                      {repoFeedback.text}
                    </p>
                  )}
                </form>
              </div>
            </div>
          </div>

          {/* Scan Results Panel */}
          <div className="xl:col-span-5 space-y-4">
            <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-white">OWASP &amp; Vulnerability Summary</h3>
                  <p className="text-[11px] text-slate-400 mt-0.5 truncate max-w-[260px]">
                    {scanResult.sourceLabel} · {scanResult.linesScanned} lines
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => {
                      const entry =
                        scanHistory.find((h) => h.id === activeScanHistoryId) ??
                        toSanitizedScanHistoryEntry(scanResult, {
                          id: 'current-scan',
                          scanKind: 'snippet',
                        });
                      exportVibeCodeScanReportPdf(entry, {
                        workspaceLabel: activePlanName || (mode === 'demo' ? 'Interactive Demo' : undefined),
                      });
                    }}
                    title="Export compliance & vulnerability PDF"
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-200 rounded cursor-pointer"
                  >
                    <FileDown className="w-3 h-3" />
                    <span>PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const entry =
                        scanHistory.find((h) => h.id === activeScanHistoryId) ??
                        toSanitizedScanHistoryEntry(scanResult, {
                          id: 'current-scan',
                          scanKind: 'snippet',
                        });
                      const csv = buildVibeCodeVulnerabilityCsv(entry);
                      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = `vibecode-scan-report-${entry.scannedAtIso.slice(0, 10)}.csv`;
                      document.body.appendChild(a);
                      a.click();
                      document.body.removeChild(a);
                      URL.revokeObjectURL(url);
                    }}
                    title="Export vulnerability & compliance CSV"
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded cursor-pointer"
                  >
                    <FileSpreadsheet className="w-3 h-3" />
                    <span>CSV</span>
                  </button>
                  {scanResult.findings.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setTab('patch')}
                      className="text-[11px] font-semibold text-cyan-300 hover:text-cyan-200 cursor-pointer shrink-0 ml-1"
                    >
                      Open Auto-Patch →
                    </button>
                  )}
                </div>
              </div>

              {scanResult.owaspSummary.length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {scanResult.owaspSummary.map((item) => (
                    <span
                      key={item.category}
                      className="px-2.5 py-1 text-[11px] font-mono bg-[#050a14] border border-[#1f3354] text-slate-200 rounded"
                    >
                      {item.category}: <span className="text-cyan-300">{item.count}</span>
                    </span>
                  ))}
                </div>
              )}

              {scanResult.findings.length === 0 ? (
                <div className="p-6 text-center bg-emerald-950/20 border border-emerald-700/40 rounded-lg space-y-2">
                  <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto" />
                  <p className="text-sm font-semibold text-emerald-200">
                    No static issues detected
                  </p>
                  <p className="text-xs text-slate-400">
                    All high-risk AI-generated patterns are clean for this snippet.
                  </p>
                </div>
              ) : (
                <div className="space-y-3 max-h-[430px] overflow-y-auto pr-1">
                  {scanResult.findings.map((finding) => (
                    <div
                      key={finding.id}
                      className="p-3.5 bg-[#050a14] border border-[#1a2b47] hover:border-cyan-500/50 rounded-lg space-y-2"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="space-y-0.5 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`px-1.5 py-0.5 text-[10px] font-mono uppercase rounded border ${SEVERITY_STYLES[finding.severity]}`}
                            >
                              {finding.severity}
                            </span>
                            <span className="text-[11px] font-mono text-slate-500">
                              {finding.ruleId} · {finding.cwe} · Line {finding.lineNumber}
                            </span>
                          </div>
                          <h4 className="text-xs font-semibold text-white">{finding.title}</h4>
                        </div>
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed">
                        {finding.description}
                      </p>
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedFindingId(finding.id);
                          setTab('patch');
                        }}
                        className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-emerald-300 hover:text-emerald-200 cursor-pointer"
                      >
                        <Sparkles className="w-3 h-3" />
                        <span>Preview Hardened Fix</span>
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: 1-Click Auto-Patch & Refactor Diff Viewer */}
      {tab === 'patch' && (
        <div className="space-y-4">
          <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-white">
                  1-Click Auto-Patch &amp; Side-by-Side Diff Viewer
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Compare vulnerable AI-generated lines against hardened production code and apply patches instantly.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {scanResult.findings.length > 1 && (
                  <button
                    type="button"
                    onClick={handleApplyAllFixes}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md cursor-pointer"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    <span>Apply All ({scanResult.findings.length}) Fixes</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => handleLoadPreset(VIBE_CODE_SAMPLE_SNIPPETS[0].id)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset Sample</span>
                </button>
              </div>
            </div>

            {!selectedFinding ? (
              <div className="p-8 text-center bg-emerald-950/20 border border-emerald-700/40 rounded-lg space-y-2">
                <ShieldCheck className="w-10 h-10 text-emerald-400 mx-auto" />
                <p className="text-base font-semibold text-emerald-200">
                  All detected issues patched — Score {scanResult.score}/100
                </p>
                <p className="text-xs text-slate-400">
                  Switch back to the AI Codebase Scanner to inspect the hardened code or load another sample.
                </p>
              </div>
            ) : (
              <>
                <div className="flex flex-wrap gap-2">
                  {scanResult.findings.map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setSelectedFindingId(f.id)}
                      className={`px-3 py-1.5 text-[11px] font-mono rounded-md border transition-colors cursor-pointer ${
                        selectedFinding.id === f.id
                          ? 'bg-[#11203b] border-cyan-500 text-white'
                          : 'bg-[#050a14] border-[#1f3354] text-slate-400 hover:text-white'
                      }`}
                    >
                      L{f.lineNumber} · {f.ruleId} ({f.severity})
                    </button>
                  ))}
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="bg-[#050a14] border border-red-500/40 rounded-lg overflow-hidden">
                    <div className="px-4 py-2.5 bg-red-950/35 border-b border-red-500/30 flex items-center justify-between">
                      <span className="text-xs font-semibold text-red-200 flex items-center gap-1.5">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        Vulnerable AI Code (Line {selectedFinding.lineNumber})
                      </span>
                      <span className="text-[10px] font-mono uppercase text-red-300">
                        {selectedFinding.cwe}
                      </span>
                    </div>
                    <pre className="p-4 text-xs font-mono text-red-200/90 whitespace-pre-wrap break-words leading-relaxed">
                      {`- ${selectedFinding.vulnerableCode}`}
                    </pre>
                  </div>

                  <div className="bg-[#050a14] border border-emerald-500/40 rounded-lg overflow-hidden">
                    <div className="px-4 py-2.5 bg-emerald-950/35 border-b border-emerald-500/30 flex items-center justify-between">
                      <span className="text-xs font-semibold text-emerald-200 flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Hardened Production Code
                      </span>
                      <span className="text-[10px] font-mono text-emerald-300">
                        {selectedFinding.ruleId}
                      </span>
                    </div>
                    <pre className="p-4 text-xs font-mono text-emerald-200/95 whitespace-pre-wrap break-words leading-relaxed">
                      {selectedFinding.hardenedCode
                        .split('\n')
                        .map((l) => `+ ${l}`)
                        .join('\n')}
                    </pre>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#16243d]">
                  <p className="text-xs text-slate-300 max-w-2xl">
                    <span className="font-semibold text-white">Why this matters:</span>{' '}
                    {selectedFinding.explanation}
                  </p>
                  <button
                    type="button"
                    onClick={() => handleApplyFix(selectedFinding)}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Apply Fix</span>
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: Dependency & Drift Monitor */}
      {tab === 'dependencies' && (
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
          <div className="p-5 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Dependency &amp; AI-Hallucinated Package Monitor
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Illustrative advisory feed covering outdated npm/pip packages, CVE advisories, and unverified AI-suggested dependencies.
              </p>
            </div>
            <div className="inline-flex items-center p-1 bg-[#050a14] border border-[#1f3354] rounded-md">
              {(['all', 'npm', 'pip'] as const).map((eco) => (
                <button
                  key={eco}
                  type="button"
                  onClick={() => setEcosystemFilter(eco)}
                  className={`px-3 py-1 text-[11px] font-mono uppercase rounded cursor-pointer ${
                    ecosystemFilter === eco
                      ? 'bg-cyan-600 text-white'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {eco}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#16243d] text-slate-400">
                  <th className="px-5 py-3 font-medium">Package</th>
                  <th className="px-5 py-3 font-medium">Versions</th>
                  <th className="px-5 py-3 font-medium">Issue Type</th>
                  <th className="px-5 py-3 font-medium">Severity</th>
                  <th className="px-5 py-3 font-medium">Remediation Command</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {filteredDependencies.map((dep) => (
                  <tr key={dep.id} className="hover:bg-[#0d172b]/60 align-top">
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 bg-[#050a14] border border-[#243859] text-slate-300 rounded">
                          {dep.ecosystem}
                        </span>
                        <span className="font-mono font-semibold text-white">
                          {dep.packageName}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-1 max-w-xs leading-relaxed">
                        {dep.summary}
                      </p>
                    </td>
                    <td className="px-5 py-3.5 font-mono whitespace-nowrap">
                      <span className="text-red-300">{dep.currentVersion}</span>
                      <span className="text-slate-500 mx-1.5">→</span>
                      <span className="text-emerald-300">{dep.recommendedVersion}</span>
                    </td>
                    <td className="px-5 py-3.5 text-slate-200 whitespace-nowrap">
                      {dep.issueType}
                    </td>
                    <td className="px-5 py-3.5 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 text-[10px] font-mono uppercase rounded border ${SEVERITY_STYLES[dep.severity]}`}
                      >
                        {dep.severity}
                      </span>
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-2">
                        <code className="text-[11px] font-mono text-cyan-300 bg-[#050a14] border border-[#1f3354] px-2.5 py-1 rounded">
                          {dep.fixCommand}
                        </code>
                        <button
                          type="button"
                          onClick={() => void handleCopyCommand(dep.id, dep.fixCommand)}
                          aria-label={`Copy fix command for ${dep.packageName}`}
                          className="p-1.5 bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] rounded text-slate-300 hover:text-white cursor-pointer shrink-0"
                        >
                          {copiedId === dep.id ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="px-5 py-3 border-t border-[#16243d] text-[11px] text-slate-500">
            Sample evaluation advisories shown. Live manifest syncing runs automatically once a GitHub repository webhook is connected.
          </div>
        </div>
      )}

      {/* TAB 4: Uptime & Runtime Guard */}
      {tab === 'runtime' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
            {VIBE_CODE_RUNTIME_SERVICES.map((svc) => (
              <div
                key={svc.name}
                className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-4 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-white">{svc.name}</span>
                  <span
                    className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border ${
                      svc.status === 'healthy'
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                        : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                    }`}
                  >
                    {svc.status}
                  </span>
                </div>
                <div className="flex items-baseline justify-between font-mono tabular-nums">
                  <span className="text-lg font-semibold text-white">{svc.uptimePct}</span>
                  <span className="text-[11px] text-cyan-300">p95 {svc.p95Latency}</span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">{svc.note}</p>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-semibold text-white">API Latency Trend (ms)</h3>
                <p className="text-[11px] text-slate-400">
                  Simulated 24-hour p95 response latency preview
                </p>
              </div>
              <div className="h-[240px] min-w-0">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={[...VIBE_CODE_RUNTIME_SERIES]}>
                    <defs>
                      <linearGradient id="vcLatencyFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#16243d" />
                    <XAxis dataKey="timeLabel" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} unit="ms" />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#050a14',
                        borderColor: '#1f3354',
                        fontSize: '12px',
                        color: '#e2e8f0',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="latencyMs"
                      name="Latency (ms)"
                      stroke="#22d3ee"
                      fill="url(#vcLatencyFill)"
                      strokeWidth={2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-semibold text-white">Error Rate (%) &amp; Memory (MB)</h3>
                <p className="text-[11px] text-slate-400">
                  Simulated error spike and heap usage telemetry preview
                </p>
              </div>
              <div className="h-[240px] min-w-0">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={[...VIBE_CODE_RUNTIME_SERIES]}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#16243d" />
                    <XAxis dataKey="timeLabel" stroke="#64748b" fontSize={11} />
                    <YAxis yAxisId="left" stroke="#10b981" fontSize={11} unit="%" />
                    <YAxis
                      yAxisId="right"
                      orientation="right"
                      stroke="#f59e0b"
                      fontSize={11}
                      unit="MB"
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#050a14',
                        borderColor: '#1f3354',
                        fontSize: '12px',
                        color: '#e2e8f0',
                      }}
                    />
                    <Line
                      yAxisId="left"
                      type="monotone"
                      dataKey="errorRatePct"
                      name="Error Rate (%)"
                      stroke="#10b981"
                      strokeWidth={2}
                      dot={{ r: 3 }}
                    />
                    <Line
                      yAxisId="right"
                      type="monotone"
                      dataKey="memoryMb"
                      name="Memory (MB)"
                      stroke="#f59e0b"
                      strokeWidth={2}
                      dot={{ r: 3 }}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <p className="text-[11px] text-slate-500">
            Simulated evaluation telemetry is displayed above for preview purposes until a live runtime health collector is attached in a Professional or Enterprise workspace.
          </p>
        </div>
      )}

      {/* TAB 5: Scan History & Compliance Reports */}
      {tab === 'history' && (
        <VibeCodeScanHistoryPanel
          entries={scanHistory}
          workspaceLabel={activePlanName || (mode === 'demo' ? 'Interactive Demo' : undefined)}
        />
      )}

      {/* TAB 6: Real-Time Audit Log Viewer */}
      {tab === 'audit' && (
        <VibeCodeAuditLogViewer
          entries={auditEntries}
          mode={mode}
          streamConnected={streamConnected}
          streamError={streamError}
          paused={auditPaused}
          pendingCount={pendingCount}
          onTogglePause={handleToggleAuditPause}
        />
      )}
    </div>
  );
}
