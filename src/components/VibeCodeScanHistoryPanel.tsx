import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  FileDown,
  FileSpreadsheet,
  History,
  Search,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  buildVibeCodeScanHistoryCsv,
  buildVibeCodeVulnerabilityCsv,
  getCompliancePassRate,
  type VibeCodeScanHistoryEntry,
} from '../../shared/vibeCode';
import {
  exportVibeCodeHistorySummaryPdf,
  exportVibeCodeScanReportPdf,
} from '../services/vibeCodeReportPdf';

export interface VibeCodeScanHistoryPanelProps {
  entries: VibeCodeScanHistoryEntry[];
  workspaceLabel?: string;
}

function downloadCsvFile(csv: string, filename: string): void {
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function formatShortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function safeFileSlug(text: string): string {
  return (
    text
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 36) || 'scan'
  );
}

export function VibeCodeScanHistoryPanel({
  entries,
  workspaceLabel,
}: VibeCodeScanHistoryPanelProps) {
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState<'all' | 'high' | 'moderate' | 'clean'>('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const flashNotice = (text: string) => {
    setExportNotice(text);
    window.setTimeout(() => {
      setExportNotice((curr) => (curr === text ? null : curr));
    }, 3000);
  };

  const stats = useMemo(() => {
    if (!entries.length) {
      return { total: 0, avgScore: 0, avgCompliance: 0, totalPatches: 0 };
    }
    const avgScore = Math.round(entries.reduce((s, e) => s + e.score, 0) / entries.length);
    const avgCompliance = Math.round(
      entries.reduce((s, e) => s + getCompliancePassRate(e.complianceControls), 0) /
        entries.length,
    );
    const totalPatches = entries.reduce((s, e) => s + e.patchesApplied, 0);
    return { total: entries.length, avgScore, avgCompliance, totalPatches };
  }, [entries]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((entry) => {
      if (riskFilter === 'high' && entry.score >= 60) return false;
      if (riskFilter === 'moderate' && (entry.score < 60 || entry.score >= 85)) return false;
      if (riskFilter === 'clean' && entry.score < 85) return false;
      if (!q) return true;
      return (
        entry.sourceLabel.toLowerCase().includes(q) ||
        entry.findings.some(
          (f) =>
            f.ruleId.toLowerCase().includes(q) ||
            f.title.toLowerCase().includes(q) ||
            f.cwe.toLowerCase().includes(q),
        )
      );
    });
  }, [entries, riskFilter, search]);

  const handleBulkPdf = () => {
    if (!filtered.length) return;
    exportVibeCodeHistorySummaryPdf(filtered, { workspaceLabel });
    flashNotice(`Exported PDF summary covering ${filtered.length} scan(s).`);
  };

  const handleBulkCsv = () => {
    if (!filtered.length) return;
    const csv = buildVibeCodeScanHistoryCsv(filtered);
    downloadCsvFile(csv, `vibecode-scan-history-${new Date().toISOString().slice(0, 10)}.csv`);
    flashNotice(`Exported CSV summary covering ${filtered.length} scan(s).`);
  };

  const handleSinglePdf = (entry: VibeCodeScanHistoryEntry) => {
    exportVibeCodeScanReportPdf(entry, { workspaceLabel });
    flashNotice(`Exported compliance & vulnerability PDF for "${entry.sourceLabel}".`);
  };

  const handleSingleCsv = (entry: VibeCodeScanHistoryEntry) => {
    const csv = buildVibeCodeVulnerabilityCsv(entry);
    downloadCsvFile(
      csv,
      `vibecode-report-${safeFileSlug(entry.sourceLabel)}-${entry.scannedAtIso.slice(0, 10)}.csv`,
    );
    flashNotice(`Exported detailed CSV report for "${entry.sourceLabel}".`);
  };

  return (
    <div className="space-y-5">
      {/* Header & Bulk Export Actions */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <History className="w-4 h-4 text-cyan-400" />
              Scan History &amp; Compliance Reports
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Export formatted PDF or spreadsheet-safe CSV reports with OWASP Top 10, SOC 2, ISO 27001, and PCI-DSS mappings.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={!filtered.length}
              onClick={handleBulkPdf}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md bg-cyan-500 hover:bg-cyan-400 disabled:opacity-45 disabled:cursor-not-allowed text-slate-950 text-xs font-semibold cursor-pointer"
            >
              <FileDown className="w-3.5 h-3.5" />
              <span>Export Summary PDF</span>
            </button>
            <button
              type="button"
              disabled={!filtered.length}
              onClick={handleBulkCsv}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md bg-[#0f1a2e] hover:bg-[#172846] disabled:opacity-45 disabled:cursor-not-allowed border border-[#243859] text-cyan-200 text-xs font-semibold cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5" />
              <span>Export History CSV</span>
            </button>
          </div>
        </div>

        {/* KPI Cards */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          <div className="bg-[#050a14] border border-[#16243d] rounded-lg px-3.5 py-2.5">
            <p className="text-[11px] text-slate-400">Recorded Scans</p>
            <p className="text-lg font-semibold font-mono tabular-nums text-white mt-0.5">
              {stats.total}
            </p>
          </div>
          <div className="bg-[#050a14] border border-[#16243d] rounded-lg px-3.5 py-2.5">
            <p className="text-[11px] text-slate-400">Avg Security Score</p>
            <p
              className={`text-lg font-semibold font-mono tabular-nums mt-0.5 ${
                stats.avgScore >= 85
                  ? 'text-emerald-400'
                  : stats.avgScore >= 60
                    ? 'text-amber-300'
                    : 'text-red-400'
              }`}
            >
              {stats.avgScore}
              <span className="text-xs text-slate-500 font-normal"> / 100</span>
            </p>
          </div>
          <div className="bg-[#050a14] border border-[#16243d] rounded-lg px-3.5 py-2.5">
            <p className="text-[11px] text-slate-400">Avg Compliance Pass</p>
            <p className="text-lg font-semibold font-mono tabular-nums text-cyan-300 mt-0.5">
              {stats.avgCompliance}%
            </p>
          </div>
          <div className="bg-[#050a14] border border-[#16243d] rounded-lg px-3.5 py-2.5">
            <p className="text-[11px] text-slate-400">Patches Recorded</p>
            <p className="text-lg font-semibold font-mono tabular-nums text-emerald-300 mt-0.5">
              {stats.totalPatches}
            </p>
          </div>
        </div>

        {/* Search & Risk Band Filters */}
        <div className="flex flex-col md:flex-row md:items-center gap-3 pt-2 border-t border-[#16243d]">
          <div className="relative flex-1 min-w-0">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search scan source, rule ID, CWE, or finding title…"
              aria-label="Filter scan history"
              className="w-full pl-9 pr-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-400 rounded-md text-xs text-white placeholder:text-slate-600 outline-none"
            />
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(
              [
                { id: 'all', label: 'All Scans' },
                { id: 'high', label: 'High / Critical (<60)' },
                { id: 'moderate', label: 'Moderate (60–84)' },
                { id: 'clean', label: 'Healthy (85+)' },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setRiskFilter(f.id)}
                className={`px-3 py-1.5 rounded-md text-[11px] font-medium border transition-colors cursor-pointer ${
                  riskFilter === f.id
                    ? 'bg-cyan-500/15 border-cyan-400/60 text-cyan-200'
                    : 'bg-[#050a14] border-[#1f3354] text-slate-400 hover:text-white'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {exportNotice && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-lg text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{exportNotice}</span>
        </div>
      )}

      {/* History List */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <ShieldAlert className="w-8 h-8 text-slate-500 mx-auto" />
            <p className="text-sm font-medium text-slate-200">No scans match this view</p>
            <p className="text-xs text-slate-400">
              Run a codebase scan or adjust your search/filter criteria to export compliance reports.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[#132138]">
            {filtered.map((entry) => {
              const passRate = getCompliancePassRate(entry.complianceControls);
              const crit = entry.findings.filter((f) => f.severity === 'critical').length;
              const high = entry.findings.filter((f) => f.severity === 'high').length;
              const expanded = expandedId === entry.id;
              const scoreColor =
                entry.score >= 85
                  ? 'text-emerald-400'
                  : entry.score >= 60
                    ? 'text-amber-300'
                    : 'text-red-400';

              return (
                <div key={entry.id} className="bg-transparent">
                  <div className="p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 hover:bg-[#0d172b]/60 transition-colors">
                    <button
                      type="button"
                      onClick={() => setExpandedId(expanded ? null : entry.id)}
                      className="flex items-start gap-2.5 text-left min-w-0 flex-1 cursor-pointer"
                    >
                      <span className="mt-0.5 text-slate-500 shrink-0">
                        {expanded ? (
                          <ChevronDown className="w-4 h-4" />
                        ) : (
                          <ChevronRight className="w-4 h-4" />
                        )}
                      </span>
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-semibold text-white truncate max-w-[260px]">
                            {entry.sourceLabel}
                          </span>
                          <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-[#050a14] border border-[#243859] text-slate-400">
                            {entry.scanKind}
                          </span>
                          <span className={`text-xs font-mono font-semibold tabular-nums ${scoreColor}`}>
                            {entry.score}/100
                            {entry.patchesApplied > 0 && entry.score > entry.initialScore && (
                              <span className="text-[10px] text-emerald-300 font-normal ml-1">
                                (from {entry.initialScore})
                              </span>
                            )}
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
                          <span className="font-mono tabular-nums">
                            {formatShortDate(entry.scannedAtIso)}
                          </span>
                          <span>{entry.linesScanned.toLocaleString()} lines</span>
                          <span className={entry.findings.length ? 'text-red-300' : 'text-emerald-300'}>
                            {entry.findings.length} open
                            {entry.findings.length > 0 ? ` (${crit} crit · ${high} high)` : ''}
                          </span>
                          <span className={passRate >= 85 ? 'text-emerald-300' : 'text-amber-300'}>
                            Compliance {passRate}%
                          </span>
                          {entry.patchesApplied > 0 && (
                            <span className="text-emerald-400">
                              {entry.patchesApplied} patch{entry.patchesApplied === 1 ? '' : 'es'} applied
                            </span>
                          )}
                        </div>
                      </div>
                    </button>

                    <div className="flex flex-wrap items-center gap-2 shrink-0 pl-6 lg:pl-0">
                      <button
                        type="button"
                        onClick={() => handleSinglePdf(entry)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-200 text-xs font-medium cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>PDF Report</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => handleSingleCsv(entry)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 text-xs font-medium cursor-pointer"
                      >
                        <FileSpreadsheet className="w-3.5 h-3.5" />
                        <span>CSV</span>
                      </button>
                    </div>
                  </div>

                  {expanded && (
                    <div className="px-6 py-4 bg-[#050a14] border-t border-[#16243d] space-y-4">
                      <div>
                        <p className="text-[11px] font-semibold text-slate-300 uppercase tracking-wide mb-2">
                          Compliance Control Snapshot
                        </p>
                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2">
                          {entry.complianceControls.map((ctrl) => (
                            <div
                              key={`${ctrl.frameworkId}-${ctrl.controlId}`}
                              className={`p-2.5 rounded-lg border text-[11px] space-y-1 ${
                                ctrl.status === 'pass'
                                  ? 'bg-emerald-950/20 border-emerald-700/40'
                                  : 'bg-red-950/20 border-red-700/40'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-1">
                                <span className="font-semibold text-white truncate">
                                  {ctrl.frameworkName}
                                </span>
                                {ctrl.status === 'pass' ? (
                                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                                ) : (
                                  <XCircle className="w-3.5 h-3.5 text-red-400 shrink-0" />
                                )}
                              </div>
                              <p className="font-mono text-[10px] text-slate-400">{ctrl.controlId}</p>
                              <p className="text-slate-300 leading-snug">{ctrl.controlTitle}</p>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div>
                        <p className="text-[11px] font-semibold text-slate-300 uppercase tracking-wide mb-2">
                          Vulnerability Findings ({entry.findings.length})
                        </p>
                        {entry.findings.length === 0 ? (
                          <p className="text-xs text-emerald-300 inline-flex items-center gap-1.5">
                            <ShieldCheck className="w-4 h-4" />
                            Clean scan — no static vulnerabilities remain.
                          </p>
                        ) : (
                          <div className="space-y-1.5">
                            {entry.findings.map((f) => (
                              <div
                                key={f.id}
                                className="flex flex-wrap items-center justify-between gap-2 text-[11px] px-3 py-2 rounded bg-[#0a1222] border border-[#16243d]"
                              >
                                <div className="flex flex-wrap items-center gap-2 min-w-0">
                                  <span className="font-mono uppercase text-[10px] text-amber-300">
                                    {f.severity}
                                  </span>
                                  <span className="font-mono text-slate-400">
                                    {f.ruleId} · {f.cwe} · L{f.lineNumber}
                                  </span>
                                  <span className="text-slate-200">{f.title}</span>
                                </div>
                                <span className="text-slate-500 font-mono truncate max-w-[260px]">
                                  {f.redactedSnippet}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        <div className="px-5 py-3 border-t border-[#16243d] text-[11px] text-slate-500">
          Secret tokens and API keys are automatically redacted prior to storage and PDF/CSV report export. Reports assist engineering review and are not formal legal certifications.
        </div>
      </div>
    </div>
  );
}
