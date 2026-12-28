import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  Info,
  MinusCircle,
  RotateCcw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import type { CloudGuardProvider, CloudGuardSeverity } from '../../shared/cloudGuard';
import {
  buildComplianceCsv,
  buildDefaultComplianceState,
  CLOUDGUARD_COMPLIANCE_CATEGORIES,
  CLOUDGUARD_COMPLIANCE_CONTROLS,
  CLOUDGUARD_COMPLIANCE_STATUS_ORDER,
  CLOUDGUARD_FRAMEWORK_LABELS,
  CLOUDGUARD_PROVIDER_LABELS,
  CLOUDGUARD_PROVIDERS,
  computeMultiCloudCompliancePercentage,
  computeProviderCompliance,
  getControlStatus,
  makeComplianceKey,
  type CloudGuardComplianceCategory,
  type CloudGuardComplianceFramework,
  type CloudGuardComplianceStateMap,
  type CloudGuardComplianceStatus,
} from '../../shared/cloudGuardCompliance';

export interface CloudGuardComplianceMatrixProps {
  scope: string;
  title?: string;
  subtitle?: string;
}

const STORAGE_PREFIX = 'cloudguard_compliance_matrix_v1:';

const VALID_STATUS_SET = new Set<string>(CLOUDGUARD_COMPLIANCE_STATUS_ORDER);

const STATUS_META: Record<
  CloudGuardComplianceStatus,
  {
    label: string;
    shortLabel: string;
    cellClass: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  pass: {
    label: 'Pass',
    shortLabel: 'Pass',
    cellClass:
      'bg-emerald-950/45 border-emerald-600/50 text-emerald-300 hover:bg-emerald-900/50 hover:border-emerald-400/70',
    icon: CheckCircle2,
  },
  fail: {
    label: 'Fail',
    shortLabel: 'Fail',
    cellClass:
      'bg-red-950/45 border-red-600/50 text-red-300 hover:bg-red-900/50 hover:border-red-400/70',
    icon: AlertCircle,
  },
  in_progress: {
    label: 'In Progress',
    shortLabel: 'In Progress',
    cellClass:
      'bg-amber-950/45 border-amber-600/50 text-amber-200 hover:bg-amber-900/50 hover:border-amber-400/70',
    icon: Clock,
  },
  na: {
    label: 'N/A',
    shortLabel: 'N/A',
    cellClass:
      'bg-slate-900/70 border-slate-700/70 text-slate-400 hover:bg-slate-800/80 hover:border-slate-500/80',
    icon: MinusCircle,
  },
};

const SEVERITY_BADGE: Record<CloudGuardSeverity, { label: string; className: string }> = {
  critical: {
    label: 'Critical',
    className: 'bg-red-950/70 text-red-300 border-red-700/70',
  },
  high: {
    label: 'High',
    className: 'bg-amber-950/70 text-amber-300 border-amber-700/70',
  },
  medium: {
    label: 'Medium',
    className: 'bg-cyan-950/70 text-cyan-300 border-cyan-700/70',
  },
};

function getBarColorClass(percentage: number): string {
  if (percentage >= 80) return 'bg-emerald-400';
  if (percentage >= 60) return 'bg-cyan-400';
  return 'bg-amber-400';
}

function getScoreTextClass(percentage: number): string {
  if (percentage >= 80) return 'text-emerald-300';
  if (percentage >= 60) return 'text-cyan-300';
  return 'text-amber-300';
}

function getNextStatus(current: CloudGuardComplianceStatus): CloudGuardComplianceStatus {
  const idx = CLOUDGUARD_COMPLIANCE_STATUS_ORDER.indexOf(current);
  return CLOUDGUARD_COMPLIANCE_STATUS_ORDER[(idx + 1) % CLOUDGUARD_COMPLIANCE_STATUS_ORDER.length];
}

function loadStoredState(scope: string): CloudGuardComplianceStateMap {
  const fallback = buildDefaultComplianceState();
  if (typeof window === 'undefined' || !window.localStorage) {
    return fallback;
  }
  try {
    const raw = window.localStorage.getItem(`${STORAGE_PREFIX}${scope}`);
    if (!raw) return fallback;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return fallback;
    }
    const merged: CloudGuardComplianceStateMap = { ...fallback };
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === 'string' && VALID_STATUS_SET.has(value)) {
        merged[key] = value as CloudGuardComplianceStatus;
      }
    }
    return merged;
  } catch {
    return fallback;
  }
}

export function CloudGuardComplianceMatrix({
  scope,
  title = 'CIS Benchmark & SOC 2 Compliance Matrix',
  subtitle = 'Track multi-cloud security posture across AWS, Azure, and GCP. Click any provider cell to cycle its status and recalculate compliance percentages live.',
}: CloudGuardComplianceMatrixProps) {
  const [stateMap, setStateMap] = useState<CloudGuardComplianceStateMap>(() =>
    loadStoredState(scope),
  );
  const [frameworkFilter, setFrameworkFilter] = useState<'all' | CloudGuardComplianceFramework>(
    'all',
  );
  const [categoryFilter, setCategoryFilter] = useState<'all' | CloudGuardComplianceCategory>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | CloudGuardComplianceStatus>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  useEffect(() => {
    setStateMap(loadStoredState(scope));
  }, [scope]);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.localStorage) return;
    try {
      window.localStorage.setItem(`${STORAGE_PREFIX}${scope}`, JSON.stringify(stateMap));
      window.dispatchEvent(new Event('cloudguard:compliance-updated'));
    } catch {
      // Ignore storage quota or private-mode errors gracefully
    }
  }, [scope, stateMap]);

  const handleCycleStatus = (controlId: string, provider: CloudGuardProvider) => {
    const control = CLOUDGUARD_COMPLIANCE_CONTROLS.find((c) => c.id === controlId);
    if (!control) return;
    const key = makeComplianceKey(controlId, provider);
    setStateMap((prev) => {
      const current = getControlStatus(prev, control, provider);
      return {
        ...prev,
        [key]: getNextStatus(current),
      };
    });
  };

  const handleResetBaseline = () => {
    const baseline = buildDefaultComplianceState();
    setStateMap(baseline);
    setExportNotice('Checklist reset to baseline posture.');
    window.setTimeout(() => setExportNotice(null), 2400);
  };

  const handleToggleExpand = (controlId: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(controlId)) next.delete(controlId);
      else next.add(controlId);
      return next;
    });
  };

  const overallPercent = useMemo(
    () =>
      computeMultiCloudCompliancePercentage(
        CLOUDGUARD_COMPLIANCE_CONTROLS,
        stateMap,
        frameworkFilter,
      ),
    [stateMap, frameworkFilter],
  );

  const overallCisPercent = useMemo(
    () => computeMultiCloudCompliancePercentage(CLOUDGUARD_COMPLIANCE_CONTROLS, stateMap, 'cis'),
    [stateMap],
  );

  const overallSoc2Percent = useMemo(
    () => computeMultiCloudCompliancePercentage(CLOUDGUARD_COMPLIANCE_CONTROLS, stateMap, 'soc2'),
    [stateMap],
  );

  const providerStats = useMemo(
    () =>
      CLOUDGUARD_PROVIDERS.map((provider) => ({
        active: computeProviderCompliance(
          CLOUDGUARD_COMPLIANCE_CONTROLS,
          stateMap,
          provider,
          frameworkFilter,
        ),
        cis: computeProviderCompliance(CLOUDGUARD_COMPLIANCE_CONTROLS, stateMap, provider, 'cis'),
        soc2: computeProviderCompliance(CLOUDGUARD_COMPLIANCE_CONTROLS, stateMap, provider, 'soc2'),
      })),
    [stateMap, frameworkFilter],
  );

  const filteredControls = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return CLOUDGUARD_COMPLIANCE_CONTROLS.filter((control) => {
      if (frameworkFilter !== 'all' && control.framework !== frameworkFilter) return false;
      if (categoryFilter !== 'all' && control.category !== categoryFilter) return false;
      if (statusFilter !== 'all') {
        const anyMatches = CLOUDGUARD_PROVIDERS.some(
          (provider) => getControlStatus(stateMap, control, provider) === statusFilter,
        );
        if (!anyMatches) return false;
      }
      if (q) {
        const haystack = [
          control.controlCode,
          control.title,
          control.description,
          control.category,
          CLOUDGUARD_FRAMEWORK_LABELS[control.framework],
          control.providerChecks.aws.checkName,
          control.providerChecks.azure.checkName,
          control.providerChecks.gcp.checkName,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [frameworkFilter, categoryFilter, statusFilter, searchQuery, stateMap]);

  const handleExportCsv = () => {
    const csv = buildComplianceCsv(filteredControls, stateMap);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const suffix = frameworkFilter === 'all' ? 'cis-soc2' : frameworkFilter;
    link.href = url;
    link.download = `cloudguard-${suffix}-compliance-matrix.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    setExportNotice(`Exported ${filteredControls.length} controls to CSV.`);
    window.setTimeout(() => setExportNotice(null), 2400);
  };

  return (
    <section className="space-y-6">
      {/* Section Header */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 backdrop-blur-sm flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex items-center gap-2 text-cyan-400">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span className="text-xs font-mono uppercase tracking-wider">
              CIS Benchmark &amp; SOC 2 Type II
            </span>
          </div>
          <h2 className="text-lg lg:text-xl font-semibold text-white tracking-tight">{title}</h2>
          <p className="text-xs text-slate-400 leading-relaxed">{subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleResetBaseline}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md transition-colors cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset to Baseline</span>
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {/* Disclosure Banner */}
      <div className="bg-[#0a1426]/85 border border-cyan-500/25 rounded-lg px-4 py-2.5 text-[11px] text-slate-300 flex items-start gap-2.5">
        <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
        <span>
          Baseline statuses reflect sample multi-cloud posture checks aligned with the CloudGuard AI
          sandbox. Changes you make are saved locally in this browser until live read-only AWS,
          Azure, and GCP connectors are attached.
        </span>
      </div>

      {/* KPI / Percentage Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* Overall Multi-Cloud Card */}
        <div className="bg-[#0a1222]/90 border border-cyan-500/35 rounded-xl p-5 space-y-3 backdrop-blur-sm">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-300">Multi-Cloud Compliance</span>
            <span className="text-[10px] font-mono text-cyan-400 uppercase">
              {frameworkFilter === 'all' ? 'ALL' : frameworkFilter}
            </span>
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span className={`text-3xl font-semibold font-mono tabular-nums ${getScoreTextClass(overallPercent)}`}>
              {overallPercent}%
            </span>
            <span className="text-[11px] font-mono text-slate-500">Avg across 3 CSPs</span>
          </div>
          <div className="w-full h-2 bg-[#050a14] border border-[#1a2b47] rounded-full overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${getBarColorClass(overallPercent)}`}
              style={{ width: `${overallPercent}%` }}
            />
          </div>
          <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-400 pt-1 border-t border-[#16243d]">
            <span>CIS: {overallCisPercent}%</span>
            <span>SOC 2: {overallSoc2Percent}%</span>
          </div>
        </div>

        {/* Per-CSP Cards */}
        {providerStats.map(({ active, cis, soc2 }) => (
          <div
            key={active.provider}
            className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-3 backdrop-blur-sm"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-300">
                {CLOUDGUARD_PROVIDER_LABELS[active.provider]} Compliance
              </span>
              <span className="text-[11px] font-mono tabular-nums text-slate-500">
                {active.passed}/{active.applicable}
              </span>
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <span
                className={`text-3xl font-semibold font-mono tabular-nums ${getScoreTextClass(active.percentage)}`}
              >
                {active.percentage}%
              </span>
              <span className="text-[10px] font-mono tabular-nums text-slate-400">
                <span className="text-emerald-400">{active.passed}P</span> ·{' '}
                <span className="text-red-400">{active.failed}F</span> ·{' '}
                <span className="text-amber-300">{active.inProgress}IP</span> ·{' '}
                <span className="text-slate-500">{active.na}NA</span>
              </span>
            </div>
            <div className="w-full h-2 bg-[#050a14] border border-[#1a2b47] rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${getBarColorClass(active.percentage)}`}
                style={{ width: `${active.percentage}%` }}
              />
            </div>
            <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-400 pt-1 border-t border-[#16243d]">
              <span>CIS: {cis.percentage}%</span>
              <span>SOC 2: {soc2.percentage}%</span>
            </div>
          </div>
        ))}
      </div>

      {/* Filter Toolbar */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-4 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          {/* Framework Filter Buttons */}
          <div className="inline-flex flex-wrap gap-1.5 p-1 bg-[#050a14] border border-[#1a2b47] rounded-lg self-start">
            {(
              [
                { id: 'all', label: 'All Frameworks (20)' },
                { id: 'cis', label: 'CIS Benchmark (10)' },
                { id: 'soc2', label: 'SOC 2 Type II (10)' },
              ] as const
            ).map((tab) => {
              const isActive = frameworkFilter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFrameworkFilter(tab.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer ${
                    isActive
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/50'
                      : 'text-slate-400 hover:text-white border border-transparent'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {exportNotice && (
            <span className="text-xs text-emerald-300 font-medium">{exportNotice}</span>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {/* Search */}
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search code, control, or check..."
              aria-label="Search compliance controls"
              className="w-full pl-9 pr-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-white placeholder-slate-500 outline-none"
            />
          </div>

          {/* Category Filter */}
          <select
            value={categoryFilter}
            onChange={(e) =>
              setCategoryFilter(e.target.value as 'all' | CloudGuardComplianceCategory)
            }
            aria-label="Filter by category"
            className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-slate-200 outline-none cursor-pointer"
          >
            <option value="all">All Categories</option>
            {CLOUDGUARD_COMPLIANCE_CATEGORIES.map((category) => (
              <option key={category} value={category}>
                {category}
              </option>
            ))}
          </select>

          {/* Status Filter */}
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | CloudGuardComplianceStatus)}
            aria-label="Filter by provider status"
            className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-slate-200 outline-none cursor-pointer"
          >
            <option value="all">Any Status</option>
            {CLOUDGUARD_COMPLIANCE_STATUS_ORDER.map((status) => (
              <option key={status} value={status}>
                {STATUS_META[status].label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Interactive Matrix Table */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
          <span>
            Showing <span className="text-white font-mono tabular-nums">{filteredControls.length}</span>{' '}
            of {CLOUDGUARD_COMPLIANCE_CONTROLS.length} controls
          </span>
          <span>Click any AWS, Azure, or GCP cell to cycle: Pass → Fail → In Progress → N/A</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse min-w-[820px]">
            <thead>
              <tr className="border-b border-[#16243d] bg-[#070d1a] text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3 font-medium w-[150px]">Control</th>
                <th className="px-4 py-3 font-medium">Requirement</th>
                {CLOUDGUARD_PROVIDERS.map((provider) => (
                  <th key={provider} className="px-4 py-3 font-medium w-[170px]">
                    {CLOUDGUARD_PROVIDER_LABELS[provider]}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132138]">
              {filteredControls.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-6 py-10 text-center text-xs text-slate-500">
                    No compliance controls match the current filters.
                  </td>
                </tr>
              ) : (
                filteredControls.map((control) => {
                  const isExpanded = expandedIds.has(control.id);
                  const sev = SEVERITY_BADGE[control.severity];
                  return (
                    <React.Fragment key={control.id}>
                      <tr className="hover:bg-[#0d182d]/60 transition-colors align-top">
                        <td className="px-4 py-3.5 space-y-1.5">
                          <div className="text-xs font-mono font-semibold text-white">
                            {control.controlCode}
                          </div>
                          <div className="text-[10px] font-mono text-cyan-300/90">
                            {CLOUDGUARD_FRAMEWORK_LABELS[control.framework]}
                          </div>
                          <span
                            className={`inline-block px-1.5 py-0.5 text-[10px] font-semibold border rounded ${sev.className}`}
                          >
                            {sev.label}
                          </span>
                        </td>

                        <td className="px-4 py-3.5">
                          <button
                            type="button"
                            onClick={() => handleToggleExpand(control.id)}
                            aria-expanded={isExpanded}
                            className="group flex items-start gap-2 text-left w-full cursor-pointer"
                          >
                            {isExpanded ? (
                              <ChevronDown className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                            ) : (
                              <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-cyan-400 shrink-0 mt-0.5" />
                            )}
                            <div className="space-y-1">
                              <p className="text-xs font-semibold text-white group-hover:text-cyan-200 transition-colors">
                                {control.title}
                              </p>
                              <p className="text-[11px] text-slate-400">{control.category}</p>
                            </div>
                          </button>
                        </td>

                        {CLOUDGUARD_PROVIDERS.map((provider) => {
                          const status = getControlStatus(stateMap, control, provider);
                          const meta = STATUS_META[status];
                          const StatusIcon = meta.icon;
                          const check = control.providerChecks[provider];
                          return (
                            <td key={provider} className="px-4 py-3.5">
                              <button
                                type="button"
                                onClick={() => handleCycleStatus(control.id, provider)}
                                title={`Click to change ${CLOUDGUARD_PROVIDER_LABELS[provider]} status for ${control.controlCode} (currently ${meta.label})`}
                                aria-label={`${control.controlCode} ${CLOUDGUARD_PROVIDER_LABELS[provider]} status: ${meta.label}. Click to cycle status.`}
                                className={`w-full text-left px-2.5 py-2 rounded-md border transition-colors cursor-pointer space-y-1 ${meta.cellClass}`}
                              >
                                <div className="flex items-center gap-1.5 text-[11px] font-semibold">
                                  <StatusIcon className="w-3.5 h-3.5 shrink-0" />
                                  <span>{meta.shortLabel}</span>
                                </div>
                                <div className="text-[10px] text-slate-300/80 leading-snug line-clamp-2">
                                  {check.checkName}
                                </div>
                              </button>
                            </td>
                          );
                        })}
                      </tr>

                      {isExpanded && (
                        <tr className="bg-[#060c18]/90">
                          <td colSpan={5} className="px-6 py-4 space-y-3 border-t border-[#132138]">
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                              <div className="space-y-1">
                                <p className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                                  Control Description
                                </p>
                                <p className="text-xs text-slate-200 leading-relaxed">
                                  {control.description}
                                </p>
                              </div>
                              <div className="space-y-1">
                                <p className="text-[10px] font-mono uppercase tracking-wider text-cyan-400">
                                  Remediation Guidance
                                </p>
                                <p className="text-xs text-slate-200 leading-relaxed">
                                  {control.remediationHint}
                                </p>
                              </div>
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 border-t border-[#16243d]">
                              {CLOUDGUARD_PROVIDERS.map((provider) => {
                                const check = control.providerChecks[provider];
                                const status = getControlStatus(stateMap, control, provider);
                                return (
                                  <div
                                    key={provider}
                                    className="bg-[#0a1222] border border-[#1a2b47] rounded-md px-3 py-2 text-[11px]"
                                  >
                                    <div className="flex items-center justify-between gap-2">
                                      <span className="font-mono font-semibold text-white">
                                        {CLOUDGUARD_PROVIDER_LABELS[provider]}
                                      </span>
                                      <span className="text-slate-400">
                                        {STATUS_META[status].label}
                                      </span>
                                    </div>
                                    <p className="text-slate-300 mt-1">{check.checkName}</p>
                                  </div>
                                );
                              })}
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
