import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  Download,
  Info,
  ShieldAlert,
  Trash2,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  CartesianGrid,
  Cell,
  ComposedChart,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  buildAnalyticsCsv,
  buildCloudGuardTrendSeries,
  computeCloudGuardAnalyticsSummary,
  type CloudGuardAnalyticsProviderFilter,
  type CloudGuardAnalyticsRange,
  type CloudGuardRiskSnapshot,
} from '../../shared/cloudGuardAnalytics';
import {
  buildDefaultComplianceState,
  CLOUDGUARD_COMPLIANCE_STATUS_ORDER,
  type CloudGuardComplianceStateMap,
  type CloudGuardComplianceStatus,
} from '../../shared/cloudGuardCompliance';

export interface CloudGuardRiskAnalyticsProps {
  scope: string;
  title?: string;
  subtitle?: string;
}

const COMPLIANCE_STORAGE_PREFIX = 'cloudguard_compliance_matrix_v1:';
const SNAPSHOTS_STORAGE_PREFIX = 'cloudguard_risk_snapshots_v1:';
const VALID_STATUS_SET = new Set<string>(CLOUDGUARD_COMPLIANCE_STATUS_ORDER);
const MAX_SNAPSHOTS = 12;

const RANGE_OPTIONS: readonly { id: CloudGuardAnalyticsRange; label: string }[] = [
  { id: '7d', label: '7D' },
  { id: '30d', label: '30D' },
  { id: '90d', label: '90D' },
];

const PROVIDER_OPTIONS: readonly { id: CloudGuardAnalyticsProviderFilter; label: string }[] = [
  { id: 'all', label: 'All Clouds' },
  { id: 'aws', label: 'AWS' },
  { id: 'azure', label: 'Azure' },
  { id: 'gcp', label: 'GCP' },
];

const SEVERITY_COLORS = {
  critical: '#ef4444',
  high: '#f59e0b',
  medium: '#06b6d4',
  resolved: '#10b981',
} as const;

const PROVIDER_COLORS = {
  aws: '#38bdf8',
  azure: '#818cf8',
  gcp: '#34d399',
} as const;

const TOOLTIP_STYLE = {
  backgroundColor: '#070e1c',
  border: '1px solid #1e3354',
  borderRadius: '8px',
  fontSize: '12px',
  color: '#e2e8f0',
  boxShadow: '0 10px 25px rgba(0,0,0,0.45)',
};

function loadComplianceState(scope: string): CloudGuardComplianceStateMap {
  const fallback = buildDefaultComplianceState();
  if (typeof window === 'undefined' || !window.localStorage) {
    return fallback;
  }
  try {
    const raw = window.localStorage.getItem(`${COMPLIANCE_STORAGE_PREFIX}${scope}`);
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

function loadSnapshots(scope: string): CloudGuardRiskSnapshot[] {
  if (typeof window === 'undefined' || !window.localStorage) return [];
  try {
    const raw = window.localStorage.getItem(`${SNAPSHOTS_STORAGE_PREFIX}${scope}`);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is CloudGuardRiskSnapshot =>
        Boolean(item) &&
        typeof item === 'object' &&
        typeof (item as CloudGuardRiskSnapshot).id === 'string' &&
        typeof (item as CloudGuardRiskSnapshot).overallCompliance === 'number',
    );
  } catch {
    return [];
  }
}

function riskBadgeStyle(label: 'Low' | 'Moderate' | 'Elevated' | 'High'): string {
  if (label === 'Low') return 'text-emerald-300 bg-emerald-950/50 border-emerald-600/50';
  if (label === 'Moderate') return 'text-cyan-300 bg-cyan-950/50 border-cyan-600/50';
  if (label === 'Elevated') return 'text-amber-300 bg-amber-950/50 border-amber-600/50';
  return 'text-red-300 bg-red-950/50 border-red-600/50';
}

export function CloudGuardRiskAnalytics({
  scope,
  title = 'Cloud Risk Analytics',
  subtitle = 'Historical trend charts tracking CIS Benchmark & SOC 2 compliance scores, open vulnerabilities by severity, and multi-cloud posture progress.',
}: CloudGuardRiskAnalyticsProps) {
  const [range, setRange] = useState<CloudGuardAnalyticsRange>('30d');
  const [providerFilter, setProviderFilter] = useState<CloudGuardAnalyticsProviderFilter>('all');
  const [complianceState, setComplianceState] = useState<CloudGuardComplianceStateMap>(() =>
    loadComplianceState(scope),
  );
  const [snapshots, setSnapshots] = useState<CloudGuardRiskSnapshot[]>(() => loadSnapshots(scope));
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    setComplianceState(loadComplianceState(scope));
    setSnapshots(loadSnapshots(scope));
  }, [scope]);

  // Refresh if storage changed in another tab
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === `${COMPLIANCE_STORAGE_PREFIX}${scope}`) {
        setComplianceState(loadComplianceState(scope));
      }
      if (event.key === `${SNAPSHOTS_STORAGE_PREFIX}${scope}`) {
        setSnapshots(loadSnapshots(scope));
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [scope]);

  const trendSeries = useMemo(
    () => buildCloudGuardTrendSeries(range, complianceState, providerFilter),
    [range, complianceState, providerFilter],
  );

  const summary = useMemo(() => computeCloudGuardAnalyticsSummary(trendSeries), [trendSeries]);

  const latestPoint = trendSeries[trendSeries.length - 1];

  const severityPieData = useMemo(() => {
    if (!latestPoint) return [];
    return [
      { name: 'Critical', value: latestPoint.criticalVulns, color: SEVERITY_COLORS.critical },
      { name: 'High', value: latestPoint.highVulns, color: SEVERITY_COLORS.high },
      { name: 'Medium', value: latestPoint.mediumVulns, color: SEVERITY_COLORS.medium },
    ].filter((d) => d.value > 0);
  }, [latestPoint]);

  const showNotice = (msg: string) => {
    setNotice(msg);
    window.setTimeout(() => setNotice((prev) => (prev === msg ? null : prev)), 2600);
  };

  const handleRecordSnapshot = () => {
    if (!latestPoint) return;
    const now = new Date();
    const snapshot: CloudGuardRiskSnapshot = {
      id: `snap-${now.getTime()}`,
      recordedAtIso: now.toISOString(),
      label: now.toLocaleString(undefined, {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      }),
      overallCompliance: latestPoint.overallScore,
      cisCompliance: latestPoint.cisScore,
      soc2Compliance: latestPoint.soc2Score,
      awsCompliance: latestPoint.awsScore,
      azureCompliance: latestPoint.azureScore,
      gcpCompliance: latestPoint.gcpScore,
      openVulns: latestPoint.totalVulns,
      criticalOpen: latestPoint.criticalVulns,
      highOpen: latestPoint.highVulns,
      mediumOpen: latestPoint.mediumVulns,
      riskIndex: summary.riskIndex,
    };
    const next = [snapshot, ...snapshots].slice(0, MAX_SNAPSHOTS);
    setSnapshots(next);
    try {
      window.localStorage.setItem(`${SNAPSHOTS_STORAGE_PREFIX}${scope}`, JSON.stringify(next));
    } catch {
      // Ignore storage quota errors gracefully
    }
    showNotice('Risk posture snapshot recorded locally.');
  };

  const handleClearSnapshots = () => {
    setSnapshots([]);
    try {
      window.localStorage.removeItem(`${SNAPSHOTS_STORAGE_PREFIX}${scope}`);
    } catch {
      // Ignore storage errors gracefully
    }
    showNotice('Saved local snapshots cleared.');
  };

  const handleExportCsv = () => {
    const csv = buildAnalyticsCsv(trendSeries);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `cloudguard-risk-analytics-${providerFilter}-${range}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showNotice(`Exported ${trendSeries.length} trend data points to CSV.`);
  };

  return (
    <section className="space-y-6">
      {/* Header & Controls */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 backdrop-blur-sm flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex items-center gap-2 text-cyan-400">
            <TrendingUp className="w-4 h-4 shrink-0" />
            <span className="text-xs font-mono uppercase tracking-wider">
              Historical Posture &amp; Vulnerability Telemetry
            </span>
          </div>
          <h2 className="text-lg lg:text-xl font-semibold text-white tracking-tight">{title}</h2>
          <p className="text-xs text-slate-400 leading-relaxed">{subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRecordSnapshot}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md transition-colors cursor-pointer"
          >
            <Camera className="w-3.5 h-3.5 text-cyan-400" />
            <span>Record Snapshot</span>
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
          Prior historical points are simulated baseline telemetry anchored to your current{' '}
          <strong className="text-white font-medium">CIS &amp; SOC 2 Matrix</strong> status for
          &ldquo;Today&rdquo;. Updating controls in the matrix immediately recalculates the latest
          metrics here; live cloud history activates once read-only AWS, Azure, and GCP connectors
          are attached.
        </span>
      </div>

      {/* Filter Bar */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          {/* Provider Pills */}
          <div className="inline-flex flex-wrap gap-1 p-1 bg-[#050a14] border border-[#1a2b47] rounded-lg">
            {PROVIDER_OPTIONS.map((opt) => {
              const active = providerFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setProviderFilter(opt.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer ${
                    active
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/50'
                      : 'text-slate-400 hover:text-white border border-transparent'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          {/* Range Pills */}
          <div className="inline-flex gap-1 p-1 bg-[#050a14] border border-[#1a2b47] rounded-lg">
            {RANGE_OPTIONS.map((opt) => {
              const active = range === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setRange(opt.id)}
                  className={`px-3 py-1.5 text-xs font-mono font-semibold rounded-md transition-colors cursor-pointer ${
                    active
                      ? 'bg-blue-500/25 text-white border border-blue-400/60'
                      : 'text-slate-400 hover:text-white border border-transparent'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        {notice && <span className="text-xs font-medium text-emerald-300">{notice}</span>}
      </div>

      {/* KPI Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#0a1222]/90 border border-cyan-500/35 rounded-xl p-5 space-y-2 backdrop-blur-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Current Compliance</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-3xl font-semibold text-white font-mono tabular-nums">
              {summary.latestCompliance}%
            </span>
            <span
              className={`inline-flex items-center gap-0.5 text-xs font-mono tabular-nums ${
                summary.complianceDelta >= 0 ? 'text-emerald-400' : 'text-red-400'
              }`}
            >
              {summary.complianceDelta >= 0 ? (
                <TrendingUp className="w-3.5 h-3.5" />
              ) : (
                <TrendingDown className="w-3.5 h-3.5" />
              )}
              {summary.complianceDelta >= 0 ? '+' : ''}
              {summary.complianceDelta}%
            </span>
          </div>
          <p className="text-[11px] text-slate-500">vs. start of {range.toUpperCase()} window</p>
        </div>

        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-2 backdrop-blur-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Open Vulnerabilities</span>
            <AlertTriangle className="w-4 h-4 text-amber-300" />
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-3xl font-semibold text-white font-mono tabular-nums">
              {summary.openVulns}
            </span>
            <span
              className={`inline-flex items-center gap-0.5 text-xs font-mono tabular-nums ${
                summary.vulnDelta <= 0 ? 'text-emerald-400' : 'text-red-400'
              }`}
            >
              {summary.vulnDelta <= 0 ? '' : '+'}
              {summary.vulnDelta}
            </span>
          </div>
          <p className="text-[11px] font-mono tabular-nums text-slate-400">
            <span className="text-red-400">{summary.criticalOpen} Crit</span> ·{' '}
            <span className="text-amber-300">{summary.highOpen} High</span> ·{' '}
            <span className="text-cyan-300">{summary.mediumOpen} Med</span>
          </p>
        </div>

        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-2 backdrop-blur-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Composite Risk Index</span>
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="flex items-center gap-2.5">
            <span className="text-3xl font-semibold text-white font-mono tabular-nums">
              {summary.riskIndex}
            </span>
            <span
              className={`px-2 py-0.5 text-[11px] font-semibold border rounded ${riskBadgeStyle(summary.riskLabel)}`}
            >
              {summary.riskLabel}
            </span>
          </div>
          <p className="text-[11px] text-slate-500">0–100 weighted exposure (lower is better)</p>
        </div>

        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-2 backdrop-blur-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Resolved in Window</span>
            <TrendingDown className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-3xl font-semibold text-emerald-300 font-mono tabular-nums">
              {summary.resolvedTotal}
            </span>
            <span className="text-xs text-slate-400">findings</span>
          </div>
          <p className="text-[11px] text-slate-500">
            Remediated across {providerFilter === 'all' ? 'AWS, Azure & GCP' : providerFilter.toUpperCase()}
          </p>
        </div>
      </div>

      {/* Charts Grid Row 1 */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Compliance Score Trend AreaChart */}
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 lg:p-6 space-y-4 min-w-0 backdrop-blur-sm">
          <div>
            <h3 className="text-sm font-semibold text-white">Compliance Score Trend</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Overall, CIS Benchmark, and SOC 2 Type II compliance percentage over {range.toUpperCase()}
            </p>
          </div>
          <div className="h-[280px] w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trendSeries} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="cgOverallGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="cgCisGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#34d399" stopOpacity={0.22} />
                    <stop offset="95%" stopColor="#34d399" stopOpacity={0.01} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#16243d" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="dateLabel"
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={{ stroke: '#1e3354' }}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  tickFormatter={(v: number) => `${v}%`}
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={TOOLTIP_STYLE}
                  formatter={(value: unknown) => [`${String(value ?? 0)}%`, undefined]}
                />
                <Legend wrapperStyle={{ fontSize: '11px', color: '#cbd5e1' }} />
                <Area
                  type="monotone"
                  dataKey="overallScore"
                  name="Overall %"
                  stroke="#06b6d4"
                  strokeWidth={2.5}
                  fill="url(#cgOverallGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="cisScore"
                  name="CIS Benchmark %"
                  stroke="#34d399"
                  strokeWidth={2}
                  fill="url(#cgCisGrad)"
                />
                <Line
                  type="monotone"
                  dataKey="soc2Score"
                  name="SOC 2 Type II %"
                  stroke="#818cf8"
                  strokeWidth={2}
                  dot={{ r: 2.5 }}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Vulnerability Trend by Severity ComposedChart */}
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 lg:p-6 space-y-4 min-w-0 backdrop-blur-sm">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Vulnerability Volume &amp; Remediation Velocity
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Stacked open findings by severity alongside resolved findings per interval
            </p>
          </div>
          <div className="h-[280px] w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={trendSeries} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid stroke="#16243d" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="dateLabel"
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={{ stroke: '#1e3354' }}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: '11px', color: '#cbd5e1' }} />
                <Bar
                  dataKey="criticalVulns"
                  name="Critical"
                  stackId="open"
                  fill={SEVERITY_COLORS.critical}
                  radius={[0, 0, 0, 0]}
                />
                <Bar
                  dataKey="highVulns"
                  name="High"
                  stackId="open"
                  fill={SEVERITY_COLORS.high}
                  radius={[0, 0, 0, 0]}
                />
                <Bar
                  dataKey="mediumVulns"
                  name="Medium"
                  stackId="open"
                  fill={SEVERITY_COLORS.medium}
                  radius={[3, 3, 0, 0]}
                />
                <Line
                  type="monotone"
                  dataKey="resolvedVulns"
                  name="Resolved"
                  stroke={SEVERITY_COLORS.resolved}
                  strokeWidth={2.5}
                  dot={{ r: 3, fill: SEVERITY_COLORS.resolved }}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Charts Grid Row 2 */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Multi-Cloud Provider Comparison LineChart */}
        <div className="xl:col-span-2 bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 lg:p-6 space-y-4 min-w-0 backdrop-blur-sm">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Multi-Cloud Compliance Comparison (AWS vs Azure vs GCP)
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Track posture convergence across cloud service providers over {range.toUpperCase()}
            </p>
          </div>
          <div className="h-[260px] w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trendSeries} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid stroke="#16243d" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="dateLabel"
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={{ stroke: '#1e3354' }}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  tickFormatter={(v: number) => `${v}%`}
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={TOOLTIP_STYLE}
                  formatter={(value: unknown) => [`${String(value ?? 0)}%`, undefined]}
                />
                <Legend wrapperStyle={{ fontSize: '11px', color: '#cbd5e1' }} />
                <Line
                  type="monotone"
                  dataKey="awsScore"
                  name="AWS %"
                  stroke={PROVIDER_COLORS.aws}
                  strokeWidth={providerFilter === 'all' || providerFilter === 'aws' ? 2.5 : 1.2}
                  strokeOpacity={providerFilter === 'all' || providerFilter === 'aws' ? 1 : 0.35}
                  dot={{ r: 2.5 }}
                />
                <Line
                  type="monotone"
                  dataKey="azureScore"
                  name="Azure %"
                  stroke={PROVIDER_COLORS.azure}
                  strokeWidth={providerFilter === 'all' || providerFilter === 'azure' ? 2.5 : 1.2}
                  strokeOpacity={providerFilter === 'all' || providerFilter === 'azure' ? 1 : 0.35}
                  dot={{ r: 2.5 }}
                />
                <Line
                  type="monotone"
                  dataKey="gcpScore"
                  name="GCP %"
                  stroke={PROVIDER_COLORS.gcp}
                  strokeWidth={providerFilter === 'all' || providerFilter === 'gcp' ? 2.5 : 1.2}
                  strokeOpacity={providerFilter === 'all' || providerFilter === 'gcp' ? 1 : 0.35}
                  dot={{ r: 2.5 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Open Findings Distribution PieChart */}
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 lg:p-6 space-y-4 min-w-0 backdrop-blur-sm">
          <div>
            <h3 className="text-sm font-semibold text-white">Open Findings by Severity</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Live snapshot from your current matrix checks
            </p>
          </div>

          {severityPieData.length === 0 ? (
            <div className="h-[260px] flex flex-col items-center justify-center text-center gap-2 border border-dashed border-[#1e3150] rounded-lg">
              <CheckCircle2 className="w-8 h-8 text-emerald-400" />
              <p className="text-sm font-medium text-white">Zero open findings</p>
              <p className="text-xs text-slate-400">All applicable controls are passing.</p>
            </div>
          ) : (
            <div className="h-[260px] w-full min-w-0">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityPieData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="46%"
                    innerRadius={52}
                    outerRadius={82}
                    paddingAngle={3}
                  >
                    {severityPieData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} stroke="#0a1222" strokeWidth={2} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '11px', color: '#cbd5e1' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Saved Local Snapshots Table */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Recorded Posture Snapshots ({snapshots.length})
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Click &ldquo;Record Snapshot&rdquo; to save point-in-time checkpoints as you remediate
              controls in the CIS &amp; SOC 2 Matrix.
            </p>
          </div>
          {snapshots.length > 0 && (
            <button
              type="button"
              onClick={handleClearSnapshots}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs text-slate-300 hover:text-red-300 border border-[#243859] hover:border-red-700/60 rounded-md cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear</span>
            </button>
          )}
        </div>

        {snapshots.length === 0 ? (
          <div className="px-6 py-8 text-center text-xs text-slate-500">
            No snapshots saved yet. Click <span className="text-slate-300">Record Snapshot</span>{' '}
            above to capture your current compliance score and open vulnerability counts.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs min-w-[680px]">
              <thead>
                <tr className="border-b border-[#16243d] bg-[#070d1a] text-slate-400">
                  <th className="px-5 py-3 font-medium">Recorded</th>
                  <th className="px-4 py-3 font-medium">Overall</th>
                  <th className="px-4 py-3 font-medium">CIS / SOC 2</th>
                  <th className="px-4 py-3 font-medium">AWS / Azure / GCP</th>
                  <th className="px-4 py-3 font-medium">Open Findings</th>
                  <th className="px-5 py-3 font-medium text-right">Risk Index</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138] font-mono tabular-nums">
                {snapshots.map((snap) => (
                  <tr key={snap.id} className="hover:bg-[#0d182d]/60">
                    <td className="px-5 py-3 font-sans text-slate-200 whitespace-nowrap">
                      {snap.label}
                    </td>
                    <td className="px-4 py-3 text-cyan-300 font-semibold">
                      {snap.overallCompliance}%
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {snap.cisCompliance}% / {snap.soc2Compliance}%
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {snap.awsCompliance}% / {snap.azureCompliance}% / {snap.gcpCompliance}%
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {snap.openVulns}{' '}
                      <span className="text-slate-500">
                        ({snap.criticalOpen}C / {snap.highOpen}H / {snap.mediumOpen}M)
                      </span>
                    </td>
                    <td className="px-5 py-3 text-right text-white font-semibold">
                      {snap.riskIndex}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
