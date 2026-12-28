import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Check,
  CheckCircle2,
  ClipboardCopy,
  Download,
  FileText,
  Globe,
  Layers,
  LayoutDashboard,
  Play,
  Printer,
  Radar,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  ASSET_TYPE_LABELS,
  ATTACK_SURFACE_DEMO_DOMAIN,
  buildAttackSurfaceCsv,
  isValidEasDomain,
  normalizeEasDomain,
  runAttackSurfaceScan,
  type AttackSurfaceAssetStatus,
  type AttackSurfaceAssetType,
  type AttackSurfaceScanResult,
  type AttackSurfaceSeverity,
  type DiscoveredAsset,
  type RemediationAdvice,
} from '../../shared/attackSurface';
import { AttackSurfaceGauge } from './AttackSurfaceGauge';
import { useAuth } from '../contexts/AuthContext';
import {
  deleteAttackSurfaceScan,
  getAuthBearerHeader,
  saveAttackSurfaceScan,
  subscribeUserAttackSurfaceAuditLogs,
  subscribeUserAttackSurfaceScans,
  writeAttackSurfaceAuditLog,
  type AttackSurfaceSavedScanDoc,
} from '../services/attackSurfaceService';
import type { AttackSurfaceAuditLogEntry } from '../../shared/attackSurface';

export type AttackSurfaceTab =
  | 'overview'
  | 'inventory'
  | 'services'
  | 'risks'
  | 'reports'
  | 'settings';

interface AttackSurfaceWorkspaceProps {
  mode: 'demo' | 'live';
  initialDomain?: string;
  maxDomains?: number;
  planLabel?: string;
}

const SEVERITY_STYLES: Record<AttackSurfaceSeverity, string> = {
  critical: 'text-rose-300 border-rose-500/40 bg-rose-950/35',
  high: 'text-amber-300 border-amber-500/40 bg-amber-950/35',
  medium: 'text-cyan-300 border-cyan-500/40 bg-cyan-950/35',
  low: 'text-emerald-300 border-emerald-500/40 bg-emerald-950/35',
};

const NAV_ITEMS: { id: AttackSurfaceTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'inventory', label: 'Asset Inventory', icon: Layers },
  { id: 'services', label: 'Exposed Services', icon: Server },
  { id: 'risks', label: 'Risk & Alerts', icon: ShieldAlert },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function AttackSurfaceWorkspace({
  mode,
  initialDomain = ATTACK_SURFACE_DEMO_DOMAIN,
  maxDomains = 1,
  planLabel = 'Free',
}: AttackSurfaceWorkspaceProps) {
  const { user } = useAuth();
  const [activeTab, setActiveTab] = useState<AttackSurfaceTab>('overview');
  const [domainInput, setDomainInput] = useState(initialDomain);
  const [scan, setScan] = useState<AttackSurfaceScanResult>(() =>
    runAttackSurfaceScan(initialDomain),
  );
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanNotice, setScanNotice] = useState<string | null>(null);

  // Inventory filters
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | AttackSurfaceAssetType>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | AttackSurfaceAssetStatus>('all');
  const [riskFilter, setRiskFilter] = useState<'all' | AttackSurfaceSeverity>('all');
  const [alertSeverityFilter, setAlertSeverityFilter] = useState<'all' | AttackSurfaceSeverity>('all');

  // AI Remediation Advisor selection
  const [selectedAdvice, setSelectedAdvice] = useState<{
    subject: string;
    severity: AttackSurfaceSeverity;
    advice: RemediationAdvice;
  } | null>(() => {
    const first = scan.assets.find((a) => a.riskLevel === 'critical') || scan.assets[0];
    return first
      ? { subject: first.name, severity: first.riskLevel, advice: first.remediation }
      : null;
  });
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  // Persistence in live mode
  const [savedScans, setSavedScans] = useState<AttackSurfaceSavedScanDoc[]>([]);
  const [auditLogs, setAuditLogs] = useState<AttackSurfaceAuditLogEntry[]>([]);

  // Settings preferences (local interactive state)
  const [cadence, setCadence] = useState<'weekly' | 'daily' | 'continuous'>('daily');
  const [notifyEmail, setNotifyEmail] = useState(true);
  const [notifySlack, setNotifySlack] = useState(false);
  const [notifyWebhook, setNotifyWebhook] = useState(false);

  useEffect(() => {
    if (mode !== 'live' || !user?.uid) return;
    const unsubScans = subscribeUserAttackSurfaceScans(user.uid, setSavedScans);
    const unsubLogs = subscribeUserAttackSurfaceAuditLogs(user.uid, setAuditLogs);
    return () => {
      unsubScans();
      unsubLogs();
    };
  }, [mode, user?.uid]);

  useEffect(() => {
    if (initialDomain && isValidEasDomain(initialDomain)) {
      const next = runAttackSurfaceScan(initialDomain);
      setDomainInput(next.rootDomain);
      setScan(next);
      const top = next.assets.find((a) => a.riskLevel === 'critical') || next.assets[0];
      if (top) {
        setSelectedAdvice({ subject: top.name, severity: top.riskLevel, advice: top.remediation });
      }
    }
  }, [initialDomain]);

  const executeScan = async (rawDomain: string) => {
    setScanError(null);
    setScanNotice(null);
    const clean = normalizeEasDomain(rawDomain);
    if (!isValidEasDomain(clean)) {
      setScanError('Enter a valid public root domain (for example, example.com).');
      return;
    }

    if (mode === 'live' && maxDomains >= 0) {
      const existingUnique = new Set(savedScans.map((s) => s.rootDomain));
      if (!existingUnique.has(clean) && existingUnique.size >= maxDomains) {
        setScanError(
          `Your ${planLabel} plan tracks up to ${maxDomains} root ${maxDomains === 1 ? 'domain' : 'domains'}. Upgrade to scan additional domains.`,
        );
        return;
      }
    }

    setScanning(true);
    try {
      let result: AttackSurfaceScanResult;
      if (mode === 'live' && user?.uid) {
        const headers = await getAuthBearerHeader();
        const res = await fetch('/api/attacksurface/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...headers },
          body: JSON.stringify({ rootDomain: clean }),
        });
        if (res.ok) {
          result = (await res.json()) as AttackSurfaceScanResult;
        } else {
          result = runAttackSurfaceScan(clean);
        }
      } else {
        await new Promise((r) => setTimeout(r, 380));
        result = runAttackSurfaceScan(clean);
      }

      setDomainInput(result.rootDomain);
      setScan(result);
      const top = result.assets.find((a) => a.riskLevel === 'critical') || result.assets[0];
      if (top) {
        setSelectedAdvice({ subject: top.name, severity: top.riskLevel, advice: top.remediation });
      }

      if (mode === 'live' && user?.uid) {
        try {
          await saveAttackSurfaceScan({
            uid: user.uid,
            email: user.email || '',
            scan: result,
          });
          setScanNotice(`Discovered ${result.assets.length} external assets for ${result.rootDomain} and saved snapshot.`);
        } catch {
          setScanNotice(`Discovered ${result.assets.length} external assets for ${result.rootDomain}.`);
        }
      } else {
        setScanNotice(`Simulated discovery finished for ${result.rootDomain}: ${result.assets.length} assets mapped.`);
      }
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to complete discovery scan.');
    } finally {
      setScanning(false);
    }
  };

  const handleScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void executeScan(domainInput);
  };

  const handleLoadDemo = () => {
    void executeScan(ATTACK_SURFACE_DEMO_DOMAIN);
  };

  const handleExportCsv = () => {
    const csv = buildAttackSurfaceCsv(scan);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `attacksurface-${scan.rootDomain}.csv`;
    a.click();
    URL.revokeObjectURL(url);

    if (mode === 'live' && user?.uid) {
      void writeAttackSurfaceAuditLog({
        ownerId: user.uid,
        actorEmail: user.email || '',
        eventType: 'attacksurface_report_exported',
        targetResource: scan.rootDomain,
        details: `Exported CSV inventory (${scan.assets.length} assets).`,
      });
    }
    setScanNotice(`Exported attacksurface-${scan.rootDomain}.csv`);
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `attacksurface-report-${scan.rootDomain}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setScanNotice(`Exported attacksurface-report-${scan.rootDomain}.json`);
  };

  const handleCopySnippet = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSnippet(true);
      setTimeout(() => setCopiedSnippet(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const filteredAssets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scan.assets.filter((asset) => {
      if (typeFilter !== 'all' && asset.type !== typeFilter) return false;
      if (statusFilter !== 'all' && asset.status !== statusFilter) return false;
      if (riskFilter !== 'all' && asset.riskLevel !== riskFilter) return false;
      if (!q) return true;
      return (
        asset.name.toLowerCase().includes(q) ||
        asset.target.toLowerCase().includes(q) ||
        asset.provider.toLowerCase().includes(q) ||
        asset.summary.toLowerCase().includes(q)
      );
    });
  }, [scan.assets, searchQuery, typeFilter, statusFilter, riskFilter]);

  const filteredAlerts = useMemo(() => {
    if (alertSeverityFilter === 'all') return scan.alerts;
    return scan.alerts.filter((a) => a.severity === alertSeverityFilter);
  }, [scan.alerts, alertSeverityFilter]);

  const categoryChartData = useMemo(
    () => [
      { name: 'Subdomains', count: scan.categoryCounts.subdomain, color: '#38bdf8' },
      { name: 'IPs', count: scan.categoryCounts.ip_address, color: '#3b82f6' },
      { name: 'Buckets', count: scan.categoryCounts.cloud_bucket, color: '#f59e0b' },
      { name: 'SSL Certs', count: scan.categoryCounts.ssl_certificate, color: '#10b981' },
      { name: 'Web Apps', count: scan.categoryCounts.web_application, color: '#06b6d4' },
    ],
    [scan.categoryCounts],
  );

  const openAssetAdvice = (asset: DiscoveredAsset) => {
    setSelectedAdvice({ subject: asset.name, severity: asset.riskLevel, advice: asset.remediation });
  };

  return (
    <div className="space-y-6">
      {/* Top Root-Domain Discovery Bar */}
      <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-4 sm:p-5 space-y-3">
        <form onSubmit={handleScanSubmit} className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Globe className="w-4 h-4 text-cyan-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="Enter root domain (e.g., example.com)"
              aria-label="Root domain to scan"
              className="w-full pl-10 pr-4 py-2.5 text-sm bg-[#040a14] border border-[#22395f] focus:border-cyan-400 rounded-lg text-white placeholder-slate-500 outline-none font-mono"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="submit"
              disabled={scanning}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-lg transition-colors cursor-pointer disabled:opacity-60"
            >
              <Radar className={`w-4 h-4 ${scanning ? 'animate-spin' : ''}`} />
              <span>{scanning ? 'Discovering...' : 'Discover Assets'}</span>
            </button>
            <button
              type="button"
              disabled={scanning}
              onClick={handleLoadDemo}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-xs font-medium bg-[#0e1f3a] hover:bg-[#162d54] text-cyan-200 border border-cyan-500/35 rounded-lg transition-colors cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Sample Enterprise</span>
            </button>
          </div>
        </form>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
          <div className="flex flex-wrap items-center gap-2 font-mono">
            <span className="text-cyan-300">{scan.rootDomain}</span>
            <span>&middot;</span>
            <span>{scan.assets.length} assets mapped</span>
            <span>&middot;</span>
            <span>{scan.services.length} exposed services</span>
            <span>&middot;</span>
            <span>{mode === 'demo' ? 'Sandbox Demo Mode' : `${planLabel} Plan`}</span>
          </div>
          {scanNotice && <span className="text-emerald-300">{scanNotice}</span>}
          {scanError && <span className="text-rose-300">{scanError}</span>}
        </div>
      </div>

      {/* Main Module Shell: Internal Sidebar + Active Workspace View */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Sidebar Navigation */}
        <aside className="lg:col-span-3 xl:col-span-2 bg-[#071020] border border-[#192b4a] rounded-xl p-2 flex lg:flex-col gap-1 overflow-x-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium whitespace-nowrap transition-colors cursor-pointer text-left shrink-0 ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-300 hover:text-white hover:bg-[#0d1c36] border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-cyan-400' : 'text-slate-400'}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </aside>

        {/* Active View Area */}
        <div className="lg:col-span-9 xl:col-span-10 space-y-6 min-w-0">
          {/* Top KPI Metric Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-4 space-y-1">
              <p className="text-[11px] text-slate-400 uppercase tracking-wider font-mono">
                Discovered Assets
              </p>
              <p className="text-2xl font-semibold text-white font-mono tabular-nums">
                {scan.assets.length}
              </p>
              <p className="text-[11px] text-cyan-300">
                {scan.shadowItCount} shadow IT flagged
              </p>
            </div>
            <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-4 space-y-1">
              <p className="text-[11px] text-slate-400 uppercase tracking-wider font-mono">
                Critical &amp; High
              </p>
              <p className="text-2xl font-semibold text-rose-400 font-mono tabular-nums">
                {scan.severityCounts.critical + scan.severityCounts.high}
              </p>
              <p className="text-[11px] text-slate-400">
                {scan.severityCounts.critical} critical &middot; {scan.severityCounts.high} high
              </p>
            </div>
            <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-4 space-y-1">
              <p className="text-[11px] text-slate-400 uppercase tracking-wider font-mono">
                Open Ports / Outdated
              </p>
              <p className="text-2xl font-semibold text-amber-300 font-mono tabular-nums">
                {scan.services.length}{' '}
                <span className="text-sm text-slate-400 font-normal">
                  / {scan.outdatedServicesCount}
                </span>
              </p>
              <p className="text-[11px] text-slate-400">
                {scan.outdatedServicesCount} outdated banners
              </p>
            </div>
            <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-4 space-y-1">
              <p className="text-[11px] text-slate-400 uppercase tracking-wider font-mono">
                Expiring SSL / Risk
              </p>
              <p className="text-2xl font-semibold text-white font-mono tabular-nums">
                {scan.expiringCertsCount}{' '}
                <span className="text-sm text-cyan-300 font-normal">
                  ({scan.overallRiskScore}/100)
                </span>
              </p>
              <p className="text-[11px] text-amber-300">{scan.riskGrade} risk posture</p>
            </div>
          </div>

          {/* OVERVIEW TAB */}
          {activeTab === 'overview' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
                <div className="xl:col-span-4 bg-[#071020] border border-[#192b4a] rounded-xl p-5 flex flex-col justify-between gap-4">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-white">Attack Surface Score</h3>
                    <span className="text-[11px] font-mono text-slate-400">0–100 Scale</span>
                  </div>
                  <AttackSurfaceGauge score={scan.overallRiskScore} grade={scan.riskGrade} />
                  <div className="grid grid-cols-4 gap-2 pt-3 border-t border-[#152845] text-center font-mono tabular-nums">
                    {(['critical', 'high', 'medium', 'low'] as const).map((sev) => (
                      <div key={sev}>
                        <p className="text-[10px] uppercase text-slate-400">{sev}</p>
                        <p
                          className={`text-sm font-semibold ${
                            sev === 'critical'
                              ? 'text-rose-400'
                              : sev === 'high'
                                ? 'text-amber-300'
                                : sev === 'medium'
                                  ? 'text-cyan-300'
                                  : 'text-emerald-300'
                          }`}
                        >
                          {scan.severityCounts[sev]}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="xl:col-span-4 bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-white">Assets by Category</h3>
                    <Layers className="w-4 h-4 text-cyan-400" />
                  </div>
                  <div className="h-52 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={categoryChartData} margin={{ top: 8, right: 6, left: -24, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#152845" vertical={false} />
                        <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 10 }} axisLine={false} tickLine={false} />
                        <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 10 }} axisLine={false} tickLine={false} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#050c18',
                            border: '1px solid #1f365d',
                            borderRadius: 8,
                            fontSize: 12,
                            color: '#f8fafc',
                          }}
                        />
                        <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                          {categoryChartData.map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="xl:col-span-4 bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-white">7-Day Risk Trend</h3>
                    <Activity className="w-4 h-4 text-blue-400" />
                  </div>
                  <div className="h-52 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={scan.trend} margin={{ top: 8, right: 6, left: -24, bottom: 0 }}>
                        <defs>
                          <linearGradient id="asRiskGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                            <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#152845" vertical={false} />
                        <XAxis dataKey="day" tick={{ fill: '#94a3b8', fontSize: 10 }} axisLine={false} tickLine={false} />
                        <YAxis domain={[0, 100]} tick={{ fill: '#94a3b8', fontSize: 10 }} axisLine={false} tickLine={false} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#050c18',
                            border: '1px solid #1f365d',
                            borderRadius: 8,
                            fontSize: 12,
                            color: '#f8fafc',
                          }}
                        />
                        <Area type="monotone" dataKey="riskScore" stroke="#22d3ee" strokeWidth={2} fill="url(#asRiskGrad)" />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {/* Alerts Preview + AI Remediation Advisor */}
              <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
                <div className="xl:col-span-6 bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                      <Bell className="w-4 h-4 text-amber-400" />
                      <span>Live Surface Alerts</span>
                    </h3>
                    <button
                      type="button"
                      onClick={() => setActiveTab('risks')}
                      className="text-xs text-cyan-300 hover:text-cyan-200 cursor-pointer"
                    >
                      View all &rarr;
                    </button>
                  </div>
                  <div className="space-y-2.5">
                    {scan.alerts.slice(0, 4).map((alert) => (
                      <button
                        key={alert.id}
                        type="button"
                        onClick={() => {
                          const matched = scan.assets.find((a) => a.id === alert.assetId);
                          if (matched) openAssetAdvice(matched);
                        }}
                        className="w-full text-left p-3 rounded-lg bg-[#050b16] border border-[#152845] hover:border-cyan-500/40 transition-colors cursor-pointer space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-mono text-white truncate">{alert.assetName}</span>
                          <span className={`text-[10px] uppercase font-mono px-1.5 py-0.5 rounded border ${SEVERITY_STYLES[alert.severity]}`}>
                            {alert.severity}
                          </span>
                        </div>
                        <p className="text-xs text-slate-300">{alert.message}</p>
                        <p className="text-[10px] text-slate-500 font-mono">
                          {alert.category} &middot; {alert.detectedAgo}
                        </p>
                      </button>
                    ))}
                  </div>
                </div>

                <div className="xl:col-span-6">
                  {selectedAdvice && (
                    <AdvisorPanel
                      subject={selectedAdvice.subject}
                      severity={selectedAdvice.severity}
                      advice={selectedAdvice.advice}
                      copied={copiedSnippet}
                      onCopy={() => void handleCopySnippet(selectedAdvice.advice.commandSnippet)}
                    />
                  )}
                </div>
              </div>
            </div>
          )}

          {/* ASSET INVENTORY TAB */}
          {activeTab === 'inventory' && (
            <div className="space-y-5">
              <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5 flex-1">
                  <div className="relative flex-1 min-w-[200px]">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Search assets, IPs, providers..."
                      className="w-full pl-9 pr-3 py-2 text-xs bg-[#040a14] border border-[#22395f] rounded-md text-white placeholder-slate-500 outline-none focus:border-cyan-400"
                    />
                  </div>
                  <select
                    value={typeFilter}
                    onChange={(e) => setTypeFilter(e.target.value as 'all' | AttackSurfaceAssetType)}
                    aria-label="Filter by asset type"
                    className="px-3 py-2 text-xs bg-[#040a14] border border-[#22395f] rounded-md text-slate-200 outline-none"
                  >
                    <option value="all">All Types</option>
                    <option value="subdomain">Subdomains</option>
                    <option value="ip_address">IP Addresses</option>
                    <option value="cloud_bucket">Cloud Buckets</option>
                    <option value="ssl_certificate">SSL/TLS Certs</option>
                    <option value="web_application">Web Apps</option>
                  </select>
                  <select
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value as 'all' | AttackSurfaceAssetStatus)}
                    aria-label="Filter by status"
                    className="px-3 py-2 text-xs bg-[#040a14] border border-[#22395f] rounded-md text-slate-200 outline-none"
                  >
                    <option value="all">All Statuses</option>
                    <option value="active">Active</option>
                    <option value="exposed">Exposed</option>
                    <option value="expiring">Expiring</option>
                    <option value="shadow_it">Shadow IT</option>
                  </select>
                  <select
                    value={riskFilter}
                    onChange={(e) => setRiskFilter(e.target.value as 'all' | AttackSurfaceSeverity)}
                    aria-label="Filter by risk level"
                    className="px-3 py-2 text-xs bg-[#040a14] border border-[#22395f] rounded-md text-slate-200 outline-none"
                  >
                    <option value="all">All Risk Levels</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <button
                  type="button"
                  onClick={handleExportCsv}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export CSV</span>
                </button>
              </div>

              <div className="bg-[#071020] border border-[#192b4a] rounded-xl overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-[#162845] text-slate-400 font-mono uppercase text-[10px]">
                        <th className="py-3 px-4">Asset</th>
                        <th className="py-3 px-4">Type</th>
                        <th className="py-3 px-4">Status</th>
                        <th className="py-3 px-4">Ports</th>
                        <th className="py-3 px-4">Risk</th>
                        <th className="py-3 px-4 text-right">Advisor</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#12223c]">
                      {filteredAssets.map((asset) => (
                        <tr
                          key={asset.id}
                          className="hover:bg-[#0b1830] transition-colors"
                        >
                          <td className="py-3 px-4">
                            <p className="font-mono text-white">{asset.name}</p>
                            <p className="text-[11px] text-slate-400">{asset.provider}</p>
                          </td>
                          <td className="py-3 px-4 text-slate-300">
                            {ASSET_TYPE_LABELS[asset.type]}
                          </td>
                          <td className="py-3 px-4">
                            <span
                              className={`text-[11px] font-mono ${
                                asset.status === 'exposed'
                                  ? 'text-rose-300'
                                  : asset.status === 'shadow_it' || asset.status === 'expiring'
                                    ? 'text-amber-300'
                                    : 'text-emerald-300'
                              }`}
                            >
                              {asset.status.replace('_', ' ')}
                            </span>
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-slate-300">
                            {asset.openPorts.join(', ')}
                          </td>
                          <td className="py-3 px-4">
                            <span
                              className={`inline-flex items-center gap-1.5 text-[11px] font-mono px-2 py-0.5 rounded border ${SEVERITY_STYLES[asset.riskLevel]}`}
                            >
                              {asset.riskLevel} · {asset.riskScore}
                            </span>
                          </td>
                          <td className="py-3 px-4 text-right">
                            <button
                              type="button"
                              onClick={() => openAssetAdvice(asset)}
                              className="text-cyan-300 hover:text-cyan-200 font-medium cursor-pointer"
                            >
                              View Fix
                            </button>
                          </td>
                        </tr>
                      ))}
                      {filteredAssets.length === 0 && (
                        <tr>
                          <td colSpan={6} className="py-8 text-center text-slate-400">
                            No assets match your active filters.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {selectedAdvice && (
                <AdvisorPanel
                  subject={selectedAdvice.subject}
                  severity={selectedAdvice.severity}
                  advice={selectedAdvice.advice}
                  copied={copiedSnippet}
                  onCopy={() => void handleCopySnippet(selectedAdvice.advice.commandSnippet)}
                />
              )}
            </div>
          )}

          {/* EXPOSED SERVICES & DNS/SSL HEALTH TAB */}
          {activeTab === 'services' && (
            <div className="space-y-6">
              <div className="bg-[#071020] border border-[#192b4a] rounded-xl overflow-hidden">
                <div className="p-4 border-b border-[#162845] flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">
                    Open Ports &amp; Exposed Services ({scan.services.length})
                  </h3>
                  <span className="text-[11px] font-mono text-amber-300">
                    {scan.outdatedServicesCount} outdated software versions
                  </span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-[#162845] text-slate-400 font-mono uppercase text-[10px]">
                        <th className="py-3 px-4">Port</th>
                        <th className="py-3 px-4">Host / IP</th>
                        <th className="py-3 px-4">Service &amp; Version</th>
                        <th className="py-3 px-4">Advisory</th>
                        <th className="py-3 px-4 text-right">Fix</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#12223c]">
                      {scan.services.map((svc) => (
                        <tr key={svc.id} className="hover:bg-[#0b1830] transition-colors">
                          <td className="py-3 px-4 font-mono tabular-nums text-cyan-300">
                            {svc.port}/{svc.protocol}
                          </td>
                          <td className="py-3 px-4">
                            <p className="font-mono text-white">{svc.assetName}</p>
                            <p className="text-[11px] font-mono text-slate-400">{svc.hostIp}</p>
                          </td>
                          <td className="py-3 px-4">
                            <p className="text-slate-200">{svc.service}</p>
                            <p
                              className={`text-[11px] font-mono ${
                                svc.outdated ? 'text-amber-300' : 'text-emerald-300'
                              }`}
                            >
                              {svc.version} {svc.outdated ? '(Outdated)' : '(Current)'}
                            </p>
                          </td>
                          <td className="py-3 px-4 text-slate-300 max-w-xs">{svc.cveNote}</td>
                          <td className="py-3 px-4 text-right">
                            <button
                              type="button"
                              onClick={() =>
                                setSelectedAdvice({
                                  subject: `${svc.assetName}:${svc.port}`,
                                  severity: svc.severity,
                                  advice: svc.remediation,
                                })
                              }
                              className="text-cyan-300 hover:text-cyan-200 font-medium cursor-pointer"
                            >
                              Remediate
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-white">
                  Domain, SSL/TLS &amp; Shadow IT Health Monitor
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {scan.dnsHealth.map((chk) => (
                    <div
                      key={chk.id}
                      className="bg-[#071020] border border-[#192b4a] rounded-xl p-4 space-y-2"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-mono text-white">{chk.record}</span>
                        <span
                          className={`text-[10px] font-mono uppercase ${
                            chk.status === 'critical'
                              ? 'text-rose-400'
                              : chk.status === 'warning'
                                ? 'text-amber-300'
                                : 'text-emerald-300'
                          }`}
                        >
                          {chk.category} &middot; {chk.status}
                        </span>
                      </div>
                      <p className="text-xs text-slate-300">{chk.detail}</p>
                      <p className="text-[11px] font-mono text-cyan-200/90 pt-1 border-t border-[#152845]">
                        {chk.recommendation}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              {selectedAdvice && (
                <AdvisorPanel
                  subject={selectedAdvice.subject}
                  severity={selectedAdvice.severity}
                  advice={selectedAdvice.advice}
                  copied={copiedSnippet}
                  onCopy={() => void handleCopySnippet(selectedAdvice.advice.commandSnippet)}
                />
              )}
            </div>
          )}

          {/* RISK & ALERTS TAB */}
          {activeTab === 'risks' && (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
              <div className="xl:col-span-5 space-y-4">
                <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-5 flex flex-col items-center">
                  <AttackSurfaceGauge score={scan.overallRiskScore} grade={scan.riskGrade} />
                </div>

                <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-white">Alert Feed</h3>
                    <div className="flex flex-wrap gap-1.5">
                      {(['all', 'critical', 'high', 'medium'] as const).map((sev) => (
                        <button
                          key={sev}
                          type="button"
                          onClick={() => setAlertSeverityFilter(sev)}
                          className={`px-2 py-1 text-[10px] font-mono uppercase rounded border cursor-pointer ${
                            alertSeverityFilter === sev
                              ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/60'
                              : 'bg-[#040a14] text-slate-400 border-[#1b3052] hover:text-white'
                          }`}
                        >
                          {sev}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="space-y-2.5">
                    {filteredAlerts.map((alert) => (
                      <button
                        key={alert.id}
                        type="button"
                        onClick={() => {
                          const asset = scan.assets.find((a) => a.id === alert.assetId);
                          if (asset) openAssetAdvice(asset);
                        }}
                        className="w-full text-left p-3 rounded-lg bg-[#040a14] border border-[#152845] hover:border-cyan-400/50 transition-colors cursor-pointer space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-mono text-white">{alert.assetName}</span>
                          <span className={`text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border ${SEVERITY_STYLES[alert.severity]}`}>
                            {alert.severity}
                          </span>
                        </div>
                        <p className="text-xs text-slate-300">{alert.message}</p>
                        <p className="text-[10px] font-mono text-slate-500">
                          {alert.category} &middot; {alert.detectedAgo}
                        </p>
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="xl:col-span-7">
                {selectedAdvice && (
                  <AdvisorPanel
                    subject={selectedAdvice.subject}
                    severity={selectedAdvice.severity}
                    advice={selectedAdvice.advice}
                    copied={copiedSnippet}
                    onCopy={() => void handleCopySnippet(selectedAdvice.advice.commandSnippet)}
                  />
                )}
              </div>
            </div>
          )}

          {/* REPORTS TAB */}
          {activeTab === 'reports' && (
            <div className="space-y-6">
              <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-6 space-y-4">
                <h3 className="text-base font-semibold text-white">
                  Executive &amp; Compliance Exports
                </h3>
                <p className="text-xs text-slate-400 max-w-2xl">
                  Download sanitized inventory tables, full JSON scan snapshots, or print an
                  executive risk briefing for <span className="font-mono text-cyan-300">{scan.rootDomain}</span>.
                </p>
                <div className="flex flex-wrap gap-3">
                  <button
                    type="button"
                    onClick={handleExportCsv}
                    className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                  >
                    <Download className="w-4 h-4" />
                    <span>Export Asset CSV</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleExportJson}
                    className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium bg-[#0e1f3a] hover:bg-[#162d54] text-white border border-[#243d66] rounded-md cursor-pointer"
                  >
                    <FileText className="w-4 h-4 text-cyan-400" />
                    <span>Download JSON Snapshot</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => window.print()}
                    className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium bg-[#0e1f3a] hover:bg-[#162d54] text-white border border-[#243d66] rounded-md cursor-pointer"
                  >
                    <Printer className="w-4 h-4 text-blue-400" />
                    <span>Print / Save PDF</span>
                  </button>
                </div>
              </div>

              {mode === 'live' && (
                <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
                  <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-3">
                    <h4 className="text-sm font-semibold text-white">Saved Domain Scans</h4>
                    {savedScans.length === 0 ? (
                      <p className="text-xs text-slate-400">
                        Run a scan above to save your first root domain snapshot.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {savedScans.map((s) => (
                          <div
                            key={s.id}
                            className="flex items-center justify-between gap-3 p-3 rounded-lg bg-[#040a14] border border-[#152845]"
                          >
                            <div>
                              <p className="text-xs font-mono text-white">{s.rootDomain}</p>
                              <p className="text-[11px] text-slate-400 font-mono tabular-nums">
                                Score {s.overallRiskScore}/100 ({s.riskGrade}) &middot; {s.assetCount} assets
                              </p>
                            </div>
                            <button
                              type="button"
                              aria-label={`Delete scan for ${s.rootDomain}`}
                              onClick={() => void deleteAttackSurfaceScan(s.id)}
                              className="p-1.5 text-slate-400 hover:text-rose-400 cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-3">
                    <h4 className="text-sm font-semibold text-white">Recent Audit Activity</h4>
                    {auditLogs.length === 0 ? (
                      <p className="text-xs text-slate-400">No audit entries recorded yet.</p>
                    ) : (
                      <div className="space-y-2 max-h-64 overflow-y-auto">
                        {auditLogs.slice(0, 12).map((log) => (
                          <div
                            key={log.id}
                            className="p-2.5 rounded-lg bg-[#040a14] border border-[#152845] space-y-0.5"
                          >
                            <div className="flex items-center justify-between gap-2 text-[11px]">
                              <span className="font-mono text-cyan-300">{log.eventType}</span>
                              <span className="text-slate-500 font-mono">
                                {log.createdAtIso.slice(0, 16).replace('T', ' ')}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-300">{log.details}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* SETTINGS TAB */}
          {activeTab === 'settings' && (
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
              <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-6 space-y-4">
                <h3 className="text-sm font-semibold text-white">Monitoring Schedule</h3>
                <p className="text-xs text-slate-400">
                  Active plan: <span className="text-cyan-300 font-medium">{planLabel}</span> &middot;{' '}
                  {maxDomains < 0 ? 'Unlimited root domains' : `Up to ${maxDomains} root domains`}
                </p>
                <div className="grid grid-cols-3 gap-2">
                  {(['weekly', 'daily', 'continuous'] as const).map((opt) => (
                    <button
                      key={opt}
                      type="button"
                      onClick={() => setCadence(opt)}
                      className={`py-2 px-3 text-xs font-medium capitalize rounded-md border cursor-pointer ${
                        cadence === opt
                          ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/60'
                          : 'bg-[#040a14] text-slate-300 border-[#1b3052] hover:text-white'
                      }`}
                    >
                      {opt}
                    </button>
                  ))}
                </div>
              </div>

              <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-6 space-y-4">
                <h3 className="text-sm font-semibold text-white">Alert Routing</h3>
                {[
                  { label: 'Email alerts on Critical / High findings', active: notifyEmail, toggle: () => setNotifyEmail((v) => !v) },
                  { label: 'Slack workspace webhook notifications', active: notifySlack, toggle: () => setNotifySlack((v) => !v) },
                  { label: 'SIEM / Jira automated ticket webhook', active: notifyWebhook, toggle: () => setNotifyWebhook((v) => !v) },
                ].map((row) => (
                  <div key={row.label} className="flex items-center justify-between gap-3">
                    <span className="text-xs text-slate-200">{row.label}</span>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={row.active}
                      onClick={row.toggle}
                      className={`w-10 h-5 rounded-full transition-colors cursor-pointer relative shrink-0 ${
                        row.active ? 'bg-cyan-500' : 'bg-[#1a2f52]'
                      }`}
                    >
                      <span
                        className={`block w-3.5 h-3.5 rounded-full bg-white transition-transform absolute top-[3px] ${
                          row.active ? 'translate-x-5' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function AdvisorPanel({
  subject,
  severity,
  advice,
  copied,
  onCopy,
}: {
  subject: string;
  severity: AttackSurfaceSeverity;
  advice: RemediationAdvice;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="bg-[#071020] border border-cyan-500/35 rounded-xl p-5 space-y-4 h-full">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#162845] pb-3">
        <div className="space-y-1">
          <p className="text-[11px] font-mono text-cyan-400 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5" />
            <span>AI Remediation Advisor</span>
          </p>
          <h3 className="text-sm font-semibold text-white">{advice.title}</h3>
          <p className="text-[11px] font-mono text-slate-400">{subject}</p>
        </div>
        <div className="flex items-center gap-2">
          <span className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border ${SEVERITY_STYLES[severity]}`}>
            {severity}
          </span>
          <span className="text-[10px] font-mono text-slate-400">{advice.effort}</span>
        </div>
      </div>

      <div className="space-y-1.5">
        <p className="text-[11px] font-mono text-slate-400 uppercase">Plain-English Summary</p>
        <p className="text-xs text-slate-200 leading-relaxed">{advice.plainEnglish}</p>
      </div>

      <div className="flex items-start gap-2 p-3 rounded-lg bg-[#050b16] border border-[#152845] text-xs text-amber-200/90">
        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
        <span>{advice.impact}</span>
      </div>

      <div className="space-y-2">
        <p className="text-[11px] font-mono text-slate-400 uppercase">Step-by-Step Fix</p>
        <ol className="space-y-2">
          {advice.steps.map((step, idx) => (
            <li key={step} className="flex items-start gap-2.5 text-xs text-slate-200">
              <span className="w-5 h-5 rounded-full bg-cyan-500/15 border border-cyan-500/40 text-cyan-300 font-mono text-[10px] flex items-center justify-center shrink-0 mt-0.5">
                {idx + 1}
              </span>
              <span className="leading-relaxed">{step}</span>
            </li>
          ))}
        </ol>
      </div>

      <div className="space-y-1.5 pt-1">
        <div className="flex items-center justify-between">
          <p className="text-[11px] font-mono text-slate-400 uppercase">Recommended Command</p>
          <button
            type="button"
            onClick={onCopy}
            className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <ClipboardCopy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
        <pre className="p-3 rounded-lg bg-[#030710] border border-[#152845] text-[11px] font-mono text-cyan-200 overflow-x-auto whitespace-pre-wrap break-all">
          {advice.commandSnippet}
        </pre>
      </div>

      <div className="flex items-center gap-1.5 text-[11px] text-emerald-300/90 pt-1">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        <span>Re-run discovery after applying changes to lower your Attack Surface Score.</span>
      </div>
    </div>
  );
}
