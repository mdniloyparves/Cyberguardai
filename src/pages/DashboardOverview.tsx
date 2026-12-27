import { useEffect, useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, Cloud, Code2, Cpu, Film, Image as ImageIcon, Link2, MailWarning, Wrench } from 'lucide-react';
import { GlobalThreatMap } from '../components/GlobalThreatMap';
import { engineStatusLabel, RiskLabel, scanTypeLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import { formatTimestamp, listUserScans, type ScanDoc } from '../services/firestoreService';
import type { DashboardRoute } from './DashboardLayout';

const RISK_COLORS: Record<string, string> = {
  low: '#16a34a',
  medium: '#d97706',
  high: '#ea580c',
  critical: '#dc2626',
  inconclusive: '#64748b',
};

export function DashboardOverview({ onNavigate }: { onNavigate: (route: DashboardRoute) => void }) {
  const { user, subscription } = useAuth();
  const [scans, setScans] = useState<ScanDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!user?.uid) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    listUserScans(user.uid, 100)
      .then((rows) => {
        if (!cancelled) setScans(rows);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load scan history.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [user?.uid]);

  const metrics = useMemo(() => {
    const total = scans.length;
    const deepfakes = scans.filter(
      (s) => s.scanType === 'deepfake_image' || s.scanType === 'deepfake_video',
    ).length;
    const alerts = scans.filter((s) => s.riskLevel === 'high' || s.riskLevel === 'critical').length;
    const phishing = scans.filter((s) => s.scanType === 'phishing_scan').length;
    return { total, deepfakes, alerts, phishing };
  }, [scans]);

  const riskData = useMemo(() => {
    const counts: Record<string, number> = {
      low: 0,
      medium: 0,
      high: 0,
      critical: 0,
      inconclusive: 0,
    };
    for (const scan of scans) {
      counts[scan.riskLevel] = (counts[scan.riskLevel] || 0) + 1;
    }
    return Object.entries(counts)
      .map(([name, value]) => ({
        name: name.charAt(0).toUpperCase() + name.slice(1),
        key: name,
        value,
      }))
      .filter((d) => d.value > 0);
  }, [scans]);

  const typeData = useMemo(() => {
    const counts: Record<string, number> = {
      url_scan: 0,
      phishing_scan: 0,
      deepfake_image: 0,
      deepfake_video: 0,
    };
    for (const scan of scans) {
      counts[scan.scanType] = (counts[scan.scanType] || 0) + 1;
    }
    return Object.entries(counts).map(([key, count]) => ({
      type: scanTypeLabel(key),
      count,
    }));
  }, [scans]);

  const quotaPct =
    subscription && subscription.monthlyScanLimit > 0
      ? Math.min(100, Math.round((subscription.scansUsedThisPeriod / subscription.monthlyScanLimit) * 100))
      : 0;

  return (
    <div className="space-y-8">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">Security Overview</h1>
          <p className="text-sm text-slate-400 mt-1">
            Live summary computed from your persisted scans and subscription quota.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onNavigate('phishing-detector')}
            className="px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer whitespace-nowrap"
          >
            Analyze Message
          </button>
          <button
            type="button"
            onClick={() => onNavigate('image-detector')}
            className="px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer whitespace-nowrap"
          >
            Inspect Image
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 bg-red-950/40 border border-red-800/70 rounded-md text-sm text-red-300">
          {error}
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Total Scans', value: metrics.total, sub: 'Recorded in your workspace' },
          { label: 'Deepfake Analyses', value: metrics.deepfakes, sub: 'Image & video submissions' },
          { label: 'Security Alerts', value: metrics.alerts, sub: 'High or critical risk level' },
          { label: 'Phishing Detections', value: metrics.phishing, sub: 'Email, SMS & message scans' },
        ].map((kpi, idx) => (
          <motion.div
            key={kpi.label}
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            whileHover={{ y: -2 }}
            transition={{ duration: 0.34, delay: idx * 0.05, ease: [0.16, 1, 0.3, 1] }}
            className="bg-[#0a1222] border border-[#1a2b47] hover:border-blue-500/40 transition-colors rounded-lg p-5"
          >
            <p className="text-xs text-slate-400">{kpi.label}</p>
            <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-2">
              {loading ? '—' : kpi.value}
            </p>
            <p className="text-xs text-slate-500 mt-1">{kpi.sub}</p>
          </motion.div>
        ))}
      </div>

      {/* Integrated SaaS Products */}
      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg px-6 py-4 flex flex-col justify-between gap-4">
          <div className="flex items-start gap-3">
            <Cpu className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-sm font-semibold text-white">AgentShield AI — AI Agent Security</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Inventory AI agents, inspect prompt injections, audit tool permissions, detect secret leakage, and manage AgentShield plans (Free to Enterprise).
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('agentshield')}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer whitespace-nowrap self-start"
          >
            <span>Open AgentShield AI</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg px-6 py-4 flex flex-col justify-between gap-4">
          <div className="flex items-start gap-3">
            <Code2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-sm font-semibold text-white">Codit Audit — AI Code Security</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Automated SAST, OWASP Top 10 detection, secret scanning, and AI-generated secure code patches. Free to Enterprise plans.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('codit-audit')}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer whitespace-nowrap self-start"
          >
            <span>View Plans</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="bg-[#0a1222] border border-cyan-500/35 rounded-lg px-6 py-4 flex flex-col justify-between gap-4">
          <div className="flex items-start gap-3">
            <Cloud className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-sm font-semibold text-white">CloudGuard AI — Multi-Cloud Security</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Continuously scan AWS, Azure, and GCP for misconfigurations, exposed buckets, IAM risks, and compliance gaps.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('cloudguard-ai')}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer whitespace-nowrap self-start"
          >
            <span>Open CloudGuard AI</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="bg-[#0a1222] border border-emerald-500/35 rounded-lg px-6 py-4 flex flex-col justify-between gap-4">
          <div className="flex items-start gap-3">
            <Wrench className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-sm font-semibold text-white">Vibe-Code Maintenance &amp; Security</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Audit AI-generated codebases for secrets, SQLi, XSS, and RLS gaps with 1-click auto-patching and runtime guard.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('vibe-code')}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 rounded-md cursor-pointer whitespace-nowrap self-start"
          >
            <span>Open Vibe-Code</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Global Threat Intelligence Map (Simulated Telemetry) */}
      <GlobalThreatMap onNavigate={onNavigate} />

      {/* Charts + Quota */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6">
          <h2 className="text-base font-semibold text-white mb-1">Scans by Category</h2>
          <p className="text-xs text-slate-400 mb-6">Distribution across security modules</p>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={typeData} margin={{ top: 4, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid stroke="#16243d" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="type" tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0a1222',
                    borderColor: '#243859',
                    color: '#e2e8f0',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" fill="#2563eb" radius={[4, 4, 0, 0]} maxBarSize={48} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 flex flex-col justify-between">
          <div>
            <h2 className="text-base font-semibold text-white mb-1">Risk Distribution</h2>
            <p className="text-xs text-slate-400 mb-4">Classification across completed scans</p>
            {riskData.length > 0 ? (
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={riskData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={44}
                      outerRadius={68}
                      stroke="none"
                    >
                      {riskData.map((entry) => (
                        <Cell key={entry.key} fill={RISK_COLORS[entry.key] || '#64748b'} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0a1222',
                        borderColor: '#243859',
                        color: '#e2e8f0',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="h-44 flex items-center justify-center text-xs text-slate-500 text-center px-4">
                Run your first URL, phishing, or media scan to visualize risk classifications.
              </div>
            )}
          </div>

          <div className="pt-4 mt-4 border-t border-[#16243d] space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400 capitalize">
                {subscription?.planId || 'free'} Plan Usage
              </span>
              <span className="font-mono tabular-nums text-slate-200">
                {subscription?.scansUsedThisPeriod ?? 0} / {subscription?.monthlyScanLimit ?? 25} ({quotaPct}%)
              </span>
            </div>
            <div className="w-full h-1.5 bg-[#122038] rounded-full overflow-hidden">
              <div className="h-full bg-blue-500" style={{ width: `${quotaPct}%` }} />
            </div>
            <button
              type="button"
              onClick={() => onNavigate('settings')}
              className="text-xs text-blue-400 hover:text-blue-300 font-medium inline-flex items-center gap-1 pt-1 cursor-pointer"
            >
              <span>Manage subscription</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Recent Activities */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">Recent Activity</h2>
            <p className="text-xs text-slate-400">Latest scans executed under your account</p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="text-xs font-medium text-blue-400 hover:text-blue-300 cursor-pointer"
          >
            View all reports
          </button>
        </div>

        {loading ? (
          <div className="p-6 space-y-3">
            {[1, 2, 3].map((row) => (
              <div key={row} className="h-10 bg-[#0f1a2e] rounded animate-pulse" />
            ))}
          </div>
        ) : scans.length === 0 ? (
          <div className="p-10 text-center space-y-5">
            <p className="text-sm text-slate-300">
              No scans recorded yet. Choose a detection module to begin evaluating links, messages,
              or uploaded media.
            </p>
            <div className="flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('url-scanner')}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
              >
                <Link2 className="w-3.5 h-3.5" />
                <span>Scan a URL</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('phishing-detector')}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-[#122038] hover:bg-[#1a2e50] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
              >
                <MailWarning className="w-3.5 h-3.5" />
                <span>Check Phishing Text</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('image-detector')}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-[#122038] hover:bg-[#1a2e50] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
              >
                <ImageIcon className="w-3.5 h-3.5" />
                <span>Inspect Image</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('video-detector')}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-[#122038] hover:bg-[#1a2e50] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
              >
                <Film className="w-3.5 h-3.5" />
                <span>Inspect Video</span>
              </button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-6 py-3 font-medium">Module</th>
                  <th className="px-6 py-3 font-medium">Target</th>
                  <th className="px-6 py-3 font-medium">Risk</th>
                  <th className="px-6 py-3 font-medium">Engine Status</th>
                  <th className="px-6 py-3 font-medium text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {scans.slice(0, 12).map((scan) => (
                  <tr key={scan.id} className="hover:bg-[#0d172b] transition-colors">
                    <td className="px-6 py-3.5 text-slate-200 whitespace-nowrap">
                      {scanTypeLabel(scan.scanType)}
                    </td>
                    <td className="px-6 py-3.5 text-slate-300 font-mono text-xs max-w-[260px] truncate">
                      {scan.targetLabel}
                    </td>
                    <td className="px-6 py-3.5">
                      <RiskLabel level={scan.riskLevel} />
                    </td>
                    <td className="px-6 py-3.5 text-xs text-slate-400 whitespace-nowrap">
                      {engineStatusLabel(scan.engineStatus)}
                    </td>
                    <td className="px-6 py-3.5 text-xs text-slate-400 font-mono tabular-nums text-right whitespace-nowrap">
                      {formatTimestamp(scan.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
