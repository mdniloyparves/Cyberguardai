import { useMemo } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight } from 'lucide-react';
import {
  AGENT_SHIELD_DEMO_AGENTS,
  AGENT_SHIELD_DEMO_ALERTS,
  AGENT_SHIELD_DEMO_TIMELINE,
  getAgentShieldPlan,
  type AgentRiskLevel,
} from '../../../shared/agentShield';
import type {
  AgentShieldAlertDoc,
  AgentShieldScanDoc,
  AgentShieldSubDoc,
  AiAgentDoc,
} from '../../services/agentShieldService';
import { formatTimestamp } from '../../services/firestoreService';
import { AgentShieldApprovalQueue } from './AgentShieldApprovalQueue';
import { AgentShieldThreatSandbox } from './AgentShieldThreatSandbox';

const RISK_COLORS: Record<AgentRiskLevel, string> = {
  low: '#16a34a',
  medium: '#d97706',
  high: '#ea580c',
  critical: '#dc2626',
};

function riskTextColor(level: AgentRiskLevel): string {
  if (level === 'critical') return 'text-red-400';
  if (level === 'high') return 'text-orange-400';
  if (level === 'medium') return 'text-amber-300';
  return 'text-emerald-400';
}

interface AgentShieldOverviewTabProps {
  demoMode: boolean;
  loading: boolean;
  uid: string;
  userEmail: string;
  subscription: AgentShieldSubDoc | null;
  agents: AiAgentDoc[];
  scans: AgentShieldScanDoc[];
  alerts: AgentShieldAlertDoc[];
  onSwitchTab: (tab: 'inventory' | 'scanner' | 'alerts' | 'reports' | 'billing') => void;
}

export function AgentShieldOverviewTab({
  demoMode,
  loading,
  uid,
  userEmail,
  subscription,
  agents,
  scans,
  alerts,
  onSwitchTab,
}: AgentShieldOverviewTabProps) {
  const effectiveAgents = useMemo(() => {
    if (demoMode) return AGENT_SHIELD_DEMO_AGENTS;
    return agents;
  }, [demoMode, agents]);

  const effectiveAlerts = useMemo(() => {
    if (demoMode) return AGENT_SHIELD_DEMO_ALERTS;
    return alerts;
  }, [demoMode, alerts]);

  const openCritHighCount = useMemo(
    () =>
      effectiveAlerts.filter(
        (a) =>
          (a.status === 'open' || a.status === 'investigating') &&
          (a.severity === 'critical' || a.severity === 'high'),
      ).length,
    [effectiveAlerts],
  );

  const meanRiskScore = useMemo(() => {
    if (effectiveAgents.length === 0) return 0;
    const sum = effectiveAgents.reduce((acc, a) => acc + (a.riskScore || 0), 0);
    return Math.round(sum / effectiveAgents.length);
  }, [effectiveAgents]);

  const riskDistribution = useMemo(() => {
    const counts: Record<AgentRiskLevel, number> = { low: 0, medium: 0, high: 0, critical: 0 };
    for (const agent of effectiveAgents) {
      counts[agent.riskLevel] = (counts[agent.riskLevel] || 0) + 1;
    }
    return (Object.keys(counts) as AgentRiskLevel[])
      .map((key) => ({ key, name: key.charAt(0).toUpperCase() + key.slice(1), value: counts[key] }))
      .filter((d) => d.value > 0);
  }, [effectiveAgents]);

  const timelineData = useMemo(() => {
    if (demoMode) return AGENT_SHIELD_DEMO_TIMELINE;
    if (scans.length === 0) {
      return [];
    }
    // Group live scans into chronological buckets (up to 6 recent windows)
    const recent = [...scans].slice(0, 24).reverse();
    const bucketSize = Math.max(1, Math.ceil(recent.length / 6));
    const buckets: Array<{
      window: string;
      promptInjection: number;
      toolAccess: number;
      dataLeakage: number;
    }> = [];
    for (let i = 0; i < recent.length; i += bucketSize) {
      const slice = recent.slice(i, i + bucketSize);
      const label = slice[slice.length - 1]?.createdAt
        ? formatTimestamp(slice[slice.length - 1].createdAt).split(',')[0]
        : `Batch ${buckets.length + 1}`;
      buckets.push({
        window: label,
        promptInjection: slice.filter((s) => s.promptInjectionDetected).length,
        toolAccess: slice.filter((s) => s.unauthorizedToolDetected).length,
        dataLeakage: slice.filter((s) => s.dataLeakageDetected).length,
      });
    }
    return buckets;
  }, [demoMode, scans]);

  const maxAgents = subscription?.maxAgents ?? 2;
  const scansUsed = subscription?.scansUsedThisPeriod ?? 0;
  const monthlyScanLimit = subscription?.monthlyScanLimit ?? 100;
  const quotaPct =
    monthlyScanLimit > 0 ? Math.min(100, Math.round((scansUsed / monthlyScanLimit) * 100)) : 0;

  return (
    <div className="space-y-6">
      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">
            {demoMode ? 'Simulated Agents' : 'Registered Agents'}
          </p>
          <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-2">
            {loading && !demoMode
              ? '—'
              : demoMode
                ? `${AGENT_SHIELD_DEMO_AGENTS.length}`
                : `${agents.length} / ${maxAgents}`}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {demoMode
              ? 'Illustrative inventory snapshot'
              : `${getAgentShieldPlan(subscription?.planId ?? 'free').name} tier limit`}
          </p>
        </div>

        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">
            {demoMode ? 'Simulated Scans (24h)' : 'Monthly Scans Used'}
          </p>
          <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-2">
            {loading && !demoMode
              ? '—'
              : demoMode
                ? '1,630'
                : `${scansUsed.toLocaleString()} / ${monthlyScanLimit.toLocaleString()}`}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {demoMode ? 'Sample traffic across 4 agents' : `${quotaPct}% of ${subscription?.periodKey ?? 'current'} quota`}
          </p>
        </div>

        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Open Critical / High Alerts</p>
          <p className="text-3xl font-semibold text-amber-300 font-mono tabular-nums mt-2">
            {loading && !demoMode ? '—' : openCritHighCount}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {demoMode ? 'Simulated triage queue' : 'Requires analyst review'}
          </p>
        </div>

        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Mean Posture Risk Score</p>
          <p
            className={`text-3xl font-semibold font-mono tabular-nums mt-2 ${
              meanRiskScore >= 75
                ? 'text-red-400'
                : meanRiskScore >= 50
                  ? 'text-orange-400'
                  : meanRiskScore >= 25
                    ? 'text-amber-300'
                    : 'text-emerald-400'
            }`}
          >
            {loading && !demoMode ? '—' : `${meanRiskScore}/100`}
          </p>
          <p className="text-xs text-slate-500 mt-1">Heuristic exposure estimate (0–100)</p>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-5">
            <div>
              <h2 className="text-base font-semibold text-white">Detection Activity</h2>
              <p className="text-xs text-slate-400">
                {demoMode
                  ? 'Simulated 24-hour prompt injection, tool access, and data leakage signals'
                  : 'Findings captured across your live AgentShield security scans'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onSwitchTab('scanner')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
            >
              <span>Run Security Scan</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          {timelineData.length > 0 ? (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timelineData} margin={{ top: 4, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid stroke="#16243d" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="window" tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0a1222',
                      borderColor: '#243859',
                      color: '#e2e8f0',
                      fontSize: '12px',
                    }}
                  />
                  <Area type="monotone" dataKey="promptInjection" name="Prompt Injection" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.14} strokeWidth={2} />
                  <Area type="monotone" dataKey="toolAccess" name="Unauthorized Tool" stroke="#ef4444" fill="#ef4444" fillOpacity={0.12} strokeWidth={2} />
                  <Area type="monotone" dataKey="dataLeakage" name="Data Leakage" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.12} strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-60 flex flex-col items-center justify-center text-center space-y-3 px-4">
              <p className="text-sm text-slate-400">
                No live scans recorded yet. Run a scan or toggle Simulated Demo Mode to explore charts.
              </p>
              <button
                type="button"
                onClick={() => onSwitchTab('scanner')}
                className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
              >
                Open Security Scanner
              </button>
            </div>
          )}
        </div>

        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 flex flex-col justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">Agent Risk Distribution</h2>
            <p className="text-xs text-slate-400 mb-4">
              {demoMode ? 'Across 4 simulated agents' : 'Across registered workspace agents'}
            </p>
            {riskDistribution.length > 0 ? (
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={riskDistribution}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={44}
                      outerRadius={68}
                      stroke="none"
                    >
                      {riskDistribution.map((entry) => (
                        <Cell key={entry.key} fill={RISK_COLORS[entry.key]} />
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
                Register an AI agent to view posture distribution.
              </div>
            )}
          </div>

          <div className="pt-4 mt-4 border-t border-[#16243d] space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400">
                {getAgentShieldPlan(subscription?.planId ?? 'free').name} plan scan quota
              </span>
              <span className="font-mono tabular-nums text-slate-200">{quotaPct}%</span>
            </div>
            <div className="w-full h-1.5 bg-[#122038] rounded-full overflow-hidden">
              <div className="h-full bg-blue-500 transition-all" style={{ width: `${quotaPct}%` }} />
            </div>
            <button
              type="button"
              onClick={() => onSwitchTab('billing')}
              className="text-xs text-blue-400 hover:text-blue-300 font-medium inline-flex items-center gap-1 pt-1 cursor-pointer"
            >
              <span>Manage AgentShield plan</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Recent Alerts Table */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white">
              {demoMode ? 'Simulated Threat Alerts' : 'Recent Threat Alerts'}
            </h2>
            <p className="text-xs text-slate-400">
              {demoMode
                ? 'Illustrative alerts demonstrating prompt injection, tool policy, and DLP detections.'
                : 'Latest high and critical events from live workspace scans.'}
            </p>
          </div>
          <button
            type="button"
            onClick={() => onSwitchTab('alerts')}
            className="text-xs font-medium text-blue-400 hover:text-blue-300 cursor-pointer whitespace-nowrap"
          >
            Open Alert Queue
          </button>
        </div>

        {effectiveAlerts.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No alerts raised yet. High and critical scan detections automatically appear here.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-6 py-3 font-medium">Alert</th>
                  <th className="px-6 py-3 font-medium">Agent</th>
                  <th className="px-6 py-3 font-medium">Severity</th>
                  <th className="px-6 py-3 font-medium">Status</th>
                  <th className="px-6 py-3 font-medium text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {effectiveAlerts.slice(0, 6).map((alert) => (
                  <tr key={alert.id} className="hover:bg-[#0d172b]/60">
                    <td className="px-6 py-3.5 text-slate-100 max-w-[340px] truncate">
                      {alert.title}
                    </td>
                    <td className="px-6 py-3.5 text-xs text-slate-300 whitespace-nowrap">
                      {alert.agentName}
                    </td>
                    <td className={`px-6 py-3.5 text-xs font-medium capitalize whitespace-nowrap ${riskTextColor(alert.severity)}`}>
                      {alert.severity}
                    </td>
                    <td className="px-6 py-3.5 text-xs text-slate-400 capitalize whitespace-nowrap">
                      {alert.status}
                    </td>
                    <td className="px-6 py-3.5 text-xs font-mono tabular-nums text-slate-400 text-right whitespace-nowrap">
                      {'isDemo' in alert ? alert.createdAt : formatTimestamp(alert.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {/* Human-in-the-Loop Approval Queue */}
      <AgentShieldApprovalQueue uid={uid} userEmail={userEmail} demoMode={demoMode} />

      {/* Interactive Threat Sandbox (Try Demo) */}
      <div id="agentshield-threat-sandbox">
        <AgentShieldThreatSandbox />
      </div>
    </div>
  );
}
