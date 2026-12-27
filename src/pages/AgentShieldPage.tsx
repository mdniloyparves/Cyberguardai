import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, ShieldAlert, FlaskConical, KeyRound } from 'lucide-react';
import { AGENT_SHIELD_DISCLAIMER, getAgentShieldPlan } from '../../shared/agentShield';
import { AgentShieldInventoryTab } from '../components/agentshield/AgentShieldInventoryTab';
import {
  AgentShieldAlertsTab,
  AgentShieldBillingTab,
  AgentShieldReportsTab,
} from '../components/agentshield/AgentShieldOpsTabs';
import { AgentShieldOverviewTab } from '../components/agentshield/AgentShieldOverviewTab';
import { AgentShieldScannerTab } from '../components/agentshield/AgentShieldScannerTab';
import { ConnectAgentModal } from '../components/agentshield/ConnectAgentModal';
import { useAuth } from '../contexts/AuthContext';
import {
  ensureAgentShieldSubscription,
  listAgentShieldAlerts,
  listAgentShieldAuditLogs,
  listAgentShieldReports,
  listAgentShieldScans,
  listAiAgents,
  listUserAgentShieldPayments,
  type AgentShieldAlertDoc,
  type AgentShieldAuditLogDoc,
  type AgentShieldPaymentDoc,
  type AgentShieldReportDoc,
  type AgentShieldScanDoc,
  type AgentShieldSubDoc,
  type AiAgentDoc,
} from '../services/agentShieldService';

import type { AgentShieldTab } from '../lib/routing';

function formatFirestoreLoadError(reason: unknown): string {
  const raw = reason instanceof Error ? reason.message : String(reason || '');
  let message = raw;
  let pathLabel = '';
  try {
    const parsed = JSON.parse(raw) as { error?: string; path?: string };
    if (parsed && typeof parsed.error === 'string') {
      message = parsed.error;
      pathLabel = typeof parsed.path === 'string' && parsed.path ? ` (${parsed.path})` : '';
    }
  } catch {
    // Plain error message
  }
  const lower = message.toLowerCase();
  if (lower.includes('permission') || lower.includes('insufficient')) {
    return 'Firestore security rules for AgentShield AI are not active yet. You can still explore all 6 tabs in Simulated Demo mode.';
  }
  if (lower.includes('index') || lower.includes('precondition')) {
    return 'AgentShield AI Firestore indexes are still building or not yet deployed. You can continue in Simulated Demo mode.';
  }
  return message
    ? `${message}${pathLabel}`
    : 'Unable to load AgentShield AI workspace data. Confirm Firestore rules and indexes are deployed.';
}

export interface AgentShieldPageProps {
  initialTab?: AgentShieldTab;
  onTabChange?: (tab: AgentShieldTab) => void;
}

export function AgentShieldPage({
  initialTab = 'overview',
  onTabChange,
}: AgentShieldPageProps) {
  const { user, profile, getIdToken } = useAuth();
  const [tab, setTab] = useState<AgentShieldTab>(initialTab);
  const [demoMode, setDemoMode] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [preselectedAgentId, setPreselectedAgentId] = useState<string | null>(null);
  const [connectModalOpen, setConnectModalOpen] = useState(false);

  const [subscription, setSubscription] = useState<AgentShieldSubDoc | null>(null);
  const [agents, setAgents] = useState<AiAgentDoc[]>([]);
  const [scans, setScans] = useState<AgentShieldScanDoc[]>([]);
  const [alerts, setAlerts] = useState<AgentShieldAlertDoc[]>([]);
  const [reports, setReports] = useState<AgentShieldReportDoc[]>([]);
  const [auditLogs, setAuditLogs] = useState<AgentShieldAuditLogDoc[]>([]);
  const [payments, setPayments] = useState<AgentShieldPaymentDoc[]>([]);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const selectTab = useCallback(
    (nextTab: AgentShieldTab) => {
      setTab(nextTab);
      onTabChange?.(nextTab);
    },
    [onTabChange],
  );

  const loadAll = useCallback(async () => {
    if (!user?.uid) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    const results = await Promise.allSettled([
      ensureAgentShieldSubscription(user.uid),
      listAiAgents(user.uid, 100),
      listAgentShieldScans(user.uid, 60),
      listAgentShieldAlerts(user.uid, 60),
      listAgentShieldReports(user.uid, 40),
      listAgentShieldAuditLogs(user.uid, 60),
      listUserAgentShieldPayments(user.uid, 30),
    ]);

    const [subRes, agRes, scRes, alRes, repRes, auRes, payRes] = results;
    if (subRes.status === 'fulfilled') setSubscription(subRes.value);
    if (agRes.status === 'fulfilled') setAgents(agRes.value);
    if (scRes.status === 'fulfilled') setScans(scRes.value);
    if (alRes.status === 'fulfilled') setAlerts(alRes.value);
    if (repRes.status === 'fulfilled') setReports(repRes.value);
    if (auRes.status === 'fulfilled') setAuditLogs(auRes.value);
    if (payRes.status === 'fulfilled') setPayments(payRes.value);

    const uniqueErrors = Array.from(
      new Set(
        results
          .filter((r): r is PromiseRejectedResult => r.status === 'rejected')
          .map((r) => formatFirestoreLoadError(r.reason)),
      ),
    );
    if (uniqueErrors.length > 0) {
      setError(uniqueErrors.join(' '));
    }
    setLoading(false);
  }, [user?.uid]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleScanAgent = (agent: AiAgentDoc) => {
    setPreselectedAgentId(agent.id);
    selectTab('scanner');
  };

  if (!user) {
    return (
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-10 text-center max-w-lg mx-auto my-12 space-y-2">
        <ShieldAlert className="w-7 h-7 text-blue-400 mx-auto" />
        <h1 className="text-lg font-semibold text-white">Sign in required</h1>
        <p className="text-xs text-slate-400">
          AgentShield AI uses your CyberGuard AI account to protect agent inventories, scans, and subscription quotas.
        </p>
      </div>
    );
  }

  const openAlertsCount = alerts.filter(
    (a) => a.status === 'open' || a.status === 'investigating',
  ).length;
  const activePlan = getAgentShieldPlan(subscription?.planId ?? 'free');

  const handleOpenSandbox = () => {
    selectTab('overview');
    window.setTimeout(() => {
      document.getElementById('agentshield-threat-sandbox')?.scrollIntoView({
        behavior: 'smooth',
        block: 'start',
      });
    }, 60);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">AgentShield AI</h1>
          <p className="text-sm text-slate-300 mt-1">
            Provides step-by-step security, monitoring, and access control for AI agents.
          </p>
          <p className="text-xs text-slate-400 mt-1">
            {activePlan.name} plan · {activePlan.maxAgents} agents,{' '}
            {activePlan.monthlyScanLimit.toLocaleString()} scans/month.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setConnectModalOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white rounded-md cursor-pointer whitespace-nowrap"
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>Connect New Agent</span>
          </button>
          <button
            type="button"
            onClick={handleOpenSandbox}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-cyan-300 border border-cyan-500/40 rounded-md cursor-pointer whitespace-nowrap"
          >
            <FlaskConical className="w-3.5 h-3.5" />
            <span>Try Sandbox</span>
          </button>
          <div className="inline-flex bg-[#070e1c] border border-[#1e304d] rounded-md p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setDemoMode(false)}
              className={`px-3 py-1.5 rounded font-medium cursor-pointer whitespace-nowrap ${
                !demoMode ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Live Workspace
            </button>
            <button
              type="button"
              onClick={() => setDemoMode(true)}
              className={`px-3 py-1.5 rounded font-medium cursor-pointer whitespace-nowrap ${
                demoMode ? 'bg-amber-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Simulated Demo
            </button>
          </div>
          <button
            type="button"
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Clear Demo Mode Banner */}
      {demoMode && (
        <div className="p-3.5 bg-amber-950/35 border border-amber-700/60 rounded-md flex flex-wrap items-center justify-between gap-3 text-xs text-amber-200">
          <span>
            <strong className="text-amber-100">Simulated Demo Data — Illustrative Only.</strong>{' '}
            Agents, alerts, and timeline charts shown below are sample data using `.invalid` hosts.
            No demo activity consumes your quota or writes to Firestore.
          </span>
          <button
            type="button"
            onClick={() => setDemoMode(false)}
            className="underline font-medium hover:text-white cursor-pointer whitespace-nowrap"
          >
            Return to Live Workspace
          </button>
        </div>
      )}

      {error && (
        <div className="p-3.5 bg-red-950/40 border border-red-800/70 rounded-md flex flex-wrap items-center justify-between gap-3 text-xs text-red-300">
          <span>{error}</span>
          {!demoMode && (
            <button
              type="button"
              onClick={() => setDemoMode(true)}
              className="underline font-medium text-amber-200 hover:text-white cursor-pointer whitespace-nowrap"
            >
              Try Simulated Demo
            </button>
          )}
        </div>
      )}

      {/* Segmented Navigation */}
      <div
        role="tablist"
        aria-label="AgentShield AI sections"
        className="inline-flex flex-wrap bg-[#070e1c] border border-[#1e304d] rounded-md p-1 gap-1"
      >
        {(
          [
            { id: 'overview', label: 'Overview' },
            { id: 'inventory', label: 'Agent Inventory' },
            { id: 'scanner', label: 'Security Scanner' },
            {
              id: 'alerts',
              label:
                !demoMode && openAlertsCount > 0 ? `Alerts (${openAlertsCount})` : 'Alerts & Incidents',
            },
            { id: 'reports', label: 'Reports & Audit' },
            { id: 'billing', label: 'Plans & Billing' },
          ] as const
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={tab === item.id}
            onClick={() => selectTab(item.id)}
            className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
              tab === item.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Active Tab View */}
      {tab === 'overview' && (
        <AgentShieldOverviewTab
          demoMode={demoMode}
          loading={loading}
          uid={user.uid}
          userEmail={user.email || 'unknown@cyberguard.local'}
          subscription={subscription}
          agents={agents}
          scans={scans}
          alerts={alerts}
          onSwitchTab={selectTab}
        />
      )}

      {tab === 'inventory' && (
        <AgentShieldInventoryTab
          demoMode={demoMode}
          uid={user.uid}
          userEmail={user.email || 'unknown@cyberguard.local'}
          subscription={subscription}
          agents={agents}
          getToken={getIdToken}
          onRefresh={loadAll}
          onScanAgent={handleScanAgent}
          onConnectAgent={() => setConnectModalOpen(true)}
        />
      )}

      {tab === 'scanner' && (
        <AgentShieldScannerTab
          demoMode={demoMode}
          uid={user.uid}
          userEmail={user.email || 'unknown@cyberguard.local'}
          subscription={subscription}
          agents={agents}
          preselectedAgentId={preselectedAgentId}
          onConsumePreselectedAgent={() => setPreselectedAgentId(null)}
          getToken={getIdToken}
          onRefresh={loadAll}
        />
      )}

      {tab === 'alerts' && (
        <AgentShieldAlertsTab
          demoMode={demoMode}
          uid={user.uid}
          userEmail={user.email || 'unknown@cyberguard.local'}
          alerts={alerts}
          onRefresh={loadAll}
        />
      )}

      {tab === 'reports' && (
        <AgentShieldReportsTab
          uid={user.uid}
          userEmail={user.email || 'unknown@cyberguard.local'}
          agents={agents}
          scans={scans}
          alerts={alerts}
          reports={reports}
          auditLogs={auditLogs}
          onRefresh={loadAll}
        />
      )}

      {tab === 'billing' && (
        <AgentShieldBillingTab
          uid={user.uid}
          userEmail={user.email || 'unknown@cyberguard.local'}
          userName={profile?.displayName || user.displayName || ''}
          subscription={subscription}
          agentCount={agents.length}
          payments={payments}
          getToken={getIdToken}
          onRefresh={loadAll}
        />
      )}

      {/* Honest Disclaimer Footer */}
      <p className="text-[11px] text-slate-500 leading-relaxed pt-2 border-t border-[#16243d]">
        {AGENT_SHIELD_DISCLAIMER}
      </p>

      <ConnectAgentModal
        open={connectModalOpen}
        uid={user.uid}
        userEmail={user.email || 'unknown@cyberguard.local'}
        planId={subscription?.planId ?? 'free'}
        currentAgentCount={agents.length}
        maxAgents={subscription?.maxAgents ?? activePlan.maxAgents}
        onClose={() => setConnectModalOpen(false)}
        onCreated={() => void loadAll()}
      />
    </div>
  );
}
