import { useState } from 'react';
import { ArrowRight, Cpu, FlaskConical } from 'lucide-react';
import {
  AGENT_SHIELD_DISCLAIMER,
  AGENT_SHIELD_DEMO_ALERTS,
} from '../../shared/agentShield';
import { AgentShieldInventoryTab } from '../components/agentshield/AgentShieldInventoryTab';
import { AgentShieldAlertsTab } from '../components/agentshield/AgentShieldOpsTabs';
import { AgentShieldOverviewTab } from '../components/agentshield/AgentShieldOverviewTab';
import { AgentShieldScannerTab } from '../components/agentshield/AgentShieldScannerTab';
import type { AgentShieldTab } from '../lib/routing';
import type { AiAgentDoc } from '../services/agentShieldService';

export interface AgentShieldDemoPageProps {
  onBack: () => void;
  onViewPlans: () => void;
  onOpenFullWorkspace: () => void;
}

const DEMO_TABS: Array<{ id: Extract<AgentShieldTab, 'overview' | 'inventory' | 'scanner' | 'alerts'>; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'inventory', label: 'AI Agent Inventory' },
  { id: 'scanner', label: 'Security Scanner' },
  { id: 'alerts', label: 'Alerts & Incidents' },
];

export function AgentShieldDemoPage({
  onBack,
  onViewPlans,
  onOpenFullWorkspace,
}: AgentShieldDemoPageProps) {
  const [tab, setTab] = useState<'overview' | 'inventory' | 'scanner' | 'alerts'>('overview');
  const [preselectedAgentId, setPreselectedAgentId] = useState<string | null>(null);

  const handleSwitchTab = (nextTab: AgentShieldTab) => {
    if (nextTab === 'billing') {
      onViewPlans();
      return;
    }
    if (
      nextTab === 'overview' ||
      nextTab === 'inventory' ||
      nextTab === 'scanner' ||
      nextTab === 'alerts'
    ) {
      setTab(nextTab);
    } else {
      onOpenFullWorkspace();
    }
  };

  const handleScanAgent = (agent: AiAgentDoc) => {
    setPreselectedAgentId(agent.id);
    setTab('scanner');
  };

  const openAlertsCount = AGENT_SHIELD_DEMO_ALERTS.filter((a) => a.status === 'open').length;

  return (
    <div className="bg-[#050a14] text-slate-100 min-h-[calc(100vh-4rem)]">
      <div className="max-w-7xl mx-auto px-6 lg:px-10 py-10 lg:py-14 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={onBack}
            className="text-xs font-medium text-cyan-400 hover:text-cyan-300 transition-colors cursor-pointer"
          >
            &larr; Back to Home
          </button>
          <span className="inline-flex items-center gap-1.5 text-[11px] font-mono text-cyan-300">
            <FlaskConical className="w-3.5 h-3.5" />
            Interactive Sandbox · No signup required
          </span>
        </div>

        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-5 pb-4 border-b border-[#16243d]">
          <div className="space-y-2 max-w-3xl">
            <div className="flex items-center gap-2.5">
              <Cpu className="w-5 h-5 text-cyan-400 shrink-0" />
              <span className="inline-flex items-center text-[10.5px] font-mono uppercase tracking-[0.14em] text-cyan-300 bg-cyan-500/10 border border-cyan-400/35 px-2 py-0.5 rounded">
                AI Agent Firewall &amp; Runtime Governance
              </span>
            </div>
            <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
              AgentShield AI — Interactive Sandbox Dashboard
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Explore simulated agent inventory, least-privilege tool policies, prompt injection
              scanning, and runtime guardrail alerts right in your browser.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onViewPlans}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-cyan-300 hover:text-white border border-cyan-400/60 hover:border-cyan-300 bg-cyan-500/10 hover:bg-cyan-500/20 rounded-md transition-colors cursor-pointer whitespace-nowrap"
            >
              <span>View Plans &amp; Subscribe</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={onOpenFullWorkspace}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors cursor-pointer whitespace-nowrap"
            >
              <span>Open Full Workspace</span>
            </button>
          </div>
        </div>

        {/* Sandbox Notice Banner */}
        <div className="bg-amber-950/35 border border-amber-500/35 rounded-lg px-4 py-2.5 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2">
          <span>
            <strong className="text-amber-100">Simulated Demo Data — Illustrative Only.</strong>{' '}
            All agents, guardrail alerts, and preview scans run locally in this sandbox with no
            account required.
          </span>
        </div>

        {/* Tab Bar */}
        <div
          role="tablist"
          aria-label="AgentShield AI Sandbox sections"
          className="flex items-center gap-1 overflow-x-auto border-b border-[#16243d]"
        >
          {DEMO_TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => setTab(item.id)}
              className={`px-4 py-2.5 text-xs font-medium whitespace-nowrap border-b-2 transition-colors cursor-pointer ${
                tab === item.id
                  ? 'border-cyan-400 text-white'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              {item.id === 'alerts' && openAlertsCount > 0
                ? `${item.label} (${openAlertsCount})`
                : item.label}
            </button>
          ))}
        </div>

        {/* Active Sandbox Tab */}
        {tab === 'overview' && (
          <AgentShieldOverviewTab
            demoMode
            loading={false}
            uid="demo-visitor"
            userEmail="demo@cyberguard.ai"
            subscription={null}
            agents={[]}
            scans={[]}
            alerts={[]}
            onSwitchTab={handleSwitchTab}
          />
        )}

        {tab === 'inventory' && (
          <AgentShieldInventoryTab
            demoMode
            uid="demo-visitor"
            userEmail="demo@cyberguard.ai"
            subscription={null}
            agents={[]}
            getToken={async () => null}
            onRefresh={async () => {}}
            onScanAgent={handleScanAgent}
            onConnectAgent={onOpenFullWorkspace}
          />
        )}

        {tab === 'scanner' && (
          <AgentShieldScannerTab
            demoMode
            uid="demo-visitor"
            userEmail="demo@cyberguard.ai"
            subscription={null}
            agents={[]}
            preselectedAgentId={preselectedAgentId}
            onConsumePreselectedAgent={() => setPreselectedAgentId(null)}
            getToken={async () => null}
            onRefresh={async () => {}}
          />
        )}

        {tab === 'alerts' && (
          <AgentShieldAlertsTab
            demoMode
            uid="demo-visitor"
            userEmail="demo@cyberguard.ai"
            alerts={[]}
            onRefresh={async () => {}}
          />
        )}

        <p className="text-[11px] text-slate-500 leading-relaxed pt-3 border-t border-[#16243d]">
          {AGENT_SHIELD_DISCLAIMER}
        </p>
      </div>
    </div>
  );
}
