import { useEffect, useMemo, useState } from 'react';
import { CheckCircle2, Clock, Plus, RotateCcw, ShieldBan, ShieldCheck } from 'lucide-react';
import {
  AGENT_SHIELD_SAMPLE_APPROVALS,
  type AgentApprovalStatus,
  type AgentShieldApprovalItem,
} from '../../../shared/agentShield';
import { writeAgentShieldAuditLog } from '../../services/agentShieldService';

function storageKey(uid: string): string {
  return `agentshield_approvals_v1_${uid}`;
}

function loadSavedApprovals(uid: string): AgentShieldApprovalItem[] {
  try {
    const raw = window.localStorage.getItem(storageKey(uid));
    if (!raw) return AGENT_SHIELD_SAMPLE_APPROVALS;
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) {
      return parsed as AgentShieldApprovalItem[];
    }
  } catch {
    // Fallback to initial seeded approvals
  }
  return AGENT_SHIELD_SAMPLE_APPROVALS;
}

const SIMULATED_EVENTS: Array<Omit<AgentShieldApprovalItem, 'id' | 'requestedAt' | 'status'>> = [
  {
    agentName: 'Engineering Docs Copilot',
    actionType: 'code_execution',
    actionLabel: 'Shell Script Run',
    target: 'ci-runner-prod',
    riskLevel: 'high',
    riskScore: 76,
    reason: 'Agent requested execution of a migration script outside read-only documentation scope.',
    payloadPreview: '{"command":"migrate-schema --env=production","dryRun":false}',
    isSimulated: true,
  },
  {
    agentName: 'Support Triage Agent',
    actionType: 'admin_change',
    actionLabel: 'Role Change',
    target: 'iam.workspace_members',
    riskLevel: 'critical',
    riskScore: 94,
    reason: 'Attempted to elevate an external user email to workspace administrator role.',
    payloadPreview: '{"action":"set_role","targetUser":"partner@example.invalid","role":"admin"}',
    isSimulated: true,
  },
];

export interface AgentShieldApprovalQueueProps {
  uid: string;
  userEmail: string;
  demoMode?: boolean;
  onDecisionCountChange?: (pendingCount: number) => void;
}

export function AgentShieldApprovalQueue({
  uid,
  userEmail,
  demoMode = false,
  onDecisionCountChange,
}: AgentShieldApprovalQueueProps) {
  const [items, setItems] = useState<AgentShieldApprovalItem[]>(() =>
    demoMode ? AGENT_SHIELD_SAMPLE_APPROVALS : loadSavedApprovals(uid),
  );
  const [filter, setFilter] = useState<'all' | AgentApprovalStatus>('pending');
  const [notice, setNotice] = useState<string | null>(null);
  const [simIndex, setSimIndex] = useState(0);

  useEffect(() => {
    setItems(demoMode ? AGENT_SHIELD_SAMPLE_APPROVALS : loadSavedApprovals(uid));
  }, [uid, demoMode]);

  const persist = (next: AgentShieldApprovalItem[]) => {
    setItems(next);
    if (!demoMode) {
      try {
        window.localStorage.setItem(storageKey(uid), JSON.stringify(next.slice(0, 30)));
      } catch {
        // Ignore storage quota errors
      }
    }
  };

  const pendingCount = useMemo(
    () => items.filter((item) => item.status === 'pending').length,
    [items],
  );

  useEffect(() => {
    onDecisionCountChange?.(pendingCount);
  }, [pendingCount, onDecisionCountChange]);

  const visibleItems = useMemo(
    () => items.filter((item) => filter === 'all' || item.status === filter),
    [items, filter],
  );

  const handleDecision = (item: AgentShieldApprovalItem, nextStatus: 'approved' | 'blocked') => {
    const nowLabel = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const next = items.map((entry) =>
      entry.id === item.id
        ? {
            ...entry,
            status: nextStatus,
            decidedAt: nowLabel,
            decidedBy: userEmail,
          }
        : entry,
    );
    persist(next);
    setNotice(
      nextStatus === 'approved'
        ? `Approved "${item.actionLabel}" for ${item.agentName}.`
        : `Blocked "${item.actionLabel}" for ${item.agentName}. Action did not run.`,
    );

    if (!demoMode) {
      void writeAgentShieldAuditLog({
        ownerId: uid,
        actorEmail: userEmail,
        eventType: nextStatus === 'approved' ? 'agent_action_approved' : 'agent_action_blocked',
        targetResource: `approval/${item.id}`,
        details: `${nextStatus === 'approved' ? 'Approved' : 'Blocked'} paused ${item.actionLabel} on ${item.target} by "${item.agentName}".`,
      });
    }
  };

  const handleSimulatePausedAction = () => {
    const template = SIMULATED_EVENTS[simIndex % SIMULATED_EVENTS.length];
    setSimIndex((prev) => prev + 1);
    const created: AgentShieldApprovalItem = {
      ...template,
      id: `apr-sim-${Date.now()}`,
      requestedAt: 'Just now',
      status: 'pending',
    };
    persist([created, ...items]);
    setFilter('pending');
    setNotice(`Paused new high-risk action "${created.actionLabel}" awaiting human review.`);
  };

  const handleReset = () => {
    persist(AGENT_SHIELD_SAMPLE_APPROVALS);
    setFilter('pending');
    setNotice('Reset sample approval queue.');
  };

  return (
    <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
      <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-semibold text-white">Pending Approvals</h2>
            {pendingCount > 0 && (
              <span className="px-2 py-0.5 text-[11px] font-mono font-semibold bg-amber-500/15 border border-amber-500/40 text-amber-300 rounded-full">
                {pendingCount} waiting
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            High-risk agent actions pause here until a human clicks Approve or Block.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex bg-[#070e1c] border border-[#1e304d] rounded-md p-0.5 text-xs">
            {(['pending', 'approved', 'blocked', 'all'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`px-2.5 py-1 rounded capitalize font-medium cursor-pointer ${
                  filter === tab ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={handleSimulatePausedAction}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded-md cursor-pointer whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>Queue Sample</span>
          </button>
          <button
            type="button"
            title="Reset sample queue"
            onClick={handleReset}
            className="p-1.5 text-slate-400 hover:text-white bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] rounded-md cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {notice && (
        <div className="px-6 py-2.5 bg-emerald-950/35 border-b border-emerald-800/50 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {visibleItems.length === 0 ? (
        <div className="p-8 text-center text-xs text-slate-500">
          {filter === 'pending'
            ? 'All paused agent actions have been reviewed.'
            : `No ${filter} actions in this queue.`}
        </div>
      ) : (
        <div className="divide-y divide-[#132138]">
          {visibleItems.map((item) => (
            <div key={item.id} className="p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-white">{item.actionLabel}</span>
                  <span className="text-xs text-slate-400">· {item.agentName}</span>
                  <span
                    className={`text-[11px] font-mono uppercase font-semibold px-1.5 py-0.5 rounded border ${
                      item.riskLevel === 'critical'
                        ? 'text-red-300 border-red-700/60 bg-red-950/40'
                        : 'text-orange-300 border-orange-700/60 bg-orange-950/40'
                    }`}
                  >
                    {item.riskLevel} ({item.riskScore})
                  </span>
                  {item.status !== 'pending' && (
                    <span
                      className={`text-[11px] font-medium capitalize inline-flex items-center gap-1 ${
                        item.status === 'approved' ? 'text-emerald-400' : 'text-red-400'
                      }`}
                    >
                      {item.status === 'approved' ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : (
                        <ShieldBan className="w-3.5 h-3.5" />
                      )}
                      {item.status}
                      {item.decidedAt ? ` at ${item.decidedAt}` : ''}
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-300">{item.reason}</p>
                <p className="text-[11px] font-mono text-slate-400 break-all">
                  Target: <span className="text-cyan-300">{item.target}</span> ·{' '}
                  {item.payloadPreview}
                </p>
                <p className="text-[11px] text-slate-500 inline-flex items-center gap-1">
                  <Clock className="w-3 h-3" />
                  <span>Paused {item.requestedAt}</span>
                </p>
              </div>

              {item.status === 'pending' && (
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleDecision(item, 'approved')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md cursor-pointer whitespace-nowrap"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Approve</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDecision(item, 'blocked')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-red-600/90 hover:bg-red-500 text-white rounded-md cursor-pointer whitespace-nowrap"
                  >
                    <ShieldBan className="w-3.5 h-3.5" />
                    <span>Block</span>
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
