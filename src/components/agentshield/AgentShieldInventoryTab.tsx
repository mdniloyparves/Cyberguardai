import { useMemo, useState } from 'react';
import { KeyRound, Lightbulb, Plus, Search, Trash2 } from 'lucide-react';
import {
  AGENT_PERMISSION_META,
  AGENT_SHIELD_DEMO_AGENTS,
  computeAgentRiskScore,
  getAgentShieldPlan,
  type AgentEnvironment,
  type AgentFramework,
  type AgentPermissionScope,
  type AgentStatus,
} from '../../../shared/agentShield';
import {
  createAiAgent,
  deleteAiAgent,
  updateAiAgentStatus,
  type AgentShieldSubDoc,
  type AiAgentDoc,
} from '../../services/agentShieldService';

const FRAMEWORK_OPTIONS: Array<{ id: AgentFramework; label: string }> = [
  { id: 'openai_agents', label: 'OpenAI Agents SDK' },
  { id: 'google_adk', label: 'Google ADK' },
  { id: 'langchain', label: 'LangChain / LangGraph' },
  { id: 'mcp_server', label: 'MCP Server' },
  { id: 'crewai', label: 'CrewAI' },
  { id: 'autogen', label: 'AutoGen' },
  { id: 'custom_api', label: 'Custom Agent API' },
];

const PERMISSION_KEYS = Object.keys(AGENT_PERMISSION_META) as AgentPermissionScope[];

interface RecommendationResult {
  agentName: string;
  riskScore: number;
  riskLevel: string;
  recommendations: string[];
  incidentPlaybook: string[];
  aiBrief: string | null;
  source: string;
}

interface AgentShieldInventoryTabProps {
  demoMode: boolean;
  uid: string;
  userEmail: string;
  subscription: AgentShieldSubDoc | null;
  agents: AiAgentDoc[];
  getToken: () => Promise<string | null>;
  onRefresh: () => Promise<void>;
  onScanAgent: (agent: AiAgentDoc) => void;
  onConnectAgent?: () => void;
}

export function AgentShieldInventoryTab({
  demoMode,
  uid,
  userEmail,
  subscription,
  agents,
  getToken,
  onRefresh,
  onScanAgent,
  onConnectAgent,
}: AgentShieldInventoryTabProps) {
  const [showForm, setShowForm] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [envFilter, setEnvFilter] = useState<'all' | AgentEnvironment>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | AgentStatus>('all');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Registration form fields
  const [name, setName] = useState('');
  const [ownerTeam, setOwnerTeam] = useState('');
  const [framework, setFramework] = useState<AgentFramework>('openai_agents');
  const [environment, setEnvironment] = useState<AgentEnvironment>('production');
  const [modelName, setModelName] = useState('');
  const [endpointHost, setEndpointHost] = useState('');
  const [description, setDescription] = useState('');
  const [permissions, setPermissions] = useState<AgentPermissionScope[]>(['read_kb']);
  const [allowedToolsInput, setAllowedToolsInput] = useState('search_kb, lookup_ticket');

  // Recommendations state
  const [recLoading, setRecLoading] = useState<string | null>(null);
  const [useAiSummary, setUseAiSummary] = useState(false);
  const [activeRec, setActiveRec] = useState<RecommendationResult | null>(null);

  const previewRisk = useMemo(
    () => computeAgentRiskScore({ permissions, environment }),
    [permissions, environment],
  );

  const togglePermission = (scope: AgentPermissionScope) => {
    setPermissions((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const resetForm = () => {
    setName('');
    setOwnerTeam('');
    setModelName('');
    setEndpointHost('');
    setDescription('');
    setPermissions(['read_kb']);
    setAllowedToolsInput('search_kb, lookup_ticket');
    setShowForm(false);
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      const allowedTools = allowedToolsInput
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      const token = await getToken();
      const res = await fetch('/api/agentshield/agents/validate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          name,
          ownerTeam,
          framework,
          environment,
          modelName: modelName || 'unspecified',
          endpointHost,
          description,
          permissions,
          allowedTools,
          isNew: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Agent validation failed.');
      }
      await createAiAgent({
        ownerId: uid,
        actorEmail: userEmail,
        name: data.sanitized.name,
        ownerTeam: data.sanitized.ownerTeam,
        framework: data.sanitized.framework,
        environment: data.sanitized.environment,
        modelName: data.sanitized.modelName,
        endpointHost: data.sanitized.endpointHost,
        description: data.sanitized.description,
        permissions: data.sanitized.permissions,
        allowedTools: data.sanitized.allowedTools,
        riskScore: data.riskScore,
        riskLevel: data.riskLevel,
      });
      setNotice(`Registered "${data.sanitized.name}" (posture score ${data.riskScore}/100).`);
      resetForm();
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to register AI agent.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleStatusChange = async (agent: AiAgentDoc, nextStatus: AgentStatus) => {
    setBusyId(agent.id);
    setError(null);
    setNotice(null);
    try {
      await updateAiAgentStatus({
        agentId: agent.id,
        ownerId: uid,
        actorEmail: userEmail,
        agentName: agent.name,
        status: nextStatus,
      });
      setNotice(`Updated "${agent.name}" status to ${nextStatus}.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update agent status.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (agent: AiAgentDoc) => {
    setBusyId(agent.id);
    setError(null);
    setNotice(null);
    try {
      await deleteAiAgent({
        agentId: agent.id,
        ownerId: uid,
        actorEmail: userEmail,
        agentName: agent.name,
        slotIndex: agent.slotIndex,
      });
      setNotice(`Removed "${agent.name}" from inventory.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to remove AI agent.');
    } finally {
      setBusyId(null);
    }
  };

  const handleGetRecommendations = async (target: {
    id: string;
    name: string;
    environment: AgentEnvironment;
    permissions: AgentPermissionScope[];
    allowedTools: string[];
    openAlerts: number;
    riskLevel: 'low' | 'medium' | 'high' | 'critical';
  }) => {
    setRecLoading(target.id);
    setError(null);
    try {
      const token = await getToken();
      const res = await fetch('/api/agentshield/recommendations', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          agentName: target.name,
          environment: target.environment,
          permissions: target.permissions,
          allowedTools: target.allowedTools,
          openAlerts: target.openAlerts,
          lastRiskLevel: target.riskLevel,
          useAiSummary,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Unable to generate recommendations.');
      }
      setActiveRec({
        agentName: target.name,
        riskScore: data.riskScore,
        riskLevel: data.riskLevel,
        recommendations: data.recommendations || [],
        incidentPlaybook: data.incidentGuidance || [],
        aiBrief: data.aiBrief || null,
        source: data.source || 'deterministic_policy',
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch recommendations.');
    } finally {
      setRecLoading(null);
    }
  };

  const rows = useMemo(() => {
    const base = demoMode ? AGENT_SHIELD_DEMO_AGENTS : agents;
    const q = searchQuery.trim().toLowerCase();
    return base.filter((a) => {
      if (envFilter !== 'all' && a.environment !== envFilter) return false;
      if (statusFilter !== 'all' && a.status !== statusFilter) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.ownerTeam.toLowerCase().includes(q) ||
        a.framework.toLowerCase().includes(q)
      );
    });
  }, [demoMode, agents, searchQuery, envFilter, statusFilter]);

  const maxAgents = subscription?.maxAgents ?? 2;
  const atCap = agents.length >= maxAgents;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">AI Agent Discovery &amp; Inventory</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            {demoMode
              ? 'Viewing 4 simulated agents. Switch to Live Workspace to register and govern your own agents.'
              : `${agents.length} of ${maxAgents} agent slots used on the ${getAgentShieldPlan(subscription?.planId ?? 'free').name} plan.`}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex items-center gap-2 text-xs text-slate-400 cursor-pointer">
            <input
              type="checkbox"
              checked={useAiSummary}
              onChange={(e) => setUseAiSummary(e.target.checked)}
              className="rounded border-[#243859] bg-[#050a14]"
            />
            <span>Include AI advisory summary</span>
          </label>
          {onConnectAgent && (
            <button
              type="button"
              onClick={onConnectAgent}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-cyan-600/20 hover:bg-cyan-600/35 border border-cyan-500/50 text-cyan-200 rounded-md cursor-pointer whitespace-nowrap"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Connect New Agent</span>
            </button>
          )}
          {!demoMode && (
            <button
              type="button"
              onClick={() => setShowForm((prev) => !prev)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{showForm ? 'Close Form' : 'Register Agent'}</span>
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Registration Form */}
      {!demoMode && showForm && (
        <form
          onSubmit={(e) => void handleRegister(e)}
          className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#16243d]">
            <div>
              <h3 className="text-sm font-semibold text-white">Register New AI Agent</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Server validates plan limits and computes baseline least-privilege risk posture.
              </p>
            </div>
            <div className="text-right">
              <p className="text-[11px] text-slate-400">Preview Risk Score</p>
              <p
                className={`text-sm font-mono font-semibold tabular-nums ${
                  previewRisk.level === 'critical'
                    ? 'text-red-400'
                    : previewRisk.level === 'high'
                      ? 'text-orange-400'
                      : previewRisk.level === 'medium'
                        ? 'text-amber-300'
                        : 'text-emerald-400'
                }`}
              >
                {previewRisk.score}/100 ({previewRisk.level})
              </p>
            </div>
          </div>

          {atCap && (
            <div className="p-3 bg-amber-950/40 border border-amber-700/60 rounded-md text-xs text-amber-200">
              You have reached your current agent cap ({agents.length}/{maxAgents}). Upgrade your
              AgentShield plan or remove an unused agent before registering another.
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            <label className="space-y-1 text-xs">
              <span className="text-slate-300">Agent Name *</span>
              <input
                required
                minLength={2}
                maxLength={120}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Support Triage Bot"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-slate-300">Owner Team *</span>
              <input
                required
                maxLength={120}
                value={ownerTeam}
                onChange={(e) => setOwnerTeam(e.target.value)}
                placeholder="e.g. Platform Security"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-slate-300">Framework</span>
              <select
                value={framework}
                onChange={(e) => setFramework(e.target.value as AgentFramework)}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white"
              >
                {FRAMEWORK_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-slate-300">Environment</span>
              <select
                value={environment}
                onChange={(e) => setEnvironment(e.target.value as AgentEnvironment)}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white"
              >
                <option value="production">Production</option>
                <option value="staging">Staging</option>
                <option value="development">Development</option>
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-slate-300">Foundation Model</span>
              <input
                maxLength={100}
                value={modelName}
                onChange={(e) => setModelName(e.target.value)}
                placeholder="e.g. gemini-2.5-flash"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-slate-300">Endpoint Host (optional)</span>
              <input
                maxLength={255}
                value={endpointHost}
                onChange={(e) => setEndpointHost(e.target.value)}
                placeholder="e.g. agent.internal.example.com"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white font-mono"
              />
            </label>
          </div>

          <label className="block space-y-1 text-xs">
            <span className="text-slate-300">Allowed Tools (comma-separated allowlist)</span>
            <input
              value={allowedToolsInput}
              onChange={(e) => setAllowedToolsInput(e.target.value)}
              placeholder="search_kb, lookup_ticket, read_invoice"
              className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white font-mono"
            />
          </label>

          <label className="block space-y-1 text-xs">
            <span className="text-slate-300">Description</span>
            <textarea
              rows={2}
              maxLength={500}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Scope of tasks, data classification, and human escalation path."
              className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white"
            />
          </label>

          <div className="space-y-2">
            <p className="text-xs text-slate-300">Granted Permission Scopes</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
              {PERMISSION_KEYS.map((scope) => {
                const meta = AGENT_PERMISSION_META[scope];
                const checked = permissions.includes(scope);
                return (
                  <label
                    key={scope}
                    className={`flex items-start gap-2.5 p-2.5 rounded-md border text-xs cursor-pointer transition-colors ${
                      checked
                        ? 'bg-blue-600/10 border-blue-500/60 text-white'
                        : 'bg-[#050a14] border-[#1a2b47] text-slate-300 hover:border-[#243859]'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => togglePermission(scope)}
                      className="mt-0.5"
                    />
                    <span className="space-y-0.5">
                      <span className="block font-medium">{meta.label}</span>
                      <span className="block text-[11px] text-slate-500">{meta.summary}</span>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          {previewRisk.warnings.length > 0 && (
            <div className="p-3 bg-amber-950/30 border border-amber-800/50 rounded-md space-y-1 text-xs text-amber-200">
              {previewRisk.warnings.map((w) => (
                <p key={w}>{w}</p>
              ))}
            </div>
          )}

          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={resetForm}
              className="px-3.5 py-2 text-xs text-slate-300 hover:text-white cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || atCap}
              className="px-4 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
            >
              {submitting ? 'Validating & Saving...' : 'Register Agent'}
            </button>
          </div>
        </form>
      )}

      {/* Search & Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search agents by name, team, or framework..."
            className="w-full pl-9 pr-3 py-2 text-xs bg-[#070e1c] border border-[#1a2b47] rounded-md text-white"
          />
        </div>
        <select
          aria-label="Filter by environment"
          value={envFilter}
          onChange={(e) => setEnvFilter(e.target.value as 'all' | AgentEnvironment)}
          className="px-3 py-2 text-xs bg-[#070e1c] border border-[#1a2b47] rounded-md text-slate-200"
        >
          <option value="all">All environments</option>
          <option value="production">Production</option>
          <option value="staging">Staging</option>
          <option value="development">Development</option>
        </select>
        <select
          aria-label="Filter by status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as 'all' | AgentStatus)}
          className="px-3 py-2 text-xs bg-[#070e1c] border border-[#1a2b47] rounded-md text-slate-200"
        >
          <option value="all">All statuses</option>
          <option value="active">Active</option>
          <option value="paused">Paused</option>
          <option value="quarantined">Quarantined</option>
          <option value="revoked">Revoked</option>
        </select>
      </div>

      {/* Recommendations Panel */}
      {activeRec && (
        <div className="bg-[#0a1222] border border-blue-700/50 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Security Recommendations · {activeRec.agentName}
              </h3>
              <p className="text-xs text-slate-400">
                Source: {activeRec.source === 'heuristic_plus_gemini' ? 'Deterministic policy + Gemini advisory' : 'Deterministic least-privilege policy'} · Score {activeRec.riskScore}/100 ({activeRec.riskLevel})
              </p>
            </div>
            <button
              type="button"
              onClick={() => setActiveRec(null)}
              className="text-xs text-slate-400 hover:text-white cursor-pointer"
            >
              Dismiss
            </button>
          </div>
          {activeRec.aiBrief && (
            <div className="p-3 bg-[#070e1c] border border-[#16243d] rounded-md text-xs text-slate-200 whitespace-pre-line">
              {activeRec.aiBrief}
            </div>
          )}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-1.5">
              <p className="font-medium text-slate-200">Hardening Recommendations</p>
              <ul className="space-y-1 text-slate-400 list-disc pl-4">
                {activeRec.recommendations.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </div>
            <div className="space-y-1.5">
              <p className="font-medium text-slate-200">Incident Response Playbook</p>
              <ul className="space-y-1 text-slate-400 list-disc pl-4">
                {activeRec.incidentPlaybook.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* Agent Table */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        {rows.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <p className="text-sm text-slate-300">No AI agents match this view.</p>
            <p className="text-xs text-slate-500">
              {demoMode
                ? 'Clear your search or filter settings.'
                : 'Click "Register Agent" above to add your first agent to inventory.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Agent</th>
                  <th className="px-5 py-3 font-medium">Environment</th>
                  <th className="px-5 py-3 font-medium">Permissions</th>
                  <th className="px-5 py-3 font-medium">Risk</th>
                  <th className="px-5 py-3 font-medium">Status</th>
                  <th className="px-5 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {rows.map((agent) => {
                  const isDemo = 'isDemo' in agent;
                  const busy = busyId === agent.id;
                  return (
                    <tr key={agent.id} className="align-top hover:bg-[#0d172b]/60">
                      <td className="px-5 py-3.5">
                        <p className="font-medium text-white">{agent.name}</p>
                        <p className="text-xs text-slate-400 mt-0.5">
                          {agent.ownerTeam} · <span className="font-mono">{agent.framework}</span>
                        </p>
                        <p className="text-[11px] text-slate-500 mt-0.5 font-mono">
                          Tools: {agent.allowedTools.slice(0, 4).join(', ') || 'none'}
                          {agent.allowedTools.length > 4 ? ` +${agent.allowedTools.length - 4}` : ''}
                        </p>
                      </td>
                      <td className="px-5 py-3.5 text-xs text-slate-300 capitalize whitespace-nowrap">
                        {agent.environment}
                      </td>
                      <td className="px-5 py-3.5 text-xs text-slate-300 max-w-[200px]">
                        {agent.permissions.join(', ') || 'none'}
                      </td>
                      <td className="px-5 py-3.5 whitespace-nowrap">
                        <span
                          className={`text-xs font-mono font-semibold tabular-nums ${
                            agent.riskLevel === 'critical'
                              ? 'text-red-400'
                              : agent.riskLevel === 'high'
                                ? 'text-orange-400'
                                : agent.riskLevel === 'medium'
                                  ? 'text-amber-300'
                                  : 'text-emerald-400'
                          }`}
                        >
                          {agent.riskScore}/100 ({agent.riskLevel})
                        </span>
                      </td>
                      <td className="px-5 py-3.5 whitespace-nowrap">
                        {isDemo ? (
                          <span className="text-xs text-slate-300 capitalize">{agent.status}</span>
                        ) : (
                          <select
                            aria-label={`Status for ${agent.name}`}
                            disabled={busy}
                            value={agent.status}
                            onChange={(e) =>
                              void handleStatusChange(agent as AiAgentDoc, e.target.value as AgentStatus)
                            }
                            className="px-2 py-1 text-xs bg-[#050a14] border border-[#243859] rounded text-slate-200"
                          >
                            <option value="active">Active</option>
                            <option value="paused">Paused</option>
                            <option value="quarantined">Quarantined</option>
                            <option value="revoked">Revoked</option>
                          </select>
                        )}
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            disabled={recLoading === agent.id}
                            onClick={() => void handleGetRecommendations(agent)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded cursor-pointer disabled:opacity-50"
                          >
                            <Lightbulb className="w-3 h-3 text-amber-300" />
                            <span>{recLoading === agent.id ? 'Loading...' : 'Advice'}</span>
                          </button>
                          {!isDemo && (
                            <>
                              <button
                                type="button"
                                onClick={() => onScanAgent(agent as AiAgentDoc)}
                                className="px-2.5 py-1 text-xs bg-blue-600/20 hover:bg-blue-600/35 border border-blue-500/50 text-blue-300 rounded cursor-pointer"
                              >
                                Scan
                              </button>
                              <button
                                type="button"
                                title="Delete agent"
                                disabled={busy}
                                onClick={() => void handleDelete(agent as AiAgentDoc)}
                                className="p-1.5 text-slate-400 hover:text-red-300 hover:bg-red-950/40 rounded cursor-pointer disabled:opacity-50"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
