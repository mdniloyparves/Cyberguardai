import { useMemo, useState } from 'react';
import { Check, Copy, KeyRound, Plus, ShieldCheck, X } from 'lucide-react';
import {
  buildAgentShieldNodeSnippet,
  buildAgentShieldPythonSnippet,
  formatAgentShieldKeyPrefix,
  getAgentShieldPlan,
  type AgentFramework,
} from '../../../shared/agentShield';
import { createAgentShieldApiKeyRecord } from '../../services/agentShieldService';
import { sha256Hex } from '../../services/firestoreService';

const FRAMEWORKS: Array<{ id: AgentFramework; label: string }> = [
  { id: 'openai_agents', label: 'OpenAI Agents SDK' },
  { id: 'langchain', label: 'LangChain / LangGraph' },
  { id: 'google_adk', label: 'Google ADK' },
  { id: 'crewai', label: 'CrewAI' },
  { id: 'mcp_server', label: 'MCP Server' },
  { id: 'custom_api', label: 'Custom Agent API' },
];

function generateUniqueAgentShieldKey(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `cg_live_${hex}`;
}

export interface ConnectAgentModalProps {
  open: boolean;
  uid: string;
  userEmail: string;
  planId: string;
  currentAgentCount: number;
  maxAgents: number;
  onClose: () => void;
  onCreated?: () => void;
}

export function ConnectAgentModal({
  open,
  uid,
  userEmail,
  planId,
  currentAgentCount,
  maxAgents,
  onClose,
  onCreated,
}: ConnectAgentModalProps) {
  const [agentName, setAgentName] = useState('Customer Support Bot');
  const [framework, setFramework] = useState<AgentFramework>('openai_agents');
  const [language, setLanguage] = useState<'python' | 'node'>('python');
  const [generatedKey, setGeneratedKey] = useState<string | null>(null);
  const [keyPrefix, setKeyPrefix] = useState<string | null>(null);
  const [persistedHash, setPersistedHash] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedField, setCopiedField] = useState<'key' | 'snippet' | null>(null);

  const plan = getAgentShieldPlan(planId);
  const atLimit = currentAgentCount >= maxAgents;

  const snippet = useMemo(() => {
    if (!generatedKey) return '';
    return language === 'python'
      ? buildAgentShieldPythonSnippet(generatedKey, agentName)
      : buildAgentShieldNodeSnippet(generatedKey, agentName);
  }, [generatedKey, language, agentName]);

  if (!open) return null;

  const handleClose = () => {
    // Clear plaintext key from memory when closing modal
    setGeneratedKey(null);
    setKeyPrefix(null);
    setPersistedHash(false);
    setError(null);
    setCopiedField(null);
    onClose();
  };

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = agentName.trim();
    if (trimmed.length < 2) {
      setError('Enter an agent name (at least 2 characters).');
      return;
    }
    setError(null);
    setGenerating(true);
    try {
      const fullKey = generateUniqueAgentShieldKey();
      const prefix = formatAgentShieldKeyPrefix(fullKey);
      const keyHash = await sha256Hex(fullKey);

      const saved = await createAgentShieldApiKeyRecord({
        ownerId: uid,
        actorEmail: userEmail,
        agentName: trimmed,
        prefix,
        keyHash,
      });

      setGeneratedKey(fullKey);
      setKeyPrefix(prefix);
      setPersistedHash(saved.stored);
      onCreated?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate API key.');
    } finally {
      setGenerating(false);
    }
  };

  const handleCopy = async (value: string, field: 'key' | 'snippet') => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => setCopiedField(null), 1800);
    } catch {
      setError('Clipboard access was blocked by the browser. Select and copy manually.');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="connect-agent-modal-title"
    >
      <div className="w-full max-w-2xl bg-[#0a1222] border border-[#243859] rounded-xl shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <KeyRound className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 id="connect-agent-modal-title" className="text-base font-semibold text-white">
                Connect New Agent
              </h2>
              <p className="text-xs text-slate-400">
                Generate a unique API key and copy your 3-line SDK snippet.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleClose}
            aria-label="Close modal"
            className="p-1.5 text-slate-400 hover:text-white rounded-md hover:bg-[#132138] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5 max-h-[80vh] overflow-y-auto">
          <div className="flex flex-wrap items-center justify-between gap-2 p-3 bg-[#070e1c] border border-[#1a2b47] rounded-md text-xs">
            <span className="text-slate-300">
              Current plan: <strong className="text-white">{plan.name}</strong> ({currentAgentCount} / {maxAgents} agents)
            </span>
            <span className="text-slate-400">
              {atLimit ? 'Agent limit reached — upgrade to register more.' : 'Ready to connect.'}
            </span>
          </div>

          {error && (
            <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
              {error}
            </div>
          )}

          {!generatedKey ? (
            <form onSubmit={(e) => void handleGenerate(e)} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <label className="space-y-1.5 text-xs">
                  <span className="text-slate-300">Agent Name *</span>
                  <input
                    required
                    minLength={2}
                    maxLength={80}
                    value={agentName}
                    onChange={(e) => setAgentName(e.target.value)}
                    placeholder="e.g. Billing Support Agent"
                    className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white focus:outline-none focus:border-cyan-500"
                  />
                </label>

                <label className="space-y-1.5 text-xs">
                  <span className="text-slate-300">Framework</span>
                  <select
                    value={framework}
                    onChange={(e) => setFramework(e.target.value as AgentFramework)}
                    className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white focus:outline-none focus:border-cyan-500"
                  >
                    {FRAMEWORKS.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="p-3.5 bg-[#070e1c] border border-[#16243d] rounded-md text-xs text-slate-400 space-y-1">
                <p className="text-slate-200 font-medium inline-flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  <span>One-time key protection</span>
                </p>
                <p>
                  Your new AgentShield key is displayed only once. We store only a one-way cryptographic
                  hash and short prefix in your account record — never the raw key.
                </p>
              </div>

              <div className="flex items-center justify-end gap-3 pt-1">
                <button
                  type="button"
                  onClick={handleClose}
                  className="px-3.5 py-2 text-xs text-slate-300 hover:text-white cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={generating}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>{generating ? 'Generating...' : 'Generate API Key & Snippet'}</span>
                </button>
              </div>
            </form>
          ) : (
            <div className="space-y-5">
              {/* Generated Key (shown once) */}
              <div className="p-4 bg-amber-950/25 border border-amber-700/60 rounded-lg space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-semibold text-amber-200">
                    Copy this API key now — it will not be shown again
                  </p>
                  <span className="text-[11px] font-mono text-amber-300/90">
                    Prefix: {keyPrefix}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <code className="flex-1 px-3 py-2 bg-[#050a14] border border-[#243859] rounded text-xs font-mono text-cyan-300 overflow-x-auto whitespace-nowrap">
                    {generatedKey}
                  </code>
                  <button
                    type="button"
                    onClick={() => void handleCopy(generatedKey, 'key')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-white rounded cursor-pointer whitespace-nowrap"
                  >
                    {copiedField === 'key' ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Copy Key</span>
                      </>
                    )}
                  </button>
                </div>
                <p className="text-[11px] text-slate-400">
                  {persistedHash
                    ? 'Key hash saved to your account key records and logged in your audit trail.'
                    : 'Key generated locally for quick setup. Account record sync is currently unavailable offline.'}
                </p>
              </div>

              {/* 3-line Quick Integration Snippet */}
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-semibold text-white">
                    3-Line Integration Snippet ({agentName.trim()})
                  </p>
                  <div className="inline-flex bg-[#070e1c] border border-[#1e304d] rounded p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setLanguage('python')}
                      className={`px-2.5 py-1 rounded font-medium cursor-pointer ${
                        language === 'python' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      Python
                    </button>
                    <button
                      type="button"
                      onClick={() => setLanguage('node')}
                      className={`px-2.5 py-1 rounded font-medium cursor-pointer ${
                        language === 'node' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      Node.js
                    </button>
                  </div>
                </div>

                <div className="relative">
                  <pre className="p-4 bg-[#050a14] border border-[#1a2b47] rounded-lg text-xs font-mono text-emerald-300 overflow-x-auto leading-relaxed">
                    {snippet}
                  </pre>
                  <button
                    type="button"
                    onClick={() => void handleCopy(snippet, 'snippet')}
                    className="absolute top-2.5 right-2.5 inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded cursor-pointer"
                  >
                    {copiedField === 'snippet' ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#16243d]">
                <button
                  type="button"
                  onClick={() => {
                    setGeneratedKey(null);
                    setKeyPrefix(null);
                    setPersistedHash(false);
                  }}
                  className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  Generate another key
                </button>
                <button
                  type="button"
                  onClick={handleClose}
                  className="px-4 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
                >
                  Done
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
