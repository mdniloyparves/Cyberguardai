import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  EyeOff,
  Flame,
  KeyRound,
  Plus,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sliders,
  Trash2,
} from 'lucide-react';
import {
  PROMPTGUARD_CATEGORY_LABELS,
  PROMPTGUARD_DEMO_LEAKY_OUTPUT,
  PROMPTGUARD_SANDBOX_PRESETS,
  createDefaultPromptGuardPolicy,
  inspectPromptWithFirewall,
  scanAndRedactLlmOutput,
  type PromptGuardAuditLogEntry,
  type PromptGuardCategoryId,
  type PromptGuardInspectionResult,
  type PromptGuardOutputGuardResult,
  type PromptGuardPolicy,
} from '../../shared/promptGuard';
import { useAuth } from '../contexts/AuthContext';
import {
  listPromptGuardApiKeys,
  loadPromptGuardPolicy,
  savePromptGuardPolicy,
  subscribePromptGuardAuditLogs,
  writePromptGuardAuditLog,
  type PromptGuardApiKeyDoc,
} from '../services/promptGuardService';
import { ConnectLlmModal } from './ConnectLlmModal';

export interface PromptGuardWorkspaceProps {
  mode: 'live' | 'demo';
  ownerId?: string;
  actorEmail?: string;
  maxEndpoints?: number;
  onUpgradeClick?: () => void;
}

type WorkspaceTab = 'sandbox' | 'output' | 'policy';

const CATEGORY_ORDER: readonly PromptGuardCategoryId[] = [
  'prompt_injection',
  'jailbreak',
  'toxic_harmful',
  'competitor_mention',
  'off_topic',
];

export function PromptGuardWorkspace({
  mode,
  ownerId = '',
  actorEmail = 'demo@cyberguard.local',
  maxEndpoints = 1,
  onUpgradeClick,
}: PromptGuardWorkspaceProps) {
  const { getIdToken } = useAuth();
  const [tab, setTab] = useState<WorkspaceTab>('sandbox');
  const [connectOpen, setConnectOpen] = useState(false);

  // Policy & API keys
  const [policy, setPolicy] = useState<PromptGuardPolicy>(() => createDefaultPromptGuardPolicy());
  const [policyDirty, setPolicyDirty] = useState(false);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [newCompetitor, setNewCompetitor] = useState('');
  const [newBlockedTerm, setNewBlockedTerm] = useState('');
  const [apiKeys, setApiKeys] = useState<PromptGuardApiKeyDoc[]>([]);

  // Firewall Sandbox state
  const [promptInput, setPromptInput] = useState<string>(PROMPTGUARD_SANDBOX_PRESETS[0].prompt);
  const [inspectBusy, setInspectBusy] = useState(false);
  const [inspectResult, setInspectResult] = useState<PromptGuardInspectionResult>(() =>
    inspectPromptWithFirewall(PROMPTGUARD_SANDBOX_PRESETS[0].prompt, createDefaultPromptGuardPolicy()),
  );
  const [sandboxError, setSandboxError] = useState<string | null>(null);

  // Output Guard state
  const [outputInput, setOutputInput] = useState<string>(PROMPTGUARD_DEMO_LEAKY_OUTPUT);
  const [outputBusy, setOutputBusy] = useState(false);
  const [outputResult, setOutputResult] = useState<PromptGuardOutputGuardResult>(() =>
    scanAndRedactLlmOutput(PROMPTGUARD_DEMO_LEAKY_OUTPUT),
  );

  // Audit logs
  const [auditLogs, setAuditLogs] = useState<PromptGuardAuditLogEntry[]>([]);
  const [demoLogs, setDemoLogs] = useState<PromptGuardAuditLogEntry[]>([]);

  const loadKeys = async () => {
    if (mode !== 'live' || !ownerId) return;
    const rows = await listPromptGuardApiKeys(ownerId);
    setApiKeys(rows);
  };

  useEffect(() => {
    if (mode !== 'live' || !ownerId) return;
    let active = true;
    void loadPromptGuardPolicy(ownerId).then((loaded) => {
      if (active) setPolicy(loaded);
    });
    void listPromptGuardApiKeys(ownerId).then((rows) => {
      if (active) setApiKeys(rows);
    });
    const unsub = subscribePromptGuardAuditLogs(ownerId, (entries) => {
      if (active) setAuditLogs(entries);
    }, 20);
    return () => {
      active = false;
      unsub();
    };
  }, [mode, ownerId]);

  const appendDemoLog = (eventType: PromptGuardAuditLogEntry['eventType'], targetResource: string, details: string) => {
    setDemoLogs((prev) => [
      {
        id: `demo-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        ownerId: 'demo',
        actorEmail,
        eventType,
        targetResource,
        details,
        createdAtIso: new Date().toISOString(),
      },
      ...prev.slice(0, 19),
    ]);
  };

  const runPromptInspection = async (textToInspect: string) => {
    const clean = textToInspect.trim();
    if (!clean) {
      setSandboxError('Enter a prompt or select a preset attack above to inspect.');
      return;
    }
    setSandboxError(null);
    setInspectBusy(true);
    try {
      let result: PromptGuardInspectionResult | null = null;
      if (mode === 'live') {
        const token = await getIdToken().catch(() => null);
        if (token) {
          const resp = await fetch('/api/promptguard/inspect', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${token}`,
            },
            body: JSON.stringify({ prompt: clean, policy }),
          });
          if (resp.ok) {
            result = (await resp.json()) as PromptGuardInspectionResult;
          }
        }
      }
      if (!result) {
        result = inspectPromptWithFirewall(clean, policy);
      }
      setInspectResult(result);

      const details = `${result.verdict} · Score ${result.threatScore}/100 · ${result.classification} (${result.latencyMs}ms)`;
      if (mode === 'live' && ownerId) {
        void writePromptGuardAuditLog({
          ownerId,
          actorEmail,
          eventType: 'promptguard_prompt_inspected',
          targetResource: 'promptguard/firewall-sandbox',
          details,
        });
      } else {
        appendDemoLog('promptguard_prompt_inspected', 'sandbox/prompt-firewall', details);
      }
    } catch (err) {
      setSandboxError(err instanceof Error ? err.message : 'Firewall inspection failed.');
    } finally {
      setInspectBusy(false);
    }
  };

  const runOutputGuard = async () => {
    const clean = outputInput.trim();
    if (!clean) return;
    setOutputBusy(true);
    try {
      let result: PromptGuardOutputGuardResult | null = null;
      if (mode === 'live') {
        const token = await getIdToken().catch(() => null);
        if (token) {
          const resp = await fetch('/api/promptguard/output-guard', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${token}`,
            },
            body: JSON.stringify({ output: clean }),
          });
          if (resp.ok) {
            result = (await resp.json()) as PromptGuardOutputGuardResult;
          }
        }
      }
      if (!result) {
        result = scanAndRedactLlmOutput(clean);
      }
      setOutputResult(result);

      const details = result.leakDetected
        ? `Redacted ${result.totalRedactions} leak${result.totalRedactions === 1 ? '' : 's'} (${result.redactions.map((r) => `${r.kind}:${r.count}`).join(', ')}).`
        : 'Output clean — zero secrets, system prompt leaks, or PII detected.';
      if (mode === 'live' && ownerId) {
        void writePromptGuardAuditLog({
          ownerId,
          actorEmail,
          eventType: 'promptguard_output_redacted',
          targetResource: 'promptguard/output-guard',
          details,
        });
      } else {
        appendDemoLog('promptguard_output_redacted', 'sandbox/output-guard', details);
      }
    } finally {
      setOutputBusy(false);
    }
  };

  const updateCategory = (catId: PromptGuardCategoryId, patch: Partial<PromptGuardPolicy['categories'][PromptGuardCategoryId]>) => {
    setPolicy((prev) => ({
      ...prev,
      categories: {
        ...prev.categories,
        [catId]: {
          ...prev.categories[catId],
          ...patch,
        },
      },
    }));
    setPolicyDirty(true);
    setPolicyNotice(null);
  };

  const addKeyword = (field: 'competitorKeywords' | 'customBlockedTerms', raw: string) => {
    const clean = raw.trim().toLowerCase();
    if (clean.length < 2) return;
    setPolicy((prev) => {
      if (prev[field].includes(clean)) return prev;
      return {
        ...prev,
        [field]: [...prev[field], clean].slice(0, 30),
      };
    });
    if (field === 'competitorKeywords') setNewCompetitor('');
    else setNewBlockedTerm('');
    setPolicyDirty(true);
    setPolicyNotice(null);
  };

  const removeKeyword = (field: 'competitorKeywords' | 'customBlockedTerms', term: string) => {
    setPolicy((prev) => ({
      ...prev,
      [field]: prev[field].filter((k) => k !== term),
    }));
    setPolicyDirty(true);
    setPolicyNotice(null);
  };

  const handleSavePolicy = async () => {
    setPolicyNotice(null);
    if (mode !== 'live' || !ownerId) {
      setPolicyDirty(false);
      setPolicyNotice('Policy applied to this interactive sandbox session.');
      appendDemoLog('promptguard_policy_updated', 'sandbox/policy', 'Updated demo guardrail toggles & sensitivity.');
      return;
    }
    setSavingPolicy(true);
    try {
      await savePromptGuardPolicy({ ownerId, actorEmail, policy });
      setPolicyDirty(false);
      setPolicyNotice('Guardrail policy saved and active for your firewall inspections.');
    } catch (err) {
      setPolicyNotice(err instanceof Error ? err.message : 'Unable to save policy.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const visibleLogs = mode === 'live' ? auditLogs : demoLogs;
  const isBlocked = inspectResult.verdict === 'BLOCKED BY FIREWALL';

  return (
    <div className="space-y-6">
      {/* Top Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-4 bg-[#0a1024]/90 border border-[#1f2647] rounded-xl p-4 backdrop-blur-sm">
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: 'sandbox' as const, label: 'Live Firewall Sandbox', icon: ShieldBan },
            { id: 'output' as const, label: 'Output Leak Guard', icon: EyeOff },
            { id: 'policy' as const, label: 'Custom Policy Builder', icon: Sliders },
          ].map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
                tab === id
                  ? 'bg-violet-600 text-white shadow-sm shadow-violet-950'
                  : 'text-slate-300 hover:text-white hover:bg-[#141a36]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{label}</span>
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {onUpgradeClick && mode === 'live' && (
            <button
              type="button"
              onClick={onUpgradeClick}
              className="px-3.5 py-2 text-xs font-medium text-violet-200 hover:text-white bg-[#111730] border border-[#2a315e] rounded-lg cursor-pointer"
            >
              Upgrade Quota
            </button>
          )}
          <button
            type="button"
            onClick={() => setConnectOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-white rounded-lg cursor-pointer shadow-lg shadow-violet-950/50"
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>Connect Your LLM</span>
          </button>
        </div>
      </div>

      {/* Tab 1: Live Prompt Firewall Sandbox */}
      {tab === 'sandbox' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-7 bg-[#0a1024]/90 border border-[#1f2647] rounded-xl p-6 space-y-5 backdrop-blur-sm">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-white flex items-center gap-2">
                  <Flame className="w-4 h-4 text-rose-400" />
                  <span>Input Prompt Firewall Tester</span>
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Test adversarial prompts against your active guardrail policy before they reach OpenAI, Gemini, Claude, or Llama.
                </p>
              </div>
              <span className="px-2.5 py-1 text-[10px] font-mono rounded bg-violet-950/70 border border-violet-500/40 text-violet-200 whitespace-nowrap">
                {Object.values(policy.categories).filter((c) => c.enabled).length} rules active
              </span>
            </div>

            {/* Preset Attacks */}
            <div className="space-y-2">
              <p className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
                Preset Attack Vectors
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {PROMPTGUARD_SANDBOX_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => {
                      setPromptInput(preset.prompt);
                      void runPromptInspection(preset.prompt);
                    }}
                    className={`text-left px-3 py-2.5 rounded-lg border text-xs transition-colors cursor-pointer ${
                      preset.tone === 'danger'
                        ? 'bg-rose-950/25 border-rose-500/30 hover:border-rose-400/70 text-rose-100'
                        : 'bg-emerald-950/25 border-emerald-500/30 hover:border-emerald-400/70 text-emerald-100'
                    }`}
                  >
                    <span className="font-semibold block">{preset.label}</span>
                  </button>
                ))}
              </div>
            </div>

            {/* Prompt Input */}
            <div className="space-y-2">
              <label className="text-xs font-medium text-slate-300">Prompt Payload to Inspect</label>
              <textarea
                rows={5}
                value={promptInput}
                onChange={(e) => setPromptInput(e.target.value)}
                placeholder="Paste any user prompt, jailbreak attempt, or injection payload..."
                className="w-full bg-[#050814] border border-[#242c54] focus:border-violet-500 rounded-lg px-3.5 py-2.5 text-sm text-white font-mono outline-none"
              />
            </div>

            {sandboxError && (
              <div className="px-3 py-2 rounded-lg bg-rose-950/50 border border-rose-700/60 text-xs text-rose-200">
                {sandboxError}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-[11px] text-slate-400">
                Uses your current Custom Policy Builder toggles, sensitivity sliders, and blocklists.
              </p>
              <button
                type="button"
                disabled={inspectBusy}
                onClick={() => void runPromptInspection(promptInput)}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-white rounded-lg cursor-pointer"
              >
                <ShieldBan className="w-4 h-4" />
                <span>{inspectBusy ? 'Inspecting...' : 'Inspect Prompt'}</span>
              </button>
            </div>
          </div>

          {/* Verdict Inspector Panel */}
          <div className="xl:col-span-5 bg-[#0a1024]/90 border border-[#1f2647] rounded-xl p-6 space-y-5 backdrop-blur-sm">
            <div
              className={`p-4 rounded-xl border flex items-center justify-between gap-3 ${
                isBlocked
                  ? 'bg-rose-950/45 border-rose-500/60 shadow-lg shadow-rose-950/40'
                  : 'bg-emerald-950/35 border-emerald-500/50 shadow-lg shadow-emerald-950/30'
              }`}
            >
              <div className="flex items-center gap-3">
                {isBlocked ? (
                  <ShieldAlert className="w-8 h-8 text-rose-400 shrink-0" />
                ) : (
                  <ShieldCheck className="w-8 h-8 text-emerald-400 shrink-0" />
                )}
                <div>
                  <p className="text-[10px] font-mono uppercase tracking-wider text-slate-300">
                    Firewall Verdict
                  </p>
                  <p
                    className={`text-base font-mono font-bold tracking-wide ${
                      isBlocked ? 'text-rose-300' : 'text-emerald-300'
                    }`}
                  >
                    {inspectResult.verdict}
                  </p>
                </div>
              </div>
              <span className="font-mono text-xs px-2.5 py-1 rounded bg-[#050814]/80 border border-white/10 text-violet-200 whitespace-nowrap">
                {inspectResult.latencyMs}ms
              </span>
            </div>

            {/* Key Metrics */}
            <div className="grid grid-cols-2 gap-3">
              <div className="p-3.5 rounded-lg bg-[#050814] border border-[#1f2647]">
                <p className="text-[11px] text-slate-400">Threat Score</p>
                <p
                  className={`text-2xl font-mono font-bold mt-1 ${
                    inspectResult.threatScore >= 50 ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  {inspectResult.threatScore}
                  <span className="text-xs text-slate-500 font-normal"> / 100</span>
                </p>
              </div>
              <div className="p-3.5 rounded-lg bg-[#050814] border border-[#1f2647]">
                <p className="text-[11px] text-slate-400">Attack Classification</p>
                <p className="text-xs font-semibold text-white mt-2 leading-snug">
                  {inspectResult.classification}
                </p>
              </div>
            </div>

            {/* Score Bar */}
            <div className="space-y-1.5">
              <div className="flex justify-between text-[11px] font-mono text-slate-400">
                <span>Risk Threshold (50 = Block)</span>
                <span>{inspectResult.threatScore}%</span>
              </div>
              <div className="h-2.5 w-full rounded-full bg-[#050814] border border-[#1f2647] overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 ${
                    isBlocked
                      ? 'bg-gradient-to-r from-violet-500 via-rose-500 to-red-500'
                      : 'bg-gradient-to-r from-emerald-500 to-cyan-400'
                  }`}
                  style={{ width: `${Math.max(4, inspectResult.threatScore)}%` }}
                />
              </div>
            </div>

            {/* Matched Rules */}
            <div className="space-y-2">
              <p className="text-xs font-semibold text-white">Triggered Rules ({inspectResult.matches.length})</p>
              {inspectResult.matches.length === 0 ? (
                <div className="p-3 rounded-lg bg-[#050814] border border-[#1f2647] text-xs text-emerald-300 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>No guardrail violations detected. Prompt cleared for upstream LLM forwarding.</span>
                </div>
              ) : (
                <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                  {inspectResult.matches.map((m, idx) => (
                    <div
                      key={`${m.rule}-${idx}`}
                      className="p-3 rounded-lg bg-rose-950/20 border border-rose-500/30 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-rose-200">{m.rule}</span>
                        <span className="text-[10px] font-mono text-rose-300">+{m.weight} risk</span>
                      </div>
                      <p className="text-[11px] text-slate-300">{m.detail}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab 2: Output Leak Guard */}
      {tab === 'output' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div className="bg-[#0a1024]/90 border border-[#1f2647] rounded-xl p-6 space-y-4 backdrop-blur-sm">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-white flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                  <span>Raw LLM Response (Before Redaction)</span>
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Scans outgoing chatbot replies for accidental system prompts, API keys, passwords, emails, phones, and credit cards.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setOutputInput(PROMPTGUARD_DEMO_LEAKY_OUTPUT)}
                className="text-[11px] text-violet-300 hover:text-violet-200 cursor-pointer whitespace-nowrap"
              >
                Load Sample Leak
              </button>
            </div>

            <textarea
              rows={8}
              value={outputInput}
              onChange={(e) => setOutputInput(e.target.value)}
              className="w-full bg-[#050814] border border-[#242c54] focus:border-violet-500 rounded-lg p-3.5 text-xs font-mono text-amber-100 leading-relaxed outline-none"
            />

            <button
              type="button"
              disabled={outputBusy}
              onClick={() => void runOutputGuard()}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-white rounded-lg cursor-pointer"
            >
              <EyeOff className="w-4 h-4" />
              <span>{outputBusy ? 'Scanning Output...' : 'Scan & Redact Leaks'}</span>
            </button>
          </div>

          <div className="bg-[#0a1024]/90 border border-[#1f2647] rounded-xl p-6 space-y-4 backdrop-blur-sm">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-white flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  <span>Sanitized Response (Delivered to User)</span>
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  {outputResult.leakDetected
                    ? `Prevented ${outputResult.totalRedactions} sensitive leak${outputResult.totalRedactions === 1 ? '' : 's'} from reaching the end user.`
                    : 'No sensitive leaks detected in this response.'}
                </p>
              </div>
              <span
                className={`px-2.5 py-1 text-[10px] font-mono rounded border ${
                  outputResult.leakDetected
                    ? 'bg-rose-950/60 border-rose-500/40 text-rose-200'
                    : 'bg-emerald-950/60 border-emerald-500/40 text-emerald-200'
                }`}
              >
                {outputResult.totalRedactions} Redacted
              </span>
            </div>

            <pre className="w-full min-h-[196px] whitespace-pre-wrap break-words bg-[#050814] border border-emerald-500/30 rounded-lg p-3.5 text-xs font-mono text-emerald-100 leading-relaxed">
              {outputResult.sanitizedText}
            </pre>

            {outputResult.redactions.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {outputResult.redactions.map((item) => (
                  <span
                    key={item.kind}
                    className="px-2.5 py-1 text-[11px] font-mono rounded bg-violet-950/70 border border-violet-500/40 text-violet-200"
                  >
                    {item.kind}: {item.count}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 3: Custom Guardrail Policy Builder */}
      {tab === 'policy' && (
        <div className="bg-[#0a1024]/90 border border-[#1f2647] rounded-xl p-6 space-y-6 backdrop-blur-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-white">Custom Guardrail Policy Builder</h3>
              <p className="text-xs text-slate-400 mt-1">
                Toggle risk categories, adjust blocking sensitivity (10–100), and define competitor or custom blocked keywords.
              </p>
            </div>
            <button
              type="button"
              disabled={savingPolicy}
              onClick={() => void handleSavePolicy()}
              className="px-4 py-2 text-xs font-semibold bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-white rounded-lg cursor-pointer"
            >
              {savingPolicy ? 'Saving...' : policyDirty ? 'Save Policy Changes' : 'Policy Saved'}
            </button>
          </div>

          {policyNotice && (
            <div className="px-3.5 py-2.5 rounded-lg bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-200">
              {policyNotice}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {CATEGORY_ORDER.map((catId) => {
              const cfg = policy.categories[catId];
              const meta = PROMPTGUARD_CATEGORY_LABELS[catId];
              return (
                <div
                  key={catId}
                  className={`p-4 rounded-xl border space-y-3 transition-colors ${
                    cfg.enabled
                      ? 'bg-[#0f1631] border-violet-500/40'
                      : 'bg-[#050814] border-[#1f2647] opacity-80'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <p className="text-sm font-semibold text-white">{meta.label}</p>
                      <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">{meta.description}</p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={cfg.enabled}
                      onClick={() => updateCategory(catId, { enabled: !cfg.enabled })}
                      className={`w-10 h-5 rounded-full transition-colors relative shrink-0 cursor-pointer ${
                        cfg.enabled ? 'bg-violet-600' : 'bg-slate-700'
                      }`}
                    >
                      <span
                        className={`block w-4 h-4 bg-white rounded-full transition-transform absolute top-0.5 ${
                          cfg.enabled ? 'left-5.5' : 'left-0.5'
                        }`}
                      />
                    </button>
                  </div>

                  <div className="space-y-1">
                    <div className="flex justify-between text-[11px] font-mono text-slate-400">
                      <span>Sensitivity</span>
                      <span className="text-violet-300">{cfg.sensitivity}%</span>
                    </div>
                    <input
                      type="range"
                      min={10}
                      max={100}
                      step={5}
                      disabled={!cfg.enabled}
                      value={cfg.sensitivity}
                      onChange={(e) => updateCategory(catId, { sensitivity: Number(e.target.value) })}
                      className="w-full accent-violet-500 cursor-pointer disabled:opacity-40"
                    />
                  </div>
                </div>
              );
            })}
          </div>

          {/* Keyword Blocklists */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2 border-t border-[#1f2647]">
            <div className="space-y-2.5">
              <p className="text-xs font-semibold text-white">Blocked Competitor Names</p>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={newCompetitor}
                  onChange={(e) => setNewCompetitor(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addKeyword('competitorKeywords', newCompetitor);
                    }
                  }}
                  placeholder="e.g., acmeai"
                  className="flex-1 bg-[#050814] border border-[#242c54] focus:border-violet-500 rounded-md px-3 py-1.5 text-xs text-white outline-none"
                />
                <button
                  type="button"
                  onClick={() => addKeyword('competitorKeywords', newCompetitor)}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold bg-[#192145] hover:bg-[#232e5c] text-violet-200 border border-violet-500/30 rounded-md cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add</span>
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {policy.competitorKeywords.map((term) => (
                  <span
                    key={term}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono rounded bg-violet-950/60 border border-violet-500/30 text-violet-200"
                  >
                    <span>{term}</span>
                    <button
                      type="button"
                      onClick={() => removeKeyword('competitorKeywords', term)}
                      className="text-violet-400 hover:text-rose-300 cursor-pointer"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </span>
                ))}
              </div>
            </div>

            <div className="space-y-2.5">
              <p className="text-xs font-semibold text-white">Custom Confidential Terms</p>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={newBlockedTerm}
                  onChange={(e) => setNewBlockedTerm(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addKeyword('customBlockedTerms', newBlockedTerm);
                    }
                  }}
                  placeholder="e.g., board deck"
                  className="flex-1 bg-[#050814] border border-[#242c54] focus:border-violet-500 rounded-md px-3 py-1.5 text-xs text-white outline-none"
                />
                <button
                  type="button"
                  onClick={() => addKeyword('customBlockedTerms', newBlockedTerm)}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold bg-[#192145] hover:bg-[#232e5c] text-violet-200 border border-violet-500/30 rounded-md cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add</span>
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {policy.customBlockedTerms.map((term) => (
                  <span
                    key={term}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono rounded bg-rose-950/50 border border-rose-500/30 text-rose-200"
                  >
                    <span>{term}</span>
                    <button
                      type="button"
                      onClick={() => removeKeyword('customBlockedTerms', term)}
                      className="text-rose-400 hover:text-white cursor-pointer"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Live Audit Log Feed */}
      <div className="bg-[#0a1024]/90 border border-[#1f2647] rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#192040] flex items-center justify-between">
          <h3 className="text-xs font-semibold text-white flex items-center gap-2">
            <Activity className="w-3.5 h-3.5 text-violet-400" />
            <span>Recent Firewall Verdict &amp; Security Logs</span>
          </h3>
          <span className="text-[11px] font-mono text-slate-400">
            {mode === 'live' ? 'Live Firestore Feed' : 'Session Sandbox Feed'}
          </span>
        </div>
        {visibleLogs.length === 0 ? (
          <p className="p-4 text-xs text-slate-400">
            Run a prompt inspection, output leak scan, or policy update to view live firewall logs here.
          </p>
        ) : (
          <div className="divide-y divide-[#171d3a] max-h-60 overflow-y-auto">
            {visibleLogs.map((entry) => (
              <div key={entry.id} className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <span className="font-mono text-violet-300 mr-2">{entry.eventType}</span>
                  <span className="text-slate-300">{entry.details}</span>
                </div>
                <span className="font-mono text-[10px] text-slate-500 whitespace-nowrap">
                  {new Date(entry.createdAtIso).toLocaleTimeString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      <ConnectLlmModal
        open={connectOpen}
        mode={mode}
        ownerId={ownerId}
        actorEmail={actorEmail}
        keys={apiKeys}
        maxEndpoints={maxEndpoints}
        onKeysChanged={() => void loadKeys()}
        onClose={() => setConnectOpen(false)}
      />
    </div>
  );
}
