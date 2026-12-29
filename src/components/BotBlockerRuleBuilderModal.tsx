import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  Check,
  Code2,
  Copy,
  FlaskConical,
  Gauge,
  Globe,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  BOTBLOCKER_CUSTOM_RULE_TEMPLATES,
  BOTBLOCKER_UA_OPERATORS,
  BOTBLOCKER_WINDOW_OPTIONS,
  buildCustomRuleExpression,
  parseCustomRuleExpression,
  testCustomRule,
  validateAndBuildCustomRule,
  type BotBlockerCustomRule,
  type BotBlockerCustomRuleAction,
  type BotBlockerCustomRuleDraft,
  type BotBlockerCustomRuleType,
  type BotBlockerUserAgentOperator,
} from '../../shared/botBlocker';

export interface BotBlockerRuleBuilderModalProps {
  open: boolean;
  editingRule?: BotBlockerCustomRule | null;
  onClose: () => void;
  onSave: (rule: BotBlockerCustomRule) => void | Promise<void>;
}

const DEFAULT_DRAFT: BotBlockerCustomRuleDraft = {
  name: '',
  type: 'ip_rate_limit',
  enabled: true,
  action: 'Rate-Limit',
  pathPattern: '/api/v1/auth/login',
  ipPattern: '0.0.0.0/0',
  threshold: 60,
  windowSeconds: 60,
  uaOperator: 'contains',
  uaPattern: 'HeadlessChrome',
  caseInsensitive: true,
};

function draftFromRule(rule: BotBlockerCustomRule): BotBlockerCustomRuleDraft {
  return {
    id: rule.id,
    name: rule.name,
    type: rule.type,
    enabled: rule.enabled,
    action: rule.action,
    pathPattern: rule.pathPattern || '*',
    ipPattern: rule.ipPattern || '0.0.0.0/0',
    threshold: rule.threshold ?? 60,
    windowSeconds: rule.windowSeconds ?? 60,
    uaOperator: rule.uaOperator || 'contains',
    uaPattern: rule.uaPattern || '',
    caseInsensitive: rule.caseInsensitive !== false,
  };
}

export function BotBlockerRuleBuilderModal({
  open,
  editingRule,
  onClose,
  onSave,
}: BotBlockerRuleBuilderModalProps) {
  const [editorMode, setEditorMode] = useState<'visual' | 'expression'>('visual');
  const [draft, setDraft] = useState<BotBlockerCustomRuleDraft>(DEFAULT_DRAFT);
  const [expressionText, setExpressionText] = useState('');
  const [copiedExpr, setCopiedExpr] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  // Live expression tester state
  const [sampleIp, setSampleIp] = useState('194.26.135.82');
  const [samplePath, setSamplePath] = useState('/api/v1/auth/login');
  const [sampleRate, setSampleRate] = useState(140);
  const [sampleUa, setSampleUa] = useState(
    'Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/121.0 python-requests/2.31',
  );

  useEffect(() => {
    if (!open) return;
    const initial = editingRule ? draftFromRule(editingRule) : { ...DEFAULT_DRAFT };
    setDraft(initial);
    setExpressionText(buildCustomRuleExpression(initial));
    setEditorMode('visual');
    setSaveError(null);
    setSaving(false);
  }, [open, editingRule]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  // Keep expression synchronized when editing via visual controls
  const visualExpression = useMemo(
    () =>
      buildCustomRuleExpression({
        type: draft.type,
        action: draft.action,
        pathPattern: draft.pathPattern,
        ipPattern: draft.ipPattern,
        threshold: draft.threshold,
        windowSeconds: draft.windowSeconds,
        uaOperator: draft.uaOperator,
        uaPattern: draft.uaPattern,
        caseInsensitive: draft.caseInsensitive,
      }),
    [draft],
  );

  const parsedExpr = useMemo(() => {
    if (editorMode !== 'expression') return null;
    return parseCustomRuleExpression(expressionText);
  }, [editorMode, expressionText]);

  // Active rule payload used for live testing
  const activeTestCandidate = useMemo(() => {
    if (editorMode === 'expression') {
      if (parsedExpr && parsedExpr.ok) return parsedExpr.draft;
      return null;
    }
    return draft;
  }, [editorMode, parsedExpr, draft]);

  const testResult = useMemo(() => {
    if (!activeTestCandidate) return null;
    return testCustomRule(activeTestCandidate, {
      ip: sampleIp,
      path: samplePath,
      userAgent: sampleUa,
      requestsInWindow: sampleRate,
    });
  }, [activeTestCandidate, sampleIp, samplePath, sampleUa, sampleRate]);

  if (!open) return null;

  const switchMode = (nextMode: 'visual' | 'expression') => {
    setSaveError(null);
    if (nextMode === 'expression') {
      setExpressionText(visualExpression);
      setEditorMode('expression');
    } else {
      if (parsedExpr && parsedExpr.ok) {
        setDraft((prev) => ({ ...prev, ...parsedExpr.draft }));
      }
      setEditorMode('visual');
    }
  };

  const applyTemplate = (tpl: BotBlockerCustomRuleDraft) => {
    const next = { ...tpl, id: draft.id };
    setDraft(next);
    setExpressionText(buildCustomRuleExpression(next));
    setSamplePath(tpl.pathPattern === '*' ? '/api/v1/auth/login' : tpl.pathPattern.replace('*', 'products'));
    if (tpl.type === 'ip_rate_limit') {
      setSampleIp(tpl.ipPattern.includes('194.26') ? '194.26.135.82' : '203.0.113.14');
      setSampleRate(tpl.threshold + 40);
    } else if (tpl.uaPattern.toLowerCase().includes('headless')) {
      setSampleUa('Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/121.0');
    } else {
      setSampleUa('python-requests/2.31.0');
    }
    setSaveError(null);
  };

  const handleCopyExpr = () => {
    const text = editorMode === 'expression' ? expressionText : visualExpression;
    void navigator.clipboard?.writeText(text);
    setCopiedExpr(true);
    window.setTimeout(() => setCopiedExpr(false), 1600);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaveError(null);

    let candidateDraft: BotBlockerCustomRuleDraft = draft;
    if (editorMode === 'expression') {
      const parsed = parseCustomRuleExpression(expressionText);
      if (!parsed.ok) {
        setSaveError(parsed.error);
        return;
      }
      candidateDraft = { ...draft, ...parsed.draft };
    }

    const validated = validateAndBuildCustomRule(candidateDraft);
    if (!validated.ok) {
      setSaveError(validated.error);
      return;
    }

    setSaving(true);
    try {
      await onSave(validated.rule);
      onClose();
    } catch {
      setSaveError('Unable to save rule right now. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  const actionColor = (action: 'Allow' | BotBlockerCustomRuleAction) => {
    if (action === 'Block') return 'text-[#EF4444]';
    if (action === 'Challenge') return 'text-amber-400';
    if (action === 'Rate-Limit') return 'text-[#06B6D4]';
    return 'text-[#10B981]';
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="bb-rule-builder-title"
        className="w-full max-w-3xl max-h-[90vh] flex flex-col bg-[#111827] border border-cyan-500/40 rounded-xl shadow-[0_0_50px_rgba(6,182,212,0.18)] text-slate-100 overflow-hidden"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 px-6 py-4 bg-[#090D16] border-b border-slate-800 shrink-0">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-[#06B6D4] text-xs font-mono uppercase tracking-wider">
              <SlidersHorizontal className="w-3.5 h-3.5" />
              <span>Interactive Firewall Rule Builder</span>
            </div>
            <h2 id="bb-rule-builder-title" className="text-base font-semibold text-white">
              {editingRule ? 'Edit Custom Mitigation Rule' : 'Create Custom IP / User-Agent Rule'}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close rule builder modal"
            className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scrollable Content */}
        <form onSubmit={(e) => void handleSubmit(e)} className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
          {/* Quick Templates */}
          <div className="space-y-2">
            <span className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Starter Templates
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
              {BOTBLOCKER_CUSTOM_RULE_TEMPLATES.map((tpl) => (
                <button
                  key={tpl.name}
                  type="button"
                  onClick={() => applyTemplate(tpl)}
                  className="text-left p-2.5 rounded-lg bg-[#090D16] border border-slate-800 hover:border-[#06B6D4]/60 transition-colors cursor-pointer space-y-0.5"
                >
                  <p className="text-[10px] font-mono text-[#06B6D4]">
                    {tpl.type === 'ip_rate_limit' ? 'IP Rate-Limit' : 'User-Agent'}
                  </p>
                  <p className="text-xs font-medium text-white truncate">{tpl.name}</p>
                </button>
              ))}
            </div>
          </div>

          {/* Rule Name + Mode Switcher + Enable Toggle */}
          <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
            <div className="md:col-span-6 space-y-1.5">
              <label
                htmlFor="bb-rule-name"
                className="block text-[11px] font-mono uppercase text-slate-400"
              >
                Rule Name
              </label>
              <input
                id="bb-rule-name"
                type="text"
                maxLength={80}
                value={draft.name}
                onChange={(e) => setDraft((prev) => ({ ...prev, name: e.target.value }))}
                placeholder="e.g., Strict API Login Rate Cap"
                className="w-full px-3 py-2 text-xs bg-[#090D16] border border-slate-700 rounded-md text-white outline-none focus:border-[#06B6D4]"
              />
            </div>

            <div className="md:col-span-4 space-y-1.5">
              <span className="block text-[11px] font-mono uppercase text-slate-400">
                Editor Mode
              </span>
              <div className="grid grid-cols-2 p-0.5 rounded-md bg-[#090D16] border border-slate-800">
                <button
                  type="button"
                  onClick={() => switchMode('visual')}
                  className={`py-1.5 text-[11px] font-medium rounded transition-colors cursor-pointer ${
                    editorMode === 'visual'
                      ? 'bg-[#06B6D4] text-[#090D16]'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Visual Builder
                </button>
                <button
                  type="button"
                  onClick={() => switchMode('expression')}
                  className={`py-1.5 text-[11px] font-medium rounded transition-colors cursor-pointer ${
                    editorMode === 'expression'
                      ? 'bg-[#06B6D4] text-[#090D16]'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Expression
                </button>
              </div>
            </div>

            <div className="md:col-span-2 flex items-center justify-between md:justify-end gap-2 pb-1.5">
              <span className="text-xs text-slate-300">Enabled</span>
              <button
                type="button"
                role="switch"
                aria-checked={draft.enabled}
                aria-label="Enable custom rule"
                onClick={() => setDraft((prev) => ({ ...prev, enabled: !prev.enabled }))}
                className={`relative inline-flex h-6 w-11 shrink-0 rounded-full transition-colors cursor-pointer ${
                  draft.enabled ? 'bg-[#10B981]' : 'bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform mt-0.5 ${
                    draft.enabled ? 'translate-x-5.5' : 'translate-x-0.5'
                  }`}
                />
              </button>
            </div>
          </div>

          {/* Visual Builder Controls */}
          {editorMode === 'visual' ? (
            <div className="p-4 rounded-lg bg-[#090D16] border border-slate-800 space-y-4">
              {/* Rule Type Tabs */}
              <div className="grid grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() =>
                    setDraft((prev) => ({
                      ...prev,
                      type: 'ip_rate_limit' as BotBlockerCustomRuleType,
                      action: prev.type === 'ip_rate_limit' ? prev.action : 'Rate-Limit',
                    }))
                  }
                  className={`flex items-center gap-2.5 p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                    draft.type === 'ip_rate_limit'
                      ? 'border-[#06B6D4] bg-cyan-500/10 text-white'
                      : 'border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <Gauge className="w-4 h-4 text-[#06B6D4] shrink-0" />
                  <div>
                    <p className="text-xs font-semibold">IP Rate-Limiting</p>
                    <p className="text-[10px] text-slate-400">Cap requests per IP/CIDR window</p>
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    setDraft((prev) => ({
                      ...prev,
                      type: 'user_agent_block' as BotBlockerCustomRuleType,
                      action: prev.type === 'user_agent_block' ? prev.action : 'Block',
                    }))
                  }
                  className={`flex items-center gap-2.5 p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                    draft.type === 'user_agent_block'
                      ? 'border-[#EF4444] bg-red-500/10 text-white'
                      : 'border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <Globe className="w-4 h-4 text-[#EF4444] shrink-0" />
                  <div>
                    <p className="text-xs font-semibold">User-Agent Blocking</p>
                    <p className="text-[10px] text-slate-400">Match bot headers &amp; globs</p>
                  </div>
                </button>
              </div>

              {draft.type === 'ip_rate_limit' ? (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="bb-ip-pattern"
                      className="block text-[11px] font-mono text-slate-400"
                    >
                      IP / CIDR / Wildcard
                    </label>
                    <input
                      id="bb-ip-pattern"
                      type="text"
                      value={draft.ipPattern}
                      onChange={(e) => setDraft((prev) => ({ ...prev, ipPattern: e.target.value }))}
                      placeholder="0.0.0.0/0 or 194.26.135.0/24"
                      className="w-full px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="bb-threshold"
                      className="block text-[11px] font-mono text-slate-400"
                    >
                      Max Requests
                    </label>
                    <input
                      id="bb-threshold"
                      type="number"
                      min={1}
                      max={100000}
                      value={draft.threshold}
                      onChange={(e) =>
                        setDraft((prev) => ({ ...prev, threshold: Number(e.target.value) }))
                      }
                      className="w-full px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="bb-window"
                      className="block text-[11px] font-mono text-slate-400"
                    >
                      Time Window
                    </label>
                    <select
                      id="bb-window"
                      value={draft.windowSeconds}
                      onChange={(e) =>
                        setDraft((prev) => ({ ...prev, windowSeconds: Number(e.target.value) }))
                      }
                      className="w-full px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
                    >
                      {BOTBLOCKER_WINDOW_OPTIONS.map((w) => (
                        <option key={w.seconds} value={w.seconds}>
                          {w.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                    <div className="sm:col-span-4 space-y-1.5">
                      <label
                        htmlFor="bb-ua-op"
                        className="block text-[11px] font-mono text-slate-400"
                      >
                        Operator
                      </label>
                      <select
                        id="bb-ua-op"
                        value={draft.uaOperator}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            uaOperator: e.target.value as BotBlockerUserAgentOperator,
                          }))
                        }
                        className="w-full px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
                      >
                        {BOTBLOCKER_UA_OPERATORS.map((op) => (
                          <option key={op.value} value={op.value}>
                            {op.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="sm:col-span-8 space-y-1.5">
                      <label
                        htmlFor="bb-ua-pattern"
                        className="block text-[11px] font-mono text-slate-400"
                      >
                        User-Agent Pattern
                      </label>
                      <input
                        id="bb-ua-pattern"
                        type="text"
                        maxLength={140}
                        value={draft.uaPattern}
                        onChange={(e) =>
                          setDraft((prev) => ({ ...prev, uaPattern: e.target.value }))
                        }
                        placeholder="e.g., *HeadlessChrome* or python-requests"
                        className="w-full px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="text-slate-400">
                      {BOTBLOCKER_UA_OPERATORS.find((o) => o.value === draft.uaOperator)?.hint}
                    </span>
                    <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={draft.caseInsensitive}
                        onChange={(e) =>
                          setDraft((prev) => ({ ...prev, caseInsensitive: e.target.checked }))
                        }
                        className="rounded border-slate-700 bg-[#111827] accent-[#06B6D4]"
                      />
                      <span>Case-insensitive match</span>
                    </label>
                  </div>
                </div>
              )}

              {/* Shared Path & Action Row */}
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 pt-1 border-t border-slate-800/80">
                <div className="sm:col-span-7 space-y-1.5">
                  <label
                    htmlFor="bb-path-pattern"
                    className="block text-[11px] font-mono text-slate-400"
                  >
                    Target Endpoint Path (supports * wildcard)
                  </label>
                  <input
                    id="bb-path-pattern"
                    type="text"
                    maxLength={120}
                    value={draft.pathPattern}
                    onChange={(e) => setDraft((prev) => ({ ...prev, pathPattern: e.target.value }))}
                    placeholder="/api/* or /api/v1/auth/login or *"
                    className="w-full px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
                  />
                </div>
                <div className="sm:col-span-5 space-y-1.5">
                  <label
                    htmlFor="bb-action"
                    className="block text-[11px] font-mono text-slate-400"
                  >
                    Mitigation Action
                  </label>
                  <select
                    id="bb-action"
                    value={draft.action}
                    onChange={(e) =>
                      setDraft((prev) => ({
                        ...prev,
                        action: e.target.value as BotBlockerCustomRuleAction,
                      }))
                    }
                    className="w-full px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
                  >
                    <option value="Rate-Limit">Rate-Limit (429)</option>
                    <option value="Challenge">Challenge (JS/PoW)</option>
                    <option value="Block">Block (403 Forbidden)</option>
                  </select>
                </div>
              </div>
            </div>
          ) : (
            /* Direct Expression Editor */
            <div className="p-4 rounded-lg bg-[#090D16] border border-slate-800 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="bb-raw-expression"
                  className="inline-flex items-center gap-1.5 text-[11px] font-mono uppercase text-[#06B6D4]"
                >
                  <Code2 className="w-3.5 h-3.5" />
                  <span>BotBlocker Rule Expression</span>
                </label>
                {parsedExpr && (
                  <span
                    className={`text-[11px] font-mono ${
                      parsedExpr.ok ? 'text-[#10B981]' : 'text-[#EF4444]'
                    }`}
                  >
                    {parsedExpr.ok ? 'Valid expression' : 'Syntax error'}
                  </span>
                )}
              </div>
              <textarea
                id="bb-raw-expression"
                rows={3}
                maxLength={360}
                value={expressionText}
                onChange={(e) => setExpressionText(e.target.value)}
                spellCheck={false}
                placeholder='ip.src in 0.0.0.0/0 and http.path eq "/api/*" and rate(60s) > 100 -> Rate-Limit'
                className="w-full px-3 py-2.5 text-xs bg-[#111827] border border-slate-700 rounded-md text-cyan-200 font-mono leading-relaxed outline-none focus:border-[#06B6D4] resize-none"
              />
              {parsedExpr && !parsedExpr.ok && (
                <p className="text-[11px] text-[#EF4444] flex items-start gap-1.5">
                  <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                  <span>{parsedExpr.error}</span>
                </p>
              )}
              <div className="text-[10px] font-mono text-slate-400 space-y-1 bg-[#111827] border border-slate-800 rounded p-2.5">
                <p className="text-slate-300">Supported syntax:</p>
                <p>
                  IP Rate-Limit:{' '}
                  <span className="text-cyan-300">
                    ip.src in &lt;IP|CIDR|*&gt; and http.path eq &quot;/api/*&quot; and rate(60s)
                    &gt; 100 -&gt; Rate-Limit
                  </span>
                </p>
                <p>
                  User-Agent:{' '}
                  <span className="text-cyan-300">
                    http.user_agent &lt;contains|wildcard|starts_with|equals&gt; &quot;curl/&quot;
                    [case-sensitive]? and http.path eq &quot;*&quot; -&gt; Block
                  </span>
                </p>
              </div>
            </div>
          )}

          {/* Live Expression Preview (Visual Mode) */}
          {editorMode === 'visual' && (
            <div className="p-3.5 rounded-lg bg-[#090D16] border border-cyan-500/25 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                  Generated Expression
                </span>
                <button
                  type="button"
                  onClick={handleCopyExpr}
                  className="inline-flex items-center gap-1 text-[11px] font-mono text-[#06B6D4] hover:text-cyan-300 cursor-pointer"
                >
                  {copiedExpr ? (
                    <>
                      <Check className="w-3 h-3 text-[#10B981]" />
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
              <pre className="text-xs font-mono text-cyan-200 whitespace-pre-wrap break-all">
                {visualExpression}
              </pre>
            </div>
          )}

          {/* Interactive Rule Expression Test Bench */}
          <div className="p-4 rounded-lg bg-[#090D16] border border-slate-800 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-white">
                <FlaskConical className="w-4 h-4 text-[#10B981]" />
                <span>Live Expression Test Bench</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">
                Deterministic zero-ReDoS evaluation
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div className="space-y-1">
                <label className="block text-[10px] font-mono text-slate-400">Sample IP</label>
                <input
                  type="text"
                  value={sampleIp}
                  onChange={(e) => setSampleIp(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs bg-[#111827] border border-slate-700 rounded text-white font-mono outline-none focus:border-[#06B6D4]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[10px] font-mono text-slate-400">Request Path</label>
                <input
                  type="text"
                  value={samplePath}
                  onChange={(e) => setSamplePath(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs bg-[#111827] border border-slate-700 rounded text-white font-mono outline-none focus:border-[#06B6D4]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[10px] font-mono text-slate-400">
                  Requests in Window
                </label>
                <input
                  type="number"
                  min={0}
                  max={100000}
                  value={sampleRate}
                  onChange={(e) => setSampleRate(Number(e.target.value))}
                  className="w-full px-2.5 py-1.5 text-xs bg-[#111827] border border-slate-700 rounded text-white font-mono outline-none focus:border-[#06B6D4]"
                />
              </div>
            </div>

            <div className="space-y-1">
              <label className="block text-[10px] font-mono text-slate-400">
                Sample User-Agent Header
              </label>
              <input
                type="text"
                value={sampleUa}
                onChange={(e) => setSampleUa(e.target.value)}
                className="w-full px-2.5 py-1.5 text-xs bg-[#111827] border border-slate-700 rounded text-white font-mono outline-none focus:border-[#06B6D4]"
              />
            </div>

            {testResult ? (
              <div
                className={`p-3 rounded-md border flex items-start justify-between gap-3 text-xs ${
                  testResult.matched
                    ? 'bg-red-500/10 border-[#EF4444]/40'
                    : 'bg-emerald-500/10 border-[#10B981]/40'
                }`}
              >
                <div className="flex items-start gap-2">
                  {testResult.matched ? (
                    <ShieldAlert className="w-4 h-4 text-[#EF4444] shrink-0 mt-0.5" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-[#10B981] shrink-0 mt-0.5" />
                  )}
                  <div className="space-y-0.5">
                    <p className="font-semibold text-white">
                      {testResult.matched ? 'Rule Matched' : 'No Match — Traffic Allowed'}
                    </p>
                    <p className="text-[11px] text-slate-300">{testResult.reason}</p>
                  </div>
                </div>
                <span className={`font-mono font-semibold shrink-0 ${actionColor(testResult.action)}`}>
                  {testResult.action.toUpperCase()}
                </span>
              </div>
            ) : (
              <p className="text-[11px] text-slate-400 font-mono">
                Fix the expression syntax error above to run the live test bench.
              </p>
            )}
          </div>

          {saveError && (
            <div className="p-3 rounded-md bg-red-500/10 border border-[#EF4444]/40 text-xs text-[#EF4444] flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{saveError}</span>
            </div>
          )}

          {/* Footer Actions */}
          <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-white bg-[#090D16] hover:bg-slate-800 border border-slate-700 rounded-md transition-colors cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving || (editorMode === 'expression' && Boolean(parsedExpr && !parsedExpr.ok))}
              className="px-4 py-2 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md transition-colors cursor-pointer disabled:opacity-50"
            >
              {saving ? 'Saving...' : editingRule ? 'Update Rule' : 'Save Custom Rule'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
