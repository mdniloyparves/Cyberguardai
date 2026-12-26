import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Code2,
  Copy,
  FileCode2,
  Lock,
  Pause,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  CODIT_AUDIT_AST_NODE_TYPES,
  CODIT_AUDIT_AST_PRESETS,
  CODIT_AUDIT_COMPLIANCE_FRAMEWORKS,
  CODIT_AUDIT_MAX_CUSTOM_RULES,
  CODIT_AUDIT_RULE_LANGUAGES,
  CODIT_AUDIT_RULE_SEVERITIES,
  isCoditAuditEnterpriseEligible,
  testAstRuleAgainstSample,
  validateAstQueryPattern,
  type CoditAuditAstNodeType,
  type CoditAuditAstPreset,
  type CoditAuditComplianceFramework,
  type CoditAuditPlanId,
  type CoditAuditRuleLanguage,
  type CoditAuditRuleSeverity,
  type CoditAuditSubscriptionStatus,
} from '../../shared/coditAudit';
import {
  createCoditAuditComplianceRule,
  deleteCoditAuditComplianceRule,
  listCoditAuditComplianceRules,
  toggleCoditAuditComplianceRule,
  type CoditAuditComplianceRuleDoc,
} from '../services/coditAuditComplianceService';

export interface CoditAuditCompliancePanelProps {
  uid: string;
  planId: CoditAuditPlanId | null;
  status: CoditAuditSubscriptionStatus | null;
  isAdmin: boolean;
  onUpgradeEnterprise: () => void;
}

const DEFAULT_SAMPLE_SNIPPET = `export function executeFormula(expr: string) {
  return eval(expr);
}`;

function severityTextClass(severity: CoditAuditRuleSeverity): string {
  switch (severity) {
    case 'critical':
      return 'text-red-400';
    case 'high':
      return 'text-orange-400';
    case 'medium':
      return 'text-amber-300';
    default:
      return 'text-cyan-300';
  }
}

export function CoditAuditCompliancePanel({
  uid,
  planId,
  status,
  isAdmin,
  onUpgradeEnterprise,
}: CoditAuditCompliancePanelProps) {
  const eligible = isAdmin || isCoditAuditEnterpriseEligible(planId, status);

  const [rules, setRules] = useState<CoditAuditComplianceRuleDoc[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [mutatingId, setMutatingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Builder state
  const [ruleCode, setRuleCode] = useState('SOC2-AST-001');
  const [name, setName] = useState('');
  const [framework, setFramework] = useState<CoditAuditComplianceFramework>('SOC2');
  const [controlId, setControlId] = useState('CC6.1');
  const [language, setLanguage] = useState<CoditAuditRuleLanguage>('typescript');
  const [severity, setSeverity] = useState<CoditAuditRuleSeverity>('high');
  const [astNodeType, setAstNodeType] = useState<CoditAuditAstNodeType>('CallExpression');
  const [astQuery, setAstQuery] = useState('CallExpression(callee="eval")');
  const [remediation, setRemediation] = useState('');

  // Live sandbox dry-run state
  const [sampleCode, setSampleCode] = useState(DEFAULT_SAMPLE_SNIPPET);
  const [filterFramework, setFilterFramework] = useState<CoditAuditComplianceFramework | 'ALL'>('ALL');
  const [filterSeverity, setFilterSeverity] = useState<CoditAuditRuleSeverity | 'ALL'>('ALL');

  const loadRules = useCallback(async () => {
    if (!uid || !eligible) return;
    setLoading(true);
    setError(null);
    try {
      const list = await listCoditAuditComplianceRules(uid, CODIT_AUDIT_MAX_CUSTOM_RULES);
      setRules(list);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to load custom compliance AST rules from Firestore.',
      );
    } finally {
      setLoading(false);
    }
  }, [uid, eligible]);

  useEffect(() => {
    void loadRules();
  }, [loadRules]);

  const queryCheck = useMemo(
    () => validateAstQueryPattern(astNodeType, astQuery),
    [astNodeType, astQuery],
  );

  const liveMatches = useMemo(() => {
    if (!queryCheck.ok || !queryCheck.normalized) return [];
    return testAstRuleAgainstSample(
      { astNodeType, astQuery: queryCheck.normalized },
      sampleCode,
    );
  }, [astNodeType, queryCheck, sampleCode]);

  const filteredRules = useMemo(
    () =>
      rules.filter((r) => {
        if (filterFramework !== 'ALL' && r.framework !== filterFramework) return false;
        if (filterSeverity !== 'ALL' && r.severity !== filterSeverity) return false;
        return true;
      }),
    [rules, filterFramework, filterSeverity],
  );

  const activeCount = useMemo(() => rules.filter((r) => r.enabled).length, [rules]);
  const frameworkCount = useMemo(
    () => new Set(rules.map((r) => r.framework)).size,
    [rules],
  );

  const applyPreset = (preset: CoditAuditAstPreset) => {
    setRuleCode(preset.ruleCode);
    setName(preset.name);
    setFramework(preset.framework);
    setControlId(preset.controlId);
    setLanguage(preset.language);
    setSeverity(preset.severity);
    setAstNodeType(preset.astNodeType);
    setAstQuery(preset.astQuery);
    setRemediation(preset.remediation);
    setSampleCode(preset.sampleCode);
    setNotice(`Loaded preset "${preset.name}". Adjust the AST query or click Save Custom Rule.`);
    setError(null);
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (rules.length >= CODIT_AUDIT_MAX_CUSTOM_RULES) {
      setError(`You have reached the maximum of ${CODIT_AUDIT_MAX_CUSTOM_RULES} custom compliance rules.`);
      return;
    }
    if (!queryCheck.ok) {
      setError(queryCheck.error || 'Enter a valid AST query pattern.');
      return;
    }

    setBusy(true);
    try {
      const created = await createCoditAuditComplianceRule({
        ownerId: uid,
        ruleCode,
        name,
        framework,
        controlId,
        language,
        severity,
        astNodeType,
        astQuery,
        remediation,
      });
      setRules((prev) => [created, ...prev]);
      setNotice(`Saved Enterprise AST compliance rule "${created.ruleCode} — ${created.name}".`);
      setName('');
      setRemediation('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save compliance AST rule.');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleRule = async (rule: CoditAuditComplianceRuleDoc) => {
    setError(null);
    setMutatingId(rule.id);
    try {
      await toggleCoditAuditComplianceRule(rule.id, !rule.enabled);
      setRules((prev) =>
        prev.map((item) => (item.id === rule.id ? { ...item, enabled: !rule.enabled } : item)),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update compliance rule status.');
    } finally {
      setMutatingId(null);
    }
  };

  const handleDeleteRule = async (rule: CoditAuditComplianceRuleDoc) => {
    setError(null);
    setMutatingId(rule.id);
    try {
      await deleteCoditAuditComplianceRule(rule.id);
      setRules((prev) => prev.filter((item) => item.id !== rule.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete compliance rule.');
    } finally {
      setMutatingId(null);
    }
  };

  const handleTestSavedRule = (rule: CoditAuditComplianceRuleDoc) => {
    setRuleCode(rule.ruleCode);
    setName(rule.name);
    setFramework(rule.framework);
    setControlId(rule.controlId);
    setLanguage(rule.language);
    setSeverity(rule.severity);
    setAstNodeType(rule.astNodeType);
    setAstQuery(rule.astQuery);
    setRemediation(rule.remediation);
    setNotice(`Loaded "${rule.ruleCode}" into the AST query tester below.`);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const copyRuleJson = async (rule: CoditAuditComplianceRuleDoc) => {
    const json = JSON.stringify(
      {
        ruleCode: rule.ruleCode,
        name: rule.name,
        framework: rule.framework,
        controlId: rule.controlId,
        language: rule.language,
        severity: rule.severity,
        astNodeType: rule.astNodeType,
        astQuery: rule.astQuery,
        remediation: rule.remediation,
      },
      null,
      2,
    );
    try {
      await navigator.clipboard.writeText(json);
      setCopiedId(rule.id);
      window.setTimeout(() => {
        setCopiedId((curr) => (curr === rule.id ? null : curr));
      }, 2000);
    } catch {
      setError('Clipboard permission denied.');
    }
  };

  if (!eligible) {
    return (
      <section className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-8 lg:p-10 space-y-8">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-6">
          <div className="flex items-start gap-4 max-w-2xl">
            <div className="w-11 h-11 rounded-lg bg-[#050a14] border border-[#243859] flex items-center justify-center shrink-0">
              <Lock className="w-5 h-5 text-amber-300" />
            </div>
            <div className="space-y-2">
              <p className="text-xs font-mono text-amber-300">ENTERPRISE FEATURE</p>
              <h2 className="text-xl font-semibold text-white">
                Custom Security Compliance Rules Builder (AST Queries)
              </h2>
              <p className="text-sm text-slate-300 leading-relaxed">
                Author custom static-analysis AST query policies mapped to{' '}
                <span className="text-white font-medium">SOC 2, ISO 27001, HIPAA, and PCI-DSS</span>{' '}
                controls, test them live against sample code, and enforce them across every Codit
                Audit scan. Available exclusively on active{' '}
                <span className="text-emerald-300 font-medium">Enterprise ($149/mo)</span> plans.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onUpgradeEnterprise}
            className="px-5 py-2.5 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md transition-colors cursor-pointer shrink-0"
          >
            Upgrade to Enterprise
          </button>
        </div>

        {/* Read-only preview of built-in AST query templates */}
        <div className="space-y-3 pt-6 border-t border-[#16243d]">
          <p className="text-xs font-mono text-slate-400">
            EXAMPLE ENTERPRISE AST RULE TEMPLATES (READ-ONLY PREVIEW)
          </p>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {CODIT_AUDIT_AST_PRESETS.slice(0, 3).map((preset) => (
              <div
                key={preset.id}
                className="bg-[#050a14] border border-[#1e304d] rounded-lg p-4 space-y-2"
              >
                <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-cyan-300">{preset.framework.replace('_', ' ')}</span>
                  <span className={severityTextClass(preset.severity)}>
                    {preset.severity.toUpperCase()}
                  </span>
                </div>
                <p className="text-xs font-semibold text-white">{preset.name}</p>
                <code className="block px-2.5 py-1.5 bg-[#0a1222] border border-[#16243d] rounded text-[11px] font-mono text-emerald-300 truncate">
                  {preset.astQuery}
                </code>
              </div>
            ))}
          </div>
        </div>
      </section>
    );
  }

  return (
    <div className="space-y-8">
      {/* Enterprise Summary Strip */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-0.5">
          <p className="text-xs font-mono text-emerald-400">
            {isAdmin && planId !== 'enterprise'
              ? 'ADMIN OVERRIDE · ENTERPRISE COMPLIANCE BUILDER'
              : 'ENTERPRISE COMPLIANCE RULES ENGINE ACTIVE'}
          </p>
          <p className="text-xs text-slate-400">
            Define deterministic AST node selectors with zero dynamic code evaluation. Test matches
            live before saving to your policy library.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-6 text-xs font-mono tabular-nums">
          <div>
            <span className="font-sans text-slate-500 mr-2">Rules</span>
            <span className="text-white font-semibold">
              {rules.length} / {CODIT_AUDIT_MAX_CUSTOM_RULES}
            </span>
          </div>
          <div>
            <span className="font-sans text-slate-500 mr-2">Enabled</span>
            <span className="text-emerald-400 font-semibold">{activeCount}</span>
          </div>
          <div>
            <span className="font-sans text-slate-500 mr-2">Frameworks</span>
            <span className="text-cyan-300 font-semibold">{frameworkCount}</span>
          </div>
        </div>
      </div>

      {notice && (
        <div className="p-4 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-sm text-emerald-200 flex items-start gap-2.5">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>{notice}</span>
        </div>
      )}

      {error && (
        <div className="p-4 bg-red-950/40 border border-red-800/70 rounded-md text-sm text-red-300 flex items-start gap-2.5">
          <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {/* Template Presets */}
      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <Sparkles className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">Starter AST Query Templates</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
          {CODIT_AUDIT_AST_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => applyPreset(preset)}
              className="text-left bg-[#0a1222] hover:bg-[#0e1a30] border border-[#1a2b47] hover:border-cyan-500/60 rounded-lg p-4 space-y-2 transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                <span className="text-cyan-300">
                  {preset.framework.replace('_', ' ')} · {preset.controlId}
                </span>
                <span className={severityTextClass(preset.severity)}>
                  {preset.severity.toUpperCase()}
                </span>
              </div>
              <p className="text-xs font-semibold text-white">{preset.name}</p>
              <code className="block text-[11px] font-mono text-emerald-300 truncate">
                {preset.astQuery}
              </code>
            </button>
          ))}
        </div>
      </section>

      {/* Visual AST Rule Builder + Live Dry-Run Sandbox */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <form
          onSubmit={(e) => void handleSaveRule(e)}
          className="lg:col-span-7 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-4"
        >
          <div className="flex items-center gap-2 pb-2 border-b border-[#16243d]">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">AST Compliance Rule Builder</h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="ast-rule-code" className="block text-xs font-medium text-slate-300">
                Rule Code
              </label>
              <input
                id="ast-rule-code"
                type="text"
                required
                maxLength={32}
                value={ruleCode}
                onChange={(e) => setRuleCode(e.target.value.toUpperCase())}
                placeholder="SOC2-AST-001"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs font-mono text-white outline-none"
              />
            </div>

            <div className="sm:col-span-2 space-y-1.5">
              <label htmlFor="ast-rule-name" className="block text-xs font-medium text-slate-300">
                Rule Name
              </label>
              <input
                id="ast-rule-name"
                type="text"
                required
                maxLength={120}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Disallow unvalidated SQL string interpolation"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-white outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="ast-framework" className="block text-xs font-medium text-slate-300">
                Framework
              </label>
              <select
                id="ast-framework"
                value={framework}
                onChange={(e) => setFramework(e.target.value as CoditAuditComplianceFramework)}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-white outline-none"
              >
                {CODIT_AUDIT_COMPLIANCE_FRAMEWORKS.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="ast-control" className="block text-xs font-medium text-slate-300">
                Control ID
              </label>
              <input
                id="ast-control"
                type="text"
                maxLength={40}
                value={controlId}
                onChange={(e) => setControlId(e.target.value)}
                placeholder="CC6.1"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs font-mono text-white outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="ast-language" className="block text-xs font-medium text-slate-300">
                Language
              </label>
              <select
                id="ast-language"
                value={language}
                onChange={(e) => setLanguage(e.target.value as CoditAuditRuleLanguage)}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-white outline-none"
              >
                {CODIT_AUDIT_RULE_LANGUAGES.map((l) => (
                  <option key={l.id} value={l.id}>
                    {l.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="ast-severity" className="block text-xs font-medium text-slate-300">
                Severity
              </label>
              <select
                id="ast-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as CoditAuditRuleSeverity)}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-white outline-none"
              >
                {CODIT_AUDIT_RULE_SEVERITIES.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="ast-node-type" className="block text-xs font-medium text-slate-300">
                AST Node Type
              </label>
              <select
                id="ast-node-type"
                value={astNodeType}
                onChange={(e) => {
                  const next = e.target.value as CoditAuditAstNodeType;
                  setAstNodeType(next);
                  const meta = CODIT_AUDIT_AST_NODE_TYPES.find((n) => n.id === next);
                  if (meta) setAstQuery(meta.example);
                }}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs font-mono text-white outline-none"
              >
                {CODIT_AUDIT_AST_NODE_TYPES.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="sm:col-span-2 space-y-1.5">
              <label htmlFor="ast-query" className="block text-xs font-medium text-slate-300">
                AST Query Pattern
              </label>
              <input
                id="ast-query"
                type="text"
                required
                maxLength={400}
                value={astQuery}
                onChange={(e) => setAstQuery(e.target.value)}
                placeholder='CallExpression(callee="eval")'
                className={`w-full px-3 py-2 bg-[#050a14] border rounded-md text-xs font-mono text-emerald-300 outline-none ${
                  queryCheck.ok
                    ? 'border-[#243859] focus:border-cyan-500'
                    : 'border-red-600 focus:border-red-400'
                }`}
              />
              {!queryCheck.ok && (
                <p className="text-[11px] text-red-300">{queryCheck.error}</p>
              )}
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="ast-remediation" className="block text-xs font-medium text-slate-300">
              Developer Remediation Guidance
            </label>
            <textarea
              id="ast-remediation"
              required
              rows={2}
              maxLength={600}
              value={remediation}
              onChange={(e) => setRemediation(e.target.value)}
              placeholder="Explain how engineers should fix findings matched by this custom AST rule..."
              className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs text-white outline-none resize-none"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <p className="text-[11px] text-slate-500">
              Balanced selectors enforced; backtracking regex wildcards and eval are blocked.
            </p>
            <button
              type="submit"
              disabled={busy || !queryCheck.ok}
              className="px-4 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-md flex items-center gap-1.5 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              {busy ? 'Saving...' : 'Save Custom Rule'}
            </button>
          </div>
        </form>

        {/* Live AST Dry-Run Tester */}
        <div className="lg:col-span-5 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 flex flex-col gap-4">
          <div className="flex items-center justify-between gap-2 pb-2 border-b border-[#16243d]">
            <div className="flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-white">Live AST Dry-Run Tester</h3>
            </div>
            <span
              className={`text-xs font-mono tabular-nums ${
                liveMatches.length > 0 ? 'text-amber-300' : 'text-slate-400'
              }`}
            >
              {liveMatches.length} match{liveMatches.length === 1 ? '' : 'es'}
            </span>
          </div>

          <div className="space-y-1.5 flex-1 flex flex-col">
            <label htmlFor="ast-sample-code" className="text-xs font-medium text-slate-300">
              Sample Source Code
            </label>
            <textarea
              id="ast-sample-code"
              value={sampleCode}
              onChange={(e) => setSampleCode(e.target.value)}
              rows={8}
              spellCheck={false}
              className="w-full flex-1 px-3 py-2.5 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs font-mono text-slate-200 outline-none resize-none leading-relaxed"
            />
          </div>

          <div className="space-y-2">
            <p className="text-[11px] font-mono text-slate-400">DETECTED MATCHES</p>
            {liveMatches.length === 0 ? (
              <p className="p-3 bg-[#050a14] border border-[#16243d] rounded-md text-xs text-slate-500">
                No nodes matched the current AST selector in the sample snippet.
              </p>
            ) : (
              <div className="max-h-40 overflow-y-auto space-y-2 pr-1">
                {liveMatches.map((m, idx) => (
                  <div
                    key={`${m.line}-${m.column}-${idx}`}
                    className="p-2.5 bg-[#050a14] border border-amber-700/60 rounded-md space-y-1"
                  >
                    <div className="flex items-center justify-between text-[11px] font-mono">
                      <span className="text-amber-300">
                        Line {m.line}, Col {m.column}
                      </span>
                      <span className="text-emerald-300">{m.matchedText}</span>
                    </div>
                    <code className="block text-[11px] font-mono text-slate-300 truncate">
                      {m.snippet}
                    </code>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Saved Custom Rules Table */}
      <section className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Your Custom Compliance Rules</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Active rules apply to Enterprise repository audits and compliance reports.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              aria-label="Filter rules by framework"
              value={filterFramework}
              onChange={(e) =>
                setFilterFramework(e.target.value as CoditAuditComplianceFramework | 'ALL')
              }
              className="px-2.5 py-1.5 bg-[#050a14] border border-[#243859] rounded-md text-xs text-slate-200 outline-none"
            >
              <option value="ALL">All Frameworks</option>
              {CODIT_AUDIT_COMPLIANCE_FRAMEWORKS.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.label}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter rules by severity"
              value={filterSeverity}
              onChange={(e) =>
                setFilterSeverity(e.target.value as CoditAuditRuleSeverity | 'ALL')
              }
              className="px-2.5 py-1.5 bg-[#050a14] border border-[#243859] rounded-md text-xs text-slate-200 outline-none"
            >
              <option value="ALL">All Severities</option>
              {CODIT_AUDIT_RULE_SEVERITIES.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">
            Loading custom compliance rules...
          </div>
        ) : filteredRules.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            {rules.length === 0
              ? 'No custom AST compliance rules saved yet. Pick a template above or craft your first rule.'
              : 'No rules match the current framework or severity filter.'}
          </div>
        ) : (
          <div className="divide-y divide-[#16243d]">
            {filteredRules.map((rule) => (
              <div key={rule.id} className="p-5 space-y-2.5 hover:bg-[#0d172b]/40">
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2.5 text-[11px] font-mono">
                      <span className="text-white font-semibold">{rule.ruleCode}</span>
                      <span className="text-cyan-300">
                        {rule.framework.replace('_', ' ')} ({rule.controlId})
                      </span>
                      <span className={severityTextClass(rule.severity)}>
                        {rule.severity.toUpperCase()}
                      </span>
                      <span className="text-slate-400">{rule.language}</span>
                      <span className={rule.enabled ? 'text-emerald-400' : 'text-slate-500'}>
                        {rule.enabled ? 'ENABLED' : 'PAUSED'}
                      </span>
                    </div>
                    <h4 className="text-sm font-semibold text-white">{rule.name}</h4>
                    <code className="block px-3 py-1.5 bg-[#050a14] border border-[#16243d] rounded text-[11px] font-mono text-emerald-300 break-all">
                      {rule.astQuery}
                    </code>
                    <p className="text-xs text-slate-400 leading-relaxed">{rule.remediation}</p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleTestSavedRule(rule)}
                      className="px-3 py-1.5 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] text-cyan-200 border border-[#2a426b] rounded-md flex items-center gap-1.5 cursor-pointer"
                    >
                      <Code2 className="w-3.5 h-3.5" />
                      Test
                    </button>
                    <button
                      type="button"
                      onClick={() => void copyRuleJson(rule)}
                      className="px-3 py-1.5 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] text-slate-200 border border-[#243859] rounded-md flex items-center gap-1.5 cursor-pointer"
                    >
                      {copiedId === rule.id ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          JSON
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      disabled={mutatingId === rule.id}
                      onClick={() => void handleToggleRule(rule)}
                      className="px-3 py-1.5 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] disabled:opacity-50 text-slate-200 border border-[#243859] rounded-md flex items-center gap-1.5 cursor-pointer"
                    >
                      {rule.enabled ? (
                        <>
                          <Pause className="w-3.5 h-3.5" />
                          Pause
                        </>
                      ) : (
                        <>
                          <Play className="w-3.5 h-3.5" />
                          Enable
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      disabled={mutatingId === rule.id}
                      onClick={() => void handleDeleteRule(rule)}
                      className="px-2.5 py-1.5 text-xs font-medium text-red-300 hover:text-red-200 bg-red-950/30 hover:bg-red-950/60 border border-red-900/60 rounded-md flex items-center gap-1 cursor-pointer"
                      aria-label={`Delete rule ${rule.ruleCode}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
