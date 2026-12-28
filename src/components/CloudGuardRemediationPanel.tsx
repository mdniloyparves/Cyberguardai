import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  Info,
  Package,
  ShieldCheck,
  Terminal,
  Wrench,
} from 'lucide-react';
import type { CloudGuardProvider } from '../../shared/cloudGuard';
import {
  buildDefaultComplianceState,
  CLOUDGUARD_COMPLIANCE_STATUS_ORDER,
  makeComplianceKey,
  type CloudGuardComplianceStateMap,
  type CloudGuardComplianceStatus,
} from '../../shared/cloudGuardCompliance';
import {
  CLOUDGUARD_HIGH_SEVERITY_FINDINGS,
  generateBatchRemediationBundle,
  generateRemediationScript,
  getRemediationFormatMeta,
  type CloudGuardRemediationFinding,
  type CloudGuardRemediationFormat,
  type HighSeverityLevel,
} from '../../shared/cloudGuardRemediation';
import { getInsecureConfigSnippet } from '../../shared/cloudGuardEnterprise';
import { CLOUDGUARD_COMPLIANCE_EVENT } from './CloudGuardCompliancePostureCard';
import {
  CloudGuardRemediationDiffModal,
  type RemediationDiffTarget,
} from './CloudGuardRemediationDiffModal';

export interface CloudGuardRemediationPanelProps {
  scope: string;
  title?: string;
  subtitle?: string;
}

const COMPLIANCE_STORAGE_PREFIX = 'cloudguard_compliance_matrix_v1:';
const VALID_STATUS_SET = new Set<string>(CLOUDGUARD_COMPLIANCE_STATUS_ORDER);

const FORMAT_ORDER: readonly CloudGuardRemediationFormat[] = [
  'terraform',
  'cli',
  'policy',
  'rollback',
];

function loadComplianceState(scope: string): CloudGuardComplianceStateMap {
  const fallback = buildDefaultComplianceState();
  if (typeof window === 'undefined' || !window.localStorage) return fallback;
  try {
    const raw = window.localStorage.getItem(`${COMPLIANCE_STORAGE_PREFIX}${scope}`);
    if (!raw) return fallback;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return fallback;
    const merged: CloudGuardComplianceStateMap = { ...fallback };
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === 'string' && VALID_STATUS_SET.has(value)) {
        merged[key] = value as CloudGuardComplianceStatus;
      }
    }
    return merged;
  } catch {
    return fallback;
  }
}

function saveComplianceState(scope: string, state: CloudGuardComplianceStateMap) {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(`${COMPLIANCE_STORAGE_PREFIX}${scope}`, JSON.stringify(state));
    window.dispatchEvent(new Event(CLOUDGUARD_COMPLIANCE_EVENT));
  } catch {
    // Ignore storage quota or private-mode errors gracefully
  }
}

function isFindingResolvedInMatrix(
  finding: CloudGuardRemediationFinding,
  state: CloudGuardComplianceStateMap,
): boolean {
  return finding.controlIds.every((id) => state[makeComplianceKey(id, finding.provider)] === 'pass');
}

function downloadTextFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function CloudGuardRemediationPanel({
  scope,
  title = 'Automated One-Click Remediation Generator',
  subtitle = 'Generate auditable Terraform, dry-run Bash CLI, guardrail policy JSON, and rollback scripts for high-severity AWS, Azure, and GCP findings.',
}: CloudGuardRemediationPanelProps) {
  const [complianceState, setComplianceState] = useState<CloudGuardComplianceStateMap>(() =>
    loadComplianceState(scope),
  );
  const [providerFilter, setProviderFilter] = useState<'all' | CloudGuardProvider>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | HighSeverityLevel>('all');
  const [openOnly, setOpenOnly] = useState(false);

  const [selectedId, setSelectedId] = useState<string>(CLOUDGUARD_HIGH_SEVERITY_FINDINGS[0].id);
  const [format, setFormat] = useState<CloudGuardRemediationFormat>('terraform');
  const [resourceOverrides, setResourceOverrides] = useState<Record<string, string>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [generatedPulse, setGeneratedPulse] = useState<string | null>(null);
  const [diffTarget, setDiffTarget] = useState<RemediationDiffTarget | null>(null);

  useEffect(() => {
    setComplianceState(loadComplianceState(scope));
  }, [scope]);

  const showNotice = (msg: string) => {
    setNotice(msg);
    window.setTimeout(() => setNotice((prev) => (prev === msg ? null : prev)), 2800);
  };

  const filteredFindings = useMemo(() => {
    return CLOUDGUARD_HIGH_SEVERITY_FINDINGS.filter((f) => {
      if (providerFilter !== 'all' && f.provider !== providerFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (openOnly && isFindingResolvedInMatrix(f, complianceState)) return false;
      return true;
    });
  }, [providerFilter, severityFilter, openOnly, complianceState]);

  const selectedFinding = useMemo(() => {
    return (
      CLOUDGUARD_HIGH_SEVERITY_FINDINGS.find((f) => f.id === selectedId) ??
      CLOUDGUARD_HIGH_SEVERITY_FINDINGS[0]
    );
  }, [selectedId]);

  const activeOverride = resourceOverrides[selectedFinding.id] ?? selectedFinding.defaultResourceId;

  const artifact = useMemo(
    () => generateRemediationScript(selectedFinding, format, activeOverride),
    [selectedFinding, format, activeOverride],
  );

  const openCount = useMemo(
    () =>
      CLOUDGUARD_HIGH_SEVERITY_FINDINGS.filter(
        (f) => !isFindingResolvedInMatrix(f, complianceState),
      ).length,
    [complianceState],
  );

  const criticalOpenCount = useMemo(
    () =>
      CLOUDGUARD_HIGH_SEVERITY_FINDINGS.filter(
        (f) => f.severity === 'critical' && !isFindingResolvedInMatrix(f, complianceState),
      ).length,
    [complianceState],
  );

  const selectedResolved = isFindingResolvedInMatrix(selectedFinding, complianceState);

  const handleCopy = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      setCopiedKey(null);
    }
  };

  const markFindingFixed = (finding: CloudGuardRemediationFinding) => {
    const next: CloudGuardComplianceStateMap = { ...complianceState };
    for (const controlId of finding.controlIds) {
      next[makeComplianceKey(controlId, finding.provider)] = 'pass';
    }
    setComplianceState(next);
    saveComplianceState(scope, next);
    showNotice(
      `Marked ${finding.controlCodes.join(', ')} as Pass for ${finding.provider.toUpperCase()} in local matrix.`,
    );
  };

  const openDiffForFinding = (finding: CloudGuardRemediationFinding) => {
    const targetResource = resourceOverrides[finding.id] ?? finding.defaultResourceId;
    const tfArtifact = generateRemediationScript(finding, 'terraform', targetResource);
    const cliArtifact = generateRemediationScript(finding, 'cli', targetResource);
    setDiffTarget({
      id: finding.id,
      title: finding.title,
      resourceLabel: targetResource,
      providerLabel: finding.provider.toUpperCase(),
      insecureCode: getInsecureConfigSnippet(finding.id, targetResource),
      hardenedTerraform: tfArtifact.content,
      cliScript: cliArtifact.content,
      controlCodes: finding.controlCodes,
      onApplyFix: () => markFindingFixed(finding),
    });
  };

  const handleOneClickGenerate = (finding: CloudGuardRemediationFinding) => {
    setSelectedId(finding.id);
    setGeneratedPulse(finding.id);
    window.setTimeout(() => setGeneratedPulse((prev) => (prev === finding.id ? null : prev)), 900);
    openDiffForFinding(finding);
    showNotice(`Opened side-by-side remediation diff for ${finding.title}.`);
  };

  const handleBatchDownload = (targetFormat: CloudGuardRemediationFormat) => {
    const candidates = filteredFindings.length > 0 ? filteredFindings : CLOUDGUARD_HIGH_SEVERITY_FINDINGS;
    const bundle = generateBatchRemediationBundle(candidates, targetFormat, resourceOverrides);
    downloadTextFile(bundle.filename, bundle.content, bundle.mimeType);
    showNotice(`Downloaded ${bundle.filename} (${bundle.count} findings).`);
  };

  const handleMarkFixedInMatrix = () => markFindingFixed(selectedFinding);

  return (
    <section className="space-y-6">
      {/* Header & Batch Actions */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 backdrop-blur-sm flex flex-col xl:flex-row xl:items-center justify-between gap-5">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex items-center gap-2 text-cyan-400">
            <Wrench className="w-4 h-4 shrink-0" />
            <span className="text-xs font-mono uppercase tracking-wider">
              One-Click Auto-Fix Script Studio
            </span>
          </div>
          <h2 className="text-lg lg:text-xl font-semibold text-white tracking-tight">{title}</h2>
          <p className="text-xs text-slate-400 leading-relaxed">{subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => handleBatchDownload('terraform')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md transition-colors cursor-pointer"
          >
            <Package className="w-3.5 h-3.5 text-cyan-400" />
            <span>Batch Terraform (.tf)</span>
          </button>
          <button
            type="button"
            onClick={() => handleBatchDownload('cli')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer"
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>Batch Dry-Run Playbook (.sh)</span>
          </button>
        </div>
      </div>

      {/* Safety Banner */}
      <div className="bg-[#0a1426]/85 border border-cyan-500/25 rounded-lg px-4 py-2.5 text-[11px] text-slate-300 flex items-start gap-2.5">
        <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
        <span>
          Generated CLI scripts default to <code className="font-mono text-cyan-300">DRY_RUN=true</code>{' '}
          and resource inputs are strictly sanitized. Nothing runs automatically against live AWS,
          Azure, or GCP environments—review and execute in staging first.
        </span>
      </div>

      {/* Status Row & Filters */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Provider Filter */}
          <div className="inline-flex flex-wrap gap-1 p-1 bg-[#050a14] border border-[#1a2b47] rounded-lg">
            {(['all', 'aws', 'azure', 'gcp'] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setProviderFilter(p)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer ${
                  providerFilter === p
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/50'
                    : 'text-slate-400 hover:text-white border border-transparent'
                }`}
              >
                {p === 'all' ? 'All Clouds' : p.toUpperCase()}
              </button>
            ))}
          </div>

          {/* Severity Filter */}
          <div className="inline-flex gap-1 p-1 bg-[#050a14] border border-[#1a2b47] rounded-lg">
            {(
              [
                { id: 'all', label: 'Crit & High' },
                { id: 'critical', label: 'Critical' },
                { id: 'high', label: 'High' },
              ] as const
            ).map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setSeverityFilter(s.id)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer ${
                  severityFilter === s.id
                    ? 'bg-blue-500/25 text-white border border-blue-400/60'
                    : 'text-slate-400 hover:text-white border border-transparent'
                }`}
              >
                {s.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setOpenOnly((prev) => !prev)}
            className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors cursor-pointer ${
              openOnly
                ? 'bg-amber-950/50 border-amber-500/60 text-amber-200'
                : 'bg-[#050a14] border-[#1f3354] text-slate-300 hover:text-white'
            }`}
          >
            {openOnly ? 'Showing Open Only' : 'Filter Open Only'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums">
          <span className="text-slate-400">
            Open: <span className="text-white">{openCount}</span>/
            {CLOUDGUARD_HIGH_SEVERITY_FINDINGS.length}
          </span>
          <span className="text-red-300">Critical: {criticalOpenCount}</span>
          {notice && <span className="font-sans text-emerald-300 font-medium">{notice}</span>}
        </div>
      </div>

      {/* Main Two-Column Generator Layout */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: High-Severity Findings List */}
        <div className="xl:col-span-5 bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#16243d] flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">
              High-Severity Findings ({filteredFindings.length})
            </h3>
            <span className="text-[11px] text-slate-400">Synced with Matrix</span>
          </div>

          <div className="divide-y divide-[#132138] max-h-[640px] overflow-y-auto">
            {filteredFindings.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">
                No findings match the current filters.
              </div>
            ) : (
              filteredFindings.map((finding) => {
                const isSelected = finding.id === selectedFinding.id;
                const resolved = isFindingResolvedInMatrix(finding, complianceState);
                return (
                  <div
                    key={finding.id}
                    className={`p-4 space-y-2.5 transition-colors ${
                      isSelected
                        ? 'bg-[#0e1d36] border-l-2 border-l-cyan-400'
                        : 'hover:bg-[#0d182d]/60 border-l-2 border-l-transparent'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`px-1.5 py-0.5 text-[10px] font-semibold uppercase border rounded ${
                            finding.severity === 'critical'
                              ? 'bg-red-950/70 text-red-300 border-red-700/70'
                              : 'bg-amber-950/70 text-amber-300 border-amber-700/70'
                          }`}
                        >
                          {finding.severity}
                        </span>
                        <span className="px-1.5 py-0.5 text-[10px] font-mono text-cyan-300 bg-cyan-950/40 border border-cyan-700/40 rounded">
                          {finding.provider.toUpperCase()}
                        </span>
                        <span className="text-[10px] font-mono text-slate-400">
                          {finding.controlCodes.join(' · ')}
                        </span>
                      </div>
                      {resolved && (
                        <span className="inline-flex items-center gap-1 text-[10px] font-medium text-emerald-400 shrink-0">
                          <CheckCircle2 className="w-3 h-3" />
                          Pass
                        </span>
                      )}
                    </div>

                    <button
                      type="button"
                      onClick={() => setSelectedId(finding.id)}
                      className="text-left w-full space-y-1 cursor-pointer"
                    >
                      <p className="text-xs font-semibold text-white">{finding.title}</p>
                      <p className="text-[11px] text-slate-400 leading-relaxed line-clamp-2">
                        {finding.summary}
                      </p>
                    </button>

                    <div className="flex items-center justify-between gap-2 pt-0.5">
                      <span className="text-[10px] font-mono text-slate-500">
                        {finding.service} · {finding.estimatedTime}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleOneClickGenerate(finding)}
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold rounded border transition-colors cursor-pointer ${
                          generatedPulse === finding.id
                            ? 'bg-emerald-600/30 border-emerald-400 text-emerald-200'
                            : isSelected
                              ? 'bg-cyan-500 hover:bg-cyan-400 border-cyan-400 text-slate-950'
                              : 'bg-[#0f1f3a] hover:bg-cyan-600/25 border-cyan-500/45 text-cyan-200'
                        }`}
                      >
                        <Wrench className="w-3 h-3" />
                        <span>{generatedPulse === finding.id ? 'Generated' : '1-Click Fix'}</span>
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right: Remediation Script Studio */}
        <div className="xl:col-span-7 bg-[#0a1222]/90 border border-cyan-500/35 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-[#16243d] space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`px-2 py-0.5 text-[10px] font-semibold uppercase border rounded ${
                      selectedFinding.severity === 'critical'
                        ? 'bg-red-950/70 text-red-300 border-red-700/70'
                        : 'bg-amber-950/70 text-amber-300 border-amber-700/70'
                    }`}
                  >
                    {selectedFinding.severity}
                  </span>
                  <span className="text-[11px] font-mono text-cyan-300">
                    {selectedFinding.provider.toUpperCase()} · {selectedFinding.service}
                  </span>
                  <span className="text-[11px] font-mono text-slate-400">
                    {selectedFinding.controlCodes.join(' · ')}
                  </span>
                </div>
                <h3 className="text-base font-semibold text-white">{selectedFinding.title}</h3>
              </div>

              <button
                type="button"
                disabled={selectedResolved}
                onClick={handleMarkFixedInMatrix}
                className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md border transition-colors ${
                  selectedResolved
                    ? 'bg-emerald-950/40 border-emerald-700/50 text-emerald-300 cursor-default'
                    : 'bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-500/60 text-emerald-200 cursor-pointer'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{selectedResolved ? 'Passing in Matrix' : 'Mark Fixed in Matrix'}</span>
              </button>
            </div>

            {/* Editable Resource Target Input */}
            <div className="space-y-1">
              <label
                htmlFor="cloudguard-remediation-resource"
                className="flex items-center justify-between text-[11px] text-slate-400"
              >
                <span>Target Resource Identifier ({selectedFinding.resourceHint})</span>
                <span className="font-mono text-slate-500">Auto-sanitized</span>
              </label>
              <input
                id="cloudguard-remediation-resource"
                type="text"
                value={activeOverride}
                onChange={(e) =>
                  setResourceOverrides((prev) => ({
                    ...prev,
                    [selectedFinding.id]: e.target.value,
                  }))
                }
                placeholder={selectedFinding.resourcePlaceholder}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-xs font-mono text-cyan-100 placeholder-slate-500 outline-none"
              />
            </div>

            {/* Format Tabs */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="inline-flex flex-wrap gap-1 p-1 bg-[#050a14] border border-[#1a2b47] rounded-lg">
                {FORMAT_ORDER.map((fmt) => {
                  const meta = getRemediationFormatMeta(fmt);
                  const active = format === fmt;
                  return (
                    <button
                      key={fmt}
                      type="button"
                      onClick={() => setFormat(fmt)}
                      className={`px-3 py-1.5 text-[11px] font-semibold rounded-md transition-colors cursor-pointer ${
                        active
                          ? 'bg-cyan-600 text-white'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      {meta.label}
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => openDiffForFinding(selectedFinding)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-500/50 rounded-md cursor-pointer"
                >
                  <FileCode2 className="w-3.5 h-3.5" />
                  <span>Compare Diff</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleCopy(artifact.content, `script-${selectedFinding.id}-${format}`)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
                >
                  {copiedKey === `script-${selectedFinding.id}-${format}` ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-emerald-300">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadTextFile(
                      artifact.filename,
                      artifact.content,
                      getRemediationFormatMeta(format).mimeType,
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download</span>
                </button>
              </div>
            </div>
          </div>

          {/* Code Viewer */}
          <div className="p-5 space-y-4">
            <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
              <span className="inline-flex items-center gap-1.5 text-slate-300">
                <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
                {artifact.filename}
              </span>
              <span className="text-emerald-400">
                {format === 'cli' ? 'DRY_RUN=true default' : `Est. ${artifact.estimatedTime}`}
              </span>
            </div>

            <pre className="p-4 bg-[#050a14] border border-[#1a2b47] rounded-lg text-xs font-mono text-cyan-100 overflow-x-auto leading-relaxed max-h-[340px]">
              <code>{artifact.content}</code>
            </pre>

            {/* Verification Command */}
            <div className="bg-[#060d1b] border border-[#1a2b47] rounded-lg p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono uppercase tracking-wider text-emerald-400">
                  Post-Apply Read-Only Verification Command
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopy(artifact.verificationCommand, `verify-${selectedFinding.id}`)}
                  className="inline-flex items-center gap-1 text-[11px] text-slate-300 hover:text-white cursor-pointer"
                >
                  {copiedKey === `verify-${selectedFinding.id}` ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" />
                      <span className="text-emerald-300">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="text-[11px] font-mono text-slate-200 overflow-x-auto whitespace-pre-wrap break-all">
                <code>{artifact.verificationCommand}</code>
              </pre>
            </div>

            {/* Pre-Apply Risk Advisory */}
            <div className="flex items-start gap-2.5 text-[11px] text-amber-200/90 bg-amber-950/25 border border-amber-700/40 rounded-lg px-3.5 py-2.5">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
              <span>{artifact.riskNote}</span>
            </div>
          </div>
        </div>
      </div>
      <CloudGuardRemediationDiffModal
        target={diffTarget}
        onClose={() => setDiffTarget(null)}
      />
    </section>
  );
}
