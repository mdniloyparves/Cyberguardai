import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Cloud,
  Copy,
  Play,
  RotateCcw,
  Server,
  ShieldCheck,
  Terminal,
  TrendingUp,
  Wrench,
  X,
} from 'lucide-react';
import {
  CLOUDGUARD_DEMO_SCENARIOS,
  CLOUDGUARD_META,
  type CloudGuardBillingCycle,
  type CloudGuardDemoFinding,
  type CloudGuardPlanId,
  type CloudGuardProvider,
  type CloudGuardSeverity,
} from '../../shared/cloudGuard';
import { CloudGuardComplianceMatrix } from '../components/CloudGuardComplianceMatrix';
import { CloudGuardRemediationPanel } from '../components/CloudGuardRemediationPanel';
import { CloudGuardRiskAnalytics } from '../components/CloudGuardRiskAnalytics';

export interface CloudGuardDemoPageProps {
  onSelectPlan: (planId: CloudGuardPlanId, cycle?: CloudGuardBillingCycle) => void;
  onBackToProducts: () => void;
}

const PROVIDERS: readonly CloudGuardProvider[] = ['aws', 'azure', 'gcp'];

const SEVERITY_STYLES: Record<CloudGuardSeverity, { badge: string; label: string }> = {
  critical: {
    badge: 'bg-red-950/70 text-red-300 border-red-700/70',
    label: 'Critical',
  },
  high: {
    badge: 'bg-amber-950/70 text-amber-300 border-amber-700/70',
    label: 'High',
  },
  medium: {
    badge: 'bg-cyan-950/70 text-cyan-300 border-cyan-700/70',
    label: 'Medium',
  },
};

export function CloudGuardDemoPage({
  onSelectPlan,
  onBackToProducts,
}: CloudGuardDemoPageProps) {
  const [provider, setProvider] = useState<CloudGuardProvider>('aws');
  const [scanState, setScanState] = useState<'idle' | 'scanning' | 'complete'>('idle');
  const [progress, setProgress] = useState(0);
  const [stageIndex, setStageIndex] = useState(0);
  const [selectedFinding, setSelectedFinding] = useState<CloudGuardDemoFinding | null>(null);
  const [scriptTab, setScriptTab] = useState<'terraform' | 'cli'>('terraform');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [postureTab, setPostureTab] = useState<'analytics' | 'compliance' | 'remediation'>(
    'analytics',
  );

  const timerRef = useRef<number | null>(null);
  const scenario = CLOUDGUARD_DEMO_SCENARIOS[provider];

  const clearScanTimer = () => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
  };

  useEffect(() => {
    return () => clearScanTimer();
  }, []);

  const handleSelectProvider = (next: CloudGuardProvider) => {
    clearScanTimer();
    setProvider(next);
    setScanState('idle');
    setProgress(0);
    setStageIndex(0);
    setSelectedFinding(null);
  };

  const handleRunScan = () => {
    clearScanTimer();
    setScanState('scanning');
    setProgress(4);
    setStageIndex(0);
    setSelectedFinding(null);

    let current = 4;
    timerRef.current = window.setInterval(() => {
      current = Math.min(100, current + 6);
      setProgress(current);
      const nextStage = Math.min(
        scenario.scanStages.length - 1,
        Math.floor((current / 100) * scenario.scanStages.length),
      );
      setStageIndex(nextStage);
      if (current >= 100) {
        clearScanTimer();
        setScanState('complete');
      }
    }, 110);
  };

  const handleCopyScript = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      setCopiedId(null);
    }
  };

  const criticalCount = scenario.findings.filter((f) => f.severity === 'critical').length;
  const highCount = scenario.findings.filter((f) => f.severity === 'high').length;
  const mediumCount = scenario.findings.filter((f) => f.severity === 'medium').length;

  const scoreTone =
    scenario.securityScore >= 80
      ? 'text-emerald-400 border-emerald-500/40 bg-emerald-950/30'
      : 'text-amber-300 border-amber-500/40 bg-amber-950/30';

  return (
    <div className="bg-[#050a14]">
      <div className="max-w-6xl mx-auto px-6 lg:px-10 py-14 lg:py-20 space-y-10">
        {/* Header */}
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={onBackToProducts}
              className="text-xs font-medium text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer"
            >
              &larr; Back to Products
            </button>
            <span className="text-[11px] font-mono text-cyan-300">
              No credit card required &middot; Simulated evaluation sandbox
            </span>
          </div>

          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="space-y-3 max-w-3xl">
              <div className="flex items-center gap-2.5 text-cyan-400">
                <Cloud className="w-5 h-5" />
                <span className="text-xs font-mono uppercase tracking-wider">
                  {CLOUDGUARD_META.name} Interactive Demo
                </span>
              </div>
              <h1 className="text-3xl lg:text-4xl font-semibold text-white tracking-tight">
                Live Multi-Cloud Security Scan Sandbox
              </h1>
              <p className="text-sm text-slate-300 leading-relaxed">
                Select a sample AWS, Azure, or GCP environment and run a simulated posture scan to
                inspect misconfigurations, severity ratings, compliance gaps, and AI-generated
                Terraform &amp; CLI remediation scripts.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onSelectPlan('free', 'monthly')}
              className="px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer whitespace-nowrap self-start lg:self-auto"
            >
              Start Free Account
            </button>
          </div>
        </div>

        {/* Simulated Telemetry Disclosure */}
        <div className="bg-[#0a1426]/90 border border-cyan-500/30 rounded-lg px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5 backdrop-blur-sm">
          <AlertTriangle className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <span>{CLOUDGUARD_META.disclaimer}</span>
        </div>

        {/* Provider Selector & Scan Controls */}
        <section className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 lg:p-8 space-y-6 backdrop-blur-sm">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-white">1. Choose Sample Cloud Provider</h2>
              <p className="text-xs text-slate-400">
                Sample account: <span className="font-mono text-slate-200">{scenario.accountHint}</span>{' '}
                &middot; Regions: <span className="font-mono text-slate-300">{scenario.regionLabel}</span>
              </p>
            </div>
            <div className="inline-flex flex-wrap gap-2">
              {PROVIDERS.map((p) => {
                const active = provider === p;
                return (
                  <button
                    key={p}
                    type="button"
                    onClick={() => handleSelectProvider(p)}
                    className={`px-4 py-2 text-xs font-semibold rounded-md border transition-colors cursor-pointer flex items-center gap-2 ${
                      active
                        ? 'bg-cyan-600/25 border-cyan-400 text-cyan-200'
                        : 'bg-[#050a14] border-[#1f3354] text-slate-300 hover:border-cyan-500/50 hover:text-white'
                    }`}
                  >
                    <Server className="w-3.5 h-3.5" />
                    <span>{p.toUpperCase()}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 pt-5 border-t border-[#16243d]">
            <div className="text-xs text-slate-300 space-y-1">
              <p className="font-semibold text-white">{scenario.label}</p>
              <p className="text-slate-400 font-mono">
                {scenario.scannedAssets} cloud resources queued for misconfiguration &amp; IAM policy analysis
              </p>
            </div>
            <div className="flex items-center gap-3">
              {scanState === 'complete' && (
                <button
                  type="button"
                  onClick={handleRunScan}
                  className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Re-run Scan</span>
                </button>
              )}
              <button
                type="button"
                disabled={scanState === 'scanning'}
                onClick={handleRunScan}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 rounded-md transition-colors cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{scanState === 'scanning' ? 'Scanning Cloud Posture...' : 'Run Live Security Scan'}</span>
              </button>
            </div>
          </div>

          {/* Progress Bar */}
          {scanState === 'scanning' && (
            <div className="space-y-2.5 pt-2">
              <div className="flex items-center justify-between text-xs">
                <span className="text-cyan-300 font-mono">{scenario.scanStages[stageIndex]}</span>
                <span className="text-white font-mono tabular-nums">{progress}%</span>
              </div>
              <div className="w-full h-2.5 bg-[#050a14] border border-[#1a2b47] rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-blue-500 via-cyan-400 to-emerald-400 transition-all duration-150"
                  style={{ width: `${progress}%` }}
                />
              </div>
            </div>
          )}

          {scanState === 'idle' && (
            <div className="py-10 text-center border border-dashed border-[#1e3150] rounded-lg bg-[#050a14]/60 space-y-2">
              <ShieldCheck className="w-8 h-8 text-cyan-400/70 mx-auto" />
              <p className="text-sm font-medium text-white">Ready to inspect {scenario.label}</p>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Click <span className="text-cyan-300 font-semibold">Run Live Security Scan</span>{' '}
                to generate the sample Cloud Security Score, vulnerabilities, and Terraform/CLI auto-fix scripts.
              </p>
            </div>
          )}
        </section>

        {/* Scan Results */}
        {scanState === 'complete' && (
          <section className="space-y-6">
            {/* Summary Metrics */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className={`rounded-xl p-5 border ${scoreTone}`}>
                <p className="text-xs font-medium text-slate-300">Cloud Security Score</p>
                <p className="text-3xl font-semibold font-mono tabular-nums mt-1.5">
                  {scenario.securityScore}/100
                </p>
                <p className="text-[11px] text-slate-300/80 mt-1">{scenario.complianceSummary}</p>
              </div>
              <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5">
                <p className="text-xs text-slate-400">Assets Evaluated</p>
                <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-1.5">
                  {scenario.scannedAssets}
                </p>
                <p className="text-[11px] text-slate-500 mt-1">{scenario.provider.toUpperCase()} sandbox snapshot</p>
              </div>
              <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5">
                <p className="text-xs text-slate-400">Critical / High</p>
                <p className="text-3xl font-semibold text-red-300 font-mono tabular-nums mt-1.5">
                  {criticalCount} / {highCount}
                </p>
                <p className="text-[11px] text-slate-500 mt-1">Immediate remediation advised</p>
              </div>
              <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5">
                <p className="text-xs text-slate-400">Medium Findings</p>
                <p className="text-3xl font-semibold text-cyan-300 font-mono tabular-nums mt-1.5">
                  {mediumCount}
                </p>
                <p className="text-[11px] text-slate-500 mt-1">Encryption &amp; perimeter hardening</p>
              </div>
            </div>

            {/* Findings List */}
            <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
              <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-white">
                    Detected Misconfigurations ({scenario.findings.length})
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Click &ldquo;AI Auto-Fix Script&rdquo; on any finding to preview copy-ready Terraform and CLI remediation.
                  </p>
                </div>
                <span className="text-[11px] font-mono text-emerald-400">Scan completed</span>
              </div>

              <div className="divide-y divide-[#132138]">
                {scenario.findings.map((finding) => {
                  const sev = SEVERITY_STYLES[finding.severity];
                  return (
                    <div
                      key={finding.id}
                      className="p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-[#0d182d]/60 transition-colors"
                    >
                      <div className="space-y-2 max-w-3xl">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span
                            className={`px-2 py-0.5 text-[11px] font-semibold border rounded ${sev.badge}`}
                          >
                            {sev.label}
                          </span>
                          <span className="text-[11px] font-mono text-slate-400">
                            {finding.service}
                          </span>
                          <span className="text-[11px] font-mono text-cyan-300/90">
                            {finding.compliance.join(' · ')}
                          </span>
                        </div>
                        <h4 className="text-sm font-semibold text-white">{finding.title}</h4>
                        <p className="text-xs text-slate-300 leading-relaxed">{finding.summary}</p>
                        <p className="text-[11px] font-mono text-slate-500 break-all">
                          Resource: {finding.resourceId}
                        </p>
                      </div>

                      <button
                        type="button"
                        onClick={() => {
                          setSelectedFinding(finding);
                          setScriptTab('terraform');
                        }}
                        className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-[#0f213d] hover:bg-cyan-600/25 border border-cyan-500/50 text-cyan-200 rounded-md transition-colors cursor-pointer whitespace-nowrap self-start lg:self-center"
                      >
                        <Terminal className="w-3.5 h-3.5" />
                        <span>AI Auto-Fix Script</span>
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          </section>
        )}

        {/* Posture Insights Switcher: Cloud Risk Analytics & CIS/SOC 2 Matrix */}
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2 border-b border-[#16243d] pb-3">
            <button
              type="button"
              onClick={() => setPostureTab('analytics')}
              className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
                postureTab === 'analytics'
                  ? 'bg-[#11203b] border-cyan-500/80 text-white'
                  : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
              }`}
            >
              <TrendingUp className="w-3.5 h-3.5 text-cyan-400" />
              <span>Cloud Risk Analytics</span>
            </button>
            <button
              type="button"
              onClick={() => setPostureTab('compliance')}
              className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
                postureTab === 'compliance'
                  ? 'bg-[#11203b] border-cyan-500/80 text-white'
                  : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              <span>CIS &amp; SOC 2 Matrix</span>
            </button>
            <button
              type="button"
              onClick={() => setPostureTab('remediation')}
              className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
                postureTab === 'remediation'
                  ? 'bg-[#11203b] border-cyan-500/80 text-white'
                  : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
              }`}
            >
              <Wrench className="w-3.5 h-3.5 text-amber-300" />
              <span>Auto-Fix Scripts</span>
            </button>
          </div>

          {postureTab === 'remediation' ? (
            <CloudGuardRemediationPanel scope="demo" />
          ) : postureTab === 'analytics' ? (
            <CloudGuardRiskAnalytics scope="demo" />
          ) : (
            <CloudGuardComplianceMatrix
              scope="demo"
              title="Interactive CIS Benchmark & SOC 2 Matrix"
              subtitle="Click any cloud provider control cell to update its status and watch AWS, Azure, and GCP compliance percentages recalculate live."
            />
          )}
        </div>

        {/* Upgrade CTA Banner */}
        <section className="bg-gradient-to-r from-[#0b1c36] via-[#0a182e] to-[#0b2236] border border-cyan-500/40 rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <p className="text-xs font-mono text-cyan-400 uppercase tracking-wider">
              Upgrade to Continuous Cloud Security
            </p>
            <h3 className="text-xl font-semibold text-white">
              Move beyond sample scans with live AWS, Azure, and GCP monitoring
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed">
              Start free with 1 cloud account (up to 25 assets) or unlock Professional ($79/mo) for
              continuous real-time scanning, SOC 2 / ISO 27001 / GDPR compliance reports, and 1-click
              Terraform remediation.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onSelectPlan('free', 'monthly')}
              className="px-4 py-2.5 text-xs font-semibold bg-[#0f1a2e] hover:bg-[#172846] text-white border border-[#243859] rounded-md cursor-pointer"
            >
              Start Free
            </button>
            <button
              type="button"
              onClick={() => onSelectPlan('professional', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
            >
              <span>Upgrade to Professional</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </section>
      </div>

      {/* AI Auto-Fix Script Preview Modal */}
      {selectedFinding && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={`AI Auto-Fix Script for ${selectedFinding.title}`}
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
        >
          <div className="w-full max-w-2xl bg-[#0a1222] border border-cyan-500/50 rounded-xl shadow-2xl overflow-hidden">
            <div className="px-6 py-4 border-b border-[#16243d] flex items-start justify-between gap-4">
              <div>
                <p className="text-[11px] font-mono text-cyan-400 uppercase tracking-wider">
                  AI Auto-Fix Script Preview
                </p>
                <h3 className="text-base font-semibold text-white mt-0.5">
                  {selectedFinding.title}
                </h3>
                <p className="text-xs font-mono text-slate-400 mt-0.5 break-all">
                  {selectedFinding.resourceId}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close remediation modal"
                onClick={() => setSelectedFinding(null)}
                className="p-1.5 text-slate-400 hover:text-white rounded-md hover:bg-[#13223a] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="inline-flex p-1 bg-[#050a14] border border-[#1a2b47] rounded-md">
                  <button
                    type="button"
                    onClick={() => setScriptTab('terraform')}
                    className={`px-3 py-1.5 text-xs font-semibold rounded cursor-pointer ${
                      scriptTab === 'terraform'
                        ? 'bg-cyan-600 text-white'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    Terraform HCL
                  </button>
                  <button
                    type="button"
                    onClick={() => setScriptTab('cli')}
                    className={`px-3 py-1.5 text-xs font-semibold rounded cursor-pointer ${
                      scriptTab === 'cli'
                        ? 'bg-cyan-600 text-white'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    Cloud CLI
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() =>
                    void handleCopyScript(
                      scriptTab === 'terraform'
                        ? selectedFinding.remediationTerraform
                        : selectedFinding.remediationCli,
                      `${selectedFinding.id}-${scriptTab}`,
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
                >
                  {copiedId === `${selectedFinding.id}-${scriptTab}` ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-emerald-300">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy Script</span>
                    </>
                  )}
                </button>
              </div>

              <pre className="p-4 bg-[#050a14] border border-[#1a2b47] rounded-lg text-xs font-mono text-cyan-100 overflow-x-auto leading-relaxed whitespace-pre-wrap break-all">
                <code>
                  {scriptTab === 'terraform'
                    ? selectedFinding.remediationTerraform
                    : selectedFinding.remediationCli}
                </code>
              </pre>

              <p className="text-[11px] text-slate-400">
                Review and dry-run generated IaC/CLI patches (`terraform plan` or `--dry-run`) in
                staging before applying to production cloud accounts.
              </p>

              <div className="flex flex-wrap items-center justify-end gap-3 pt-2 border-t border-[#16243d]">
                <button
                  type="button"
                  onClick={() => setSelectedFinding(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-white border border-[#243859] rounded-md cursor-pointer"
                >
                  Close
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedFinding(null);
                    onSelectPlan('professional', 'monthly');
                  }}
                  className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                >
                  Unlock 1-Click Auto-Fix
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
