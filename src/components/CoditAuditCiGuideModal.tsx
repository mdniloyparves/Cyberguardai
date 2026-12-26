import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  GitBranch,
  KeyRound,
  Lock,
  Send,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import {
  buildCiPipelineSnippet,
  CODIT_AUDIT_CI_TRIGGERS,
  CODIT_AUDIT_FAIL_SEVERITIES,
  isValidRepoSlug,
  validateWebhookEndpointUrl,
  type CoditAuditCiProvider,
  type CoditAuditCiTrigger,
  type CoditAuditFailSeverity,
} from '../../shared/coditAudit';
import type {
  CoditAuditWebhookDoc,
  WebhookTestResult,
} from '../services/coditAuditIntegrationsService';

export type GuideProvider = 'github_actions' | 'gitlab_ci';

export interface CiGuideInitialConfig {
  provider?: GuideProvider;
  repository?: string;
  branchPattern?: string;
  triggers?: CoditAuditCiTrigger[];
  failOnSeverity?: CoditAuditFailSeverity;
  webhookId?: string;
}

export interface CoditAuditCiGuideModalProps {
  open: boolean;
  onClose: () => void;
  eligible: boolean;
  webhooks: CoditAuditWebhookDoc[];
  initialConfig?: CiGuideInitialConfig | null;
  onSendTestWebhook?: (webhook: CoditAuditWebhookDoc) => Promise<WebhookTestResult | null>;
  onUpgradePlan?: (planId: 'professional' | 'enterprise') => void;
}

interface GuideStepMeta {
  id: number;
  shortTitle: string;
  title: string;
  summary: string;
}

const GUIDE_STEPS: readonly GuideStepMeta[] = [
  {
    id: 0,
    shortTitle: '1. Configure',
    title: 'Prepare Repository & Webhook Target',
    summary: 'Customize the repository slug, branch, triggers, and HTTPS alert endpoint used throughout this guide.',
  },
  {
    id: 1,
    shortTitle: '2. Secret',
    title: 'Store Signing Secret Safely',
    summary: 'Add your Codit Audit signing secret to your CI provider secret manager—never hardcode it in YAML.',
  },
  {
    id: 2,
    shortTitle: '3. Workflow YAML',
    title: 'Add Pipeline Configuration File',
    summary: 'Copy or download the generated configuration file and place it at the exact path shown below.',
  },
  {
    id: 3,
    shortTitle: '4. Trigger Run',
    title: 'Commit & Run Your First Security Gate',
    summary: 'Push the workflow to a branch or open a pull/merge request to execute your first signed notification.',
  },
  {
    id: 4,
    shortTitle: '5. Verify',
    title: 'Verify HMAC Signature & Enforcement',
    summary: 'Confirm your receiver validates X-CoditAudit-Signature-256 and complete the rollout checklist.',
  },
];

const DEFAULT_TRIGGERS: CoditAuditCiTrigger[] = ['push', 'pull_request'];

const VERIFICATION_ITEMS: ReadonlyArray<{ id: string; label: string }> = [
  { id: 'secret', label: 'Added CODIT_AUDIT_WEBHOOK_SECRET in repository/project CI secrets' },
  { id: 'yaml', label: 'Committed workflow configuration file at the exact required path' },
  { id: 'run', label: 'Triggered a pipeline run and confirmed exit status is green' },
  { id: 'hmac', label: 'Verified X-CoditAudit-Signature-256 HMAC-SHA256 validation on receiver' },
  { id: 'gate', label: 'Enabled branch protection / merge checks for failing security jobs' },
];

export function CoditAuditCiGuideModal({
  open,
  onClose,
  eligible,
  webhooks,
  initialConfig = null,
  onSendTestWebhook,
  onUpgradePlan,
}: CoditAuditCiGuideModalProps) {
  const [provider, setProvider] = useState<GuideProvider>('github_actions');
  const [stepIndex, setStepIndex] = useState(0);
  const [repository, setRepository] = useState('acme/web-app');
  const [branchPattern, setBranchPattern] = useState('main');
  const [triggers, setTriggers] = useState<CoditAuditCiTrigger[]>(DEFAULT_TRIGGERS);
  const [failOnSeverity, setFailOnSeverity] = useState<CoditAuditFailSeverity>('high');
  const [selectedWebhookId, setSelectedWebhookId] = useState('');
  const [customWebhookUrl, setCustomWebhookUrl] = useState('');
  const [completedSteps, setCompletedSteps] = useState<number[]>([]);
  const [checkedVerifyIds, setCheckedVerifyIds] = useState<string[]>([]);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copyError, setCopyError] = useState<string | null>(null);
  const [testingWebhook, setTestingWebhook] = useState(false);
  const [testResult, setTestResult] = useState<WebhookTestResult | null>(null);

  useEffect(() => {
    if (!open) return;
    setProvider(initialConfig?.provider === 'gitlab_ci' ? 'gitlab_ci' : 'github_actions');
    setStepIndex(0);
    setRepository(initialConfig?.repository?.trim() || 'acme/web-app');
    setBranchPattern(initialConfig?.branchPattern?.trim() || 'main');
    setTriggers(
      initialConfig?.triggers && initialConfig.triggers.length > 0
        ? initialConfig.triggers
        : DEFAULT_TRIGGERS,
    );
    setFailOnSeverity(initialConfig?.failOnSeverity || 'high');
    setSelectedWebhookId(initialConfig?.webhookId || webhooks[0]?.id || '');
    setCustomWebhookUrl('');
    setCompletedSteps([]);
    setCheckedVerifyIds([]);
    setCopyError(null);
    setTestResult(null);
  }, [open, initialConfig, webhooks]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open, onClose]);

  const selectedWebhook = useMemo(
    () => webhooks.find((w) => w.id === selectedWebhookId) || null,
    [webhooks, selectedWebhookId],
  );

  const effectiveWebhookUrl =
    selectedWebhook?.url || customWebhookUrl.trim() || 'https://hooks.example.com/codit-audit';

  const cleanBranch = (branchPattern.split(',')[0] || 'main').trim() || 'main';
  const repoValid = isValidRepoSlug(repository);
  const urlValidation = useMemo(() => {
    if (selectedWebhook) return { ok: true as const };
    if (!customWebhookUrl.trim()) return { ok: true as const };
    return validateWebhookEndpointUrl(customWebhookUrl);
  }, [selectedWebhook, customWebhookUrl]);

  const configFile =
    provider === 'github_actions' ? '.github/workflows/codit-audit.yml' : '.gitlab-ci.yml';
  const downloadFileName = provider === 'github_actions' ? 'codit-audit.yml' : '.gitlab-ci.yml';

  const yamlSnippet = useMemo(
    () =>
      buildCiPipelineSnippet({
        provider: provider as CoditAuditCiProvider,
        repository: repository.trim() || 'your-org/your-repo',
        branchPattern: cleanBranch,
        triggers: triggers.length > 0 ? triggers : DEFAULT_TRIGGERS,
        failOnSeverity,
        webhookUrl: effectiveWebhookUrl,
      }),
    [provider, repository, cleanBranch, triggers, failOnSeverity, effectiveWebhookUrl],
  );

  const secretCliCommand = useMemo(() => {
    const safeRepo = repoValid ? repository.trim() : 'your-org/your-repo';
    if (provider === 'github_actions') {
      return `gh secret set CODIT_AUDIT_WEBHOOK_SECRET --repo "${safeRepo}"`;
    }
    return `glab variable set CODIT_AUDIT_WEBHOOK_SECRET --repo "${safeRepo}" --masked --protected`;
  }, [provider, repoValid, repository]);

  const gitCommitCommands = useMemo(() => {
    const safeDir =
      provider === 'github_actions' ? 'mkdir -p .github/workflows && ' : '';
    const commitMsg =
      provider === 'github_actions'
        ? 'ci: add Codit Audit GitHub Actions security gate'
        : 'ci: add Codit Audit GitLab CI security gate';
    return [
      `git checkout -b ci/codit-audit-setup`,
      `${safeDir}# Save the YAML file from Step 3 to ${configFile}`,
      `git add ${configFile}`,
      `git commit -m "${commitMsg}"`,
      `git push -u origin ci/codit-audit-setup`,
    ].join('\n');
  }, [provider, configFile]);

  const signatureVerifySnippet = useMemo(
    () =>
      [
        `import crypto from 'node:crypto';`,
        ``,
        `export function verifyCoditSignature(rawBody, signatureHeader, secret) {`,
        `  if (!signatureHeader || !signatureHeader.startsWith('sha256=')) return false;`,
        `  const expected = crypto`,
        `    .createHmac('sha256', secret)`,
        `    .update(rawBody)`,
        `    .digest('hex');`,
        `  const provided = signatureHeader.slice('sha256='.length);`,
        `  const a = Buffer.from(expected, 'utf8');`,
        `  const b = Buffer.from(provided, 'utf8');`,
        `  return a.length === b.length && crypto.timingSafeEqual(a, b);`,
        `}`,
      ].join('\n'),
    [],
  );

  const samplePayload = useMemo(
    () =>
      JSON.stringify(
        {
          event: 'audit.started',
          repository: repoValid ? repository.trim() : 'your-org/your-repo',
          ref: `refs/heads/${cleanBranch}`,
          failOnSeverity,
          failBuild: failOnSeverity !== 'none',
        },
        null,
        2,
      ),
    [repoValid, repository, cleanBranch, failOnSeverity],
  );

  if (!open) return null;

  const currentStep = GUIDE_STEPS[stepIndex] || GUIDE_STEPS[0];
  const progressPct = Math.round(((stepIndex + 1) / GUIDE_STEPS.length) * 100);
  const verifyCount = checkedVerifyIds.length;

  const copyText = async (text: string, key: string) => {
    setCopyError(null);
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 2000);
    } catch {
      setCopyError('Clipboard access was denied. Highlight the code and copy manually.');
    }
  };

  const downloadYaml = () => {
    const blob = new Blob([`${yamlSnippet}\n`], { type: 'text/yaml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = downloadFileName;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const toggleTrigger = (trg: CoditAuditCiTrigger) => {
    setTriggers((prev) =>
      prev.includes(trg)
        ? prev.length > 1
          ? prev.filter((item) => item !== trg)
          : prev
        : [...prev, trg],
    );
  };

  const markStepAndNext = () => {
    setCompletedSteps((prev) => (prev.includes(stepIndex) ? prev : [...prev, stepIndex]));
    if (stepIndex < GUIDE_STEPS.length - 1) {
      setStepIndex(stepIndex + 1);
    }
  };

  const toggleVerifyItem = (id: string) => {
    setCheckedVerifyIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleTestSelectedWebhook = async () => {
    if (!selectedWebhook || !onSendTestWebhook) return;
    setTestingWebhook(true);
    setTestResult(null);
    try {
      const res = await onSendTestWebhook(selectedWebhook);
      if (res) setTestResult(res);
    } finally {
      setTestingWebhook(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-3 sm:p-6"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="codit-ci-guide-title"
    >
      <div className="w-full max-w-4xl max-h-[92vh] bg-[#0a1222] border border-[#1f3354] rounded-xl shadow-2xl flex flex-col overflow-hidden">
        {/* Modal Header */}
        <div className="px-6 py-4 border-b border-[#16243d] flex items-start justify-between gap-4 shrink-0">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
              <GitBranch className="w-3.5 h-3.5" />
              <span>INTERACTIVE CI/CD SETUP GUIDE</span>
            </div>
            <h2 id="codit-ci-guide-title" className="text-lg font-semibold text-white">
              Connect {provider === 'github_actions' ? 'GitHub Actions' : 'GitLab CI/CD'} to Codit Audit
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-white rounded-md hover:bg-[#13223b] transition-colors cursor-pointer"
            aria-label="Close setup guide"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Provider Toggle & Progress Bar */}
        <div className="px-6 py-3.5 bg-[#070d19] border-b border-[#16243d] space-y-3 shrink-0">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex rounded-md border border-[#1e304d] bg-[#050a14] p-0.5">
              <button
                type="button"
                onClick={() => {
                  setProvider('github_actions');
                  setCopiedKey(null);
                }}
                className={`px-3.5 py-1.5 text-xs font-semibold rounded transition-colors cursor-pointer ${
                  provider === 'github_actions'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                GitHub Actions
              </button>
              <button
                type="button"
                onClick={() => {
                  setProvider('gitlab_ci');
                  setCopiedKey(null);
                }}
                className={`px-3.5 py-1.5 text-xs font-semibold rounded transition-colors cursor-pointer ${
                  provider === 'gitlab_ci'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                GitLab CI/CD
              </button>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              Step {stepIndex + 1} of {GUIDE_STEPS.length} · {progressPct}%
            </span>
          </div>

          <div className="w-full h-1.5 bg-[#122038] rounded-full overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${
                provider === 'github_actions' ? 'bg-blue-500' : 'bg-emerald-500'
              }`}
              style={{ width: `${progressPct}%` }}
            />
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-1.5">
            {GUIDE_STEPS.map((s) => {
              const active = s.id === stepIndex;
              const done = completedSteps.includes(s.id);
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setStepIndex(s.id)}
                  className={`px-2.5 py-1.5 rounded text-[11px] font-medium border text-left flex items-center gap-1.5 transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#12233f] border-blue-500/80 text-white'
                      : done
                        ? 'bg-[#091c1b] border-emerald-700/60 text-emerald-300'
                        : 'bg-[#050a14] border-[#16243d] text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {done && <CheckCircle2 className="w-3 h-3 text-emerald-400 shrink-0" />}
                  <span className="truncate">{s.shortTitle}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Scrollable Step Body */}
        <div className="flex-1 overflow-y-auto px-6 py-6 space-y-5">
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-white">{currentStep.title}</h3>
            <p className="text-xs text-slate-400 leading-relaxed">{currentStep.summary}</p>
          </div>

          {!eligible && (
            <div className="p-3.5 bg-amber-950/30 border border-amber-700/60 rounded-md flex flex-wrap items-center justify-between gap-3 text-xs text-amber-200">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-amber-300 shrink-0" />
                <span>
                  Preview mode: active Professional ($49/mo) or Enterprise ($149/mo) is required to
                  save webhooks and send live test deliveries.
                </span>
              </div>
              {onUpgradePlan && (
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onUpgradePlan('professional');
                  }}
                  className="px-3 py-1.5 text-[11px] font-semibold bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/60 text-amber-100 rounded cursor-pointer"
                >
                  View Plans
                </button>
              )}
            </div>
          )}

          {copyError && (
            <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
              {copyError}
            </div>
          )}

          {/* STEP 1: Configure */}
          {stepIndex === 0 && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="guide-repo" className="block text-xs font-medium text-slate-300">
                    Repository (owner/repo)
                  </label>
                  <input
                    id="guide-repo"
                    type="text"
                    value={repository}
                    onChange={(e) => setRepository(e.target.value)}
                    placeholder="acme/web-app"
                    className={`w-full px-3.5 py-2.5 bg-[#050a14] border rounded-md text-sm font-mono text-white outline-none ${
                      repoValid
                        ? 'border-[#243859] focus:border-blue-500'
                        : 'border-amber-600 focus:border-amber-400'
                    }`}
                  />
                  {!repoValid && (
                    <p className="text-[11px] text-amber-300">
                      Use owner/repo format (letters, numbers, dots, hyphens, underscores).
                    </p>
                  )}
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="guide-branch" className="block text-xs font-medium text-slate-300">
                    Default / Protected Branch
                  </label>
                  <input
                    id="guide-branch"
                    type="text"
                    value={branchPattern}
                    onChange={(e) => setBranchPattern(e.target.value)}
                    placeholder="main"
                    className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm font-mono text-white outline-none"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="guide-severity" className="block text-xs font-medium text-slate-300">
                    Severity Gate
                  </label>
                  <select
                    id="guide-severity"
                    value={failOnSeverity}
                    onChange={(e) => setFailOnSeverity(e.target.value as CoditAuditFailSeverity)}
                    className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm text-white outline-none"
                  >
                    {CODIT_AUDIT_FAIL_SEVERITIES.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="guide-webhook" className="block text-xs font-medium text-slate-300">
                    Target HTTPS Webhook
                  </label>
                  {webhooks.length > 0 ? (
                    <select
                      id="guide-webhook"
                      value={selectedWebhookId}
                      onChange={(e) => setSelectedWebhookId(e.target.value)}
                      className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm text-white outline-none"
                    >
                      {webhooks.map((w) => (
                        <option key={w.id} value={w.id}>
                          {w.name} ({w.url})
                        </option>
                      ))}
                      <option value="">Custom HTTPS URL...</option>
                    </select>
                  ) : (
                    <input
                      id="guide-webhook"
                      type="url"
                      value={customWebhookUrl}
                      onChange={(e) => setCustomWebhookUrl(e.target.value)}
                      placeholder="https://hooks.example.com/codit-audit"
                      className={`w-full px-3.5 py-2.5 bg-[#050a14] border rounded-md text-sm font-mono text-white outline-none ${
                        urlValidation.ok
                          ? 'border-[#243859] focus:border-blue-500'
                          : 'border-red-600 focus:border-red-400'
                      }`}
                    />
                  )}
                </div>
              </div>

              {webhooks.length > 0 && !selectedWebhookId && (
                <div className="space-y-1.5">
                  <label
                    htmlFor="guide-custom-wh"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Custom HTTPS Webhook URL
                  </label>
                  <input
                    id="guide-custom-wh"
                    type="url"
                    value={customWebhookUrl}
                    onChange={(e) => setCustomWebhookUrl(e.target.value)}
                    placeholder="https://hooks.example.com/codit-audit"
                    className={`w-full px-3.5 py-2.5 bg-[#050a14] border rounded-md text-sm font-mono text-white outline-none ${
                      urlValidation.ok
                        ? 'border-[#243859] focus:border-blue-500'
                        : 'border-red-600 focus:border-red-400'
                    }`}
                  />
                </div>
              )}

              {!urlValidation.ok && (
                <p className="text-xs text-red-300">
                  {urlValidation.error || 'Enter a valid public HTTPS webhook URL.'}
                </p>
              )}

              <div className="space-y-2">
                <p className="text-xs font-medium text-slate-300">Run Triggers</p>
                <div className="flex flex-wrap gap-2.5">
                  {CODIT_AUDIT_CI_TRIGGERS.filter(
                    (t) => t.id === 'push' || t.id === 'pull_request' || t.id === 'tag',
                  ).map((trg) => {
                    const active = triggers.includes(trg.id);
                    return (
                      <button
                        key={trg.id}
                        type="button"
                        onClick={() => toggleTrigger(trg.id)}
                        className={`px-3 py-1.5 text-xs rounded-md border transition-colors cursor-pointer ${
                          active
                            ? 'bg-[#0d1c36] border-blue-500/80 text-white'
                            : 'bg-[#050a14] border-[#1e304d] text-slate-400 hover:text-white'
                        }`}
                      >
                        {trg.label}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {/* STEP 2: Secret Setup */}
          {stepIndex === 1 && (
            <div className="space-y-4">
              <div className="bg-[#050a14] border border-[#1e304d] rounded-lg p-5 space-y-3">
                <div className="flex items-center gap-2 text-xs font-semibold text-white">
                  <KeyRound className="w-4 h-4 text-amber-300" />
                  <span>
                    {provider === 'github_actions'
                      ? 'Add Secret in GitHub Repository Settings'
                      : 'Add Masked Variable in GitLab CI/CD Settings'}
                  </span>
                </div>
                {provider === 'github_actions' ? (
                  <ol className="list-decimal list-inside space-y-2 text-xs text-slate-300 leading-relaxed">
                    <li>
                      Open <span className="font-mono text-blue-300">{repository || 'owner/repo'}</span> on GitHub and go to{' '}
                      <span className="text-white font-medium">Settings → Secrets and variables → Actions</span>.
                    </li>
                    <li>
                      Click <span className="text-white font-medium">New repository secret</span>.
                    </li>
                    <li>
                      Set <span className="text-white font-medium">Name</span> to{' '}
                      <code className="font-mono text-emerald-300">CODIT_AUDIT_WEBHOOK_SECRET</code>.
                    </li>
                    <li>
                      Paste the signing secret shown when you created or rotated your webhook
                      {selectedWebhook ? (
                        <span className="text-slate-400">
                          {' '}
                          (hint: <code className="font-mono text-amber-200">whsec_••••{selectedWebhook.secretLast4}</code>)
                        </span>
                      ) : null}
                      , then click <span className="text-white font-medium">Add secret</span>.
                    </li>
                  </ol>
                ) : (
                  <ol className="list-decimal list-inside space-y-2 text-xs text-slate-300 leading-relaxed">
                    <li>
                      Open <span className="font-mono text-emerald-300">{repository || 'group/project'}</span> in GitLab and go to{' '}
                      <span className="text-white font-medium">Settings → CI/CD → Variables</span>.
                    </li>
                    <li>
                      Expand the section and click <span className="text-white font-medium">Add variable</span>.
                    </li>
                    <li>
                      Set <span className="text-white font-medium">Key</span> to{' '}
                      <code className="font-mono text-emerald-300">CODIT_AUDIT_WEBHOOK_SECRET</code> and enable both{' '}
                      <span className="text-white font-medium">Mask variable</span> and{' '}
                      <span className="text-white font-medium">Protect variable</span>.
                    </li>
                    <li>
                      Paste your webhook signing secret
                      {selectedWebhook ? (
                        <span className="text-slate-400">
                          {' '}
                          (hint: <code className="font-mono text-amber-200">whsec_••••{selectedWebhook.secretLast4}</code>)
                        </span>
                      ) : null}{' '}
                      and click <span className="text-white font-medium">Add variable</span>.
                    </li>
                  </ol>
                )}
              </div>

              <div className="bg-[#050a14] border border-[#1e304d] rounded-lg overflow-hidden">
                <div className="px-4 py-2.5 border-b border-[#16243d] flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-slate-300 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-slate-400" />
                    Optional CLI shortcut ({provider === 'github_actions' ? 'GitHub CLI' : 'GitLab CLI'})
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyText(secretCliCommand, 'secret-cli')}
                    className="px-2.5 py-1 text-[11px] font-medium bg-[#14233d] hover:bg-[#1c3052] text-white border border-[#2a426b] rounded flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === 'secret-cli' ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
                <pre className="p-4 text-xs font-mono text-emerald-300 overflow-x-auto">
                  <code>{secretCliCommand}</code>
                </pre>
              </div>
              <p className="text-[11px] text-slate-400">
                Both CLI commands prompt interactively for the secret value so it stays out of your
                shell history and repository files.
              </p>
            </div>
          )}

          {/* STEP 3: Pipeline YAML */}
          {stepIndex === 2 && (
            <div className="space-y-4">
              <div className="bg-[#050a14] border border-[#1e304d] rounded-lg overflow-hidden">
                <div className="px-4 py-2.5 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-mono text-blue-300">{configFile}</span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={downloadYaml}
                      className="px-2.5 py-1 text-[11px] font-medium bg-[#14233d] hover:bg-[#1c3052] text-white border border-[#2a426b] rounded flex items-center gap-1 cursor-pointer"
                    >
                      <Download className="w-3 h-3" />
                      Download
                    </button>
                    <button
                      type="button"
                      onClick={() => void copyText(yamlSnippet, 'yaml-snippet')}
                      className="px-2.5 py-1 text-[11px] font-medium bg-blue-600 hover:bg-blue-500 text-white rounded flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey === 'yaml-snippet' ? (
                        <>
                          <Check className="w-3 h-3" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" />
                          Copy YAML
                        </>
                      )}
                    </button>
                  </div>
                </div>
                <pre className="p-4 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed">
                  <code>{yamlSnippet}</code>
                </pre>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Every request signs the raw JSON body with{' '}
                <code className="font-mono text-slate-200">CODIT_AUDIT_WEBHOOK_SECRET</code> using
                HMAC-SHA256 and sends the result in{' '}
                <code className="font-mono text-slate-200">X-CoditAudit-Signature-256</code>. The
                configured gate is{' '}
                <span className="text-amber-300 font-medium">
                  {CODIT_AUDIT_FAIL_SEVERITIES.find((s) => s.id === failOnSeverity)?.label}
                </span>
                .
              </p>
            </div>
          )}

          {/* STEP 4: Commit & Trigger */}
          {stepIndex === 3 && (
            <div className="space-y-4">
              <div className="bg-[#050a14] border border-[#1e304d] rounded-lg overflow-hidden">
                <div className="px-4 py-2.5 border-b border-[#16243d] flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-slate-300 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-slate-400" />
                    Commit workflow to a test branch
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyText(gitCommitCommands, 'git-cmds')}
                    className="px-2.5 py-1 text-[11px] font-medium bg-[#14233d] hover:bg-[#1c3052] text-white border border-[#2a426b] rounded flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === 'git-cmds' ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        Copy Commands
                      </>
                    )}
                  </button>
                </div>
                <pre className="p-4 text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">
                  <code>{gitCommitCommands}</code>
                </pre>
              </div>

              <div className="bg-[#050a14] border border-[#1e304d] rounded-lg p-5 space-y-2 text-xs text-slate-300 leading-relaxed">
                <p className="font-semibold text-white">Where to monitor the first run</p>
                {provider === 'github_actions' ? (
                  <p>
                    Open a pull request targeting{' '}
                    <code className="font-mono text-blue-300">{cleanBranch}</code>, then visit the{' '}
                    <span className="text-white font-medium">Actions</span> tab and open{' '}
                    <span className="text-white font-medium">Codit Audit Security Gate</span>. Confirm
                    the <code className="font-mono text-slate-200">Notify Codit Audit Webhook</code>{' '}
                    step completes with HTTP 2xx.
                  </p>
                ) : (
                  <p>
                    Open a merge request targeting{' '}
                    <code className="font-mono text-emerald-300">{cleanBranch}</code>, then open{' '}
                    <span className="text-white font-medium">Build → Pipelines</span> and inspect the{' '}
                    <code className="font-mono text-slate-200">codit_audit_scan</code> job log.
                    Confirm the signed POST returns HTTP 2xx.
                  </p>
                )}
              </div>
            </div>
          )}

          {/* STEP 5: Verify & Checklist */}
          {stepIndex === 4 && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-[#050a14] border border-[#1e304d] rounded-lg overflow-hidden">
                  <div className="px-4 py-2 border-b border-[#16243d] flex items-center justify-between gap-2">
                    <span className="text-xs font-mono text-slate-300">Sample Event Payload</span>
                    <button
                      type="button"
                      onClick={() => void copyText(samplePayload, 'sample-payload')}
                      className="text-[11px] text-blue-300 hover:text-blue-200 flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey === 'sample-payload' ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                      {copiedKey === 'sample-payload' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed">
                    <code>{samplePayload}</code>
                  </pre>
                </div>

                <div className="bg-[#050a14] border border-[#1e304d] rounded-lg overflow-hidden">
                  <div className="px-4 py-2 border-b border-[#16243d] flex items-center justify-between gap-2">
                    <span className="text-xs font-mono text-slate-300">
                      Receiver Signature Check (Node.js)
                    </span>
                    <button
                      type="button"
                      onClick={() => void copyText(signatureVerifySnippet, 'verify-sig')}
                      className="text-[11px] text-blue-300 hover:text-blue-200 flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey === 'verify-sig' ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                      {copiedKey === 'verify-sig' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="p-3.5 text-[11px] font-mono text-emerald-300 overflow-x-auto leading-relaxed">
                    <code>{signatureVerifySnippet}</code>
                  </pre>
                </div>
              </div>

              {/* Optional live test action */}
              {eligible && selectedWebhook && onSendTestWebhook && (
                <div className="bg-[#050a14] border border-[#1e304d] rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <p className="text-xs font-semibold text-white">
                      Test linked webhook: {selectedWebhook.name}
                    </p>
                    <p className="text-[11px] font-mono text-slate-400 truncate">
                      {selectedWebhook.url}
                    </p>
                    {testResult && (
                      <p
                        className={`text-[11px] font-mono pt-1 ${
                          testResult.ok ? 'text-emerald-400' : 'text-amber-300'
                        }`}
                      >
                        {testResult.statusCode ? `HTTP ${testResult.statusCode} · ` : ''}
                        {testResult.message}
                      </p>
                    )}
                  </div>
                  <button
                    type="button"
                    disabled={testingWebhook}
                    onClick={() => void handleTestSelectedWebhook()}
                    className="px-3.5 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-md flex items-center gap-1.5 shrink-0 cursor-pointer"
                  >
                    <Send className="w-3.5 h-3.5" />
                    {testingWebhook ? 'Sending...' : 'Send Test Event'}
                  </button>
                </div>
              )}

              {/* Interactive Checklist */}
              <div className="bg-[#050a14] border border-[#1e304d] rounded-lg p-5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-white flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    Rollout Verification Checklist
                  </span>
                  <span className="text-xs font-mono tabular-nums text-emerald-400">
                    {verifyCount} / {VERIFICATION_ITEMS.length} verified
                  </span>
                </div>
                <div className="space-y-2">
                  {VERIFICATION_ITEMS.map((item) => {
                    const checked = checkedVerifyIds.includes(item.id);
                    return (
                      <label
                        key={item.id}
                        className={`flex items-start gap-2.5 p-2.5 rounded border text-xs cursor-pointer transition-colors ${
                          checked
                            ? 'bg-[#091c1b] border-emerald-700/60 text-emerald-200'
                            : 'bg-[#0a1222] border-[#16243d] text-slate-300 hover:border-[#243859]'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleVerifyItem(item.id)}
                          className="mt-0.5 accent-emerald-500"
                        />
                        <span>{item.label}</span>
                      </label>
                    );
                  })}
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer Controls */}
        <div className="px-6 py-4 bg-[#070d19] border-t border-[#16243d] flex flex-wrap items-center justify-between gap-3 shrink-0">
          <button
            type="button"
            disabled={stepIndex === 0}
            onClick={() => setStepIndex((prev) => Math.max(0, prev - 1))}
            className="px-3.5 py-2 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] disabled:opacity-40 text-slate-200 border border-[#243859] rounded-md flex items-center gap-1.5 cursor-pointer"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
            Previous
          </button>

          <div className="flex items-center gap-2.5">
            {stepIndex < GUIDE_STEPS.length - 1 ? (
              <button
                type="button"
                onClick={markStepAndNext}
                className="px-4 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-md flex items-center gap-1.5 cursor-pointer"
              >
                <span>Complete &amp; Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md flex items-center gap-1.5 cursor-pointer"
              >
                <Check className="w-3.5 h-3.5" />
                Finish Guide
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
