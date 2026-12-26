import React, { useCallback, useEffect, useState } from 'react';
import {
  BookOpen,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  GitBranch,
  KeyRound,
  Lock,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  Trash2,
  Webhook,
  X,
} from 'lucide-react';
import {
  buildCiPipelineSnippet,
  CODIT_AUDIT_CI_PROVIDERS,
  CODIT_AUDIT_CI_TRIGGERS,
  CODIT_AUDIT_FAIL_SEVERITIES,
  CODIT_AUDIT_WEBHOOK_EVENTS,
  getCoditAuditIntegrationLimits,
  isCoditAuditCiCdEligible,
  isValidRepoSlug,
  validateWebhookEndpointUrl,
  type CoditAuditCiProvider,
  type CoditAuditCiTrigger,
  type CoditAuditFailSeverity,
  type CoditAuditPlanId,
  type CoditAuditSubscriptionStatus,
  type CoditAuditWebhookEvent,
} from '../../shared/coditAudit';
import {
  createCoditAuditPipeline,
  createCoditAuditWebhook,
  deleteCoditAuditPipeline,
  deleteCoditAuditWebhook,
  listCoditAuditPipelines,
  listCoditAuditWebhooks,
  recordCoditAuditWebhookTestResult,
  rotateCoditAuditWebhookSecret,
  sendTestWebhookDelivery,
  toggleCoditAuditPipeline,
  toggleCoditAuditWebhook,
  type CoditAuditPipelineDoc,
  type CoditAuditWebhookDoc,
  type WebhookTestResult,
} from '../services/coditAuditIntegrationsService';
import {
  CoditAuditCiGuideModal,
  type CiGuideInitialConfig,
} from './CoditAuditCiGuideModal';
import { formatTimestamp } from '../services/firestoreService';

export interface CoditAuditIntegrationsPanelProps {
  uid: string;
  planId: CoditAuditPlanId | null;
  status: CoditAuditSubscriptionStatus | null;
  isAdmin: boolean;
  getIdToken: (forceRefresh?: boolean) => Promise<string | null>;
  onUpgradePlan: (planId: 'professional' | 'enterprise') => void;
}

const DEFAULT_WEBHOOK_EVENTS: CoditAuditWebhookEvent[] = [
  'audit.completed',
  'vulnerability.critical',
  'secret.detected',
];

const DEFAULT_CI_TRIGGERS: CoditAuditCiTrigger[] = ['push', 'pull_request'];

export function CoditAuditIntegrationsPanel({
  uid,
  planId,
  status,
  isAdmin,
  getIdToken,
  onUpgradePlan,
}: CoditAuditIntegrationsPanelProps) {
  const eligible = isAdmin || isCoditAuditCiCdEligible(planId, status);
  const effectiveTier: CoditAuditPlanId =
    isAdmin && (!planId || (planId !== 'professional' && planId !== 'enterprise'))
      ? 'enterprise'
      : planId || 'free';
  const isEnterprise = isAdmin || (planId === 'enterprise' && status === 'active');
  const limits = isAdmin
    ? getCoditAuditIntegrationLimits('enterprise')
    : getCoditAuditIntegrationLimits(planId);

  const [webhooks, setWebhooks] = useState<CoditAuditWebhookDoc[]>([]);
  const [pipelines, setPipelines] = useState<CoditAuditPipelineDoc[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Ephemeral in-memory secrets shown once after create/rotate and reused only for same-session test signing
  const [sessionSecrets, setSessionSecrets] = useState<Record<string, string>>({});
  const [revealedSecret, setRevealedSecret] = useState<{
    webhookName: string;
    secret: string;
    rotated: boolean;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Webhook form state
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whEvents, setWhEvents] = useState<CoditAuditWebhookEvent[]>(DEFAULT_WEBHOOK_EVENTS);
  const [whBusy, setWhBusy] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, WebhookTestResult>>({});
  const [rotatingId, setRotatingId] = useState<string | null>(null);
  const [mutatingWhId, setMutatingWhId] = useState<string | null>(null);

  // Pipeline form state
  const [ciName, setCiName] = useState('');
  const [ciProvider, setCiProvider] = useState<CoditAuditCiProvider>('github_actions');
  const [ciRepo, setCiRepo] = useState('');
  const [ciBranch, setCiBranch] = useState('main');
  const [ciTriggers, setCiTriggers] = useState<CoditAuditCiTrigger[]>(DEFAULT_CI_TRIGGERS);
  const [ciFailOn, setCiFailOn] = useState<CoditAuditFailSeverity>('high');
  const [ciWebhookId, setCiWebhookId] = useState('');
  const [ciBusy, setCiBusy] = useState(false);
  const [mutatingCiId, setMutatingCiId] = useState<string | null>(null);
  const [expandedPipelineId, setExpandedPipelineId] = useState<string | null>(null);

  // Interactive GitHub Actions / GitLab CI setup guide modal
  const [guideOpen, setGuideOpen] = useState(false);
  const [guideInitialConfig, setGuideInitialConfig] = useState<CiGuideInitialConfig | null>(null);

  const openGuideModal = (config: CiGuideInitialConfig | null = null) => {
    setGuideInitialConfig(config);
    setGuideOpen(true);
  };

  const loadIntegrations = useCallback(async () => {
    if (!uid || !eligible) return;
    setLoading(true);
    setError(null);
    try {
      const [whList, ciList] = await Promise.all([
        listCoditAuditWebhooks(uid, 50),
        listCoditAuditPipelines(uid, 50),
      ]);
      setWebhooks(whList);
      setPipelines(ciList);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to load webhook triggers and CI/CD pipeline configurations.',
      );
    } finally {
      setLoading(false);
    }
  }, [uid, eligible]);

  useEffect(() => {
    void loadIntegrations();
  }, [loadIntegrations]);

  const copyToClipboard = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 2000);
    } catch {
      setError('Clipboard access was denied by the browser. Select and copy manually.');
    }
  };

  if (!eligible) {
    return (
      <section className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-8 lg:p-10 space-y-6">
        <div className="flex items-start gap-4 max-w-2xl">
          <div className="w-11 h-11 rounded-lg bg-[#050a14] border border-[#243859] flex items-center justify-center shrink-0">
            <Lock className="w-5 h-5 text-amber-300" />
          </div>
          <div className="space-y-2">
            <p className="text-xs font-mono text-amber-300">PROFESSIONAL &amp; ENTERPRISE FEATURE</p>
            <h2 className="text-xl font-semibold text-white">
              Unlock Webhook Triggers &amp; CI/CD Pipeline Integrations
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Automate Codit Audit checks inside GitHub Actions, GitLab CI/CD, Jenkins, and
              Bitbucket Pipelines with signed HTTPS webhook alerts. Upgrade to an active{' '}
              <span className="text-white font-medium">Professional ($49/mo)</span> or{' '}
              <span className="text-white font-medium">Enterprise ($149/mo)</span> subscription to
              configure endpoints and download pipeline templates.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 max-w-3xl">
          <div className="bg-[#050a14] border border-[#1e304d] rounded-lg p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">Professional Plan</h3>
              <span className="text-xs font-mono text-blue-300">$49/mo</span>
            </div>
            <ul className="space-y-1.5 text-xs text-slate-300">
              <li>Up to 5 signed HTTPS webhook endpoints</li>
              <li>Up to 10 CI/CD pipeline configurations</li>
              <li>Audit, vulnerability, secret leak &amp; AI patch alerts</li>
              <li>Live test delivery with HMAC-SHA256 verification</li>
            </ul>
            <button
              type="button"
              onClick={() => onUpgradePlan('professional')}
              className="w-full py-2.5 px-4 text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors cursor-pointer"
            >
              Upgrade to Professional
            </button>
          </div>

          <div className="bg-[#050a14] border border-[#1e304d] rounded-lg p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">Enterprise Plan</h3>
              <span className="text-xs font-mono text-emerald-300">$149/mo</span>
            </div>
            <ul className="space-y-1.5 text-xs text-slate-300">
              <li>Up to 25 signed HTTPS webhook endpoints</li>
              <li>Up to 50 CI/CD pipeline configurations</li>
              <li>Includes SOC2, ISO 27001 &amp; HIPAA violation events</li>
              <li>Priority engineering onboarding &amp; custom rules</li>
            </ul>
            <button
              type="button"
              onClick={() => onUpgradePlan('enterprise')}
              className="w-full py-2.5 px-4 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md transition-colors cursor-pointer"
            >
              Upgrade to Enterprise
            </button>
          </div>
        </div>

        <div className="pt-2 border-t border-[#16243d] flex flex-wrap items-center justify-between gap-3 max-w-3xl">
          <p className="text-xs text-slate-400">
            Want to review the setup flow before upgrading?
          </p>
          <button
            type="button"
            onClick={() => openGuideModal({ provider: 'github_actions' })}
            className="px-3.5 py-2 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] text-white border border-[#2a426b] rounded-md flex items-center gap-1.5 cursor-pointer"
          >
            <BookOpen className="w-3.5 h-3.5 text-blue-400" />
            Preview GitHub &amp; GitLab Setup Guide
          </button>
        </div>

        <CoditAuditCiGuideModal
          open={guideOpen}
          onClose={() => setGuideOpen(false)}
          eligible={false}
          webhooks={[]}
          initialConfig={guideInitialConfig}
          onUpgradePlan={onUpgradePlan}
        />
      </section>
    );
  }

  const toggleWebhookEvent = (evt: CoditAuditWebhookEvent) => {
    if (evt === 'compliance.violation' && !isEnterprise) return;
    setWhEvents((prev) =>
      prev.includes(evt) ? prev.filter((item) => item !== evt) : [...prev, evt],
    );
  };

  const toggleCiTrigger = (trg: CoditAuditCiTrigger) => {
    setCiTriggers((prev) =>
      prev.includes(trg) ? prev.filter((item) => item !== trg) : [...prev, trg],
    );
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (webhooks.length >= limits.maxWebhooks) {
      setError(
        `You have reached your ${effectiveTier} plan limit of ${limits.maxWebhooks} webhook endpoints.`,
      );
      return;
    }

    const urlCheck = validateWebhookEndpointUrl(whUrl);
    if (!urlCheck.ok) {
      setError(urlCheck.error || 'Enter a valid public HTTPS webhook URL.');
      return;
    }
    if (whEvents.length === 0) {
      setError('Select at least one webhook trigger event.');
      return;
    }

    setWhBusy(true);
    try {
      const { webhook, rawSecret } = await createCoditAuditWebhook({
        ownerId: uid,
        name: whName,
        url: whUrl,
        events: whEvents,
      });
      setWebhooks((prev) => [webhook, ...prev]);
      setSessionSecrets((prev) => ({ ...prev, [webhook.id]: rawSecret }));
      setRevealedSecret({ webhookName: webhook.name, secret: rawSecret, rotated: false });
      setWhName('');
      setWhUrl('');
      setWhEvents(DEFAULT_WEBHOOK_EVENTS);
      setNotice(`Webhook "${webhook.name}" created. Copy the signing secret below before closing.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create webhook endpoint.');
    } finally {
      setWhBusy(false);
    }
  };

  const handleToggleWebhook = async (wh: CoditAuditWebhookDoc) => {
    setError(null);
    setMutatingWhId(wh.id);
    try {
      await toggleCoditAuditWebhook(wh.id, !wh.enabled);
      setWebhooks((prev) =>
        prev.map((item) => (item.id === wh.id ? { ...item, enabled: !wh.enabled } : item)),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update webhook status.');
    } finally {
      setMutatingWhId(null);
    }
  };

  const handleRotateSecret = async (wh: CoditAuditWebhookDoc) => {
    setError(null);
    setNotice(null);
    setRotatingId(wh.id);
    try {
      const next = await rotateCoditAuditWebhookSecret(wh.id);
      setWebhooks((prev) =>
        prev.map((item) =>
          item.id === wh.id
            ? { ...item, secretHash: next.secretHash, secretLast4: next.secretLast4 }
            : item,
        ),
      );
      setSessionSecrets((prev) => ({ ...prev, [wh.id]: next.rawSecret }));
      setRevealedSecret({ webhookName: wh.name, secret: next.rawSecret, rotated: true });
      setNotice(
        `Signing secret rotated for "${wh.name}". Update your receiver environment variable immediately.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to rotate webhook signing secret.');
    } finally {
      setRotatingId(null);
    }
  };

  const handleTestWebhook = async (wh: CoditAuditWebhookDoc): Promise<WebhookTestResult | null> => {
    setError(null);
    setNotice(null);
    setTestingId(wh.id);
    try {
      const idToken = await getIdToken();
      if (!idToken) {
        throw new Error('Your session has expired. Sign in again to send a test webhook.');
      }
      const result = await sendTestWebhookDelivery({
        idToken,
        webhook: wh,
        signingSecret: sessionSecrets[wh.id],
      });
      setTestResults((prev) => ({ ...prev, [wh.id]: result }));
      void recordCoditAuditWebhookTestResult(wh.id, result);
      setWebhooks((prev) =>
        prev.map((item) =>
          item.id === wh.id
            ? {
                ...item,
                lastTestStatus: result.statusCode,
                lastTestOk: result.ok,
                lastTestMessage: result.message,
              }
            : item,
        ),
      );
      return result;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to send test webhook delivery.');
      return null;
    } finally {
      setTestingId(null);
    }
  };

  const handleDeleteWebhook = async (wh: CoditAuditWebhookDoc) => {
    setError(null);
    setMutatingWhId(wh.id);
    try {
      await deleteCoditAuditWebhook(wh.id);
      setWebhooks((prev) => prev.filter((item) => item.id !== wh.id));
      setSessionSecrets((prev) => {
        const next = { ...prev };
        delete next[wh.id];
        return next;
      });
      if (ciWebhookId === wh.id) setCiWebhookId('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete webhook endpoint.');
    } finally {
      setMutatingWhId(null);
    }
  };

  const handleCreatePipeline = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (pipelines.length >= limits.maxPipelines) {
      setError(
        `You have reached your ${effectiveTier} plan limit of ${limits.maxPipelines} CI/CD pipelines.`,
      );
      return;
    }
    if (!isValidRepoSlug(ciRepo)) {
      setError('Repository must use owner/repo format (for example, acme/web-app).');
      return;
    }
    if (ciTriggers.length === 0) {
      setError('Select at least one CI/CD trigger event.');
      return;
    }

    setCiBusy(true);
    try {
      const created = await createCoditAuditPipeline({
        ownerId: uid,
        name: ciName,
        provider: ciProvider,
        repository: ciRepo,
        branchPattern: ciBranch,
        triggers: ciTriggers,
        failOnSeverity: ciFailOn,
        webhookId: ciWebhookId || undefined,
      });
      setPipelines((prev) => [created, ...prev]);
      setExpandedPipelineId(created.id);
      setCiName('');
      setCiRepo('');
      setCiBranch('main');
      setCiTriggers(DEFAULT_CI_TRIGGERS);
      setCiFailOn('high');
      setCiWebhookId('');
      setNotice(
        `CI/CD pipeline "${created.name}" saved. Expand its config snippet below to add it to your repository.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save CI/CD pipeline configuration.');
    } finally {
      setCiBusy(false);
    }
  };

  const handleTogglePipeline = async (pl: CoditAuditPipelineDoc) => {
    setError(null);
    setMutatingCiId(pl.id);
    try {
      await toggleCoditAuditPipeline(pl.id, !pl.enabled);
      setPipelines((prev) =>
        prev.map((item) => (item.id === pl.id ? { ...item, enabled: !pl.enabled } : item)),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update pipeline status.');
    } finally {
      setMutatingCiId(null);
    }
  };

  const handleDeletePipeline = async (pl: CoditAuditPipelineDoc) => {
    setError(null);
    setMutatingCiId(pl.id);
    try {
      await deleteCoditAuditPipeline(pl.id);
      setPipelines((prev) => prev.filter((item) => item.id !== pl.id));
      if (expandedPipelineId === pl.id) setExpandedPipelineId(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete CI/CD pipeline.');
    } finally {
      setMutatingCiId(null);
    }
  };

  return (
    <div className="space-y-8">
      {/* Access & Quota Strip */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-0.5">
          <p className="text-xs font-mono text-emerald-400">
            {isAdmin && planId !== 'professional' && planId !== 'enterprise'
              ? 'ADMIN OVERRIDE · ENTERPRISE ACCESS'
              : `${effectiveTier.toUpperCase()} INTEGRATION ACCESS ACTIVE`}
          </p>
          <p className="text-xs text-slate-400">
            Payloads are signed with HMAC-SHA256 (<span className="font-mono text-slate-300">X-CoditAudit-Signature-256</span>). Only HTTPS public hosts are permitted.
          </p>
        </div>
        <div className="flex items-center gap-6 text-xs font-mono tabular-nums">
          <div>
            <span className="font-sans text-slate-500 mr-2">Webhooks</span>
            <span className="text-white font-semibold">
              {webhooks.length} / {limits.maxWebhooks}
            </span>
          </div>
          <div>
            <span className="font-sans text-slate-500 mr-2">CI/CD Pipelines</span>
            <span className="text-white font-semibold">
              {pipelines.length} / {limits.maxPipelines}
            </span>
          </div>
        </div>
      </div>

      {/* One-time signing secret display */}
      {revealedSecret && (
        <div className="bg-[#050a14] border border-amber-500/70 rounded-lg p-5 space-y-3">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-2.5">
              <KeyRound className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
              <div>
                <p className="text-xs font-semibold text-amber-200">
                  {revealedSecret.rotated ? 'New' : 'One-Time'} Signing Secret for{' '}
                  {revealedSecret.webhookName}
                </p>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Save this secret in your CI/CD secret manager now. For security, only its SHA-256
                  hash and last 4 characters are stored and it will not be shown again after you
                  leave this page.
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setRevealedSecret(null)}
              className="text-slate-400 hover:text-white cursor-pointer"
              aria-label="Dismiss signing secret banner"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <code className="flex-1 min-w-[240px] px-3.5 py-2 bg-[#0a1222] border border-[#243859] rounded-md text-xs font-mono text-emerald-300 break-all">
              {revealedSecret.secret}
            </code>
            <button
              type="button"
              onClick={() => void copyToClipboard(revealedSecret.secret, 'revealed-secret')}
              className="px-3.5 py-2 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] text-white border border-[#2a426b] rounded-md flex items-center gap-1.5 cursor-pointer"
            >
              {copiedKey === 'revealed-secret' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy Secret
                </>
              )}
            </button>
          </div>
        </div>
      )}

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

      {/* ---------------- Webhook Triggers Section ---------------- */}
      <section className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <Webhook className="w-4 h-4 text-blue-400 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-white">Webhook Triggers</h2>
              <p className="text-xs text-slate-400">
                Send real-time HTTPS event payloads to Slack bridges, SIEM collectors, or custom
                automation services.
              </p>
            </div>
          </div>
        </div>

        {/* Add Webhook Form */}
        <form
          onSubmit={(e) => void handleCreateWebhook(e)}
          className="p-6 border-b border-[#16243d] bg-[#070d19]/60 space-y-4"
        >
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="codit-wh-name" className="block text-xs font-medium text-slate-300">
                Endpoint Name
              </label>
              <input
                id="codit-wh-name"
                type="text"
                required
                maxLength={100}
                value={whName}
                onChange={(e) => setWhName(e.target.value)}
                placeholder="e.g. Security Alerts Receiver"
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm text-white outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="codit-wh-url" className="block text-xs font-medium text-slate-300">
                HTTPS Destination URL
              </label>
              <input
                id="codit-wh-url"
                type="url"
                required
                maxLength={500}
                value={whUrl}
                onChange={(e) => setWhUrl(e.target.value)}
                placeholder="https://hooks.example.com/codit-audit"
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm font-mono text-white outline-none"
              />
            </div>
          </div>

          <div className="space-y-2">
            <p className="text-xs font-medium text-slate-300">Subscribed Events</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {CODIT_AUDIT_WEBHOOK_EVENTS.map((evt) => {
                const locked = Boolean(evt.enterpriseOnly && !isEnterprise);
                const checked = whEvents.includes(evt.id);
                return (
                  <label
                    key={evt.id}
                    className={`flex items-start gap-2.5 p-3 rounded-md border text-xs transition-colors ${
                      locked
                        ? 'bg-[#050a14]/50 border-[#16243d] text-slate-500 cursor-not-allowed'
                        : checked
                          ? 'bg-[#0d1c36] border-blue-500/70 text-slate-100 cursor-pointer'
                          : 'bg-[#050a14] border-[#1e304d] text-slate-300 hover:border-[#2d4873] cursor-pointer'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={locked}
                      onChange={() => toggleWebhookEvent(evt.id)}
                      className="mt-0.5 accent-blue-500"
                    />
                    <span className="space-y-0.5">
                      <span className="block font-medium text-inherit">
                        {evt.label}
                        {locked && (
                          <span className="ml-1.5 text-[10px] font-mono text-amber-300">
                            ENTERPRISE
                          </span>
                        )}
                      </span>
                      <span className="block text-[11px] text-slate-400 leading-snug">
                        {evt.description}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <p className="text-[11px] text-slate-500">
              Private networks, localhost, redirects, and embedded URL credentials are blocked.
            </p>
            <button
              type="submit"
              disabled={whBusy || webhooks.length >= limits.maxWebhooks}
              className="px-4 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              {whBusy ? 'Creating...' : 'Add Webhook Endpoint'}
            </button>
          </div>
        </form>

        {/* Webhook List */}
        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading webhook endpoints...</div>
        ) : webhooks.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No webhook endpoints configured yet. Add an HTTPS destination above to start receiving
            alerts.
          </div>
        ) : (
          <div className="divide-y divide-[#16243d]">
            {webhooks.map((wh) => {
              const latest = testResults[wh.id];
              const statusCode = latest?.statusCode ?? wh.lastTestStatus ?? null;
              const lastOk = latest?.ok ?? wh.lastTestOk;
              const lastMsg = latest?.message ?? wh.lastTestMessage;

              return (
                <div key={wh.id} className="p-6 space-y-3 hover:bg-[#0d172b]/40">
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h3 className="text-sm font-semibold text-white">{wh.name}</h3>
                        <span
                          className={`text-[11px] font-mono ${
                            wh.enabled ? 'text-emerald-400' : 'text-slate-400'
                          }`}
                        >
                          {wh.enabled ? 'ACTIVE' : 'PAUSED'}
                        </span>
                        <span className="text-[11px] font-mono text-slate-500">
                          Secret: whsec_••••{wh.secretLast4}
                        </span>
                      </div>
                      <p className="text-xs font-mono text-blue-300 break-all">{wh.url}</p>
                      <p className="text-[11px] text-slate-400">
                        Events: <span className="font-mono text-slate-300">{wh.events.join(', ')}</span>
                      </p>
                      {lastMsg && (
                        <p
                          className={`text-xs font-mono tabular-nums ${
                            lastOk ? 'text-emerald-400' : 'text-amber-300'
                          }`}
                        >
                          Last test{statusCode ? ` (HTTP ${statusCode})` : ''}: {lastMsg}
                          {latest?.deliveryId ? ` · ${latest.deliveryId}` : ''}
                        </p>
                      )}
                      {!lastMsg && wh.createdAt && (
                        <p className="text-[11px] font-mono tabular-nums text-slate-500">
                          Created {formatTimestamp(wh.createdAt)}
                        </p>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={testingId === wh.id}
                        onClick={() => void handleTestWebhook(wh)}
                        className="px-3 py-1.5 text-xs font-medium bg-emerald-600/90 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-md flex items-center gap-1.5 cursor-pointer"
                      >
                        <Send className="w-3.5 h-3.5" />
                        {testingId === wh.id ? 'Sending...' : 'Send Test'}
                      </button>
                      <button
                        type="button"
                        disabled={rotatingId === wh.id}
                        onClick={() => void handleRotateSecret(wh)}
                        className="px-3 py-1.5 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] disabled:opacity-50 text-slate-200 border border-[#243859] rounded-md flex items-center gap-1.5 cursor-pointer"
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                        Rotate Secret
                      </button>
                      <button
                        type="button"
                        disabled={mutatingWhId === wh.id}
                        onClick={() => void handleToggleWebhook(wh)}
                        className="px-3 py-1.5 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] disabled:opacity-50 text-slate-200 border border-[#243859] rounded-md flex items-center gap-1.5 cursor-pointer"
                      >
                        {wh.enabled ? (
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
                        disabled={mutatingWhId === wh.id}
                        onClick={() => void handleDeleteWebhook(wh)}
                        className="px-2.5 py-1.5 text-xs font-medium text-red-300 hover:text-red-200 bg-red-950/30 hover:bg-red-950/60 border border-red-900/60 rounded-md flex items-center gap-1 cursor-pointer"
                        aria-label={`Delete webhook ${wh.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* ---------------- CI/CD Pipeline Integrations Section ---------------- */}
      <section className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <GitBranch className="w-4 h-4 text-emerald-400 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-white">CI/CD Pipeline Integrations</h2>
              <p className="text-xs text-slate-400">
                Register repository pipelines, set severity gates, and generate ready-to-commit YAML
                or shell configurations.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => openGuideModal({ provider: 'github_actions' })}
            className="px-3.5 py-2 text-xs font-semibold bg-[#14233d] hover:bg-[#1c3052] text-white border border-[#2a426b] rounded-md flex items-center gap-1.5 shrink-0 cursor-pointer"
          >
            <BookOpen className="w-3.5 h-3.5 text-blue-400" />
            GitHub &amp; GitLab Guide
          </button>
        </div>

        {/* Add Pipeline Form */}
        <form
          onSubmit={(e) => void handleCreatePipeline(e)}
          className="p-6 border-b border-[#16243d] bg-[#070d19]/60 space-y-4"
        >
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="codit-ci-name" className="block text-xs font-medium text-slate-300">
                Pipeline Name
              </label>
              <input
                id="codit-ci-name"
                type="text"
                required
                maxLength={100}
                value={ciName}
                onChange={(e) => setCiName(e.target.value)}
                placeholder="e.g. Payments API Gate"
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm text-white outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="codit-ci-provider"
                className="block text-xs font-medium text-slate-300"
              >
                CI/CD Provider
              </label>
              <select
                id="codit-ci-provider"
                value={ciProvider}
                onChange={(e) => setCiProvider(e.target.value as CoditAuditCiProvider)}
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm text-white outline-none"
              >
                {CODIT_AUDIT_CI_PROVIDERS.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="codit-ci-repo" className="block text-xs font-medium text-slate-300">
                Repository (owner/repo)
              </label>
              <input
                id="codit-ci-repo"
                type="text"
                required
                maxLength={181}
                value={ciRepo}
                onChange={(e) => setCiRepo(e.target.value)}
                placeholder="acme/web-app"
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm font-mono text-white outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="codit-ci-branch" className="block text-xs font-medium text-slate-300">
                Branch Pattern
              </label>
              <input
                id="codit-ci-branch"
                type="text"
                required
                maxLength={120}
                value={ciBranch}
                onChange={(e) => setCiBranch(e.target.value)}
                placeholder="main"
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm font-mono text-white outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="codit-ci-fail" className="block text-xs font-medium text-slate-300">
                Severity Gate
              </label>
              <select
                id="codit-ci-fail"
                value={ciFailOn}
                onChange={(e) => setCiFailOn(e.target.value as CoditAuditFailSeverity)}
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
              <label
                htmlFor="codit-ci-webhook"
                className="block text-xs font-medium text-slate-300"
              >
                Linked Webhook (optional)
              </label>
              <select
                id="codit-ci-webhook"
                value={ciWebhookId}
                onChange={(e) => setCiWebhookId(e.target.value)}
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm text-white outline-none"
              >
                <option value="">None (use placeholder URL)</option>
                {webhooks.map((wh) => (
                  <option key={wh.id} value={wh.id}>
                    {wh.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-2">
            <p className="text-xs font-medium text-slate-300">Pipeline Triggers</p>
            <div className="flex flex-wrap gap-3">
              {CODIT_AUDIT_CI_TRIGGERS.map((trg) => {
                const checked = ciTriggers.includes(trg.id);
                return (
                  <label
                    key={trg.id}
                    className={`flex items-center gap-2 px-3 py-1.5 rounded-md border text-xs cursor-pointer transition-colors ${
                      checked
                        ? 'bg-[#0d1c36] border-emerald-500/70 text-white'
                        : 'bg-[#050a14] border-[#1e304d] text-slate-300 hover:border-[#2d4873]'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleCiTrigger(trg.id)}
                      className="accent-emerald-500"
                    />
                    {trg.label}
                  </label>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <p className="text-[11px] text-slate-500">
              Generated templates reference <span className="font-mono text-slate-400">CODIT_AUDIT_WEBHOOK_SECRET</span> from your CI secret store — never hardcoded keys.
            </p>
            <button
              type="submit"
              disabled={ciBusy || pipelines.length >= limits.maxPipelines}
              className="px-4 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-md flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              {ciBusy ? 'Saving...' : 'Add CI/CD Pipeline'}
            </button>
          </div>
        </form>

        {/* Pipelines List */}
        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading CI/CD pipelines...</div>
        ) : pipelines.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No CI/CD pipelines configured yet. Register a repository above to generate its security
            gate config.
          </div>
        ) : (
          <div className="divide-y divide-[#16243d]">
            {pipelines.map((pl) => {
              const providerMeta = CODIT_AUDIT_CI_PROVIDERS.find((p) => p.id === pl.provider);
              const linkedWebhook = webhooks.find((w) => w.id === pl.webhookId);
              const expanded = expandedPipelineId === pl.id;
              const snippet = expanded
                ? buildCiPipelineSnippet({
                    provider: pl.provider,
                    repository: pl.repository,
                    branchPattern: pl.branchPattern,
                    triggers: pl.triggers,
                    failOnSeverity: pl.failOnSeverity,
                    webhookUrl: linkedWebhook?.url,
                  })
                : '';

              return (
                <div key={pl.id} className="p-6 space-y-4 hover:bg-[#0d172b]/40">
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h3 className="text-sm font-semibold text-white">{pl.name}</h3>
                        <span
                          className={`text-[11px] font-mono ${
                            pl.enabled ? 'text-emerald-400' : 'text-slate-400'
                          }`}
                        >
                          {pl.enabled ? 'ACTIVE' : 'PAUSED'}
                        </span>
                        <span className="text-[11px] text-blue-300">
                          {providerMeta?.label || pl.provider}
                        </span>
                      </div>
                      <p className="text-xs font-mono text-slate-200">
                        {pl.repository} <span className="text-slate-500">@</span>{' '}
                        {pl.branchPattern}
                      </p>
                      <p className="text-[11px] text-slate-400">
                        Triggers:{' '}
                        <span className="font-mono text-slate-300">{pl.triggers.join(', ')}</span> ·
                        Gate:{' '}
                        <span className="font-mono text-amber-300">
                          {CODIT_AUDIT_FAIL_SEVERITIES.find((s) => s.id === pl.failOnSeverity)
                            ?.label || pl.failOnSeverity}
                        </span>
                        {linkedWebhook ? (
                          <>
                            {' '}
                            · Webhook:{' '}
                            <span className="text-blue-300">{linkedWebhook.name}</span>
                          </>
                        ) : null}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {(pl.provider === 'github_actions' || pl.provider === 'gitlab_ci') && (
                        <button
                          type="button"
                          onClick={() =>
                            openGuideModal({
                              provider: pl.provider === 'gitlab_ci' ? 'gitlab_ci' : 'github_actions',
                              repository: pl.repository,
                              branchPattern: pl.branchPattern,
                              triggers: pl.triggers,
                              failOnSeverity: pl.failOnSeverity,
                              webhookId: pl.webhookId,
                            })
                          }
                          className="px-3 py-1.5 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] text-blue-200 border border-[#2a426b] rounded-md flex items-center gap-1.5 cursor-pointer"
                        >
                          <BookOpen className="w-3.5 h-3.5" />
                          Setup Guide
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setExpandedPipelineId(expanded ? null : pl.id)}
                        className="px-3 py-1.5 text-xs font-medium bg-blue-600/90 hover:bg-blue-500 text-white rounded-md flex items-center gap-1.5 cursor-pointer"
                      >
                        <Code2 className="w-3.5 h-3.5" />
                        {expanded ? 'Hide Config' : 'View Config'}
                      </button>
                      <button
                        type="button"
                        disabled={mutatingCiId === pl.id}
                        onClick={() => void handleTogglePipeline(pl)}
                        className="px-3 py-1.5 text-xs font-medium bg-[#14233d] hover:bg-[#1c3052] disabled:opacity-50 text-slate-200 border border-[#243859] rounded-md flex items-center gap-1.5 cursor-pointer"
                      >
                        {pl.enabled ? (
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
                        disabled={mutatingCiId === pl.id}
                        onClick={() => void handleDeletePipeline(pl)}
                        className="px-2.5 py-1.5 text-xs font-medium text-red-300 hover:text-red-200 bg-red-950/30 hover:bg-red-950/60 border border-red-900/60 rounded-md flex items-center gap-1 cursor-pointer"
                        aria-label={`Delete pipeline ${pl.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  {expanded && (
                    <div className="bg-[#050a14] border border-[#1e304d] rounded-lg overflow-hidden">
                      <div className="px-4 py-2.5 border-b border-[#16243d] flex items-center justify-between gap-3">
                        <span className="text-xs font-mono text-slate-300">
                          {providerMeta?.configFile || 'pipeline-config.yml'}
                        </span>
                        <button
                          type="button"
                          onClick={() => void copyToClipboard(snippet, `ci-${pl.id}`)}
                          className="px-2.5 py-1 text-[11px] font-medium bg-[#14233d] hover:bg-[#1c3052] text-white border border-[#2a426b] rounded flex items-center gap-1 cursor-pointer"
                        >
                          {copiedKey === `ci-${pl.id}` ? (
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
                      <pre className="p-4 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed">
                        <code>{snippet}</code>
                      </pre>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      <CoditAuditCiGuideModal
        open={guideOpen}
        onClose={() => setGuideOpen(false)}
        eligible={eligible}
        webhooks={webhooks}
        initialConfig={guideInitialConfig}
        onSendTestWebhook={handleTestWebhook}
        onUpgradePlan={onUpgradePlan}
      />
    </div>
  );
}
