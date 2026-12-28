import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cloud,
  Server,
  ShieldCheck,
  TrendingUp,
  Wrench,
} from 'lucide-react';
import {
  CLOUDGUARD_META,
  CLOUDGUARD_PLANS,
  formatCloudGuardLimit,
  getCloudGuardAmountUsd,
  type CloudGuardBillingCycle,
  type CloudGuardPlanId,
} from '../../shared/cloudGuard';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import { CloudGuardComplianceMatrix } from '../components/CloudGuardComplianceMatrix';
import { CloudGuardCompliancePostureCard } from '../components/CloudGuardCompliancePostureCard';
import { CloudGuardOnboardingModal } from '../components/CloudGuardOnboardingModal';
import { CloudGuardPlansGrid } from '../components/CloudGuardPlansGrid';
import {
  CloudGuardRemediationDiffModal,
  type RemediationDiffTarget,
} from '../components/CloudGuardRemediationDiffModal';
import { CloudGuardRemediationPanel } from '../components/CloudGuardRemediationPanel';
import { CloudGuardRiskAnalytics } from '../components/CloudGuardRiskAnalytics';
import type { CloudGuardConnectedAccount, IaCScanFinding } from '../../shared/cloudGuardEnterprise';
import { useAuth } from '../contexts/AuthContext';
import { sendPaymentToFormspree } from '../lib/http';
import {
  checkCloudGuardTrialEligibility,
  claimCloudGuardFreeTrial,
  getCloudGuardSubscription,
  listUserCloudGuardPayments,
  submitCloudGuardPayment,
  type CloudGuardPaymentDoc,
  type CloudGuardSubDoc,
  type CloudGuardTrialEligibility,
} from '../services/cloudGuardService';
import { formatTimestamp } from '../services/firestoreService';

export interface CloudGuardPageProps {
  initialPlan?: CloudGuardPlanId | null;
  initialCycle?: CloudGuardBillingCycle | null;
  onConsumeInitialPlan?: () => void;
  onOpenDemo: () => void;
  onContactSales?: () => void;
}

export function CloudGuardPage({
  initialPlan = null,
  initialCycle = null,
  onConsumeInitialPlan,
  onOpenDemo,
  onContactSales,
}: CloudGuardPageProps) {
  const { user, profile } = useAuth();
  const [subscription, setSubscription] = useState<CloudGuardSubDoc | null>(null);
  const [trialEligibility, setTrialEligibility] = useState<CloudGuardTrialEligibility | null>(null);
  const [payments, setPayments] = useState<CloudGuardPaymentDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<
    'billing' | 'workspace' | 'compliance' | 'analytics' | 'remediation'
  >('billing');
  const [billingCycle, setBillingCycle] = useState<CloudGuardBillingCycle>('monthly');

  const [checkoutPlan, setCheckoutPlan] = useState<Exclude<CloudGuardPlanId, 'free'> | null>(null);
  const [transactionId, setTransactionId] = useState('');
  const [notes, setNotes] = useState('');
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const [diffTarget, setDiffTarget] = useState<RemediationDiffTarget | null>(null);
  const [connectedAccounts, setConnectedAccounts] = useState<CloudGuardConnectedAccount[]>([]);

  useEffect(() => {
    const key = `cloudguard_connected_accounts_v1:${user?.uid || 'guest'}`;
    try {
      const raw = window.localStorage.getItem(key);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) setConnectedAccounts(parsed as CloudGuardConnectedAccount[]);
      }
    } catch {
      // Ignore storage errors
    }
  }, [user?.uid]);

  const handleConnectAccount = (account: CloudGuardConnectedAccount) => {
    setConnectedAccounts((prev) => {
      const next = [account, ...prev].slice(0, 25);
      try {
        window.localStorage.setItem(
          `cloudguard_connected_accounts_v1:${user?.uid || 'guest'}`,
          JSON.stringify(next),
        );
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  };

  const handlePreviewIaCFindingDiff = (finding: IaCScanFinding) => {
    setDiffTarget({
      id: finding.id,
      title: finding.title,
      resourceLabel: `Line ${finding.line} · ${finding.service}`,
      providerLabel: finding.provider.toUpperCase(),
      insecureCode: finding.insecureSnippet,
      hardenedTerraform: finding.hardenedTerraform,
      controlCodes: finding.controlCodes,
    });
  };

  const loadData = useCallback(async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const [sub, eligibility, pays] = await Promise.all([
        getCloudGuardSubscription(user.uid).catch(() => null),
        checkCloudGuardTrialEligibility(user.uid, user.email || ''),
        listUserCloudGuardPayments(user.uid, 50).catch(() => [] as CloudGuardPaymentDoc[]),
      ]);
      setSubscription(sub);
      setTrialEligibility(eligibility);
      setPayments(pays);
      if (sub && sub.status === 'active') {
        setActiveTab('workspace');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load CloudGuard AI account status.');
    } finally {
      setLoading(false);
    }
  }, [user?.uid, user?.email]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!initialPlan && !initialCycle) return;
    if (initialCycle) setBillingCycle(initialCycle);
    if (initialPlan && initialPlan !== 'free') {
      setActiveTab('billing');
      setCheckoutPlan(initialPlan);
    } else if (initialPlan === 'free') {
      setActiveTab('billing');
    }
    onConsumeInitialPlan?.();
  }, [initialPlan, initialCycle, onConsumeInitialPlan]);

  const freeTrialClaimed = Boolean(
    subscription?.freeTrialClaimed || (trialEligibility && !trialEligibility.eligible),
  );

  const handleSelectPlan = async (
    planId: CloudGuardPlanId,
    cycle: CloudGuardBillingCycle,
  ) => {
    if (!user?.uid) return;
    setError(null);
    setNotice(null);
    setBillingCycle(cycle);

    if (planId === 'free') {
      if (freeTrialClaimed) {
        setError(
          'The one-time CloudGuard AI Free Trial has already been claimed for this user account or email address.',
        );
        return;
      }
      setBusy(true);
      try {
        const created = await claimCloudGuardFreeTrial({
          uid: user.uid,
          email: user.email || '',
        });
        setSubscription(created);
        setTrialEligibility({
          eligible: false,
          reason: 'uid_already_claimed',
          uidClaimed: true,
          emailClaimed: true,
        });
        setActiveTab('workspace');
        setNotice(
          'One-time CloudGuard AI Free Trial activated (1 cloud account / 25 assets / weekly scans).',
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to activate CloudGuard AI Free Trial.');
      } finally {
        setBusy(false);
      }
      return;
    }

    setCheckoutPlan(planId);
  };

  const handleSubmitPayment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user?.uid || !checkoutPlan) return;
    setError(null);
    setNotice(null);

    const cleanTx = transactionId.trim();
    if (!AIRTM_TRANSACTION_ID_PATTERN.test(cleanTx)) {
      setError(
        'Invalid Airtm Transaction ID. Enter 6–64 alphanumeric characters, hyphens, or underscores.',
      );
      return;
    }

    setBusy(true);
    try {
      const saved = await submitCloudGuardPayment({
        uid: user.uid,
        email: user.email || '',
        planId: checkoutPlan,
        billingCycle,
        transactionId: cleanTx,
        notes,
      });

      const plan = CLOUDGUARD_PLANS[checkoutPlan];
      const amountUsd = getCloudGuardAmountUsd(checkoutPlan, billingCycle);
      const cycleLabel = billingCycle === 'yearly' ? 'Yearly' : 'Monthly';

      setPayments((prev) => [saved, ...prev.filter((p) => p.id !== saved.id)]);

      void sendPaymentToFormspree({
        clientName: profile?.displayName || user.displayName || (user.email || '').split('@')[0],
        clientEmail: user.email || '',
        planName: `${plan.name} (${cycleLabel})`,
        amountUsd,
        paymentMethod: 'Airtm',
        transactionId: cleanTx,
        notes,
        product: 'CloudGuard AI',
      });

      setNotice(
        `Airtm Transaction ID ${cleanTx} submitted for CloudGuard AI ${plan.name} (${cycleLabel}, $${amountUsd.toLocaleString()} USD). Status is pending administrator verification.`,
      );
      setTransactionId('');
      setNotes('');
      setCheckoutPlan(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to submit Airtm payment.');
    } finally {
      setBusy(false);
    }
  };

  const activePlan = subscription ? CLOUDGUARD_PLANS[subscription.planId] : null;
  const workspaceUnlocked = Boolean(subscription && subscription.status === 'active');
  const pendingCount = payments.filter((p) => p.status === 'pending_verification').length;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6 backdrop-blur-sm">
        <div className="space-y-3 max-w-3xl">
          <p className="text-xs font-mono text-cyan-400 uppercase tracking-wider">
            {CLOUDGUARD_META.category}
          </p>
          <div className="flex items-center gap-3">
            <Cloud className="w-6 h-6 text-cyan-400 shrink-0" />
            <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
              {CLOUDGUARD_META.name}
            </h1>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">{CLOUDGUARD_META.description}</p>
          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              onClick={() => setOnboardingOpen(true)}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer"
            >
              <Cloud className="w-3.5 h-3.5" />
              <span>Connect Cloud / Upload IaC</span>
            </button>
            <button
              type="button"
              onClick={onOpenDemo}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md transition-colors cursor-pointer"
            >
              <span>Try Demo Sandbox</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Active Subscription Summary Card */}
        <div className="bg-[#050a14] border border-cyan-500/30 rounded-lg p-5 min-w-[260px] space-y-3 shrink-0">
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-slate-400">Current Tier</span>
            <span className="text-xs font-semibold text-cyan-300 capitalize">
              {loading
                ? '—'
                : activePlan
                  ? `${activePlan.name} (${subscription?.status})`
                  : 'Not Activated'}
            </span>
          </div>
          <div className="space-y-1.5 text-xs font-mono tabular-nums text-slate-300 pt-2 border-t border-[#16243d]">
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">Cloud Accounts</span>
              <span>
                {subscription
                  ? formatCloudGuardLimit(subscription.maxCloudAccounts, 'account', 'accounts')
                  : '—'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">Asset Limit</span>
              <span>
                {subscription
                  ? subscription.maxAssets < 0
                    ? 'Unlimited'
                    : subscription.maxAssets.toLocaleString()
                  : '—'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">Scan Cadence</span>
              <span>{activePlan ? activePlan.scanCadence : '—'}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">Free Trial</span>
              <span className={freeTrialClaimed ? 'text-amber-300' : 'text-emerald-400'}>
                {freeTrialClaimed ? 'Used' : 'Available'}
              </span>
            </div>
          </div>
          {pendingCount > 0 && (
            <p className="text-[11px] text-amber-300 pt-2 border-t border-[#16243d]">
              {pendingCount} Airtm submission{pendingCount === 1 ? '' : 's'} pending admin review
            </p>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[#16243d] pb-3">
        <button
          type="button"
          onClick={() => setActiveTab('billing')}
          className={`px-4 py-2 text-xs font-semibold rounded-md border transition-colors cursor-pointer ${
            activeTab === 'billing'
              ? 'bg-[#11203b] border-cyan-500/80 text-white'
              : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
          }`}
        >
          Plans &amp; Billing
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('workspace')}
          className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
            activeTab === 'workspace'
              ? 'bg-[#11203b] border-cyan-500/80 text-white'
              : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
          }`}
        >
          <Server className="w-3.5 h-3.5 text-cyan-400" />
          <span>Workspace &amp; Posture</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('compliance')}
          className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
            activeTab === 'compliance'
              ? 'bg-[#11203b] border-cyan-500/80 text-white'
              : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
          }`}
        >
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          <span>CIS &amp; SOC 2 Matrix</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('analytics')}
          className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
            activeTab === 'analytics'
              ? 'bg-[#11203b] border-cyan-500/80 text-white'
              : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
          }`}
        >
          <TrendingUp className="w-3.5 h-3.5 text-cyan-400" />
          <span>Cloud Risk Analytics</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('remediation')}
          className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
            activeTab === 'remediation'
              ? 'bg-[#11203b] border-cyan-500/80 text-white'
              : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
          }`}
        >
          <Wrench className="w-3.5 h-3.5 text-amber-300" />
          <span>Auto-Fix Scripts</span>
        </button>
      </div>

      {notice && (
        <div className="p-4 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-sm text-emerald-200 flex items-start gap-2.5">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>{notice}</span>
        </div>
      )}
      {error && (
        <div className="p-4 bg-red-950/40 border border-red-800/70 rounded-md text-sm text-red-300">
          {error}
        </div>
      )}

      {activeTab === 'remediation' ? (
        <CloudGuardRemediationPanel scope={user?.uid || 'guest'} />
      ) : activeTab === 'analytics' ? (
        <CloudGuardRiskAnalytics scope={user?.uid || 'guest'} />
      ) : activeTab === 'compliance' ? (
        <div className="space-y-6">
          <CloudGuardCompliancePostureCard
            scope={user?.uid || 'guest'}
            scopeLabel="CloudGuard AI Workspace"
            connectedAccountsCount={connectedAccounts.length}
          />
          <CloudGuardComplianceMatrix scope={user?.uid || 'guest'} />
        </div>
      ) : activeTab === 'workspace' ? (
        <section className="space-y-6">
          {!workspaceUnlocked ? (
            <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-8 text-center space-y-4">
              <Cloud className="w-9 h-9 text-cyan-400 mx-auto" />
              <h2 className="text-lg font-semibold text-white">
                Activate your CloudGuard AI workspace
              </h2>
              <p className="text-sm text-slate-400 max-w-xl mx-auto">
                Start your one-time Free plan or subscribe via Airtm to unlock cloud connector
                onboarding, posture policies, and compliance reporting inside your dashboard.
              </p>
              <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => setActiveTab('billing')}
                  className="px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                >
                  View Subscription Plans
                </button>
                <button
                  type="button"
                  onClick={onOpenDemo}
                  className="px-5 py-2.5 text-xs font-semibold bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md cursor-pointer"
                >
                  Launch Interactive Demo
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-6">
              <CloudGuardCompliancePostureCard
                scope={user?.uid || 'guest'}
                scopeLabel="CloudGuard AI Workspace"
                connectedAccountsCount={connectedAccounts.length}
              />

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-1.5">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Cloud Accounts Provisioned</span>
                    <Server className="w-4 h-4 text-cyan-400" />
                  </div>
                  <p className="text-2xl font-semibold text-white font-mono tabular-nums">
                    {connectedAccounts.length} / {subscription && subscription.maxCloudAccounts < 0 ? '∞' : subscription?.maxCloudAccounts}
                  </p>
                  <p className="text-[11px] text-slate-500">
                    {connectedAccounts.length > 0
                      ? 'Read-only metadata & IaC configs linked'
                      : 'Connect read-only IAM role to start scanning'}
                  </p>
                </div>
                <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-1.5">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Scan Cadence</span>
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  </div>
                  <p className="text-2xl font-semibold text-white font-mono">
                    {activePlan?.scanCadence}
                  </p>
                  <p className="text-[11px] text-slate-500">
                    Billing cycle: <span className="capitalize">{subscription?.billingCycle}</span>
                  </p>
                </div>
                <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-1.5">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Live Connector Status</span>
                    <AlertTriangle className="w-4 h-4 text-amber-300" />
                  </div>
                  <p className={`text-lg font-semibold mt-1 ${connectedAccounts.length > 0 ? 'text-emerald-300' : 'text-amber-200'}`}>
                    {connectedAccounts.length > 0 ? 'Read-Only Linked' : 'Awaiting Cloud IAM Link'}
                  </p>
                  <p className="text-[11px] text-slate-500">
                    {connectedAccounts.length > 0
                      ? `${connectedAccounts.length} account(s) / IaC scan(s) registered`
                      : 'No AWS, Azure, or GCP account connected yet'}
                  </p>
                </div>
              </div>

              {connectedAccounts.length > 0 && (
                <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
                  <div className="px-6 py-3.5 border-b border-[#16243d] flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-white">Connected Cloud Identities &amp; IaC</h3>
                    <button
                      type="button"
                      onClick={() => setOnboardingOpen(true)}
                      className="text-xs font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer"
                    >
                      + Add Another
                    </button>
                  </div>
                  <div className="divide-y divide-[#132138]">
                    {connectedAccounts.map((acc) => (
                      <div key={acc.id} className="px-6 py-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div>
                          <p className="font-semibold text-white">
                            {acc.label}{' '}
                            <span className="font-mono text-[11px] text-cyan-300 uppercase ml-1">
                              {acc.provider}
                            </span>
                          </p>
                          <p className="font-mono text-[11px] text-slate-400 break-all">{acc.identifier}</p>
                        </div>
                        <span className="text-emerald-400 font-medium">{acc.roleSummary}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="bg-[#0a1222]/90 border border-cyan-500/30 rounded-xl p-6 space-y-5">
                <div>
                  <h2 className="text-base font-semibold text-white">
                    Read-Only Cloud Connector Checklist
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    CloudGuard AI only inspects metadata using least-privilege read-only roles. Live API
                    ingestion activates once your organization provisions a connector role below.
                  </p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  {[
                    {
                      name: 'Amazon Web Services (AWS)',
                      role: 'SecurityAudit + ViewOnlyAccess IAM Role',
                      checks: 'S3 Public Access, IAM Wildcards, RDS Encryption',
                    },
                    {
                      name: 'Microsoft Azure',
                      role: 'Entra ID Reader + Security Reader Role',
                      checks: 'Blob Containers, NSG Ingress, Key Vault Purge',
                    },
                    {
                      name: 'Google Cloud (GCP)',
                      role: 'roles/viewer + roles/iam.securityReviewer',
                      checks: 'GCS IAM Bindings, Default SAs, VPC Firewalls',
                    },
                  ].map((item) => (
                    <div
                      key={item.name}
                      className="bg-[#050a14] border border-[#1a2b47] rounded-lg p-4 space-y-2"
                    >
                      <h3 className="text-xs font-semibold text-white">{item.name}</h3>
                      <p className="text-[11px] font-mono text-cyan-300">{item.role}</p>
                      <p className="text-[11px] text-slate-400 leading-relaxed">{item.checks}</p>
                    </div>
                  ))}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-[#16243d]">
                  <p className="text-xs text-slate-400">
                    Want to preview sample findings and Terraform/CLI remediation scripts right now?
                  </p>
                  <button
                    type="button"
                    onClick={onOpenDemo}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                  >
                    <span>Open Demo Sandbox</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          )}
        </section>
      ) : (
        <>
          {/* 4-Tier Responsive Pricing Grid */}
          <section className="space-y-4">
            <div>
              <h2 className="text-lg font-semibold text-white">Subscription Plans</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Free Trial is strictly one-time per user account and email. Paid plans activate after
                Airtm Transaction ID verification by an administrator.
              </p>
            </div>

            <CloudGuardPlansGrid
              billingCycle={billingCycle}
              onBillingCycleChange={setBillingCycle}
              currentPlanId={subscription?.planId ?? null}
              currentStatus={subscription?.status ?? null}
              freeTrialClaimed={freeTrialClaimed}
              busy={busy}
              onSelectPlan={(planId, cycle) => void handleSelectPlan(planId, cycle)}
              onContactSales={onContactSales}
            />
          </section>

          {/* Airtm Checkout Form */}
          {checkoutPlan && (
            <section className="bg-[#0a1222] border border-cyan-500/70 rounded-xl p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <p className="text-xs font-mono text-cyan-400">AIRTM CHECKOUT</p>
                  <h3 className="text-lg font-semibold text-white mt-0.5">
                    Subscribe to CloudGuard AI {CLOUDGUARD_PLANS[checkoutPlan].name} (
                    {billingCycle === 'yearly' ? 'Yearly' : 'Monthly'}) — $
                    {getCloudGuardAmountUsd(checkoutPlan, billingCycle).toLocaleString()} USD
                  </h3>
                  <p className="text-xs text-slate-300 mt-1.5">
                    Send{' '}
                    <span className="font-mono font-semibold text-white">
                      ${getCloudGuardAmountUsd(checkoutPlan, billingCycle).toLocaleString()}.00 USD
                    </span>{' '}
                    via Airtm to{' '}
                    <span className="font-mono font-semibold text-emerald-300">
                      {AIRTM_RECEIVER_EMAIL}
                    </span>
                    , then enter your Transaction ID below for verification.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setCheckoutPlan(null)}
                  className="px-3 py-1.5 text-xs text-slate-300 hover:text-white border border-[#243859] rounded-md cursor-pointer"
                >
                  Cancel
                </button>
              </div>

              <form
                onSubmit={(e) => void handleSubmitPayment(e)}
                className="grid grid-cols-1 md:grid-cols-2 gap-4"
              >
                <div className="space-y-1.5">
                  <label htmlFor="cloudguard-airtm-tx" className="block text-xs font-medium text-slate-300">
                    Airtm Transaction ID (6–64 chars)
                  </label>
                  <input
                    id="cloudguard-airtm-tx"
                    type="text"
                    required
                    minLength={6}
                    maxLength={64}
                    value={transactionId}
                    onChange={(e) => setTransactionId(e.target.value)}
                    placeholder="e.g. AIRTM-CG92A4C1"
                    className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-sm font-mono text-white outline-none"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="cloudguard-airtm-notes" className="block text-xs font-medium text-slate-300">
                    Optional Note (e.g. cloud provider count or org name)
                  </label>
                  <input
                    id="cloudguard-airtm-notes"
                    type="text"
                    maxLength={400}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Optional reference note"
                    className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-sm text-white outline-none"
                  />
                </div>

                <div className="md:col-span-2 flex flex-wrap items-center justify-between gap-3 pt-1">
                  <p className="text-[11px] text-slate-400">
                    Duplicate Transaction IDs are blocked automatically. You will see confirmation immediately below.
                  </p>
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 rounded-md transition-colors cursor-pointer"
                  >
                    {busy ? 'Submitting...' : 'Submit Transaction ID for Verification'}
                  </button>
                </div>
              </form>
            </section>
          )}

          {/* Payment History Table */}
          <section className="bg-[#0a1222] border border-[#1a2b47] rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-[#16243d]">
              <h3 className="text-sm font-semibold text-white">Your CloudGuard AI Airtm Payment Submissions</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Track pending reviews, approvals, and administrator notes.
              </p>
            </div>

            {payments.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">
                No CloudGuard AI Airtm payment submissions yet.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-left">
                  <thead>
                    <tr className="border-b border-[#16243d] text-xs text-slate-400">
                      <th className="px-5 py-3 font-medium">Transaction ID</th>
                      <th className="px-5 py-3 font-medium">Plan &amp; Amount</th>
                      <th className="px-5 py-3 font-medium">Status</th>
                      <th className="px-5 py-3 font-medium">Admin Note</th>
                      <th className="px-5 py-3 font-medium text-right">Submitted</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#132138]">
                    {payments.map((p) => (
                      <tr key={p.id} className="hover:bg-[#0d172b]/60">
                        <td className="px-5 py-3 font-mono text-xs font-semibold text-white whitespace-nowrap">
                          {p.transactionId}
                        </td>
                        <td className="px-5 py-3 text-xs text-cyan-300 capitalize whitespace-nowrap">
                          {p.planId} ({p.billingCycle}) · ${p.amountUsd.toLocaleString()} USD
                        </td>
                        <td className="px-5 py-3 text-xs font-medium whitespace-nowrap">
                          <span
                            className={
                              p.status === 'approved'
                                ? 'text-emerald-400'
                                : p.status === 'rejected'
                                  ? 'text-red-400'
                                  : p.status === 'refunded'
                                    ? 'text-slate-300'
                                    : 'text-amber-300'
                            }
                          >
                            {p.status === 'pending_verification'
                              ? 'Pending Verification'
                              : p.status === 'approved'
                                ? 'Approved'
                                : p.status === 'refunded'
                                  ? 'Refunded'
                                  : 'Rejected'}
                          </span>
                        </td>
                        <td className="px-5 py-3 text-xs text-slate-400 max-w-[260px] truncate">
                          {p.adminNote || '—'}
                        </td>
                        <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-400 text-right whitespace-nowrap">
                          {formatTimestamp(p.createdAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}

      <p className="text-[11px] text-slate-500 leading-relaxed">{CLOUDGUARD_META.disclaimer}</p>

      <CloudGuardOnboardingModal
        open={onboardingOpen}
        onClose={() => setOnboardingOpen(false)}
        onConnectAccount={handleConnectAccount}
        onPreviewIaCFindingDiff={handlePreviewIaCFindingDiff}
      />

      <CloudGuardRemediationDiffModal
        target={diffTarget}
        onClose={() => setDiffTarget(null)}
      />
    </div>
  );
}
