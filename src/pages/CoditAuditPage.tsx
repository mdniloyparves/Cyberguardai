import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Code2, Lock, ShieldCheck, Webhook } from 'lucide-react';
import {
  CODIT_AUDIT_META,
  CODIT_AUDIT_PLANS,
  formatCoditLimit,
  isCoditAuditCiCdEligible,
  isCoditAuditEnterpriseEligible,
  type CoditAuditPlanId,
} from '../../shared/coditAudit';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import { CoditAuditCompliancePanel } from '../components/CoditAuditCompliancePanel';
import { CoditAuditIntegrationsPanel } from '../components/CoditAuditIntegrationsPanel';
import { CoditAuditPlansGrid } from '../components/CoditAuditPlansGrid';
import { useAuth } from '../contexts/AuthContext';
import { sendPaymentToFormspree } from '../lib/http';
import {
  checkCoditAuditTrialEligibility,
  claimCoditAuditFreeTrial,
  getCoditAuditSubscription,
  listUserCoditAuditPayments,
  submitCoditAuditPayment,
  type CoditAuditPaymentDoc,
  type CoditAuditSubDoc,
  type CoditAuditTrialEligibility,
} from '../services/coditAuditService';
import { formatTimestamp } from '../services/firestoreService';

export interface CoditAuditPageProps {
  initialPlan?: CoditAuditPlanId | null;
  onConsumeInitialPlan?: () => void;
  onNavigateSettings?: () => void;
}

export function CoditAuditPage({
  initialPlan = null,
  onConsumeInitialPlan,
}: CoditAuditPageProps) {
  const { user, profile, isAdmin, getIdToken } = useAuth();
  const [subscription, setSubscription] = useState<CoditAuditSubDoc | null>(null);
  const [trialEligibility, setTrialEligibility] = useState<CoditAuditTrialEligibility | null>(null);
  const [payments, setPayments] = useState<CoditAuditPaymentDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'billing' | 'integrations' | 'compliance'>('billing');

  const [checkoutPlan, setCheckoutPlan] = useState<Exclude<CoditAuditPlanId, 'free'> | null>(null);
  const [transactionId, setTransactionId] = useState('');
  const [notes, setNotes] = useState('');

  const loadData = useCallback(async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const [sub, eligibility, pays] = await Promise.all([
        getCoditAuditSubscription(user.uid).catch(() => null),
        checkCoditAuditTrialEligibility(user.uid, user.email || ''),
        listUserCoditAuditPayments(user.uid, 50).catch(() => [] as CoditAuditPaymentDoc[]),
      ]);
      setSubscription(sub);
      setTrialEligibility(eligibility);
      setPayments(pays);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Codit Audit account status.');
    } finally {
      setLoading(false);
    }
  }, [user?.uid, user?.email]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!initialPlan) return;
    if (initialPlan !== 'free') {
      setCheckoutPlan(initialPlan);
    }
    onConsumeInitialPlan?.();
  }, [initialPlan, onConsumeInitialPlan]);

  const freeTrialClaimed = Boolean(
    subscription?.freeTrialClaimed || (trialEligibility && !trialEligibility.eligible),
  );

  const handleSelectPlan = async (planId: CoditAuditPlanId) => {
    if (!user?.uid) return;
    setError(null);
    setNotice(null);

    if (planId === 'free') {
      if (freeTrialClaimed) {
        setError(
          'The one-time Codit Audit Free Trial has already been claimed for this user account or email address.',
        );
        return;
      }
      setBusy(true);
      try {
        const created = await claimCoditAuditFreeTrial({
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
        setNotice(
          'One-time Codit Audit Free Trial activated (1 repository / 5,000 LOC / 1 audit).',
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to activate Codit Audit Free Trial.');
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
      const saved = await submitCoditAuditPayment({
        uid: user.uid,
        email: user.email || '',
        planId: checkoutPlan,
        transactionId: cleanTx,
        notes,
      });

      const plan = CODIT_AUDIT_PLANS[checkoutPlan];
      // Immediately prepend newly submitted pending payment so the user sees confirmation right away
      setPayments((prev) => [saved, ...prev.filter((p) => p.id !== saved.id)]);

      // Fire background Formspree notification without redirecting the client
      void sendPaymentToFormspree({
        clientName: profile?.displayName || user.displayName || (user.email || '').split('@')[0],
        clientEmail: user.email || '',
        planName: plan.name,
        amountUsd: plan.monthlyPriceUsd,
        paymentMethod: 'Airtm',
        transactionId: cleanTx,
        notes,
        product: 'Codit Audit',
      });

      setNotice(
        `Airtm Transaction ID ${cleanTx} submitted for Codit Audit ${plan.name} ($${plan.monthlyPriceUsd}/mo). Status is pending administrator verification.`,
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

  const activePlan = subscription ? CODIT_AUDIT_PLANS[subscription.planId] : null;
  const pendingCount = payments.filter((p) => p.status === 'pending_verification').length;
  const ciCdUnlocked = isAdmin || isCoditAuditCiCdEligible(subscription?.planId, subscription?.status);
  const enterpriseUnlocked =
    isAdmin || isCoditAuditEnterpriseEligible(subscription?.planId, subscription?.status);

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="space-y-2.5 max-w-3xl">
          <p className="text-xs font-mono text-emerald-400">
            {CODIT_AUDIT_META.category.toUpperCase()}
          </p>
          <div className="flex items-center gap-3">
            <Code2 className="w-6 h-6 text-emerald-400 shrink-0" />
            <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
              {CODIT_AUDIT_META.name}
            </h1>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">{CODIT_AUDIT_META.tagline}</p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-2">
            {CODIT_AUDIT_META.keyFeatures.map((feat) => (
              <div key={feat} className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>{feat}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Active Subscription Summary Card */}
        <div className="bg-[#050a14] border border-[#1e304d] rounded-lg p-5 min-w-[260px] space-y-3 shrink-0">
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-slate-400">Current Tier</span>
            <span className="text-xs font-semibold text-emerald-400 capitalize">
              {loading ? '—' : activePlan ? `${activePlan.name} (${subscription?.status})` : 'Not Activated'}
            </span>
          </div>
          <div className="space-y-1.5 text-xs font-mono tabular-nums text-slate-300 pt-2 border-t border-[#16243d]">
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">Repositories</span>
              <span>
                {subscription ? formatCoditLimit(subscription.maxRepos, 'repo', 'repos') : '—'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">LOC / Month</span>
              <span>
                {subscription
                  ? subscription.maxLocPerMonth < 0
                    ? 'Unlimited'
                    : subscription.maxLocPerMonth.toLocaleString()
                  : '—'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">Audits Used</span>
              <span>
                {subscription
                  ? subscription.maxAudits < 0
                    ? `${subscription.auditsUsedThisPeriod} / ∞`
                    : `${subscription.auditsUsedThisPeriod} / ${subscription.maxAudits}`
                  : '—'}
              </span>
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

      {/* Dashboard Section Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[#16243d] pb-3">
        <button
          type="button"
          onClick={() => setActiveTab('billing')}
          className={`px-4 py-2 text-xs font-semibold rounded-md border transition-colors cursor-pointer ${
            activeTab === 'billing'
              ? 'bg-[#11203b] border-blue-500/80 text-white'
              : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
          }`}
        >
          Plans &amp; Billing
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('integrations')}
          className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
            activeTab === 'integrations'
              ? 'bg-[#11203b] border-blue-500/80 text-white'
              : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
          }`}
        >
          {ciCdUnlocked ? (
            <Webhook className="w-3.5 h-3.5 text-emerald-400" />
          ) : (
            <Lock className="w-3.5 h-3.5 text-amber-300" />
          )}
          <span>Webhooks &amp; CI/CD</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('compliance')}
          className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
            activeTab === 'compliance'
              ? 'bg-[#11203b] border-blue-500/80 text-white'
              : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
          }`}
        >
          {enterpriseUnlocked ? (
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
          ) : (
            <Lock className="w-3.5 h-3.5 text-amber-300" />
          )}
          <span>Compliance Rules</span>
        </button>
      </div>

      {activeTab === 'integrations' && user?.uid ? (
        <CoditAuditIntegrationsPanel
          uid={user.uid}
          planId={subscription?.planId ?? null}
          status={subscription?.status ?? null}
          isAdmin={isAdmin}
          getIdToken={getIdToken}
          onUpgradePlan={(planId) => {
            setActiveTab('billing');
            setCheckoutPlan(planId);
          }}
        />
      ) : activeTab === 'compliance' && user?.uid ? (
        <CoditAuditCompliancePanel
          uid={user.uid}
          planId={subscription?.planId ?? null}
          status={subscription?.status ?? null}
          isAdmin={isAdmin}
          onUpgradeEnterprise={() => {
            setActiveTab('billing');
            setCheckoutPlan('enterprise');
          }}
        />
      ) : (
        <>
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

      {/* 4-Tier Responsive Pricing Grid */}
      <section className="space-y-4">
        <div>
          <h2 className="text-lg font-semibold text-white">Subscription Plans</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Free Trial is strictly one-time per user account and email. Paid tiers activate after
            Airtm Transaction ID verification by an administrator.
          </p>
        </div>

        <CoditAuditPlansGrid
          currentPlanId={subscription?.planId ?? null}
          currentStatus={subscription?.status ?? null}
          freeTrialClaimed={freeTrialClaimed}
          busy={busy}
          onSelectPlan={(planId) => void handleSelectPlan(planId)}
        />
      </section>

      {/* Airtm Checkout Form */}
      {checkoutPlan && (
        <section className="bg-[#0a1222] border border-blue-500/70 rounded-lg p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <p className="text-xs font-mono text-blue-400">AIRTM CHECKOUT</p>
              <h3 className="text-lg font-semibold text-white mt-0.5">
                Subscribe to Codit Audit {CODIT_AUDIT_PLANS[checkoutPlan].name} — $
                {CODIT_AUDIT_PLANS[checkoutPlan].monthlyPriceUsd}/month
              </h3>
              <p className="text-xs text-slate-300 mt-1.5">
                Send{' '}
                <span className="font-mono font-semibold text-white">
                  ${CODIT_AUDIT_PLANS[checkoutPlan].monthlyPriceUsd}.00 USD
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

          <form onSubmit={(e) => void handleSubmitPayment(e)} className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="codit-airtm-tx" className="block text-xs font-medium text-slate-300">
                Airtm Transaction ID (6–64 chars)
              </label>
              <input
                id="codit-airtm-tx"
                type="text"
                required
                minLength={6}
                maxLength={64}
                value={transactionId}
                onChange={(e) => setTransactionId(e.target.value)}
                placeholder="e.g. AIRTM-8F92A4C1"
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm font-mono text-white outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="codit-airtm-notes" className="block text-xs font-medium text-slate-300">
                Optional Note (e.g. sender name or custom repo count)
              </label>
              <input
                id="codit-airtm-notes"
                type="text"
                maxLength={400}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Optional reference note"
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-blue-500 rounded-md text-sm text-white outline-none"
              />
            </div>

            <div className="md:col-span-2 flex flex-wrap items-center justify-between gap-3 pt-1">
              <p className="text-[11px] text-slate-400">
                Duplicate Transaction IDs are blocked automatically. You will see confirmation immediately below.
              </p>
              <button
                type="submit"
                disabled={busy}
                className="px-5 py-2.5 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-md transition-colors cursor-pointer"
              >
                {busy ? 'Submitting...' : 'Submit Transaction ID for Verification'}
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Payment History Table */}
      <section className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d]">
          <h3 className="text-sm font-semibold text-white">Your Codit Audit Airtm Payment Submissions</h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Track pending reviews, approvals, and administrator notes.
          </p>
        </div>

        {payments.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No Codit Audit Airtm payment submissions yet.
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
                    <td className="px-5 py-3 text-xs text-blue-300 capitalize whitespace-nowrap">
                      {p.planId} · ${p.amountUsd} USD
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

      <p className="text-[11px] text-slate-500 leading-relaxed">{CODIT_AUDIT_META.disclaimer}</p>
    </div>
  );
}
