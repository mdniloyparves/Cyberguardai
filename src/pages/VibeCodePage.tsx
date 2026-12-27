import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, Code2, Wrench } from 'lucide-react';
import {
  VIBE_CODE_META,
  VIBE_CODE_PLANS,
  formatVibeCodeLimit,
  getVibeCodeAmountUsd,
  type VibeCodeBillingCycle,
  type VibeCodePlanId,
} from '../../shared/vibeCode';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import { VibeCodePlansGrid } from '../components/VibeCodePlansGrid';
import { VibeCodeWorkspace } from '../components/VibeCodeWorkspace';
import { useAuth } from '../contexts/AuthContext';
import { sendPaymentToFormspree } from '../lib/http';
import { formatTimestamp } from '../services/firestoreService';
import {
  checkVibeCodeTrialEligibility,
  claimVibeCodeFreeTrial,
  getVibeCodeSubscription,
  listUserVibeCodePayments,
  submitVibeCodePayment,
  type VibeCodePaymentDoc,
  type VibeCodeSubDoc,
  type VibeCodeTrialEligibility,
} from '../services/vibeCodeService';

export interface VibeCodePageProps {
  initialPlan?: VibeCodePlanId | null;
  initialCycle?: VibeCodeBillingCycle | null;
  onConsumeInitialPlan?: () => void;
  onOpenDemo: () => void;
  onContactSales?: () => void;
}

export function VibeCodePage({
  initialPlan = null,
  initialCycle = null,
  onConsumeInitialPlan,
  onOpenDemo,
  onContactSales,
}: VibeCodePageProps) {
  const { user, profile } = useAuth();
  const [subscription, setSubscription] = useState<VibeCodeSubDoc | null>(null);
  const [trialEligibility, setTrialEligibility] = useState<VibeCodeTrialEligibility | null>(null);
  const [payments, setPayments] = useState<VibeCodePaymentDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'billing' | 'workspace'>('billing');
  const [billingCycle, setBillingCycle] = useState<VibeCodeBillingCycle>('monthly');

  const [checkoutPlan, setCheckoutPlan] = useState<Exclude<VibeCodePlanId, 'free'> | null>(null);
  const [transactionId, setTransactionId] = useState('');
  const [notes, setNotes] = useState('');

  const loadData = useCallback(async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const [sub, eligibility, pays] = await Promise.all([
        getVibeCodeSubscription(user.uid).catch(() => null),
        checkVibeCodeTrialEligibility(user.uid, user.email || ''),
        listUserVibeCodePayments(user.uid, 50).catch(() => [] as VibeCodePaymentDoc[]),
      ]);
      setSubscription(sub);
      setTrialEligibility(eligibility);
      setPayments(pays);
      if (sub && sub.status === 'active') {
        setActiveTab('workspace');
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load Vibe-Code Security account status.',
      );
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
    planId: VibeCodePlanId,
    cycle: VibeCodeBillingCycle,
  ) => {
    if (!user?.uid) return;
    setError(null);
    setNotice(null);
    setBillingCycle(cycle);

    if (planId === 'free') {
      if (freeTrialClaimed) {
        setError(
          'The one-time Vibe-Code Security Free plan has already been claimed for this account or email address.',
        );
        return;
      }
      setBusy(true);
      try {
        const created = await claimVibeCodeFreeTrial({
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
          'One-time Vibe-Code Maintenance & Security Free plan activated (1 project / 3 scans / 5,000 LOC).',
        );
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to activate Vibe-Code Security Free plan.',
        );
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
      const saved = await submitVibeCodePayment({
        uid: user.uid,
        email: user.email || '',
        planId: checkoutPlan,
        billingCycle,
        transactionId: cleanTx,
        notes,
      });

      const plan = VIBE_CODE_PLANS[checkoutPlan];
      const amountUsd = getVibeCodeAmountUsd(checkoutPlan, billingCycle);
      const cycleLabel = billingCycle === 'yearly' ? 'Annual' : 'Monthly';

      setPayments((prev) => [saved, ...prev.filter((p) => p.id !== saved.id)]);

      void sendPaymentToFormspree({
        clientName: profile?.displayName || user.displayName || (user.email || '').split('@')[0],
        clientEmail: user.email || '',
        planName: `${plan.name} (${cycleLabel})`,
        amountUsd,
        paymentMethod: 'Airtm',
        transactionId: cleanTx,
        notes,
        product: 'Vibe-Code Maintenance & Security',
      });

      setNotice(
        `Airtm Transaction ID ${cleanTx} submitted for Vibe-Code ${plan.name} (${cycleLabel}, $${amountUsd.toLocaleString()} USD). Status is pending administrator verification.`,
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

  const activePlan = subscription ? VIBE_CODE_PLANS[subscription.planId] : null;
  const pendingCount = payments.filter((p) => p.status === 'pending_verification').length;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6 backdrop-blur-sm">
        <div className="space-y-3 max-w-3xl">
          <p className="text-xs font-mono text-emerald-400 uppercase tracking-wider">
            {VIBE_CODE_META.category}
          </p>
          <div className="flex items-center gap-3">
            <Wrench className="w-6 h-6 text-cyan-400 shrink-0" />
            <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
              {VIBE_CODE_META.name}
            </h1>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">{VIBE_CODE_META.description}</p>
          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              onClick={onOpenDemo}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer"
            >
              <span>Open Public Demo</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Active Subscription Summary Card */}
        <div className="bg-[#050a14] border border-emerald-500/30 rounded-lg p-5 min-w-[270px] space-y-3 shrink-0">
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-slate-400">Current Tier</span>
            <span className="text-xs font-semibold text-emerald-300 capitalize">
              {loading
                ? '—'
                : activePlan
                  ? `${activePlan.name} (${subscription?.status})`
                  : 'Not Activated'}
            </span>
          </div>
          <div className="space-y-1.5 text-xs font-mono tabular-nums text-slate-300 pt-2 border-t border-[#16243d]">
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">Projects</span>
              <span>
                {subscription
                  ? formatVibeCodeLimit(subscription.maxProjects, 'project', 'projects')
                  : '—'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">Scans / mo</span>
              <span>
                {subscription
                  ? subscription.monthlyScanLimit < 0
                    ? 'Unlimited'
                    : subscription.monthlyScanLimit.toLocaleString()
                  : '—'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="font-sans text-slate-500">LOC / scan</span>
              <span>
                {subscription
                  ? subscription.maxLinesPerScan < 0
                    ? 'Unlimited'
                    : subscription.maxLinesPerScan.toLocaleString()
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
          <Code2 className="w-3.5 h-3.5 text-emerald-400" />
          <span>Workspace</span>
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

      {activeTab === 'workspace' ? (
        <VibeCodeWorkspace
          mode="workspace"
          activePlanName={activePlan ? `${activePlan.name} (${subscription?.status})` : null}
        />
      ) : (
        <>
          <section className="space-y-4">
            <div>
              <h2 className="text-lg font-semibold text-white">Subscription Plans</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Free plan is strictly one-time per user account and email. Paid plans activate after
                Airtm Transaction ID verification by an administrator.
              </p>
            </div>

            <VibeCodePlansGrid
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
            <section className="bg-[#0a1222] border border-emerald-500/70 rounded-xl p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <p className="text-xs font-mono text-emerald-400">AIRTM CHECKOUT</p>
                  <h3 className="text-lg font-semibold text-white mt-0.5">
                    Subscribe to Vibe-Code {VIBE_CODE_PLANS[checkoutPlan].name} (
                    {billingCycle === 'yearly' ? 'Annual' : 'Monthly'}) — $
                    {getVibeCodeAmountUsd(checkoutPlan, billingCycle).toLocaleString()} USD
                  </h3>
                  <p className="text-xs text-slate-300 mt-1.5">
                    Send{' '}
                    <span className="font-mono font-semibold text-white">
                      ${getVibeCodeAmountUsd(checkoutPlan, billingCycle).toLocaleString()}.00 USD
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
                  <label
                    htmlFor="vibecode-airtm-tx"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Airtm Transaction ID (6–64 chars)
                  </label>
                  <input
                    id="vibecode-airtm-tx"
                    type="text"
                    required
                    minLength={6}
                    maxLength={64}
                    value={transactionId}
                    onChange={(e) => setTransactionId(e.target.value)}
                    placeholder="e.g. AIRTM-VC84B2F9"
                    className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-emerald-500 rounded-md text-sm font-mono text-white outline-none"
                  />
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="vibecode-airtm-notes"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Optional Note (e.g. repo count or stack)
                  </label>
                  <input
                    id="vibecode-airtm-notes"
                    type="text"
                    maxLength={400}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Optional reference note"
                    className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] focus:border-emerald-500 rounded-md text-sm text-white outline-none"
                  />
                </div>

                <div className="md:col-span-2 flex flex-wrap items-center justify-between gap-3 pt-1">
                  <p className="text-[11px] text-slate-400">
                    Duplicate Transaction IDs are blocked automatically. You will see confirmation immediately below.
                  </p>
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-5 py-2.5 text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 rounded-md transition-colors cursor-pointer"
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
              <h3 className="text-sm font-semibold text-white">
                Your Vibe-Code Security Airtm Payment Submissions
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Track pending reviews, approvals, and administrator notes.
              </p>
            </div>

            {payments.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">
                No Vibe-Code Maintenance &amp; Security Airtm payment submissions yet.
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
                        <td className="px-5 py-3 text-xs text-emerald-300 capitalize whitespace-nowrap">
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

      <p className="text-[11px] text-slate-500 leading-relaxed">{VIBE_CODE_META.disclaimer}</p>
    </div>
  );
}
