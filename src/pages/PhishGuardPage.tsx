import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, ShieldAlert, X } from 'lucide-react';
import {
  PHISHGUARD_META,
  PHISHGUARD_PLANS,
  formatPhishGuardLimit,
  getPhishGuardAmountUsd,
  type PhishGuardBillingCycle,
  type PhishGuardPlanId,
} from '../../shared/phishGuard';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import { PhishGuardPlansGrid } from '../components/PhishGuardPlansGrid';
import { PhishGuardWorkspace } from '../components/PhishGuardWorkspace';
import { useAuth } from '../contexts/AuthContext';
import { sendPaymentToFormspree } from '../lib/http';
import { formatTimestamp } from '../services/firestoreService';
import {
  checkPhishGuardTrialEligibility,
  claimPhishGuardFreeTrial,
  getPhishGuardSubscription,
  listUserPhishGuardPayments,
  submitPhishGuardPayment,
  type PhishGuardPaymentDoc,
  type PhishGuardSubDoc,
  type PhishGuardTrialEligibility,
} from '../services/phishGuardService';

export interface PhishGuardPageProps {
  initialPlan?: PhishGuardPlanId | null;
  initialCycle?: PhishGuardBillingCycle | null;
  onConsumeInitialPlan?: () => void;
  onOpenDemo: () => void;
  onContactSales?: () => void;
}

export function PhishGuardPage({
  initialPlan = null,
  initialCycle = null,
  onConsumeInitialPlan,
  onOpenDemo,
  onContactSales,
}: PhishGuardPageProps) {
  const { user } = useAuth();
  const [subscription, setSubscription] = useState<PhishGuardSubDoc | null>(null);
  const [trialEligibility, setTrialEligibility] = useState<PhishGuardTrialEligibility | null>(null);
  const [payments, setPayments] = useState<PhishGuardPaymentDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'billing' | 'workspace'>('workspace');
  const [billingCycle, setBillingCycle] = useState<PhishGuardBillingCycle>('monthly');

  const [checkoutPlan, setCheckoutPlan] = useState<Exclude<PhishGuardPlanId, 'free'> | null>(null);
  const [transactionId, setTransactionId] = useState('');
  const [notes, setNotes] = useState('');

  const loadData = useCallback(async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const [sub, eligibility, pays] = await Promise.all([
        getPhishGuardSubscription(user.uid).catch(() => null),
        checkPhishGuardTrialEligibility(user.uid, user.email || ''),
        listUserPhishGuardPayments(user.uid, 50).catch(() => [] as PhishGuardPaymentDoc[]),
      ]);
      setSubscription(sub);
      setTrialEligibility(eligibility);
      setPayments(pays);
      if (!sub || sub.status !== 'active') {
        setActiveTab('billing');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load PhishGuard AI account status.');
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

  const handleSelectPlan = async (planId: PhishGuardPlanId, cycle: PhishGuardBillingCycle) => {
    if (!user?.uid) return;
    setError(null);
    setNotice(null);
    setBillingCycle(cycle);

    if (planId === 'free') {
      if (freeTrialClaimed) {
        setError('The one-time PhishGuard AI Free plan has already been claimed for this account or email.');
        return;
      }
      setBusy(true);
      try {
        await claimPhishGuardFreeTrial({ uid: user.uid, email: user.email || '' });
        setNotice('PhishGuard AI Free plan activated (15 scans/mo, 1 seat). Opening workspace...');
        await loadData();
        setActiveTab('workspace');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to activate PhishGuard AI Free plan.');
      } finally {
        setBusy(false);
      }
      return;
    }

    setCheckoutPlan(planId);
  };

  const handleSubmitAirtm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user?.uid || !checkoutPlan) return;
    setError(null);
    setNotice(null);
    const cleanTx = transactionId.trim();
    if (!AIRTM_TRANSACTION_ID_PATTERN.test(cleanTx)) {
      setError('Enter a valid Airtm Transaction ID (6–64 alphanumeric characters, dashes, or underscores).');
      return;
    }
    setBusy(true);
    try {
      const amountUsd = getPhishGuardAmountUsd(checkoutPlan, billingCycle);
      await submitPhishGuardPayment({
        uid: user.uid,
        email: user.email || '',
        planId: checkoutPlan,
        billingCycle,
        transactionId: cleanTx,
        notes,
      });
      void sendPaymentToFormspree({
        clientName: user.displayName || user.email?.split('@')[0] || 'Client',
        clientEmail: user.email || '',
        planName: `${PHISHGUARD_PLANS[checkoutPlan].name} (${billingCycle})`,
        amountUsd,
        transactionId: cleanTx,
        notes: notes.trim(),
        product: 'PhishGuard AI',
      });
      setNotice(
        `Airtm TX ${cleanTx} submitted for PhishGuard AI ${PHISHGUARD_PLANS[checkoutPlan].name} ($${amountUsd} USD). Admin verification activates your plan.`,
      );
      setCheckoutPlan(null);
      setTransactionId('');
      setNotes('');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to submit Airtm payment.');
    } finally {
      setBusy(false);
    }
  };

  const currentPlanDef = subscription ? PHISHGUARD_PLANS[subscription.planId] : null;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6 backdrop-blur-sm">
        <div className="space-y-2 max-w-3xl">
          <div className="flex items-center gap-2 text-cyan-400">
            <ShieldAlert className="w-5 h-5" />
            <span className="text-xs font-mono uppercase tracking-wider">
              {PHISHGUARD_META.category}
            </span>
          </div>
          <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
            {PHISHGUARD_META.name}
          </h1>
          <p className="text-sm text-slate-300 leading-relaxed">{PHISHGUARD_META.tagline}</p>
          {subscription && (
            <div className="flex flex-wrap items-center gap-3 pt-1 text-xs font-mono">
              <span className="px-2.5 py-0.5 rounded bg-emerald-950/70 border border-emerald-700/60 text-emerald-300">
                {currentPlanDef?.name} ({subscription.status})
              </span>
              <span className="text-slate-400">
                {subscription.monthlyScanLimit < 0
                  ? 'Unlimited scans'
                  : `${subscription.monthlyScanLimit} scans/mo`}
              </span>
              <span className="text-slate-400">
                {formatPhishGuardLimit(subscription.maxBrandDomains, 'brand domain', 'brand domains')}
              </span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onOpenDemo}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-[#0f1a2e] hover:bg-[#172846] text-cyan-200 border border-cyan-500/40 rounded-md cursor-pointer"
          >
            <span>Open Demo Sandbox</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <div className="inline-flex p-1 bg-[#050a14] border border-[#1d3252] rounded-lg">
            <button
              type="button"
              onClick={() => setActiveTab('workspace')}
              className={`px-3.5 py-1.5 text-xs font-semibold rounded cursor-pointer ${
                activeTab === 'workspace' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Security Dashboard
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('billing')}
              className={`px-3.5 py-1.5 text-xs font-semibold rounded cursor-pointer ${
                activeTab === 'billing' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Plans &amp; Billing
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div className="px-4 py-3 rounded-lg bg-red-950/50 border border-red-700/60 text-xs text-red-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="px-4 py-3 rounded-lg bg-emerald-950/50 border border-emerald-700/60 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {loading ? (
        <div className="p-8 text-center text-xs text-slate-400">Loading PhishGuard AI workspace...</div>
      ) : activeTab === 'workspace' ? (
        <PhishGuardWorkspace
          mode="live"
          ownerId={user?.uid}
          actorEmail={user?.email || ''}
          maxBrandDomains={subscription?.maxBrandDomains ?? 0}
          onUpgradeClick={() => setActiveTab('billing')}
        />
      ) : (
        <div className="space-y-8">
          <PhishGuardPlansGrid
            billingCycle={billingCycle}
            onBillingCycleChange={setBillingCycle}
            currentPlanId={subscription?.planId ?? null}
            currentStatus={subscription?.status ?? null}
            freeTrialClaimed={freeTrialClaimed}
            busy={busy}
            onSelectPlan={(planId, cycle) => void handleSelectPlan(planId, cycle)}
            onContactSales={onContactSales}
          />

          {/* Recent Payment Submissions */}
          {payments.length > 0 && (
            <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[#16243d]">
                <h3 className="text-sm font-semibold text-white">Your Airtm Payment History</h3>
              </div>
              <div className="divide-y divide-[#132138]">
                {payments.map((p) => (
                  <div key={p.id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <p className="font-semibold text-white">
                        {PHISHGUARD_PLANS[p.planId].name} ({p.billingCycle}) — ${p.amountUsd} USD
                      </p>
                      <p className="font-mono text-slate-400 mt-0.5">
                        TX: {p.transactionId} &middot; {formatTimestamp(p.createdAt)}
                      </p>
                    </div>
                    <span className="px-2.5 py-0.5 text-[11px] font-mono rounded border border-[#243859] text-cyan-200">
                      {p.status}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Airtm Checkout Modal */}
      {checkoutPlan && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <form
            onSubmit={handleSubmitAirtm}
            className="w-full max-w-md bg-[#0a1222] border border-cyan-500/50 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-xs font-mono text-cyan-400 uppercase tracking-wider">
                  CyberGuard AI Checkout · Airtm
                </p>
                <h3 className="text-lg font-semibold text-white mt-0.5">
                  PhishGuard AI {PHISHGUARD_PLANS[checkoutPlan].name}
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Send{' '}
                  <span className="font-mono text-white font-semibold">
                    ${getPhishGuardAmountUsd(checkoutPlan, billingCycle)} USD
                  </span>{' '}
                  ({billingCycle}) to{' '}
                  <span className="font-mono text-cyan-300">{AIRTM_RECEIVER_EMAIL}</span> via Airtm, then enter your Transaction ID below.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setCheckoutPlan(null)}
                className="p-1 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Airtm Transaction ID</label>
              <input
                type="text"
                required
                value={transactionId}
                onChange={(e) => setTransactionId(e.target.value)}
                placeholder="e.g., AIRTM-2026-984312"
                className="w-full bg-[#050a14] border border-[#223656] focus:border-cyan-500 rounded-md px-3 py-2 text-sm text-white font-mono outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Optional Notes</label>
              <textarea
                rows={2}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Team domain or invoice note"
                className="w-full bg-[#050a14] border border-[#223656] focus:border-cyan-500 rounded-md px-3 py-2 text-xs text-white outline-none"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setCheckoutPlan(null)}
                className="px-4 py-2 text-xs text-slate-300 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy}
                className="px-5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 rounded-md cursor-pointer"
              >
                {busy ? 'Submitting...' : 'Submit for Verification'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
