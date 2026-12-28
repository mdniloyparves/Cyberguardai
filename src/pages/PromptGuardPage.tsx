import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, ShieldBan, X } from 'lucide-react';
import {
  PROMPTGUARD_META,
  PROMPTGUARD_PLANS,
  formatPromptGuardLimit,
  getPromptGuardAmountUsd,
  type PromptGuardBillingCycle,
  type PromptGuardPlanId,
} from '../../shared/promptGuard';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import { PromptGuardPlansGrid } from '../components/PromptGuardPlansGrid';
import { PromptGuardWorkspace } from '../components/PromptGuardWorkspace';
import { useAuth } from '../contexts/AuthContext';
import { sendPaymentToFormspree } from '../lib/http';
import { formatTimestamp } from '../services/firestoreService';
import {
  checkPromptGuardTrialEligibility,
  claimPromptGuardFreeTrial,
  getPromptGuardSubscription,
  listUserPromptGuardPayments,
  submitPromptGuardPayment,
  type PromptGuardPaymentDoc,
  type PromptGuardSubDoc,
  type PromptGuardTrialEligibility,
} from '../services/promptGuardService';

export interface PromptGuardPageProps {
  initialPlan?: PromptGuardPlanId | null;
  initialCycle?: PromptGuardBillingCycle | null;
  onConsumeInitialPlan?: () => void;
  onOpenDemo: () => void;
  onContactSales?: () => void;
}

export function PromptGuardPage({
  initialPlan = null,
  initialCycle = null,
  onConsumeInitialPlan,
  onOpenDemo,
  onContactSales,
}: PromptGuardPageProps) {
  const { user } = useAuth();
  const [subscription, setSubscription] = useState<PromptGuardSubDoc | null>(null);
  const [trialEligibility, setTrialEligibility] = useState<PromptGuardTrialEligibility | null>(null);
  const [payments, setPayments] = useState<PromptGuardPaymentDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'billing' | 'workspace'>('workspace');
  const [billingCycle, setBillingCycle] = useState<PromptGuardBillingCycle>('monthly');

  const [checkoutPlan, setCheckoutPlan] = useState<Exclude<PromptGuardPlanId, 'free'> | null>(null);
  const [transactionId, setTransactionId] = useState('');
  const [notes, setNotes] = useState('');

  const loadData = useCallback(async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const [sub, eligibility, pays] = await Promise.all([
        getPromptGuardSubscription(user.uid).catch(() => null),
        checkPromptGuardTrialEligibility(user.uid, user.email || ''),
        listUserPromptGuardPayments(user.uid, 50).catch(() => [] as PromptGuardPaymentDoc[]),
      ]);
      setSubscription(sub);
      setTrialEligibility(eligibility);
      setPayments(pays);
      if (!sub || sub.status !== 'active') {
        setActiveTab('billing');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load PromptGuard AI account status.');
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

  const handleSelectPlan = async (planId: PromptGuardPlanId, cycle: PromptGuardBillingCycle) => {
    if (!user?.uid) return;
    setError(null);
    setNotice(null);
    setBillingCycle(cycle);

    if (planId === 'free') {
      if (freeTrialClaimed) {
        setError('The one-time PromptGuard AI Free plan has already been claimed for this account or email.');
        return;
      }
      setBusy(true);
      try {
        await claimPromptGuardFreeTrial({ uid: user.uid, email: user.email || '' });
        setNotice('PromptGuard AI Free plan activated (2,500 prompts/mo, 1 AI endpoint). Opening firewall workspace...');
        await loadData();
        setActiveTab('workspace');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to activate PromptGuard AI Free plan.');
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
      const amountUsd = getPromptGuardAmountUsd(checkoutPlan, billingCycle);
      await submitPromptGuardPayment({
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
        planName: `${PROMPTGUARD_PLANS[checkoutPlan].name} (${billingCycle})`,
        amountUsd,
        transactionId: cleanTx,
        notes: notes.trim(),
        product: 'PromptGuard AI',
      });
      setNotice(
        `Airtm TX ${cleanTx} submitted for PromptGuard AI ${PROMPTGUARD_PLANS[checkoutPlan].name} ($${amountUsd} USD). Admin verification activates your plan.`,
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

  const currentPlanDef = subscription ? PROMPTGUARD_PLANS[subscription.planId] : null;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="bg-[#0a1024]/90 border border-[#1f2647] rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6 backdrop-blur-sm">
        <div className="space-y-2 max-w-3xl">
          <div className="flex items-center gap-2 text-violet-400">
            <ShieldBan className="w-5 h-5" />
            <span className="text-xs font-mono uppercase tracking-wider">
              {PROMPTGUARD_META.category}
            </span>
          </div>
          <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
            {PROMPTGUARD_META.name}
          </h1>
          <p className="text-sm text-slate-300 leading-relaxed">{PROMPTGUARD_META.tagline}</p>
          {subscription && (
            <div className="flex flex-wrap items-center gap-3 pt-1 text-xs font-mono">
              <span className="px-2.5 py-0.5 rounded bg-violet-950/70 border border-violet-500/50 text-violet-200">
                {currentPlanDef?.name} ({subscription.status})
              </span>
              <span className="text-slate-400">
                {formatPromptGuardLimit(subscription.monthlyPromptLimit, 'prompt', 'prompts')}/mo
              </span>
              <span className="text-slate-400">
                {formatPromptGuardLimit(subscription.maxEndpoints, 'AI endpoint', 'AI endpoints')}
              </span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onOpenDemo}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-[#111730] hover:bg-[#192145] text-violet-200 border border-violet-500/40 rounded-md cursor-pointer"
          >
            <span>Open Demo Sandbox</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <div className="inline-flex p-1 bg-[#050814] border border-[#242c54] rounded-lg">
            <button
              type="button"
              onClick={() => setActiveTab('workspace')}
              className={`px-3.5 py-1.5 text-xs font-semibold rounded cursor-pointer ${
                activeTab === 'workspace' ? 'bg-violet-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Firewall Dashboard
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('billing')}
              className={`px-3.5 py-1.5 text-xs font-semibold rounded cursor-pointer ${
                activeTab === 'billing' ? 'bg-violet-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Plans &amp; Billing
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div className="px-4 py-3 rounded-lg bg-rose-950/50 border border-rose-700/60 text-xs text-rose-200">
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
        <div className="p-8 text-center text-xs text-slate-400">Loading PromptGuard AI firewall workspace...</div>
      ) : activeTab === 'workspace' ? (
        <PromptGuardWorkspace
          mode="live"
          ownerId={user?.uid}
          actorEmail={user?.email || ''}
          maxEndpoints={subscription?.maxEndpoints ?? 1}
          onUpgradeClick={() => setActiveTab('billing')}
        />
      ) : (
        <div className="space-y-8">
          <PromptGuardPlansGrid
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
            <div className="bg-[#0a1024]/90 border border-[#1f2647] rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[#192040]">
                <h3 className="text-sm font-semibold text-white">Your Airtm Payment History</h3>
              </div>
              <div className="divide-y divide-[#171d3a]">
                {payments.map((p) => (
                  <div key={p.id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <p className="font-semibold text-white">
                        {PROMPTGUARD_PLANS[p.planId].name} ({p.billingCycle}) — ${p.amountUsd} USD
                      </p>
                      <p className="font-mono text-slate-400 mt-0.5">
                        TX: {p.transactionId} &middot; {formatTimestamp(p.createdAt)}
                      </p>
                    </div>
                    <span className="px-2.5 py-0.5 text-[11px] font-mono rounded border border-[#2a315e] text-violet-200">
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
            className="w-full max-w-md bg-[#0a1024] border border-violet-500/50 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-xs font-mono text-violet-400 uppercase tracking-wider">
                  CyberGuard AI Checkout · Airtm
                </p>
                <h3 className="text-lg font-semibold text-white mt-0.5">
                  PromptGuard AI {PROMPTGUARD_PLANS[checkoutPlan].name}
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Send{' '}
                  <span className="font-mono text-white font-semibold">
                    ${getPromptGuardAmountUsd(checkoutPlan, billingCycle)} USD
                  </span>{' '}
                  ({billingCycle}) to{' '}
                  <span className="font-mono text-violet-300">{AIRTM_RECEIVER_EMAIL}</span> via Airtm, then enter your Transaction ID below.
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
                className="w-full bg-[#050814] border border-[#242c54] focus:border-violet-500 rounded-md px-3 py-2 text-sm text-white font-mono outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Optional Notes</label>
              <textarea
                rows={2}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="LLM endpoint count or invoice note"
                className="w-full bg-[#050814] border border-[#242c54] focus:border-violet-500 rounded-md px-3 py-2 text-xs text-white outline-none"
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
                className="px-5 py-2 text-xs font-semibold bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-white rounded-md cursor-pointer"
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
