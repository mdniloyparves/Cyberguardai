import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, Radar, X } from 'lucide-react';
import {
  ATTACK_SURFACE_META,
  ATTACK_SURFACE_PLANS,
  formatAttackSurfaceDomainLimit,
  getAttackSurfaceAmountUsd,
  type AttackSurfaceBillingCycle,
  type AttackSurfacePlanId,
} from '../../shared/attackSurface';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import { AttackSurfacePlansGrid } from '../components/AttackSurfacePlansGrid';
import { AttackSurfaceWorkspace } from '../components/AttackSurfaceWorkspace';
import { useAuth } from '../contexts/AuthContext';
import { sendPaymentToFormspree } from '../lib/http';
import { formatTimestamp } from '../services/firestoreService';
import {
  checkAttackSurfaceTrialEligibility,
  claimAttackSurfaceFreeTrial,
  getAttackSurfaceSubscription,
  listUserAttackSurfacePayments,
  submitAttackSurfacePayment,
  type AttackSurfacePaymentDoc,
  type AttackSurfaceSubDoc,
  type AttackSurfaceTrialEligibility,
} from '../services/attackSurfaceService';

export interface AttackSurfacePageProps {
  initialPlan?: AttackSurfacePlanId | null;
  initialCycle?: AttackSurfaceBillingCycle | null;
  onConsumeInitialPlan?: () => void;
  onOpenDemo: () => void;
  onContactSales?: () => void;
}

export function AttackSurfacePage({
  initialPlan = null,
  initialCycle = null,
  onConsumeInitialPlan,
  onOpenDemo,
  onContactSales,
}: AttackSurfacePageProps) {
  const { user } = useAuth();
  const [subscription, setSubscription] = useState<AttackSurfaceSubDoc | null>(null);
  const [trialEligibility, setTrialEligibility] = useState<AttackSurfaceTrialEligibility | null>(null);
  const [payments, setPayments] = useState<AttackSurfacePaymentDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'workspace' | 'billing'>('workspace');
  const [billingCycle, setBillingCycle] = useState<AttackSurfaceBillingCycle>('monthly');

  const [checkoutPlan, setCheckoutPlan] = useState<'starter' | 'professional' | null>(null);
  const [transactionId, setTransactionId] = useState('');
  const [notes, setNotes] = useState('');

  const loadData = useCallback(async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const [sub, eligibility, pays] = await Promise.all([
        getAttackSurfaceSubscription(user.uid).catch(() => null),
        checkAttackSurfaceTrialEligibility(user.uid, user.email || ''),
        listUserAttackSurfacePayments(user.uid, 50).catch(() => [] as AttackSurfacePaymentDoc[]),
      ]);
      setSubscription(sub);
      setTrialEligibility(eligibility);
      setPayments(pays);
      if (!sub || sub.status !== 'active') {
        setActiveTab('billing');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load AttackSurface AI status.');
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
    if (initialPlan === 'starter' || initialPlan === 'professional') {
      setActiveTab('billing');
      setCheckoutPlan(initialPlan);
    } else if (initialPlan === 'free') {
      setActiveTab('billing');
    } else if (initialPlan === 'enterprise') {
      onContactSales?.();
    }
    onConsumeInitialPlan?.();
  }, [initialPlan, initialCycle, onConsumeInitialPlan, onContactSales]);

  const freeTrialClaimed = Boolean(
    subscription?.freeTrialClaimed || (trialEligibility && !trialEligibility.eligible),
  );

  const handleSelectPlan = async (planId: AttackSurfacePlanId, cycle: AttackSurfaceBillingCycle) => {
    if (!user?.uid) return;
    setError(null);
    setNotice(null);
    setBillingCycle(cycle);

    if (planId === 'enterprise') {
      onContactSales?.();
      return;
    }

    if (planId === 'free') {
      if (freeTrialClaimed) {
        setError('The one-time AttackSurface AI Free plan has already been claimed for this account or email.');
        return;
      }
      setBusy(true);
      try {
        await claimAttackSurfaceFreeTrial({ uid: user.uid, email: user.email || '' });
        setNotice('AttackSurface AI Free plan activated (1 root domain, weekly scans).');
        await loadData();
        setActiveTab('workspace');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to activate Free plan.');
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
      const created = await submitAttackSurfacePayment({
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
        planName: `${ATTACK_SURFACE_PLANS[checkoutPlan].name} (${billingCycle})`,
        amountUsd: created.amountUsd,
        transactionId: cleanTx,
        notes: notes.trim(),
        product: 'AttackSurface AI',
      });

      setNotice(
        `Payment submitted for ${ATTACK_SURFACE_PLANS[checkoutPlan].name} ($${created.amountUsd} USD). Pending administrator verification.`,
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

  const activePlan = subscription ? ATTACK_SURFACE_PLANS[subscription.planId] : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-[#162845] pb-5">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-cyan-400">
            <Radar className="w-5 h-5" />
            <span className="text-xs font-mono uppercase tracking-wider">
              {ATTACK_SURFACE_META.category}
            </span>
          </div>
          <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
            {ATTACK_SURFACE_META.name}
          </h1>
          <p className="text-xs sm:text-sm text-slate-400 max-w-2xl">
            {ATTACK_SURFACE_META.tagline}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex items-center p-1 bg-[#081224] border border-[#192b4a] rounded-lg">
            <button
              type="button"
              onClick={() => setActiveTab('workspace')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                activeTab === 'workspace'
                  ? 'bg-cyan-500 text-slate-950 font-semibold'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              EASM Dashboard
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('billing')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                activeTab === 'billing'
                  ? 'bg-cyan-500 text-slate-950 font-semibold'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              Plans &amp; Billing
            </button>
          </div>
          <button
            type="button"
            onClick={onOpenDemo}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0e1f3a] hover:bg-[#162d54] text-cyan-200 border border-cyan-500/35 rounded-lg cursor-pointer"
          >
            <span>Try Live Demo</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && (
        <div className="p-3 rounded-lg bg-rose-950/35 border border-rose-500/40 text-xs text-rose-200">
          {error}
        </div>
      )}

      {loading ? (
        <p className="text-sm text-slate-400 py-8">Loading AttackSurface AI workspace...</p>
      ) : activeTab === 'workspace' ? (
        <AttackSurfaceWorkspace
          mode="live"
          maxDomains={subscription?.status === 'active' ? subscription.maxDomains : 1}
          planLabel={
            subscription?.status === 'active' && activePlan
              ? activePlan.name
              : 'Preview'
          }
        />
      ) : (
        <div className="space-y-8">
          {subscription && activePlan && (
            <div className="bg-[#071020] border border-cyan-500/35 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <p className="text-xs font-mono text-cyan-400 uppercase">Current Subscription</p>
                <p className="text-lg font-semibold text-white">
                  {activePlan.name} &middot;{' '}
                  <span className="capitalize text-sm text-slate-300 font-normal">
                    {subscription.status}
                  </span>
                </p>
                <p className="text-xs text-slate-400 font-mono">
                  {formatAttackSurfaceDomainLimit(subscription.maxDomains)} &middot;{' '}
                  {activePlan.scanCadence}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setActiveTab('workspace')}
                className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer self-start sm:self-auto"
              >
                Open EASM Dashboard
              </button>
            </div>
          )}

          <AttackSurfacePlansGrid
            billingCycle={billingCycle}
            onBillingCycleChange={setBillingCycle}
            onSelectPlan={(p, c) => void handleSelectPlan(p, c)}
            onContactSales={onContactSales}
            activePlanId={subscription?.status === 'active' ? subscription.planId : null}
            freeTrialClaimed={freeTrialClaimed}
            busy={busy}
          />

          {payments.length > 0 && (
            <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-white">Payment Submissions</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#162845] text-slate-400 font-mono uppercase text-[10px]">
                      <th className="py-2 pr-4">Plan</th>
                      <th className="py-2 pr-4">Amount</th>
                      <th className="py-2 pr-4">Transaction ID</th>
                      <th className="py-2 pr-4">Status</th>
                      <th className="py-2">Submitted</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#12223c]">
                    {payments.map((pay) => (
                      <tr key={pay.id}>
                        <td className="py-2.5 pr-4 text-white capitalize">
                          {pay.planId} ({pay.billingCycle})
                        </td>
                        <td className="py-2.5 pr-4 font-mono tabular-nums text-cyan-300">
                          ${pay.amountUsd}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-slate-300">{pay.transactionId}</td>
                        <td className="py-2.5 pr-4 capitalize text-amber-300">
                          {pay.status.replace('_', ' ')}
                        </td>
                        <td className="py-2.5 text-slate-400 font-mono">
                          {formatTimestamp(pay.createdAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Airtm Checkout Modal */}
      {checkoutPlan && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="AttackSurface AI Airtm checkout"
          className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
        >
          <div className="bg-[#081224] border border-cyan-500/40 rounded-xl w-full max-w-md p-6 space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-[11px] font-mono text-cyan-400 uppercase">Airtm Checkout</p>
                <h2 className="text-lg font-semibold text-white">
                  {ATTACK_SURFACE_PLANS[checkoutPlan].name} ({billingCycle})
                </h2>
              </div>
              <button
                type="button"
                aria-label="Close checkout modal"
                onClick={() => setCheckoutPlan(null)}
                className="p-1 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-3.5 rounded-lg bg-[#050c18] border border-[#192b4a] space-y-1 text-xs">
              <p className="text-slate-400">
                Send exact amount:{' '}
                <span className="font-mono text-white font-semibold">
                  ${getAttackSurfaceAmountUsd(checkoutPlan, billingCycle)} USD
                </span>
              </p>
              <p className="text-slate-400">
                Airtm receiver:{' '}
                <span className="font-mono text-cyan-300">{AIRTM_RECEIVER_EMAIL}</span>
              </p>
            </div>

            <form onSubmit={handleSubmitAirtm} className="space-y-4">
              <div className="space-y-1.5">
                <label className="block text-xs text-slate-300">Airtm Transaction ID</label>
                <input
                  type="text"
                  required
                  value={transactionId}
                  onChange={(e) => setTransactionId(e.target.value)}
                  placeholder="e.g., AIRTM-93827412"
                  className="w-full px-3 py-2 text-sm bg-[#040a14] border border-[#22395f] rounded-md text-white font-mono outline-none focus:border-cyan-400"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs text-slate-300">Notes (optional)</label>
                <textarea
                  rows={2}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Primary root domain or team contact..."
                  className="w-full px-3 py-2 text-xs bg-[#040a14] border border-[#22395f] rounded-md text-white outline-none focus:border-cyan-400"
                />
              </div>
              <div className="flex items-center justify-end gap-2.5 pt-2">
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
                  className="px-5 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer disabled:opacity-60"
                >
                  {busy ? 'Submitting...' : 'Submit Verification'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
