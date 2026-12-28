import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, Shield, X } from 'lucide-react';
import {
  WEBGUARD_META,
  WEBGUARD_PLANS,
  formatRequestVolume,
  formatWebGuardLimit,
  getWebGuardAmountUsd,
  type WebGuardBillingCycle,
  type WebGuardPlanId,
} from '../../shared/webGuard';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import { WebGuardPlansGrid } from '../components/WebGuardPlansGrid';
import { WebGuardWorkspace } from '../components/WebGuardWorkspace';
import { useAuth } from '../contexts/AuthContext';
import { sendPaymentToFormspree } from '../lib/http';
import { formatTimestamp } from '../services/firestoreService';
import {
  checkWebGuardTrialEligibility,
  claimWebGuardFreeTrial,
  getWebGuardSubscription,
  listUserWebGuardPayments,
  submitWebGuardPayment,
  type WebGuardPaymentDoc,
  type WebGuardSubDoc,
  type WebGuardTrialEligibility,
} from '../services/webGuardService';

export interface WebGuardPageProps {
  initialPlan?: WebGuardPlanId | null;
  initialCycle?: WebGuardBillingCycle | null;
  onConsumeInitialPlan?: () => void;
  onOpenDemo: () => void;
  onContactSales?: () => void;
}

export function WebGuardPage({
  initialPlan = null,
  initialCycle = null,
  onConsumeInitialPlan,
  onOpenDemo,
  onContactSales,
}: WebGuardPageProps) {
  const { user } = useAuth();
  const [subscription, setSubscription] = useState<WebGuardSubDoc | null>(null);
  const [trialEligibility, setTrialEligibility] = useState<WebGuardTrialEligibility | null>(null);
  const [payments, setPayments] = useState<WebGuardPaymentDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'billing' | 'workspace'>('workspace');
  const [billingCycle, setBillingCycle] = useState<WebGuardBillingCycle>('monthly');

  const [checkoutPlan, setCheckoutPlan] = useState<Exclude<WebGuardPlanId, 'free'> | null>(null);
  const [transactionId, setTransactionId] = useState('');
  const [notes, setNotes] = useState('');

  const loadData = useCallback(async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const [sub, eligibility, pays] = await Promise.all([
        getWebGuardSubscription(user.uid).catch(() => null),
        checkWebGuardTrialEligibility(user.uid, user.email || ''),
        listUserWebGuardPayments(user.uid, 50).catch(() => [] as WebGuardPaymentDoc[]),
      ]);
      setSubscription(sub);
      setTrialEligibility(eligibility);
      setPayments(pays);
      if (!sub || sub.status !== 'active') {
        setActiveTab('billing');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load WebGuard AI account status.');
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

  const handleSelectPlan = async (planId: WebGuardPlanId, cycle: WebGuardBillingCycle) => {
    if (!user?.uid) return;
    setError(null);
    setNotice(null);
    setBillingCycle(cycle);

    if (planId === 'free') {
      if (freeTrialClaimed) {
        setError('The one-time WebGuard AI Free plan has already been claimed for this account or email.');
        return;
      }
      setBusy(true);
      try {
        await claimWebGuardFreeTrial({ uid: user.uid, email: user.email || '' });
        setNotice('WebGuard AI Free plan activated (1 website, 50,000 requests/mo). Opening WAF workspace...');
        await loadData();
        setActiveTab('workspace');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to activate WebGuard AI Free plan.');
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
      const amountUsd = getWebGuardAmountUsd(checkoutPlan, billingCycle);
      await submitWebGuardPayment({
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
        planName: `${WEBGUARD_PLANS[checkoutPlan].name} (${billingCycle})`,
        amountUsd,
        transactionId: cleanTx,
        notes: notes.trim(),
        product: 'WebGuard AI',
      });
      setNotice(
        `Airtm TX ${cleanTx} submitted for WebGuard AI ${WEBGUARD_PLANS[checkoutPlan].name} ($${amountUsd} USD). Admin verification activates your plan.`,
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

  const currentPlanDef = subscription ? WEBGUARD_PLANS[subscription.planId] : null;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="bg-[#081224]/90 border border-[#192b4a] rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6 backdrop-blur-sm">
        <div className="space-y-2 max-w-3xl">
          <div className="flex items-center gap-2 text-cyan-400">
            <Shield className="w-5 h-5" />
            <span className="text-xs font-mono tracking-wide">{WEBGUARD_META.category}</span>
          </div>
          <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
            {WEBGUARD_META.name}
          </h1>
          <p className="text-sm text-slate-300 leading-relaxed">{WEBGUARD_META.tagline}</p>
          {subscription && (
            <div className="flex flex-wrap items-center gap-3 pt-1 text-xs font-mono text-slate-300 tabular-nums">
              <span className="text-cyan-300 font-semibold">
                {currentPlanDef?.name} ({subscription.status})
              </span>
              <span className="text-slate-600">·</span>
              <span>{formatWebGuardLimit(subscription.maxDomains, 'domain', 'domains')}</span>
              <span className="text-slate-600">·</span>
              <span>{formatRequestVolume(subscription.monthlyRequestLimit)} req/mo</span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onOpenDemo}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-[#0e1c36] hover:bg-[#15284c] text-cyan-200 border border-cyan-500/40 rounded-md cursor-pointer whitespace-nowrap"
          >
            <span>Open Demo Sandbox</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <div className="inline-flex p-1 bg-[#040914] border border-[#1d3254] rounded-lg">
            <button
              type="button"
              onClick={() => setActiveTab('workspace')}
              className={`px-3.5 py-1.5 text-xs font-semibold rounded cursor-pointer whitespace-nowrap ${
                activeTab === 'workspace' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              WAF Dashboard
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('billing')}
              className={`px-3.5 py-1.5 text-xs font-semibold rounded cursor-pointer whitespace-nowrap ${
                activeTab === 'billing' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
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
        <div className="p-8 text-center text-xs text-slate-400">Loading WebGuard AI WAF workspace...</div>
      ) : activeTab === 'workspace' ? (
        <WebGuardWorkspace
          mode="live"
          ownerId={user?.uid}
          actorEmail={user?.email || ''}
          maxDomains={subscription?.maxDomains ?? 1}
          onUpgradeClick={() => setActiveTab('billing')}
        />
      ) : (
        <div className="space-y-8">
          <WebGuardPlansGrid
            billingCycle={billingCycle}
            onBillingCycleChange={setBillingCycle}
            currentPlanId={subscription?.planId ?? null}
            currentStatus={subscription?.status ?? null}
            freeTrialClaimed={freeTrialClaimed}
            busy={busy}
            onSelectPlan={(planId, cycle) => void handleSelectPlan(planId, cycle)}
            onContactSales={onContactSales}
          />

          {payments.length > 0 && (
            <div className="bg-[#081224]/90 border border-[#192b4a] rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[#162642]">
                <h3 className="text-sm font-semibold text-white">Your Airtm Payment History</h3>
              </div>
              <div className="divide-y divide-[#15233d]">
                {payments.map((p) => (
                  <div key={p.id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <p className="font-semibold text-white">
                        {WEBGUARD_PLANS[p.planId].name} ({p.billingCycle}) — ${p.amountUsd} USD
                      </p>
                      <p className="font-mono text-slate-400 mt-0.5">
                        TX: {p.transactionId} · {formatTimestamp(p.createdAt)}
                      </p>
                    </div>
                    <span className="font-mono text-[11px] text-cyan-200">{p.status}</span>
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
            className="w-full max-w-md bg-[#081224] border border-cyan-500/50 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-xs font-mono text-cyan-400 tracking-wide">
                  CyberGuard AI Checkout · Airtm
                </p>
                <h3 className="text-lg font-semibold text-white mt-0.5">
                  WebGuard AI {WEBGUARD_PLANS[checkoutPlan].name}
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Send{' '}
                  <span className="font-mono text-white font-semibold tabular-nums">
                    ${getWebGuardAmountUsd(checkoutPlan, billingCycle)} USD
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
                className="w-full bg-[#040914] border border-[#1d3254] focus:border-cyan-500 rounded-md px-3 py-2 text-sm text-white font-mono outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Optional Notes</label>
              <textarea
                rows={2}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Protected domain count or invoice note"
                className="w-full bg-[#040914] border border-[#1d3254] focus:border-cyan-500 rounded-md px-3 py-2 text-xs text-white outline-none"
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
                className="px-5 py-2 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-white rounded-md cursor-pointer"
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
