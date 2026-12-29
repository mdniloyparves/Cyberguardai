import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRight, Bot, CheckCircle2, Copy, Check, X } from 'lucide-react';
import {
  BOTBLOCKER_META,
  BOTBLOCKER_PLANS,
  formatBotBlockerDomainLimit,
  formatBotBlockerRequestLimit,
  getBotBlockerAmountUsd,
  type BotBlockerBillingCycle,
  type BotBlockerPlanId,
} from '../../shared/botBlocker';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import { BotBlockerPlansGrid } from '../components/BotBlockerPlansGrid';
import { BotBlockerWorkspace } from '../components/BotBlockerWorkspace';
import { useAuth } from '../contexts/AuthContext';
import { sendPaymentToFormspree } from '../lib/http';
import { formatTimestamp } from '../services/firestoreService';
import {
  checkBotBlockerTrialEligibility,
  claimBotBlockerFreeTrial,
  getBotBlockerSubscription,
  listUserBotBlockerPayments,
  submitBotBlockerPayment,
  type BotBlockerPaymentDoc,
  type BotBlockerSubDoc,
  type BotBlockerTrialEligibility,
} from '../services/botBlockerService';

export interface BotBlockerPageProps {
  initialPlan?: BotBlockerPlanId | null;
  initialCycle?: BotBlockerBillingCycle | null;
  onConsumeInitialPlan?: () => void;
  onOpenDemo: () => void;
  onContactSales?: () => void;
}

interface ReceiptData {
  planName: string;
  billingCycle: BotBlockerBillingCycle;
  amountUsd: number;
  transactionId: string;
  submittedAtIso: string;
}

export function BotBlockerPage({
  initialPlan = null,
  initialCycle = null,
  onConsumeInitialPlan,
  onOpenDemo,
  onContactSales,
}: BotBlockerPageProps) {
  const { user } = useAuth();
  const [subscription, setSubscription] = useState<BotBlockerSubDoc | null>(null);
  const [trialEligibility, setTrialEligibility] = useState<BotBlockerTrialEligibility | null>(null);
  const [payments, setPayments] = useState<BotBlockerPaymentDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'workspace' | 'billing'>('workspace');
  const [billingCycle, setBillingCycle] = useState<BotBlockerBillingCycle>('monthly');

  const [checkoutPlan, setCheckoutPlan] = useState<Exclude<BotBlockerPlanId, 'free'> | null>(null);
  const [transactionId, setTransactionId] = useState('');
  const [notes, setNotes] = useState('');
  const [receipt, setReceipt] = useState<ReceiptData | null>(null);
  const [copiedEmail, setCopiedEmail] = useState(false);

  const loadData = useCallback(async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const [sub, eligibility, pays] = await Promise.all([
        getBotBlockerSubscription(user.uid).catch(() => null),
        checkBotBlockerTrialEligibility(user.uid, user.email || ''),
        listUserBotBlockerPayments(user.uid, 50).catch(() => [] as BotBlockerPaymentDoc[]),
      ]);
      setSubscription(sub);
      setTrialEligibility(eligibility);
      setPayments(pays);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load BotBlocker AI status.');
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
    if (initialPlan === 'starter' || initialPlan === 'professional' || initialPlan === 'enterprise') {
      setActiveTab('billing');
      setReceipt(null);
      setCheckoutPlan(initialPlan);
    } else if (initialPlan === 'free') {
      setActiveTab('billing');
    }
    onConsumeInitialPlan?.();
  }, [initialPlan, initialCycle, onConsumeInitialPlan]);

  const freeTrialClaimed = Boolean(
    subscription?.freeTrialClaimed || (trialEligibility && !trialEligibility.eligible),
  );

  const handleSelectPlan = async (planId: BotBlockerPlanId, cycle: BotBlockerBillingCycle) => {
    if (!user?.uid) return;
    setError(null);
    setNotice(null);
    setBillingCycle(cycle);

    if (planId === 'free') {
      if (freeTrialClaimed) {
        setError(
          'The one-time BotBlocker AI Free plan has already been claimed for this account or email.',
        );
        return;
      }
      setBusy(true);
      try {
        await claimBotBlockerFreeTrial({ uid: user.uid, email: user.email || '' });
        setNotice('BotBlocker AI Free plan activated (1,000 requests/mo, 1 protected domain).');
        await loadData();
        setActiveTab('workspace');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to activate Free plan.');
      } finally {
        setBusy(false);
      }
      return;
    }

    setReceipt(null);
    setCheckoutPlan(planId);
  };

  const handleSubmitAirtm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user?.uid || !checkoutPlan) return;
    setError(null);
    setNotice(null);
    const cleanTx = transactionId.trim();
    if (!AIRTM_TRANSACTION_ID_PATTERN.test(cleanTx)) {
      setError(
        'Enter a valid Airtm Transaction ID (6–64 alphanumeric characters, dashes, or underscores).',
      );
      return;
    }
    setBusy(true);
    try {
      const created = await submitBotBlockerPayment({
        uid: user.uid,
        email: user.email || '',
        planId: checkoutPlan,
        billingCycle,
        transactionId: cleanTx,
        notes,
      });

      const planName = BOTBLOCKER_PLANS[checkoutPlan].name;
      void sendPaymentToFormspree({
        clientName: user.displayName || user.email?.split('@')[0] || 'Client',
        clientEmail: user.email || '',
        planName: `${planName} (${billingCycle})`,
        amountUsd: created.amountUsd,
        transactionId: cleanTx,
        notes: notes.trim(),
        product: 'BotBlocker AI',
      });

      setReceipt({
        planName,
        billingCycle,
        amountUsd: created.amountUsd,
        transactionId: cleanTx,
        submittedAtIso: new Date().toISOString(),
      });
      setNotice(
        `Payment submitted for ${planName} ($${created.amountUsd} USD). Pending administrator verification.`,
      );
      setTransactionId('');
      setNotes('');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to submit Airtm payment.');
    } finally {
      setBusy(false);
    }
  };

  const closeModal = () => {
    setCheckoutPlan(null);
    setReceipt(null);
    setError(null);
  };

  const copyReceiver = () => {
    void navigator.clipboard?.writeText(AIRTM_RECEIVER_EMAIL);
    setCopiedEmail(true);
    window.setTimeout(() => setCopiedEmail(false), 1800);
  };

  const activePlan = subscription ? BOTBLOCKER_PLANS[subscription.planId] : null;

  return (
    <div className="bg-[#090D16] -m-4 sm:-m-6 lg:-m-8 p-4 sm:p-6 lg:p-8 min-h-[calc(100vh-4rem)] space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-800 pb-5">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-[#06B6D4]">
            <Bot className="w-5 h-5" />
            <span className="text-xs font-mono uppercase tracking-wider">
              {BOTBLOCKER_META.category}
            </span>
          </div>
          <h1 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
            {BOTBLOCKER_META.name}
          </h1>
          <p className="text-xs sm:text-sm text-slate-400 max-w-2xl">
            {BOTBLOCKER_META.tagline}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex items-center p-1 bg-[#111827] border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => setActiveTab('workspace')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                activeTab === 'workspace'
                  ? 'bg-[#06B6D4] text-[#090D16] font-semibold'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              BotBlocker Dashboard
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('billing')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                activeTab === 'billing'
                  ? 'bg-[#06B6D4] text-[#090D16] font-semibold'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              Plans &amp; Billing
            </button>
          </div>
          <button
            type="button"
            onClick={onOpenDemo}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-[#111827] hover:bg-slate-800 text-[#06B6D4] border border-[#06B6D4]/40 rounded-lg cursor-pointer"
          >
            <span>Try Live Demo</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-[#10B981]/10 border border-[#10B981]/40 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[#10B981] shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && !checkoutPlan && (
        <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-red-200">
          {error}
        </div>
      )}

      {loading ? (
        <p className="text-sm text-slate-400 py-8">Loading BotBlocker AI workspace...</p>
      ) : activeTab === 'workspace' ? (
        <BotBlockerWorkspace
          mode="live"
          planLabel={
            subscription?.status === 'active' && activePlan ? activePlan.name : 'Preview'
          }
          requestLimitLabel={
            subscription?.status === 'active'
              ? formatBotBlockerRequestLimit(subscription.monthlyRequestLimit)
              : 'Preview quota · Activate Free or Paid plan'
          }
        />
      ) : (
        <div className="space-y-8">
          {subscription && activePlan && (
            <div className="bg-[#111827] border border-[#06B6D4]/40 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <p className="text-xs font-mono text-[#06B6D4] uppercase">Current Subscription</p>
                <p className="text-lg font-semibold text-white">
                  {activePlan.name} &middot;{' '}
                  <span className="capitalize text-sm text-[#10B981] font-normal">
                    {subscription.status.replace('_', ' ')}
                  </span>
                </p>
                <p className="text-xs text-slate-400 font-mono">
                  {formatBotBlockerRequestLimit(subscription.monthlyRequestLimit)} &middot;{' '}
                  {formatBotBlockerDomainLimit(subscription.maxDomains)}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setActiveTab('workspace')}
                className="px-4 py-2 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md cursor-pointer self-start sm:self-auto"
              >
                Open BotBlocker Dashboard
              </button>
            </div>
          )}

          <BotBlockerPlansGrid
            billingCycle={billingCycle}
            onBillingCycleChange={setBillingCycle}
            onSelectPlan={(p, c) => void handleSelectPlan(p, c)}
            onContactSales={onContactSales}
            activePlanId={subscription?.status === 'active' ? subscription.planId : null}
            freeTrialClaimed={freeTrialClaimed}
            busy={busy}
          />

          {payments.length > 0 && (
            <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-white">Payment Submissions</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400 font-mono uppercase text-[10px]">
                      <th className="py-2 pr-4">Plan</th>
                      <th className="py-2 pr-4">Amount</th>
                      <th className="py-2 pr-4">Transaction ID</th>
                      <th className="py-2 pr-4">Status</th>
                      <th className="py-2">Submitted</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {payments.map((pay) => (
                      <tr key={pay.id}>
                        <td className="py-2.5 pr-4 text-white capitalize">
                          {pay.planId} ({pay.billingCycle})
                        </td>
                        <td className="py-2.5 pr-4 font-mono tabular-nums text-[#06B6D4]">
                          ${pay.amountUsd}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-slate-300">
                          {pay.transactionId}
                        </td>
                        <td className="py-2.5 pr-4 capitalize text-amber-400">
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

      {/* Checkout & Confirmation Receipt Modal */}
      {checkoutPlan && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="BotBlocker AI Airtm checkout"
          className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
        >
          <div className="bg-[#111827] border border-[#06B6D4]/45 rounded-xl w-full max-w-md p-6 space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-[11px] font-mono text-[#06B6D4] uppercase">
                  {receipt ? 'Payment Receipt' : 'Airtm Checkout'}
                </p>
                <h2 className="text-lg font-semibold text-white">
                  {receipt
                    ? `${receipt.planName} Plan Submitted`
                    : `${BOTBLOCKER_PLANS[checkoutPlan].name} (${billingCycle})`}
                </h2>
              </div>
              <button
                type="button"
                aria-label="Close checkout modal"
                onClick={closeModal}
                className="p-1 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {receipt ? (
              <div className="space-y-4">
                <div className="p-4 rounded-lg bg-[#090D16] border border-[#10B981]/50 space-y-3 text-xs">
                  <div className="flex items-center gap-2 text-[#10B981] font-semibold">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>Verification Request Received</span>
                  </div>
                  <div className="space-y-1.5 border-t border-slate-800 pt-3 font-mono">
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-400">Product</span>
                      <span className="text-white">BotBlocker AI</span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-400">Plan</span>
                      <span className="text-white">
                        {receipt.planName} ({receipt.billingCycle})
                      </span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-400">Amount</span>
                      <span className="text-[#06B6D4]">${receipt.amountUsd} USD</span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-400">Transaction ID</span>
                      <span className="text-[#10B981]">{receipt.transactionId}</span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-400">Receiver</span>
                      <span className="text-slate-200">{AIRTM_RECEIVER_EMAIL}</span>
                    </div>
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-400">Status</span>
                      <span className="text-amber-400">Pending verification</span>
                    </div>
                  </div>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Our security billing team has been notified and will verify your Airtm transfer
                  and activate your expanded BotBlocker AI quota shortly.
                </p>
                <button
                  type="button"
                  onClick={closeModal}
                  className="w-full py-2.5 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md cursor-pointer"
                >
                  Done
                </button>
              </div>
            ) : (
              <>
                <div className="p-3.5 rounded-lg bg-[#090D16] border border-slate-800 space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Selected Plan</span>
                    <span className="text-white font-medium">
                      {BOTBLOCKER_PLANS[checkoutPlan].name} ({billingCycle})
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Quota</span>
                    <span className="font-mono text-[#10B981]">
                      {formatBotBlockerRequestLimit(BOTBLOCKER_PLANS[checkoutPlan].monthlyRequestLimit)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 border-t border-slate-800 pt-2">
                    <span className="text-slate-400">Send exact amount</span>
                    <span className="font-mono text-white font-semibold">
                      ${getBotBlockerAmountUsd(checkoutPlan, billingCycle)} USD
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Airtm receiver</span>
                    <button
                      type="button"
                      onClick={copyReceiver}
                      className="inline-flex items-center gap-1.5 font-mono text-[#06B6D4] hover:text-cyan-300 cursor-pointer"
                    >
                      <span>{AIRTM_RECEIVER_EMAIL}</span>
                      {copiedEmail ? (
                        <Check className="w-3.5 h-3.5 text-[#10B981]" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                </div>

                {error && (
                  <p className="text-xs text-red-300 bg-[#EF4444]/10 border border-[#EF4444]/40 rounded-md px-3 py-2">
                    {error}
                  </p>
                )}

                <form onSubmit={handleSubmitAirtm} className="space-y-4">
                  <div className="space-y-1.5">
                    <label className="block text-xs text-slate-300">Airtm Transaction ID</label>
                    <input
                      type="text"
                      required
                      value={transactionId}
                      onChange={(e) => setTransactionId(e.target.value)}
                      placeholder="e.g., AIRTM-93827412"
                      className="w-full px-3 py-2 text-sm bg-[#090D16] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label className="block text-xs text-slate-300">Notes (optional)</label>
                    <textarea
                      rows={2}
                      value={notes}
                      onChange={(e) => setNotes(e.target.value)}
                      placeholder="Protected domain(s) or deployment notes..."
                      className="w-full px-3 py-2 text-xs bg-[#090D16] border border-slate-700 rounded-md text-white outline-none focus:border-[#06B6D4]"
                    />
                  </div>
                  <div className="flex items-center justify-end gap-2.5 pt-2">
                    <button
                      type="button"
                      onClick={closeModal}
                      className="px-4 py-2 text-xs text-slate-300 hover:text-white cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={busy}
                      className="px-5 py-2 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md cursor-pointer disabled:opacity-60"
                    >
                      {busy ? 'Submitting...' : 'Submit Payment'}
                    </button>
                  </div>
                </form>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
