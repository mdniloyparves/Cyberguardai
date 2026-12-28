import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  PROMPTGUARD_PLAN_ORDER,
  PROMPTGUARD_PLANS,
  formatPromptGuardLimit,
  type PromptGuardBillingCycle,
  type PromptGuardPlanId,
  type PromptGuardSubscriptionStatus,
} from '../../shared/promptGuard';
import { AIRTM_RECEIVER_EMAIL } from '../../shared/types';
import { formatTimestamp } from '../services/firestoreService';
import {
  adminListPromptGuardPayments,
  adminListPromptGuardSubscriptions,
  adminRefundPromptGuardPayment,
  adminReviewPromptGuardPayment,
  adminUpdatePromptGuardSubscription,
  type PromptGuardPaymentDoc,
  type PromptGuardSubDoc,
} from '../services/promptGuardService';

interface AdminPromptGuardTabProps {
  isAdmin: boolean;
  adminEmail: string | null;
}

const SUB_STATUSES: readonly PromptGuardSubscriptionStatus[] = [
  'active',
  'trial_exhausted',
  'past_due',
  'canceled',
  'refunded',
];

export function AdminPromptGuardTab({ isAdmin, adminEmail }: AdminPromptGuardTabProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [subscriptions, setSubscriptions] = useState<PromptGuardSubDoc[]>([]);
  const [payments, setPayments] = useState<PromptGuardPaymentDoc[]>([]);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [planOverride, setPlanOverride] = useState<Record<string, PromptGuardPlanId>>({});
  const [cycleOverride, setCycleOverride] = useState<Record<string, PromptGuardBillingCycle>>({});
  const [statusOverride, setStatusOverride] = useState<Record<string, PromptGuardSubscriptionStatus>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      if (!isAdmin) {
        setSubscriptions([]);
        setPayments([]);
        return;
      }
      const [subs, pays] = await Promise.all([
        adminListPromptGuardSubscriptions(200),
        adminListPromptGuardPayments(200),
      ]);
      setSubscriptions(subs);
      setPayments(pays);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load PromptGuard AI admin data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, [isAdmin]);

  const handleReviewPayment = async (
    payment: PromptGuardPaymentDoc,
    decision: 'approved' | 'rejected',
  ) => {
    if (!adminEmail) {
      setError('Sign in with a verified administrator Google account to review payments.');
      return;
    }
    setBusyId(payment.id);
    setError(null);
    setNotice(null);
    try {
      await adminReviewPromptGuardPayment({
        payment,
        decision,
        adminEmail,
        adminNote: reviewNotes[payment.id] || '',
      });
      setNotice(
        decision === 'approved'
          ? `Approved PromptGuard TX ${payment.transactionId} and activated ${payment.planId.toUpperCase()} (${payment.billingCycle}) for ${payment.userEmail}.`
          : `Rejected PromptGuard TX ${payment.transactionId} for ${payment.userEmail}.`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update PromptGuard payment.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRefundPayment = async (payment: PromptGuardPaymentDoc) => {
    if (!adminEmail) return;
    setBusyId(payment.id);
    setError(null);
    setNotice(null);
    try {
      await adminRefundPromptGuardPayment({
        payment,
        adminEmail,
        adminNote: reviewNotes[payment.id] || 'Refunded via PromptGuard AI admin panel.',
      });
      setNotice(`Refunded PromptGuard TX ${payment.transactionId} ($${payment.amountUsd} USD).`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to refund PromptGuard payment.');
    } finally {
      setBusyId(null);
    }
  };

  const handleUpdateSub = async (sub: PromptGuardSubDoc) => {
    if (!adminEmail) return;
    const planId = planOverride[sub.ownerId] || sub.planId;
    const billingCycle = cycleOverride[sub.ownerId] || sub.billingCycle;
    const status = statusOverride[sub.ownerId] || sub.status;
    setBusyId(sub.ownerId);
    setError(null);
    setNotice(null);
    try {
      await adminUpdatePromptGuardSubscription({
        sub,
        planId,
        billingCycle,
        status,
        adminEmail,
      });
      setNotice(`Updated ${sub.userEmail} to ${PROMPTGUARD_PLANS[planId].name} (${billingCycle}, ${status}).`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update PromptGuard subscription.');
    } finally {
      setBusyId(null);
    }
  };

  const pendingCount = payments.filter((p) => p.status === 'pending_verification').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">PromptGuard AI Management</h2>
          <p className="text-xs text-slate-400">
            Review Airtm payments ({AIRTM_RECEIVER_EMAIL}), verify one-time Free Trial locks, and manage LLM firewall subscriber tiers.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex items-center gap-2 px-3 py-1.5 text-xs bg-[#111730] hover:bg-[#192145] text-slate-200 border border-[#2a315e] rounded-md cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="p-4 rounded-lg bg-[#0a1024] border border-[#1f2647]">
          <p className="text-xs text-slate-400">PromptGuard Subscriptions</p>
          <p className="text-2xl font-mono font-semibold text-white mt-1">{subscriptions.length}</p>
        </div>
        <div className="p-4 rounded-lg bg-[#0a1024] border border-[#1f2647]">
          <p className="text-xs text-slate-400">Pending Airtm Reviews</p>
          <p className="text-2xl font-mono font-semibold text-amber-300 mt-1">{pendingCount}</p>
        </div>
        <div className="p-4 rounded-lg bg-[#0a1024] border border-[#1f2647]">
          <p className="text-xs text-slate-400">Total Payment Submissions</p>
          <p className="text-2xl font-mono font-semibold text-violet-300 mt-1">{payments.length}</p>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-950/50 border border-rose-700/60 text-xs text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-700/60 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {/* Payments Queue */}
      <div className="bg-[#0a1024] border border-[#1f2647] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-[#192040]">
          <h3 className="text-sm font-semibold text-white">PromptGuard AI Airtm Payments</h3>
        </div>
        {!isAdmin ? (
          <p className="p-4 text-xs text-slate-400">
            Sign in with a verified administrator Google account to review PromptGuard AI payments.
          </p>
        ) : payments.length === 0 ? (
          <p className="p-4 text-xs text-slate-400">No PromptGuard AI Airtm payment submissions yet.</p>
        ) : (
          <div className="divide-y divide-[#171d3a]">
            {payments.map((p) => (
              <div key={p.id} className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="space-y-1 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-white">{p.userEmail}</span>
                    <span className="font-mono text-violet-300">
                      {PROMPTGUARD_PLANS[p.planId].name} ({p.billingCycle}) — ${p.amountUsd} USD
                    </span>
                    <span className="px-2 py-0.5 text-[10px] font-mono rounded border border-[#2a315e] text-slate-200">
                      {p.status}
                    </span>
                  </div>
                  <p className="font-mono text-slate-400">
                    TX: {p.transactionId} &middot; {formatTimestamp(p.createdAt)}
                  </p>
                  {p.notes && <p className="text-slate-400">User note: {p.notes}</p>}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    placeholder="Admin note"
                    value={reviewNotes[p.id] || ''}
                    onChange={(e) => setReviewNotes((prev) => ({ ...prev, [p.id]: e.target.value }))}
                    className="bg-[#050814] border border-[#242c54] rounded px-2.5 py-1.5 text-xs text-white"
                  />
                  {p.status === 'pending_verification' && (
                    <>
                      <button
                        type="button"
                        disabled={busyId === p.id}
                        onClick={() => void handleReviewPayment(p, 'approved')}
                        className="px-3 py-1.5 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded cursor-pointer"
                      >
                        Approve
                      </button>
                      <button
                        type="button"
                        disabled={busyId === p.id}
                        onClick={() => void handleReviewPayment(p, 'rejected')}
                        className="px-3 py-1.5 text-xs font-semibold bg-rose-700 hover:bg-rose-600 text-white rounded cursor-pointer"
                      >
                        Reject
                      </button>
                    </>
                  )}
                  {p.status === 'approved' && (
                    <button
                      type="button"
                      disabled={busyId === p.id}
                      onClick={() => void handleRefundPayment(p)}
                      className="px-3 py-1.5 text-xs font-semibold bg-amber-700 hover:bg-amber-600 text-white rounded cursor-pointer"
                    >
                      Refund
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Subscriptions Management */}
      <div className="bg-[#0a1024] border border-[#1f2647] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-[#192040]">
          <h3 className="text-sm font-semibold text-white">PromptGuard AI Subscriber Status &amp; Plan Overrides</h3>
        </div>
        {!isAdmin ? (
          <p className="p-4 text-xs text-slate-400">
            Verified Google admin access required to manage PromptGuard AI subscriptions.
          </p>
        ) : subscriptions.length === 0 ? (
          <p className="p-4 text-xs text-slate-400">No PromptGuard AI subscriptions initialized yet.</p>
        ) : (
          <div className="divide-y divide-[#171d3a]">
            {subscriptions.map((sub) => (
              <div key={sub.ownerId} className="p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
                <div className="text-xs space-y-1">
                  <p className="font-semibold text-white">{sub.userEmail}</p>
                  <p className="font-mono text-slate-400">
                    Plan: {PROMPTGUARD_PLANS[sub.planId].name} ({sub.status}) &middot;{' '}
                    {formatPromptGuardLimit(sub.monthlyPromptLimit, 'prompt', 'prompts')}/mo &middot;{' '}
                    {formatPromptGuardLimit(sub.maxEndpoints, 'endpoint', 'endpoints')} &middot; Free Claimed:{' '}
                    {sub.freeTrialClaimed ? 'Yes' : 'No'}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={planOverride[sub.ownerId] || sub.planId}
                    onChange={(e) =>
                      setPlanOverride((prev) => ({ ...prev, [sub.ownerId]: e.target.value as PromptGuardPlanId }))
                    }
                    className="bg-[#050814] border border-[#242c54] rounded px-2 py-1.5 text-xs text-white"
                  >
                    {PROMPTGUARD_PLAN_ORDER.map((id) => (
                      <option key={id} value={id}>
                        {PROMPTGUARD_PLANS[id].name}
                      </option>
                    ))}
                  </select>
                  <select
                    value={cycleOverride[sub.ownerId] || sub.billingCycle}
                    onChange={(e) =>
                      setCycleOverride((prev) => ({
                        ...prev,
                        [sub.ownerId]: e.target.value as PromptGuardBillingCycle,
                      }))
                    }
                    className="bg-[#050814] border border-[#242c54] rounded px-2 py-1.5 text-xs text-white"
                  >
                    <option value="monthly">Monthly</option>
                    <option value="yearly">Annual</option>
                  </select>
                  <select
                    value={statusOverride[sub.ownerId] || sub.status}
                    onChange={(e) =>
                      setStatusOverride((prev) => ({
                        ...prev,
                        [sub.ownerId]: e.target.value as PromptGuardSubscriptionStatus,
                      }))
                    }
                    className="bg-[#050814] border border-[#242c54] rounded px-2 py-1.5 text-xs text-white"
                  >
                    {SUB_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    disabled={busyId === sub.ownerId}
                    onClick={() => void handleUpdateSub(sub)}
                    className="px-3 py-1.5 text-xs font-semibold bg-violet-600 hover:bg-violet-500 text-white rounded cursor-pointer"
                  >
                    Save
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
