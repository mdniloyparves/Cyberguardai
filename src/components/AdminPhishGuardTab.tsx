import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  PHISHGUARD_PLAN_ORDER,
  PHISHGUARD_PLANS,
  formatPhishGuardLimit,
  type PhishGuardBillingCycle,
  type PhishGuardPlanId,
  type PhishGuardSubscriptionStatus,
} from '../../shared/phishGuard';
import { AIRTM_RECEIVER_EMAIL } from '../../shared/types';
import { formatTimestamp } from '../services/firestoreService';
import {
  adminListPhishGuardPayments,
  adminListPhishGuardSubscriptions,
  adminRefundPhishGuardPayment,
  adminReviewPhishGuardPayment,
  adminUpdatePhishGuardSubscription,
  type PhishGuardPaymentDoc,
  type PhishGuardSubDoc,
} from '../services/phishGuardService';

interface AdminPhishGuardTabProps {
  isAdmin: boolean;
  adminEmail: string | null;
}

const SUB_STATUSES: readonly PhishGuardSubscriptionStatus[] = [
  'active',
  'trial_exhausted',
  'past_due',
  'canceled',
  'refunded',
];

export function AdminPhishGuardTab({ isAdmin, adminEmail }: AdminPhishGuardTabProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [subscriptions, setSubscriptions] = useState<PhishGuardSubDoc[]>([]);
  const [payments, setPayments] = useState<PhishGuardPaymentDoc[]>([]);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [planOverride, setPlanOverride] = useState<Record<string, PhishGuardPlanId>>({});
  const [cycleOverride, setCycleOverride] = useState<Record<string, PhishGuardBillingCycle>>({});
  const [statusOverride, setStatusOverride] = useState<Record<string, PhishGuardSubscriptionStatus>>({});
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
        adminListPhishGuardSubscriptions(200),
        adminListPhishGuardPayments(200),
      ]);
      setSubscriptions(subs);
      setPayments(pays);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load PhishGuard AI admin data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, [isAdmin]);

  const handleReviewPayment = async (
    payment: PhishGuardPaymentDoc,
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
      await adminReviewPhishGuardPayment({
        payment,
        decision,
        adminEmail,
        adminNote: reviewNotes[payment.id] || '',
      });
      setNotice(
        decision === 'approved'
          ? `Approved PhishGuard TX ${payment.transactionId} and activated ${payment.planId.toUpperCase()} (${payment.billingCycle}) for ${payment.userEmail}.`
          : `Rejected PhishGuard TX ${payment.transactionId} for ${payment.userEmail}.`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update PhishGuard payment.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRefundPayment = async (payment: PhishGuardPaymentDoc) => {
    if (!adminEmail) return;
    setBusyId(payment.id);
    setError(null);
    setNotice(null);
    try {
      await adminRefundPhishGuardPayment({
        payment,
        adminEmail,
        adminNote: reviewNotes[payment.id] || 'Refunded via PhishGuard AI admin panel.',
      });
      setNotice(`Refunded PhishGuard TX ${payment.transactionId} ($${payment.amountUsd} USD).`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to refund PhishGuard payment.');
    } finally {
      setBusyId(null);
    }
  };

  const handleUpdateSub = async (sub: PhishGuardSubDoc) => {
    if (!adminEmail) return;
    const planId = planOverride[sub.ownerId] || sub.planId;
    const billingCycle = cycleOverride[sub.ownerId] || sub.billingCycle;
    const status = statusOverride[sub.ownerId] || sub.status;
    setBusyId(sub.ownerId);
    setError(null);
    setNotice(null);
    try {
      await adminUpdatePhishGuardSubscription({
        sub,
        planId,
        billingCycle,
        status,
        adminEmail,
      });
      setNotice(`Updated ${sub.userEmail} to ${PHISHGUARD_PLANS[planId].name} (${billingCycle}, ${status}).`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update PhishGuard subscription.');
    } finally {
      setBusyId(null);
    }
  };

  const pendingCount = payments.filter((p) => p.status === 'pending_verification').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">PhishGuard AI Management</h2>
          <p className="text-xs text-slate-400">
            Review Airtm payments ({AIRTM_RECEIVER_EMAIL}), verify one-time Free Trial locks, and manage subscriber tiers.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex items-center gap-2 px-3 py-1.5 text-xs bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="p-4 rounded-lg bg-[#0a1222] border border-[#1a2b47]">
          <p className="text-xs text-slate-400">PhishGuard Subscriptions</p>
          <p className="text-2xl font-mono font-semibold text-white mt-1">{subscriptions.length}</p>
        </div>
        <div className="p-4 rounded-lg bg-[#0a1222] border border-[#1a2b47]">
          <p className="text-xs text-slate-400">Pending Airtm Reviews</p>
          <p className="text-2xl font-mono font-semibold text-amber-300 mt-1">{pendingCount}</p>
        </div>
        <div className="p-4 rounded-lg bg-[#0a1222] border border-[#1a2b47]">
          <p className="text-xs text-slate-400">Total Payment Submissions</p>
          <p className="text-2xl font-mono font-semibold text-cyan-300 mt-1">{payments.length}</p>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-950/50 border border-red-700/60 text-xs text-red-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-700/60 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {/* Payments Queue */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-[#16243d]">
          <h3 className="text-sm font-semibold text-white">PhishGuard AI Airtm Payments</h3>
        </div>
        {!isAdmin ? (
          <p className="p-4 text-xs text-slate-400">
            Sign in with a verified administrator Google account to review PhishGuard AI payments.
          </p>
        ) : payments.length === 0 ? (
          <p className="p-4 text-xs text-slate-400">No PhishGuard AI Airtm payment submissions yet.</p>
        ) : (
          <div className="divide-y divide-[#132138]">
            {payments.map((p) => (
              <div key={p.id} className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="space-y-1 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-white">{p.userEmail}</span>
                    <span className="font-mono text-cyan-300">
                      {PHISHGUARD_PLANS[p.planId].name} ({p.billingCycle}) — ${p.amountUsd} USD
                    </span>
                    <span className="px-2 py-0.5 text-[10px] font-mono rounded border border-[#243859] text-slate-200">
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
                    className="bg-[#050a14] border border-[#223656] rounded px-2.5 py-1.5 text-xs text-white"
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
                        className="px-3 py-1.5 text-xs font-semibold bg-red-700 hover:bg-red-600 text-white rounded cursor-pointer"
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
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-[#16243d]">
          <h3 className="text-sm font-semibold text-white">PhishGuard AI Subscriber Status &amp; Plan Overrides</h3>
        </div>
        {!isAdmin ? (
          <p className="p-4 text-xs text-slate-400">
            Verified Google admin access required to manage PhishGuard AI subscriptions.
          </p>
        ) : subscriptions.length === 0 ? (
          <p className="p-4 text-xs text-slate-400">No PhishGuard AI subscriptions initialized yet.</p>
        ) : (
          <div className="divide-y divide-[#132138]">
            {subscriptions.map((sub) => (
              <div key={sub.ownerId} className="p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
                <div className="text-xs space-y-1">
                  <p className="font-semibold text-white">{sub.userEmail}</p>
                  <p className="font-mono text-slate-400">
                    Plan: {PHISHGUARD_PLANS[sub.planId].name} ({sub.status}) &middot;{' '}
                    {formatPhishGuardLimit(sub.maxBrandDomains, 'domain', 'domains')} &middot; Free Claimed:{' '}
                    {sub.freeTrialClaimed ? 'Yes' : 'No'}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={planOverride[sub.ownerId] || sub.planId}
                    onChange={(e) =>
                      setPlanOverride((prev) => ({ ...prev, [sub.ownerId]: e.target.value as PhishGuardPlanId }))
                    }
                    className="bg-[#050a14] border border-[#223656] rounded px-2 py-1.5 text-xs text-white"
                  >
                    {PHISHGUARD_PLAN_ORDER.map((id) => (
                      <option key={id} value={id}>
                        {PHISHGUARD_PLANS[id].name}
                      </option>
                    ))}
                  </select>
                  <select
                    value={cycleOverride[sub.ownerId] || sub.billingCycle}
                    onChange={(e) =>
                      setCycleOverride((prev) => ({
                        ...prev,
                        [sub.ownerId]: e.target.value as PhishGuardBillingCycle,
                      }))
                    }
                    className="bg-[#050a14] border border-[#223656] rounded px-2 py-1.5 text-xs text-white"
                  >
                    <option value="monthly">Monthly</option>
                    <option value="yearly">Annual</option>
                  </select>
                  <select
                    value={statusOverride[sub.ownerId] || sub.status}
                    onChange={(e) =>
                      setStatusOverride((prev) => ({
                        ...prev,
                        [sub.ownerId]: e.target.value as PhishGuardSubscriptionStatus,
                      }))
                    }
                    className="bg-[#050a14] border border-[#223656] rounded px-2 py-1.5 text-xs text-white"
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
                    className="px-3 py-1.5 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white rounded cursor-pointer"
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
