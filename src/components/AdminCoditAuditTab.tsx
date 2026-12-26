import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  CODIT_AUDIT_PLAN_ORDER,
  CODIT_AUDIT_PLANS,
  formatCoditLimit,
  type CoditAuditPlanId,
  type CoditAuditSubscriptionStatus,
} from '../../shared/coditAudit';
import { AIRTM_RECEIVER_EMAIL } from '../../shared/types';
import {
  adminListCoditAuditPayments,
  adminListCoditAuditSubscriptions,
  adminRefundCoditAuditPayment,
  adminReviewCoditAuditPayment,
  adminUpdateCoditAuditSubscription,
  type CoditAuditPaymentDoc,
  type CoditAuditSubDoc,
} from '../services/coditAuditService';
import { formatTimestamp } from '../services/firestoreService';

interface AdminCoditAuditTabProps {
  isAdmin: boolean;
  adminEmail: string | null;
}

const SUB_STATUSES: readonly CoditAuditSubscriptionStatus[] = [
  'active',
  'trial_exhausted',
  'past_due',
  'canceled',
  'refunded',
];

export function AdminCoditAuditTab({ isAdmin, adminEmail }: AdminCoditAuditTabProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [subscriptions, setSubscriptions] = useState<CoditAuditSubDoc[]>([]);
  const [payments, setPayments] = useState<CoditAuditPaymentDoc[]>([]);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [planOverride, setPlanOverride] = useState<Record<string, CoditAuditPlanId>>({});
  const [statusOverride, setStatusOverride] = useState<Record<string, CoditAuditSubscriptionStatus>>({});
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
        adminListCoditAuditSubscriptions(200),
        adminListCoditAuditPayments(200),
      ]);
      setSubscriptions(subs);
      setPayments(pays);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Codit Audit admin data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, [isAdmin]);

  const handleReviewPayment = async (
    payment: CoditAuditPaymentDoc,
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
      await adminReviewCoditAuditPayment({
        payment,
        decision,
        adminEmail,
        adminNote: reviewNotes[payment.id] || '',
      });
      setNotice(
        decision === 'approved'
          ? `Approved Codit Audit TX ${payment.transactionId} and activated ${payment.planId.toUpperCase()} for ${payment.userEmail}.`
          : `Rejected Codit Audit TX ${payment.transactionId} for ${payment.userEmail}.`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update Codit Audit payment.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRefundPayment = async (payment: CoditAuditPaymentDoc) => {
    if (!adminEmail) {
      setError('Sign in with a verified administrator Google account to refund payments.');
      return;
    }
    setBusyId(payment.id);
    setError(null);
    setNotice(null);
    try {
      await adminRefundCoditAuditPayment({
        payment,
        adminEmail,
        adminNote: reviewNotes[payment.id] || 'Refunded via Codit Audit admin panel.',
      });
      setNotice(
        `Refunded Codit Audit TX ${payment.transactionId} ($${payment.amountUsd} USD) for ${payment.userEmail}.`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to refund Codit Audit payment.');
    } finally {
      setBusyId(null);
    }
  };

  const handleUpdateSubscription = async (sub: CoditAuditSubDoc) => {
    if (!adminEmail) {
      setError('Sign in with a verified administrator Google account to update subscriptions.');
      return;
    }
    const targetPlan = planOverride[sub.ownerId] || sub.planId;
    const targetStatus = statusOverride[sub.ownerId] || sub.status;
    setBusyId(sub.ownerId);
    setError(null);
    setNotice(null);
    try {
      await adminUpdateCoditAuditSubscription({
        ownerId: sub.ownerId,
        planId: targetPlan,
        status: targetStatus,
        adminEmail,
      });
      setNotice(
        `Updated ${sub.userEmail} to Codit Audit ${CODIT_AUDIT_PLANS[targetPlan].name} (${targetStatus}) and reset audit counter.`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update Codit Audit subscription.');
    } finally {
      setBusyId(null);
    }
  };

  const pendingPayments = payments.filter((p) => p.status === 'pending_verification').length;
  const activePaid = subscriptions.filter((s) => s.planId !== 'free' && s.status === 'active').length;
  const freeTrialsClaimed = subscriptions.filter((s) => s.freeTrialClaimed).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">Codit Audit Management</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Verify Airtm Transaction IDs sent to{' '}
            <span className="font-mono text-slate-200">{AIRTM_RECEIVER_EMAIL}</span>, track one-time
            Free Trial claims, and approve Starter ($19), Professional ($49), or Enterprise ($149) plans.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer whitespace-nowrap"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {notice && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-xs text-slate-400">Codit Audit Subscriptions</p>
          <p className="text-2xl font-semibold text-white font-mono tabular-nums mt-1.5">
            {loading ? '—' : isAdmin ? subscriptions.length : '—'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-xs text-slate-400">Active Paid Plans</p>
          <p className="text-2xl font-semibold text-emerald-400 font-mono tabular-nums mt-1.5">
            {loading ? '—' : isAdmin ? activePaid : '—'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-xs text-slate-400">Pending Airtm Reviews</p>
          <p className="text-2xl font-semibold text-amber-300 font-mono tabular-nums mt-1.5">
            {loading ? '—' : isAdmin ? pendingPayments : '—'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-xs text-slate-400">Free Trials Claimed</p>
          <p className="text-2xl font-semibold text-blue-300 font-mono tabular-nums mt-1.5">
            {loading ? '—' : isAdmin ? freeTrialsClaimed : '—'}
          </p>
        </div>
      </div>

      {/* Airtm Payments Queue */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Codit Audit Airtm Payments</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Separate ledger for Starter ($19), Professional ($49), and Enterprise ($149) subscriptions.
            </p>
          </div>
          <span className="text-xs font-mono text-amber-300">{pendingPayments} pending</span>
        </div>

        {!isAdmin ? (
          <div className="p-8 text-center text-xs text-slate-400">
            Sign in with a verified administrator Google account to review and approve Codit Audit payments.
          </div>
        ) : payments.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No Codit Audit Airtm payment submissions yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Transaction ID</th>
                  <th className="px-5 py-3 font-medium">User Email</th>
                  <th className="px-5 py-3 font-medium">Plan &amp; Amount</th>
                  <th className="px-5 py-3 font-medium">Submitted</th>
                  <th className="px-5 py-3 font-medium">Status</th>
                  <th className="px-5 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {payments.map((p) => {
                  const isBusy = busyId === p.id;
                  return (
                    <tr key={p.id} className="align-top hover:bg-[#0d172b]/60">
                      <td className="px-5 py-3.5">
                        <span className="font-mono text-xs font-semibold text-white">
                          {p.transactionId}
                        </span>
                        {p.notes && (
                          <p className="text-[11px] text-slate-400 mt-1 max-w-[220px]">{p.notes}</p>
                        )}
                      </td>
                      <td className="px-5 py-3.5 text-xs font-mono text-slate-200 whitespace-nowrap">
                        {p.userEmail}
                      </td>
                      <td className="px-5 py-3.5 text-xs text-blue-300 font-medium capitalize whitespace-nowrap">
                        {p.planId} · ${p.amountUsd} USD
                      </td>
                      <td className="px-5 py-3.5 text-xs font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {formatTimestamp(p.createdAt)}
                      </td>
                      <td className="px-5 py-3.5 text-xs font-medium whitespace-nowrap">
                        <span
                          className={
                            p.status === 'approved'
                              ? 'text-emerald-400'
                              : p.status === 'refunded'
                                ? 'text-slate-300'
                                : p.status === 'rejected'
                                  ? 'text-red-400'
                                  : 'text-amber-300'
                          }
                        >
                          {p.status === 'pending_verification'
                            ? 'Pending'
                            : p.status === 'approved'
                              ? 'Approved'
                              : p.status === 'refunded'
                                ? 'Refunded'
                                : 'Rejected'}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        {p.status === 'pending_verification' ? (
                          <div className="inline-flex items-center gap-2 justify-end flex-wrap">
                            <input
                              type="text"
                              maxLength={400}
                              value={reviewNotes[p.id] || ''}
                              onChange={(e) =>
                                setReviewNotes((prev) => ({ ...prev, [p.id]: e.target.value }))
                              }
                              placeholder="Admin note"
                              className="w-28 px-2.5 py-1.5 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white"
                            />
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleReviewPayment(p, 'approved')}
                              className="px-3 py-1.5 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
                            >
                              {isBusy ? 'Saving...' : 'Approve'}
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleReviewPayment(p, 'rejected')}
                              className="px-3 py-1.5 text-xs font-semibold bg-red-900/60 hover:bg-red-800/80 disabled:opacity-50 text-red-200 border border-red-700/60 rounded-md cursor-pointer"
                            >
                              Reject
                            </button>
                          </div>
                        ) : p.status === 'approved' ? (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleRefundPayment(p)}
                            className="px-2.5 py-1 text-xs font-medium bg-[#0f1a2e] hover:bg-red-900/50 border border-[#243859] hover:border-red-700/60 text-slate-300 hover:text-red-200 rounded-md cursor-pointer disabled:opacity-50"
                          >
                            {isBusy ? 'Working...' : 'Refund'}
                          </button>
                        ) : (
                          <span className="text-[11px] text-slate-500">
                            {p.reviewedBy ? `By ${p.reviewedBy}` : 'Reviewed'}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Subscriptions & Plan Overrides */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d]">
          <h3 className="text-sm font-semibold text-white">
            Codit Audit Subscriber Status &amp; Plan Overrides
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Inspect active tiers, one-time free trial usage, and manually update plan or status.
          </p>
        </div>

        {!isAdmin ? (
          <div className="p-8 text-center text-xs text-slate-400">
            Verified Google admin access required to manage Codit Audit subscriptions.
          </div>
        ) : subscriptions.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No Codit Audit subscriptions initialized yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">User Email</th>
                  <th className="px-5 py-3 font-medium">Plan</th>
                  <th className="px-5 py-3 font-medium">Status</th>
                  <th className="px-5 py-3 font-medium">Limits</th>
                  <th className="px-5 py-3 font-medium">Trial</th>
                  <th className="px-5 py-3 font-medium text-right">Manage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {subscriptions.map((sub) => {
                  const isBusy = busyId === sub.ownerId;
                  const selectedPlan = planOverride[sub.ownerId] || sub.planId;
                  const selectedStatus = statusOverride[sub.ownerId] || sub.status;
                  return (
                    <tr key={sub.ownerId} className="hover:bg-[#0d172b]/60">
                      <td className="px-5 py-3 text-xs font-mono text-slate-200 whitespace-nowrap">
                        {sub.userEmail}
                      </td>
                      <td className="px-5 py-3 text-xs text-blue-300 capitalize whitespace-nowrap">
                        {sub.planId}
                      </td>
                      <td className="px-5 py-3 text-xs whitespace-nowrap">
                        <span
                          className={
                            sub.status === 'active'
                              ? 'text-emerald-400'
                              : sub.status === 'refunded' || sub.status === 'canceled'
                                ? 'text-red-300'
                                : 'text-amber-300'
                          }
                        >
                          {sub.status}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-300 whitespace-nowrap">
                        {formatCoditLimit(sub.maxRepos, 'repo', 'repos')} ·{' '}
                        {sub.maxLocPerMonth < 0
                          ? '∞ LOC'
                          : `${sub.maxLocPerMonth.toLocaleString()} LOC`}
                      </td>
                      <td className="px-5 py-3 text-xs whitespace-nowrap">
                        <span className={sub.freeTrialClaimed ? 'text-amber-300' : 'text-slate-500'}>
                          {sub.freeTrialClaimed ? 'Claimed' : 'Unused'}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2 justify-end">
                          <select
                            aria-label={`Plan for ${sub.userEmail}`}
                            value={selectedPlan}
                            onChange={(e) =>
                              setPlanOverride((prev) => ({
                                ...prev,
                                [sub.ownerId]: e.target.value as CoditAuditPlanId,
                              }))
                            }
                            className="px-2 py-1 text-xs bg-[#050a14] border border-[#243859] rounded text-slate-200"
                          >
                            {CODIT_AUDIT_PLAN_ORDER.map((pid) => (
                              <option key={pid} value={pid}>
                                {CODIT_AUDIT_PLANS[pid].name}
                              </option>
                            ))}
                          </select>
                          <select
                            aria-label={`Status for ${sub.userEmail}`}
                            value={selectedStatus}
                            onChange={(e) =>
                              setStatusOverride((prev) => ({
                                ...prev,
                                [sub.ownerId]: e.target.value as CoditAuditSubscriptionStatus,
                              }))
                            }
                            className="px-2 py-1 text-xs bg-[#050a14] border border-[#243859] rounded text-slate-200"
                          >
                            {SUB_STATUSES.map((st) => (
                              <option key={st} value={st}>
                                {st}
                              </option>
                            ))}
                          </select>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleUpdateSubscription(sub)}
                            className="px-2.5 py-1 text-xs font-medium bg-[#0f1a2e] hover:bg-blue-600/20 border border-[#243859] hover:border-blue-500 text-blue-300 rounded cursor-pointer disabled:opacity-50"
                          >
                            {isBusy ? 'Saving...' : 'Apply'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
