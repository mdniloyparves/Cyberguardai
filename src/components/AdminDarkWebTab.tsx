import { useCallback, useEffect, useState } from 'react';
import { Check, RefreshCw, RotateCcw, X } from 'lucide-react';
import {
  DARKWEB_PLAN_ORDER,
  type DarkWebBillingCycle,
  type DarkWebPlanId,
  type DarkWebSubscriptionStatus,
} from '../../shared/darkWeb';
import {
  adminListDarkWebPayments,
  adminListDarkWebSubscriptions,
  adminRefundDarkWebPayment,
  adminReviewDarkWebPayment,
  adminUpdateDarkWebSubscription,
  type DarkWebPaymentDoc,
  type DarkWebSubDoc,
} from '../services/darkWebService';
import { formatTimestamp } from '../services/firestoreService';

export interface AdminDarkWebTabProps {
  isAdmin: boolean;
  adminEmail: string | null;
}

export function AdminDarkWebTab({ isAdmin, adminEmail }: AdminDarkWebTabProps) {
  const [payments, setPayments] = useState<DarkWebPaymentDoc[]>([]);
  const [subscriptions, setSubscriptions] = useState<DarkWebSubDoc[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError(null);
    try {
      const [pays, subs] = await Promise.all([
        adminListDarkWebPayments(200),
        adminListDarkWebSubscriptions(200),
      ]);
      setPayments(pays);
      setSubscriptions(subs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load DarkWeb Watchdog records.');
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleReview = async (payment: DarkWebPaymentDoc, decision: 'approved' | 'rejected') => {
    if (!adminEmail) return;
    setBusyId(payment.id);
    setNotice(null);
    setError(null);
    try {
      await adminReviewDarkWebPayment({ payment, decision, adminEmail });
      setNotice(`Marked ${payment.transactionId} as ${decision}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRefund = async (payment: DarkWebPaymentDoc) => {
    if (!adminEmail) return;
    setBusyId(payment.id);
    setNotice(null);
    setError(null);
    try {
      await adminRefundDarkWebPayment({ payment, adminEmail });
      setNotice(`Refunded ${payment.transactionId}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Refund failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleUpdateSub = async (
    sub: DarkWebSubDoc,
    planId: DarkWebPlanId,
    billingCycle: DarkWebBillingCycle,
    status: DarkWebSubscriptionStatus,
  ) => {
    if (!adminEmail) return;
    setBusyId(sub.ownerId);
    setNotice(null);
    setError(null);
    try {
      await adminUpdateDarkWebSubscription({ sub, planId, billingCycle, status, adminEmail });
      setNotice(`Updated ${sub.userEmail} to ${planId} (${status}).`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Update failed.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">DarkWeb Watchdog Administration</h2>
          <p className="text-xs text-slate-400">
            Verify Airtm payment submissions and manage DarkWeb Watchdog customer plans.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {notice && <p className="text-xs text-[#06B6D4]">{notice}</p>}
      {error && <p className="text-xs text-[#EF4444]">{error}</p>}

      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
        <h3 className="text-sm font-semibold text-white">Payment Submissions ({payments.length})</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono text-[11px]">
                <th className="py-2 pr-4 font-medium">User</th>
                <th className="py-2 pr-4 font-medium">Plan</th>
                <th className="py-2 pr-4 font-medium">Amount</th>
                <th className="py-2 pr-4 font-medium">Transaction ID</th>
                <th className="py-2 pr-4 font-medium">Status</th>
                <th className="py-2 pr-4 font-medium">Submitted</th>
                <th className="py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {payments.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-4 text-center text-slate-400">
                    No DarkWeb Watchdog payments submitted yet.
                  </td>
                </tr>
              ) : (
                payments.map((pay) => (
                  <tr key={pay.id}>
                    <td className="py-2.5 pr-4 text-white">{pay.userEmail}</td>
                    <td className="py-2.5 pr-4 capitalize text-slate-300">
                      {pay.planId} ({pay.billingCycle})
                    </td>
                    <td className="py-2.5 pr-4 font-mono tabular-nums text-[#8B5CF6]">
                      ${pay.amountUsd}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-300">{pay.transactionId}</td>
                    <td className="py-2.5 pr-4 capitalize text-amber-400">
                      {pay.status.replace('_', ' ')}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-400">
                      {formatTimestamp(pay.createdAt)}
                    </td>
                    <td className="py-2.5 text-right space-x-1 whitespace-nowrap">
                      {pay.status === 'pending_verification' && (
                        <>
                          <button
                            type="button"
                            disabled={busyId === pay.id}
                            onClick={() => void handleReview(pay, 'approved')}
                            className="p-1.5 text-[#06B6D4] hover:bg-cyan-500/10 rounded cursor-pointer"
                            title="Approve"
                          >
                            <Check className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={busyId === pay.id}
                            onClick={() => void handleReview(pay, 'rejected')}
                            className="p-1.5 text-[#EF4444] hover:bg-red-500/10 rounded cursor-pointer"
                            title="Reject"
                          >
                            <X className="w-3.5 h-3.5" />
                          </button>
                        </>
                      )}
                      {pay.status === 'approved' && (
                        <button
                          type="button"
                          disabled={busyId === pay.id}
                          onClick={() => void handleRefund(pay)}
                          className="p-1.5 text-amber-400 hover:bg-amber-500/10 rounded cursor-pointer"
                          title="Refund"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
        <h3 className="text-sm font-semibold text-white">
          Active Subscriptions ({subscriptions.length})
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono text-[11px]">
                <th className="py-2 pr-4 font-medium">User</th>
                <th className="py-2 pr-4 font-medium">Plan</th>
                <th className="py-2 pr-4 font-medium">Status</th>
                <th className="py-2 text-right font-medium">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {subscriptions.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-4 text-center text-slate-400">
                    No DarkWeb Watchdog subscriptions yet.
                  </td>
                </tr>
              ) : (
                subscriptions.map((sub) => (
                  <tr key={sub.ownerId}>
                    <td className="py-2.5 pr-4 text-white">{sub.userEmail}</td>
                    <td className="py-2.5 pr-4">
                      <select
                        value={sub.planId}
                        disabled={busyId === sub.ownerId}
                        onChange={(e) =>
                          void handleUpdateSub(
                            sub,
                            e.target.value as DarkWebPlanId,
                            sub.billingCycle,
                            sub.status,
                          )
                        }
                        className="px-2 py-1 text-xs bg-[#070B14] border border-slate-700 rounded text-white capitalize"
                      >
                        {DARKWEB_PLAN_ORDER.map((pid) => (
                          <option key={pid} value={pid}>
                            {pid}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="py-2.5 pr-4">
                      <select
                        value={sub.status}
                        disabled={busyId === sub.ownerId}
                        onChange={(e) =>
                          void handleUpdateSub(
                            sub,
                            sub.planId,
                            sub.billingCycle,
                            e.target.value as DarkWebSubscriptionStatus,
                          )
                        }
                        className="px-2 py-1 text-xs bg-[#070B14] border border-slate-700 rounded text-white"
                      >
                        <option value="active">active</option>
                        <option value="trial_exhausted">trial_exhausted</option>
                        <option value="past_due">past_due</option>
                        <option value="canceled">canceled</option>
                        <option value="refunded">refunded</option>
                      </select>
                    </td>
                    <td className="py-2.5 text-right font-mono text-slate-400">
                      {formatTimestamp(sub.updatedAt)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
