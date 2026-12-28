import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  ATTACK_SURFACE_PLAN_ORDER,
  ATTACK_SURFACE_PLANS,
  formatAttackSurfaceDomainLimit,
  type AttackSurfaceBillingCycle,
  type AttackSurfacePlanId,
  type AttackSurfaceSubscriptionStatus,
} from '../../shared/attackSurface';
import { AIRTM_RECEIVER_EMAIL } from '../../shared/types';
import { formatTimestamp } from '../services/firestoreService';
import {
  adminListAttackSurfacePayments,
  adminListAttackSurfaceSubscriptions,
  adminRefundAttackSurfacePayment,
  adminReviewAttackSurfacePayment,
  adminUpdateAttackSurfaceSubscription,
  type AttackSurfacePaymentDoc,
  type AttackSurfaceSubDoc,
} from '../services/attackSurfaceService';

interface AdminAttackSurfaceTabProps {
  isAdmin: boolean;
  adminEmail: string | null;
}

const SUB_STATUSES: readonly AttackSurfaceSubscriptionStatus[] = [
  'active',
  'trial_exhausted',
  'past_due',
  'canceled',
  'refunded',
];

export function AdminAttackSurfaceTab({ isAdmin, adminEmail }: AdminAttackSurfaceTabProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [subscriptions, setSubscriptions] = useState<AttackSurfaceSubDoc[]>([]);
  const [payments, setPayments] = useState<AttackSurfacePaymentDoc[]>([]);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [planOverride, setPlanOverride] = useState<Record<string, AttackSurfacePlanId>>({});
  const [cycleOverride, setCycleOverride] = useState<Record<string, AttackSurfaceBillingCycle>>({});
  const [statusOverride, setStatusOverride] = useState<Record<string, AttackSurfaceSubscriptionStatus>>({});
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
        adminListAttackSurfaceSubscriptions(200),
        adminListAttackSurfacePayments(200),
      ]);
      setSubscriptions(subs);
      setPayments(pays);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load AttackSurface AI admin data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, [isAdmin]);

  const handleReviewPayment = async (
    payment: AttackSurfacePaymentDoc,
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
      await adminReviewAttackSurfacePayment({
        payment,
        decision,
        adminNote: reviewNotes[payment.id],
        adminEmail,
      });
      setNotice(`Payment ${payment.transactionId} marked ${decision}.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Payment review failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRefundPayment = async (payment: AttackSurfacePaymentDoc) => {
    if (!adminEmail) return;
    setBusyId(payment.id);
    setError(null);
    setNotice(null);
    try {
      await adminRefundAttackSurfacePayment({
        payment,
        adminNote: reviewNotes[payment.id],
        adminEmail,
      });
      setNotice(`Payment ${payment.transactionId} refunded.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Refund failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleUpdateSub = async (sub: AttackSurfaceSubDoc) => {
    if (!adminEmail) return;
    setBusyId(sub.ownerId);
    setError(null);
    setNotice(null);
    try {
      await adminUpdateAttackSurfaceSubscription({
        sub,
        planId: planOverride[sub.ownerId] ?? sub.planId,
        billingCycle: cycleOverride[sub.ownerId] ?? sub.billingCycle,
        status: statusOverride[sub.ownerId] ?? sub.status,
        adminEmail,
      });
      setNotice(`Updated AttackSurface AI subscription for ${sub.userEmail}.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Subscription update failed.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">AttackSurface AI Billing &amp; Plans</h2>
          <p className="text-xs text-slate-400">
            Verify Airtm transfers to <span className="font-mono text-cyan-300">{AIRTM_RECEIVER_EMAIL}</span> and override root domain quotas.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs bg-[#0d1c36] hover:bg-[#152b50] text-slate-200 border border-[#22395f] rounded-md cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {notice && <p className="text-xs text-emerald-300">{notice}</p>}
      {error && <p className="text-xs text-rose-300">{error}</p>}

      {loading ? (
        <p className="text-xs text-slate-400">Loading AttackSurface AI records...</p>
      ) : (
        <>
          <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Airtm Payment Submissions ({payments.length})
            </h3>
            {payments.length === 0 ? (
              <p className="text-xs text-slate-400">No AttackSurface AI payments submitted yet.</p>
            ) : (
              <div className="space-y-3">
                {payments.map((pay) => (
                  <div
                    key={pay.id}
                    className="p-4 rounded-lg bg-[#040a14] border border-[#152845] space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="text-white font-medium">
                        {pay.userEmail} &middot; {ATTACK_SURFACE_PLANS[pay.planId].name} ({pay.billingCycle})
                      </span>
                      <span className="font-mono text-cyan-300">
                        ${pay.amountUsd} USD &middot; {pay.status}
                      </span>
                    </div>
                    <p className="text-[11px] font-mono text-slate-400">
                      Tx: {pay.transactionId} &middot; {formatTimestamp(pay.createdAt)}
                    </p>
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="text"
                        placeholder="Admin note..."
                        value={reviewNotes[pay.id] || ''}
                        onChange={(e) =>
                          setReviewNotes((prev) => ({ ...prev, [pay.id]: e.target.value }))
                        }
                        className="flex-1 min-w-[180px] px-3 py-1.5 text-xs bg-[#071020] border border-[#1f365d] rounded-md text-white outline-none"
                      />
                      {pay.status === 'pending_verification' && (
                        <>
                          <button
                            type="button"
                            disabled={busyId === pay.id}
                            onClick={() => void handleReviewPayment(pay, 'approved')}
                            className="px-3 py-1.5 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md cursor-pointer disabled:opacity-50"
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            disabled={busyId === pay.id}
                            onClick={() => void handleReviewPayment(pay, 'rejected')}
                            className="px-3 py-1.5 text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white rounded-md cursor-pointer disabled:opacity-50"
                          >
                            Reject
                          </button>
                        </>
                      )}
                      {pay.status === 'approved' && (
                        <button
                          type="button"
                          disabled={busyId === pay.id}
                          onClick={() => void handleRefundPayment(pay)}
                          className="px-3 py-1.5 text-xs font-semibold bg-amber-600 hover:bg-amber-500 text-white rounded-md cursor-pointer disabled:opacity-50"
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

          <div className="bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Subscriptions ({subscriptions.length})
            </h3>
            {subscriptions.length === 0 ? (
              <p className="text-xs text-slate-400">No AttackSurface AI subscriptions yet.</p>
            ) : (
              <div className="space-y-3">
                {subscriptions.map((sub) => (
                  <div
                    key={sub.ownerId}
                    className="p-4 rounded-lg bg-[#040a14] border border-[#152845] flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                  >
                    <div className="space-y-0.5 text-xs">
                      <p className="text-white font-medium">{sub.userEmail}</p>
                      <p className="font-mono text-slate-400">
                        {formatAttackSurfaceDomainLimit(sub.maxDomains)} &middot; Current: {sub.planId} ({sub.status})
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <select
                        value={planOverride[sub.ownerId] ?? sub.planId}
                        onChange={(e) =>
                          setPlanOverride((p) => ({
                            ...p,
                            [sub.ownerId]: e.target.value as AttackSurfacePlanId,
                          }))
                        }
                        className="px-2 py-1.5 text-xs bg-[#071020] border border-[#1f365d] rounded-md text-white"
                      >
                        {ATTACK_SURFACE_PLAN_ORDER.map((id) => (
                          <option key={id} value={id}>
                            {ATTACK_SURFACE_PLANS[id].name}
                          </option>
                        ))}
                      </select>
                      <select
                        value={cycleOverride[sub.ownerId] ?? sub.billingCycle}
                        onChange={(e) =>
                          setCycleOverride((p) => ({
                            ...p,
                            [sub.ownerId]: e.target.value as AttackSurfaceBillingCycle,
                          }))
                        }
                        className="px-2 py-1.5 text-xs bg-[#071020] border border-[#1f365d] rounded-md text-white"
                      >
                        <option value="monthly">monthly</option>
                        <option value="yearly">yearly</option>
                      </select>
                      <select
                        value={statusOverride[sub.ownerId] ?? sub.status}
                        onChange={(e) =>
                          setStatusOverride((p) => ({
                            ...p,
                            [sub.ownerId]: e.target.value as AttackSurfaceSubscriptionStatus,
                          }))
                        }
                        className="px-2 py-1.5 text-xs bg-[#071020] border border-[#1f365d] rounded-md text-white"
                      >
                        {SUB_STATUSES.map((st) => (
                          <option key={st} value={st}>
                            {st}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        disabled={busyId === sub.ownerId}
                        onClick={() => void handleUpdateSub(sub)}
                        className="px-3 py-1.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer disabled:opacity-50"
                      >
                        Save
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
