import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  BellRing,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  CreditCard,
  Send,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { AlertWebhooksSettings } from '../components/AlertWebhooksSettings';
import {
  AIRTM_RECEIVER_EMAIL,
  AIRTM_TRANSACTION_ID_PATTERN,
  SUBSCRIPTION_PLANS,
  type AirtmPaymentStatus,
} from '../../shared/types';
import { useAuth } from '../contexts/AuthContext';
import { formatReadableError, sendPaymentToFormspree, validateAirtmWithServer } from '../lib/http';
import {
  formatTimestamp,
  listUserAirtmPayments,
  submitAirtmPayment,
  updateUserProfile,
  type AirtmPaymentDoc,
} from '../services/firestoreService';

function PaymentStatusText({ status }: { status: AirtmPaymentStatus }) {
  if (status === 'approved') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        Approved &amp; Active
      </span>
    );
  }
  if (status === 'refunded') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-300 whitespace-nowrap">
        <Clock className="w-3.5 h-3.5 shrink-0" />
        Refunded
      </span>
    );
  }
  if (status === 'rejected') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-400 whitespace-nowrap">
        <XCircle className="w-3.5 h-3.5 shrink-0" />
        Rejected
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-300 whitespace-nowrap">
      <Clock className="w-3.5 h-3.5 shrink-0" />
      Pending Verification
    </span>
  );
}

export function SettingsBillingPage() {
  const { user, profile, subscription, getIdToken, refreshUserData } = useAuth();
  const [settingsTab, setSettingsTab] = useState<'billing' | 'webhooks'>('billing');
  const [displayName, setDisplayName] = useState(profile?.displayName || '');
  const [organization, setOrganization] = useState(profile?.organization || '');
  const [jobTitle, setJobTitle] = useState(profile?.jobTitle || '');
  const [saving, setSaving] = useState(false);
  const [profileMsg, setProfileMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [receiverEmail, setReceiverEmail] = useState<string>(AIRTM_RECEIVER_EMAIL);
  const [billingStatus, setBillingStatus] = useState<string>('');
  const [copiedEmail, setCopiedEmail] = useState(false);

  const [selectedPlan, setSelectedPlan] = useState<'pro' | 'business'>('pro');
  const [transactionId, setTransactionId] = useState('');
  const [paymentNotes, setPaymentNotes] = useState('');
  const [submittingPayment, setSubmittingPayment] = useState(false);
  const [paymentMsg, setPaymentMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [payments, setPayments] = useState<AirtmPaymentDoc[]>([]);
  const [paymentsLoading, setPaymentsLoading] = useState(false);
  const [paymentsError, setPaymentsError] = useState<string | null>(null);
  const [webhookConfigured, setWebhookConfigured] = useState(false);
  const [canceling, setCanceling] = useState(false);
  const [lifecycleMsg, setLifecycleMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    if (profile) {
      setDisplayName(profile.displayName || '');
      setOrganization(profile.organization || '');
      setJobTitle(profile.jobTitle || '');
    }
  }, [profile]);

  const loadPayments = useCallback(async (ensureIncluded?: AirtmPaymentDoc) => {
    if (!user) return;
    setPaymentsLoading(true);
    setPaymentsError(null);
    try {
      const rows = await listUserAirtmPayments(user.uid, 25);
      if (ensureIncluded && !rows.some((r) => r.id === ensureIncluded.id)) {
        setPayments([ensureIncluded, ...rows]);
      } else {
        setPayments(rows);
      }
    } catch (err) {
      setPaymentsError(formatReadableError(err, 'Unable to load payment submissions.'));
      if (ensureIncluded) {
        setPayments((prev) => [ensureIncluded, ...prev.filter((p) => p.id !== ensureIncluded.id)]);
      }
    } finally {
      setPaymentsLoading(false);
    }
  }, [user]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const token = await getIdToken();
        const res = await fetch('/api/billing/status', {
          headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        });
        const data = await res.json();
        if (!cancelled) {
          if (typeof data.receiverEmail === 'string' && data.receiverEmail.includes('@')) {
            setReceiverEmail(data.receiverEmail);
          }
          if (typeof data.webhookConfigured === 'boolean') {
            setWebhookConfigured(data.webhookConfigured);
          }
          if (data.statusMessage) setBillingStatus(data.statusMessage);
        }
      } catch {
        // Keep default receiver email constant
      }
    })();
    void loadPayments();
    return () => {
      cancelled = true;
    };
  }, [getIdToken, loadPayments]);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setSaving(true);
    setProfileMsg(null);
    try {
      await updateUserProfile(
        user.uid,
        { displayName: displayName || 'Analyst', organization, jobTitle },
        user.email || '',
      );
      await refreshUserData();
      setProfileMsg({ type: 'ok', text: 'Profile updated successfully.' });
    } catch (err) {
      setProfileMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to save profile.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleCopyReceiver = async () => {
    try {
      await navigator.clipboard.writeText(receiverEmail);
      setCopiedEmail(true);
      window.setTimeout(() => setCopiedEmail(false), 2000);
    } catch {
      setCopiedEmail(false);
    }
  };

  const handleSelectPlanForAirtm = (planId: 'pro' | 'business') => {
    setSelectedPlan(planId);
    setPaymentMsg(null);
    document.getElementById('airtm-checkout-panel')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  };

  const handleSubmitAirtmPayment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !user.email) {
      setPaymentMsg({ type: 'err', text: 'Sign in with a valid account email to submit payment.' });
      return;
    }

    const trimmedTx = transactionId.trim();
    if (!AIRTM_TRANSACTION_ID_PATTERN.test(trimmedTx)) {
      setPaymentMsg({
        type: 'err',
        text: 'Enter a valid Airtm Transaction ID (6–64 letters, numbers, hyphens, or underscores).',
      });
      return;
    }

    const submittedTxId = trimmedTx;
    const submittedPlanName = SUBSCRIPTION_PLANS[selectedPlan].name;
    const submittedUserEmail = user.email;
    const trimmedNotes = paymentNotes.trim().slice(0, 400);

    setSubmittingPayment(true);
    setPaymentMsg(null);
    try {
      // Force-refresh current Firebase session token before validating & writing to Firestore
      let token: string | null = null;
      try {
        token = await getIdToken(true);
      } catch (tokenErr) {
        console.warn('Failed to force-refresh Firebase ID token:', tokenErr);
        token = await getIdToken(false).catch(() => null);
      }

      const { transactionId: validatedTxId, notes: validatedNotes } =
        await validateAirtmWithServer({
          planId: selectedPlan,
          transactionId: submittedTxId,
          notes: trimmedNotes,
          token,
        });

      const savedPayment = await submitAirtmPayment({
        uid: user.uid,
        email: submittedUserEmail,
        planId: selectedPlan,
        transactionId: validatedTxId,
        notes: validatedNotes,
      });

      // Immediately show the newly submitted pending record under "Your Airtm Payment Submissions"
      setPaymentsError(null);
      setPayments((prev) => [savedPayment, ...prev.filter((p) => p.id !== savedPayment.id)]);

      // Fire background Formspree notification (Accept: application/json) without redirecting client
      const clientName =
        displayName.trim() ||
        profile?.displayName?.trim() ||
        user.displayName?.trim() ||
        submittedUserEmail.split('@')[0];
      void sendPaymentToFormspree({
        clientName,
        clientEmail: submittedUserEmail,
        planName: submittedPlanName,
        amountUsd: SUBSCRIPTION_PLANS[selectedPlan].monthlyPriceUsd,
        paymentMethod: 'Airtm',
        transactionId: validatedTxId,
        notes: validatedNotes,
        product: 'CyberGuard AI',
      });

      // Dispatch notification strictly server-side ONLY after Firestore payment record & TX claim commit succeeds
      void fetch('/api/billing/airtm/notify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          planId: selectedPlan,
          transactionId: validatedTxId,
          notes: validatedNotes,
        }),
      }).catch((notifyErr) => {
        console.warn('Server-side subscription notification request failed:', notifyErr);
      });

      setTransactionId('');
      setPaymentNotes('');
      setPaymentMsg({
        type: 'ok',
        text: `Transaction ID submitted for ${submittedPlanName} ($${SUBSCRIPTION_PLANS[selectedPlan].monthlyPriceUsd}). Status: Pending Verification. An administrator will verify the transfer to ${receiverEmail} and activate your plan.`,
      });
      await Promise.all([loadPayments(savedPayment), refreshUserData()]);
    } catch (err) {
      const msg = formatReadableError(err, 'Unable to submit Airtm payment.');
      setPaymentMsg({
        type: 'err',
        text: msg.toLowerCase().includes('audience')
          ? 'Your session token does not match this Firebase project. Please sign out and sign back in, then retry.'
          : msg,
      });
    } finally {
      setSubmittingPayment(false);
    }
  };

  const trialExhausted = subscription?.status === 'trial_exhausted';
  const activePlanObj = SUBSCRIPTION_PLANS[selectedPlan];

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">Settings &amp; Billing</h1>
          <p className="text-sm text-slate-400 mt-1">
            Manage your analyst identity, subscription plan, and Slack or Discord security alert webhooks.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Settings sections"
          className="inline-flex bg-[#070e1c] border border-[#1a2b47] rounded-lg p-1 self-start"
        >
          <button
            type="button"
            role="tab"
            aria-selected={settingsTab === 'billing'}
            onClick={() => setSettingsTab('billing')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-semibold transition-colors ${
              settingsTab === 'billing'
                ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-400/40'
                : 'text-slate-400 hover:text-white border border-transparent'
            }`}
          >
            <CreditCard className="w-3.5 h-3.5" />
            Profile &amp; Billing
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={settingsTab === 'webhooks'}
            onClick={() => setSettingsTab('webhooks')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-semibold transition-colors ${
              settingsTab === 'webhooks'
                ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-400/40'
                : 'text-slate-400 hover:text-white border border-transparent'
            }`}
          >
            <BellRing className="w-3.5 h-3.5" />
            Alert Webhooks
          </button>
        </div>
      </div>

      {settingsTab === 'webhooks' ? (
        <AlertWebhooksSettings />
      ) : (
      <>
      {/* Trial Exhausted Warning */}
      {trialExhausted && (
        <div className="bg-amber-950/35 border border-amber-700/70 rounded-lg p-5 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-1 text-sm">
            <p className="font-semibold text-amber-200">
              Free trial unavailable — repeat trial blocked
            </p>
            <p className="text-xs text-amber-100/90 leading-relaxed">
              This user ID or email address ({user?.email}) has already claimed the one-time free
              trial. To run scans and unlock monthly quotas, send payment via Airtm to{' '}
              <span className="font-mono text-white">{receiverEmail}</span> and submit your
              Transaction ID below.
            </p>
          </div>
        </div>
      )}

      {/* Profile Form */}
      <form
        onSubmit={handleSaveProfile}
        className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-5 max-w-2xl"
      >
        <h2 className="text-base font-semibold text-white">Account Profile</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Display Name</label>
            <input
              type="text"
              required
              maxLength={120}
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">
              Email (Verified: {user?.emailVerified ? 'Yes' : 'No'})
            </label>
            <input
              type="email"
              disabled
              value={user?.email || ''}
              className="w-full px-3.5 py-2 bg-[#070e1c] border border-[#16243d] rounded-md text-sm text-slate-400"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Organization</label>
            <input
              type="text"
              maxLength={160}
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
              placeholder="Optional"
              className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Job Title</label>
            <input
              type="text"
              maxLength={120}
              value={jobTitle}
              onChange={(e) => setJobTitle(e.target.value)}
              placeholder="e.g., Security Analyst"
              className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
            />
          </div>
        </div>

        <div className="flex items-center justify-between pt-2 text-xs text-slate-400">
          <span>
            Assigned Role:{' '}
            <strong className="text-slate-200 uppercase">{profile?.role || 'user'}</strong>
          </span>
          <button
            type="submit"
            disabled={saving}
            className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer disabled:opacity-50"
          >
            {saving ? 'Saving...' : 'Save Profile'}
          </button>
        </div>

        {profileMsg && (
          <p className={`text-xs ${profileMsg.type === 'ok' ? 'text-emerald-400' : 'text-red-400'}`}>
            {profileMsg.text}
          </p>
        )}
      </form>

      {/* Plans */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h2 className="text-lg font-semibold text-white">Subscription &amp; Usage Quota</h2>
          <div className="flex items-center gap-2 text-xs text-emerald-400">
            <CreditCard className="w-4 h-4" />
            <span>{billingStatus || `Airtm active — ${receiverEmail}`}</span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
          {Object.values(SUBSCRIPTION_PLANS).map((plan) => {
            const isCurrent = (subscription?.planId || 'free') === plan.id;
            const isFreePlan = plan.id === 'free';
            return (
              <div
                key={plan.id}
                className={`bg-[#0a1222] rounded-lg p-6 border flex flex-col justify-between ${
                  isCurrent
                    ? 'border-blue-500/70'
                    : selectedPlan === plan.id && !isFreePlan
                      ? 'border-emerald-500/60'
                      : 'border-[#1a2b47]'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                    {isCurrent && (
                      <span
                        className={`text-xs font-medium ${
                          trialExhausted && isFreePlan ? 'text-amber-300' : 'text-blue-400'
                        }`}
                      >
                        {trialExhausted && isFreePlan ? 'Trial Blocked' : 'Current Plan'}
                      </span>
                    )}
                  </div>
                  <p className="text-2xl font-semibold text-white font-mono tabular-nums mt-2 mb-4">
                    {plan.monthlyPriceDisplay}
                  </p>
                  <p className="text-xs text-slate-400 font-mono tabular-nums mb-4">
                    Limit:{' '}
                    {isCurrent && trialExhausted && isFreePlan
                      ? '0 scans (paid upgrade required)'
                      : `${plan.monthlyScanLimit.toLocaleString()} scans / ${isFreePlan ? 'one-time' : 'month'}`}
                  </p>
                  <ul className="space-y-1.5 text-xs text-slate-300 mb-6">
                    {plan.features.map((f) => (
                      <li key={f}>• {f}</li>
                    ))}
                  </ul>
                </div>

                {isCurrent ? (
                  <div className="text-xs text-slate-400 font-mono tabular-nums pt-3 border-t border-[#16243d] space-y-1">
                    <p>
                      Used {subscription?.scansUsedThisPeriod ?? 0} of{' '}
                      {subscription?.monthlyScanLimit ?? plan.monthlyScanLimit} scans
                    </p>
                    {isFreePlan && (
                      <p className="text-[11px] font-sans text-slate-500">
                        {trialExhausted
                          ? 'Free trial already used for this user ID or email.'
                          : 'One-time free trial claimed and locked to your account & email.'}
                      </p>
                    )}
                  </div>
                ) : !isFreePlan ? (
                  <button
                    type="button"
                    onClick={() => handleSelectPlanForAirtm(plan.id as 'pro' | 'business')}
                    className={`w-full py-2 text-xs font-medium rounded-md cursor-pointer transition-colors ${
                      selectedPlan === plan.id
                        ? 'bg-blue-600 hover:bg-blue-500 text-white'
                        : 'bg-[#122038] hover:bg-[#1a2e50] text-slate-100 border border-[#243859]'
                    }`}
                  >
                    Pay ${plan.monthlyPriceUsd} via Airtm
                  </button>
                ) : (
                  <div className="text-[11px] text-slate-500 pt-3 border-t border-[#16243d]">
                    One-time free trial only. Repeat claims are disabled.
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Billing Lifecycle & Webhook Security Summary */}
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1 text-xs text-slate-300">
            <p className="font-semibold text-white">Billing Lifecycle &amp; Renewal Controls</p>
            <p className="font-mono text-slate-400">
              Period: {subscription?.periodKey || '—'} · Status: {subscription?.status || 'active'} · Webhook signatures:{' '}
              <span className={webhookConfigured ? 'text-emerald-400' : 'text-amber-300'}>
                {webhookConfigured ? 'Configured (HMAC-SHA256)' : 'Manual Airtm Mode'}
              </span>
            </p>
            {subscription?.currentPeriodEnd && (
              <p className="text-[11px] text-slate-400 font-mono">
                Current period ends: {new Date(subscription.currentPeriodEnd).toLocaleDateString()}
              </p>
            )}
            {lifecycleMsg && (
              <p className={lifecycleMsg.type === 'ok' ? 'text-emerald-400' : 'text-red-400'}>
                {lifecycleMsg.text}
              </p>
            )}
          </div>
          {subscription && subscription.planId !== 'free' && subscription.status === 'active' && (
            <button
              type="button"
              disabled={canceling}
              onClick={async () => {
                setCanceling(true);
                setLifecycleMsg(null);
                try {
                  const token = await getIdToken();
                  const res = await fetch('/api/billing/subscription/cancel', {
                    method: 'POST',
                    headers: {
                      'Content-Type': 'application/json',
                      ...(token ? { Authorization: `Bearer ${token}` } : {}),
                    },
                    body: JSON.stringify({
                      planId: subscription.planId,
                      currentStatus: subscription.status,
                      currentPeriodEnd: subscription.currentPeriodEnd ?? null,
                      monthlyScanLimit: subscription.monthlyScanLimit,
                      scansUsedThisPeriod: subscription.scansUsedThisPeriod,
                    }),
                  });
                  const data = (await res.json().catch(() => ({}))) as { error?: string; message?: string; receipt?: { receiptId?: string } };
                  if (!res.ok) throw new Error(data.error || 'Cancellation request failed.');
                  setLifecycleMsg({
                    type: 'ok',
                    text: `${data.message || 'Auto-renewal canceled.'} Receipt: ${data.receipt?.receiptId || 'issued'}.`,
                  });
                } catch (err) {
                  setLifecycleMsg({
                    type: 'err',
                    text: err instanceof Error ? err.message : 'Unable to cancel renewal.',
                  });
                } finally {
                  setCanceling(false);
                }
              }}
              className="px-3.5 py-2 text-xs font-medium bg-[#122038] hover:bg-red-950/60 border border-[#243859] hover:border-red-700 text-slate-200 hover:text-red-200 rounded-md cursor-pointer disabled:opacity-50"
            >
              {canceling ? 'Processing...' : 'Cancel Auto-Renewal'}
            </button>
          )}
        </div>
      </div>

      {/* Airtm Payment Verification Form */}
      <div
        id="airtm-checkout-panel"
        className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-6"
      >
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#16243d] pb-4">
          <div>
            <h2 className="text-lg font-semibold text-white">Pay with Airtm</h2>
            <p className="text-xs text-slate-400 mt-1">
              Transfer the exact plan amount via Airtm, then enter your Transaction ID below for
              verification and plan activation.
            </p>
          </div>
          <span className="text-xs font-medium text-emerald-400">Manual Verification Active</span>
        </div>

        {/* Receiver Destination Box */}
        <div className="bg-[#050a14] border border-[#243859] rounded-md p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs text-slate-400">Airtm Receiver Email (Payment Destination)</p>
            <p className="text-base font-mono font-semibold text-white break-all">{receiverEmail}</p>
          </div>
          <button
            type="button"
            onClick={() => void handleCopyReceiver()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#16243d] border border-[#243859] text-blue-300 rounded-md cursor-pointer"
          >
            {copiedEmail ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" />
                <span className="text-emerald-400">Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                <span>Copy Email</span>
              </>
            )}
          </button>
        </div>

        <form onSubmit={handleSubmitAirtmPayment} className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Plan to Activate</label>
              <div className="grid grid-cols-2 gap-2">
                {(['pro', 'business'] as const).map((planId) => {
                  const p = SUBSCRIPTION_PLANS[planId];
                  const active = selectedPlan === planId;
                  return (
                    <button
                      key={planId}
                      type="button"
                      onClick={() => setSelectedPlan(planId)}
                      className={`p-3 rounded-md border text-left transition-colors cursor-pointer ${
                        active
                          ? 'bg-blue-600/15 border-blue-500 text-white'
                          : 'bg-[#050a14] border-[#243859] text-slate-300 hover:border-slate-500'
                      }`}
                    >
                      <p className="text-xs font-semibold">{p.name}</p>
                      <p className="text-sm font-mono tabular-nums mt-0.5">${p.monthlyPriceUsd} USD</p>
                    </button>
                  );
                })}
              </div>
            </div>

            <div>
              <label htmlFor="airtm-tx-id" className="block text-xs text-slate-400 mb-1.5">
                Airtm Transaction ID (required)
              </label>
              <input
                id="airtm-tx-id"
                type="text"
                required
                minLength={6}
                maxLength={64}
                value={transactionId}
                onChange={(e) => setTransactionId(e.target.value)}
                placeholder="e.g., AIRTM-8F3K92X1"
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm font-mono text-white focus:outline-none focus:border-blue-500"
              />
              <p className="text-[11px] text-slate-500 mt-1">
                6–64 characters (letters, numbers, hyphens, or underscores). Each ID can be used once.
              </p>
            </div>
          </div>

          <div>
            <label htmlFor="airtm-notes" className="block text-xs text-slate-400 mb-1.5">
              Sender Airtm Email or Note (optional)
            </label>
            <input
              id="airtm-notes"
              type="text"
              maxLength={400}
              value={paymentNotes}
              onChange={(e) => setPaymentNotes(e.target.value)}
              placeholder="Optional note to help match your Airtm transfer quickly"
              className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
            />
          </div>

          {paymentMsg && (
            <div
              className={`rounded-md p-3.5 text-xs flex items-start gap-2.5 border ${
                paymentMsg.type === 'ok'
                  ? 'bg-emerald-950/35 border-emerald-800/70 text-emerald-300'
                  : 'bg-red-950/35 border-red-800/70 text-red-300'
              }`}
            >
              {paymentMsg.type === 'ok' ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>{paymentMsg.text}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-[#16243d]">
            <p className="text-xs text-slate-400">
              Amount due:{' '}
              <span className="font-mono font-semibold text-white">
                ${activePlanObj.monthlyPriceUsd} USD
              </span>{' '}
              to <span className="font-mono text-slate-200">{receiverEmail}</span>
            </p>
            <button
              type="submit"
              disabled={submittingPayment || transactionId.trim().length < 6}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
              <span>
                {submittingPayment ? 'Submitting...' : 'Submit Transaction ID for Verification'}
              </span>
            </button>
          </div>
        </form>

        {/* User Payment History */}
        <div className="pt-4 border-t border-[#16243d] space-y-3">
          <h3 className="text-sm font-semibold text-white">Your Airtm Payment Submissions</h3>
          {paymentsError && (
            <div className="rounded-md p-3 text-xs bg-red-950/35 border border-red-800/70 text-red-300 flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{paymentsError}</span>
            </div>
          )}
          {paymentsLoading && payments.length === 0 ? (
            <p className="text-xs text-slate-500">Loading payment history...</p>
          ) : payments.length === 0 ? (
            <p className="text-xs text-slate-500">
              No Airtm Transaction IDs submitted yet. After sending payment, submit your ID above.
            </p>
          ) : (
            <div className="overflow-x-auto border border-[#16243d] rounded-md">
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-[#16243d] text-slate-400 bg-[#070e1c]">
                    <th className="px-4 py-2.5 font-medium">Transaction ID</th>
                    <th className="px-4 py-2.5 font-medium">Plan</th>
                    <th className="px-4 py-2.5 font-medium">Amount</th>
                    <th className="px-4 py-2.5 font-medium">Status</th>
                    <th className="px-4 py-2.5 font-medium">Reviewer Note</th>
                    <th className="px-4 py-2.5 font-medium text-right">Submitted</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#132138]">
                  {payments.map((p) => (
                    <tr key={p.id}>
                      <td className="px-4 py-2.5 font-mono text-white">{p.transactionId}</td>
                      <td className="px-4 py-2.5 capitalize text-slate-300">{p.planId}</td>
                      <td className="px-4 py-2.5 font-mono tabular-nums text-slate-300">
                        ${p.amountUsd}
                      </td>
                      <td className="px-4 py-2.5">
                        <PaymentStatusText status={p.status} />
                      </td>
                      <td className="px-4 py-2.5 text-slate-400 max-w-[200px] truncate">
                        {p.adminNote || '—'}
                      </td>
                      <td className="px-4 py-2.5 font-mono tabular-nums text-slate-400 text-right whitespace-nowrap">
                        {formatTimestamp(p.createdAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
      </>
      )}
    </div>
  );
}
