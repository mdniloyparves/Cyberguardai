import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  CreditCard,
  Send,
  X,
} from 'lucide-react';
import {
  AIRTM_RECEIVER_EMAIL,
  AIRTM_TRANSACTION_ID_PATTERN,
  CONTACT_EMAIL,
  SUBSCRIPTION_PLANS,
  type PlanId,
} from '../../shared/types';
import { useAuth } from '../contexts/AuthContext';
import { submitAirtmPayment } from '../services/firestoreService';
import type { PublicRoute } from './PublicLayout';

interface SubscriptionCheckoutModalProps {
  open: boolean;
  initialPlan?: PlanId;
  onClose: () => void;
  onNavigate: (route: PublicRoute | 'dashboard') => void;
}

export function SubscriptionCheckoutModal({
  open,
  initialPlan = 'pro',
  onClose,
  onNavigate,
}: SubscriptionCheckoutModalProps) {
  const { user, getIdToken, refreshUserData } = useAuth();
  const [selectedPlan, setSelectedPlan] = useState<'pro' | 'business'>(
    initialPlan === 'business' ? 'business' : 'pro',
  );
  const [transactionId, setTransactionId] = useState('');
  const [paymentNotes, setPaymentNotes] = useState('');
  const [copiedEmail, setCopiedEmail] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    if (open) {
      if (initialPlan === 'business') setSelectedPlan('business');
      else if (initialPlan === 'pro') setSelectedPlan('pro');
      setStatusMsg(null);
    }
  }, [open, initialPlan]);

  useEffect(() => {
    if (!open) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open, onClose]);

  if (!open) return null;

  const planObj = SUBSCRIPTION_PLANS[selectedPlan];
  const freePlan = SUBSCRIPTION_PLANS.free;

  const handleCopyEmail = async () => {
    try {
      await navigator.clipboard.writeText(AIRTM_RECEIVER_EMAIL);
      setCopiedEmail(true);
      window.setTimeout(() => setCopiedEmail(false), 2000);
    } catch {
      // Clipboard unavailable in restricted contexts
    }
  };

  const handleSubmitPayment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !user.email) {
      onClose();
      onNavigate('register');
      return;
    }

    const trimmedTx = transactionId.trim();
    if (!AIRTM_TRANSACTION_ID_PATTERN.test(trimmedTx)) {
      setStatusMsg({
        type: 'err',
        text: 'Enter a valid Airtm Transaction ID (6–64 letters, numbers, hyphens, or underscores).',
      });
      return;
    }

    const submittedTxId = trimmedTx;
    const submittedPlanName = planObj.name;
    const submittedUserEmail = user.email;
    const trimmedNotes = paymentNotes.trim().slice(0, 400);

    setSubmitting(true);
    setStatusMsg(null);
    try {
      // Force-refresh current Firebase session token before validating & writing to Firestore
      let token: string | null = null;
      try {
        token = await getIdToken(true);
      } catch (tokenErr) {
        console.warn('Failed to force-refresh Firebase ID token:', tokenErr);
        token = await getIdToken(false).catch(() => null);
      }

      let validatedTxId = submittedTxId;
      let validatedNotes = trimmedNotes;
      try {
        const valRes = await fetch('/api/billing/airtm/validate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify({
            planId: selectedPlan,
            transactionId: submittedTxId,
            notes: trimmedNotes,
          }),
        });
        const valData = (await valRes.json().catch(() => ({}))) as {
          error?: string;
          transactionId?: string;
          notes?: string;
        };
        if (valRes.ok) {
          validatedTxId = valData.transactionId || submittedTxId;
          validatedNotes = valData.notes ?? trimmedNotes;
        } else if (valRes.status === 401) {
          console.warn('Backend token validation returned 401; continuing with refreshed Firebase session:', valData.error);
        } else {
          throw new Error(valData.error || 'Could not validate Airtm submission.');
        }
      } catch (valErr) {
        if (
          valErr instanceof Error &&
          !valErr.message.toLowerCase().includes('fetch') &&
          !valErr.message.toLowerCase().includes('network')
        ) {
          throw valErr;
        }
        console.warn('Backend validation unreachable; continuing with refreshed Firebase session.');
      }

      await submitAirtmPayment({
        uid: user.uid,
        email: submittedUserEmail,
        planId: selectedPlan,
        transactionId: validatedTxId,
        notes: validatedNotes,
      });

      // Notify strictly server-side ONLY after Firestore payment record & TX claim commit succeeds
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
      setStatusMsg({
        type: 'ok',
        text: `Transaction ID submitted for ${submittedPlanName} ($${planObj.monthlyPriceUsd}). An administrator will verify the Airtm transfer to ${AIRTM_RECEIVER_EMAIL} and activate your plan.`,
      });
      await refreshUserData();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to submit Airtm payment.';
      setStatusMsg({
        type: 'err',
        text: msg.toLowerCase().includes('token') || msg.toLowerCase().includes('audience')
          ? 'Your session token could not be verified. Please sign out and sign back in, then retry.'
          : msg,
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="checkout-modal-title"
    >
      <div
        className="w-full max-w-2xl max-h-[90vh] overflow-y-auto bg-[#0a1222] border border-[#243859] rounded-lg text-slate-100 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 p-6 border-b border-[#16243d]">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-blue-400 text-xs font-medium">
              <CreditCard className="w-4 h-4" />
              <span>Pricing &amp; Airtm Subscription</span>
            </div>
            <h2 id="checkout-modal-title" className="text-xl font-semibold text-white">
              Subscribe to CyberGuard AI
            </h2>
            <p className="text-xs text-slate-400">
              Select a monthly plan and verify payment via Airtm Transaction ID.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close checkout modal"
            className="p-1.5 text-slate-400 hover:text-white rounded-md hover:bg-[#16243d] cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-6">
          {/* Plan Selector */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {(['pro', 'business'] as const).map((pid) => {
              const p = SUBSCRIPTION_PLANS[pid];
              const isSelected = selectedPlan === pid;
              return (
                <button
                  key={pid}
                  type="button"
                  onClick={() => {
                    setSelectedPlan(pid);
                    setStatusMsg(null);
                  }}
                  className={`text-left p-4 rounded-md border transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-blue-950/35 border-blue-500'
                      : 'bg-[#070e1c] border-[#1a2b47] hover:border-[#2e4873]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-base font-semibold text-white">{p.name}</span>
                    {pid === 'pro' && (
                      <span className="text-[11px] font-medium text-blue-300">Popular</span>
                    )}
                  </div>
                  <p className="text-2xl font-semibold font-mono tabular-nums text-white mt-2">
                    ${p.monthlyPriceUsd}
                    <span className="text-xs font-sans font-normal text-slate-400"> / month</span>
                  </p>
                  <p className="text-xs text-slate-400 mt-1 font-mono tabular-nums">
                    {p.monthlyScanLimit.toLocaleString()} scans/mo · {p.maxUploadMb} MB max upload
                  </p>
                  <ul className="mt-3 space-y-1.5">
                    {p.features.slice(0, 2).map((feat) => (
                      <li key={feat} className="flex items-start gap-2 text-xs text-slate-300">
                        <CheckCircle2 className="w-3.5 h-3.5 text-blue-400 shrink-0 mt-0.5" />
                        <span>{feat}</span>
                      </li>
                    ))}
                  </ul>
                </button>
              );
            })}
          </div>

          {/* Airtm Receiver Details */}
          <div className="bg-[#070e1c] border border-[#1a2b47] rounded-md p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-medium text-slate-200">
                Step 1: Send <span className="font-mono text-white">${planObj.monthlyPriceUsd} USD</span> via Airtm to:
              </span>
              <span className="text-slate-400">Plan: {planObj.name}</span>
            </div>
            <div className="flex items-center justify-between gap-2 bg-[#050a14] border border-[#16243d] rounded px-3 py-2">
              <span className="font-mono text-xs sm:text-sm text-blue-300 truncate">
                {AIRTM_RECEIVER_EMAIL}
              </span>
              <button
                type="button"
                onClick={() => void handleCopyEmail()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs text-slate-300 hover:text-white border border-[#243859] rounded shrink-0 cursor-pointer"
              >
                {copiedEmail ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Step 2: Transaction ID form (signed in) OR Sign-in prompt */}
          {user ? (
            <form onSubmit={handleSubmitPayment} className="space-y-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="modal-airtm-tx"
                  className="block text-xs font-medium text-slate-200"
                >
                  Step 2: Enter Airtm Transaction ID (required)
                </label>
                <input
                  id="modal-airtm-tx"
                  type="text"
                  required
                  value={transactionId}
                  onChange={(e) => setTransactionId(e.target.value)}
                  placeholder="e.g., AIRTM-84729103"
                  className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm font-mono text-white focus:outline-none focus:border-blue-500"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="modal-airtm-notes"
                  className="block text-xs font-medium text-slate-300"
                >
                  Notes (optional)
                </label>
                <input
                  id="modal-airtm-notes"
                  type="text"
                  maxLength={240}
                  value={paymentNotes}
                  onChange={(e) => setPaymentNotes(e.target.value)}
                  placeholder="Sender name or Airtm reference note"
                  className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white focus:outline-none focus:border-blue-500"
                />
              </div>

              {statusMsg && (
                <div
                  className={`text-xs p-3 rounded-md border ${
                    statusMsg.type === 'ok'
                      ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-300'
                      : 'bg-red-950/40 border-red-800/70 text-red-300'
                  }`}
                >
                  {statusMsg.text}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <span className="text-[11px] text-slate-400">
                  Signed in as <span className="font-mono text-slate-200">{user.email}</span>
                </span>
                <button
                  type="submit"
                  disabled={submitting || transactionId.trim().length < 6}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
                >
                  <Send className="w-4 h-4" />
                  <span>{submitting ? 'Submitting...' : 'Submit Payment Confirmation'}</span>
                </button>
              </div>
            </form>
          ) : (
            <div className="bg-[#070e1c] border border-[#16243d] rounded-md p-4 space-y-3">
              <p className="text-xs text-slate-300 leading-relaxed">
                Step 2: Create a free account or sign in so we can securely link your Airtm
                Transaction ID to your workspace and activate <span className="text-white font-medium">{planObj.name}</span>.
                New accounts also include a one-time {freePlan.monthlyScanLimit}-scan Free Trial.
              </p>
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onNavigate('register');
                  }}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
                >
                  <span>Create Account &amp; Subscribe</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onNavigate('login');
                  }}
                  className="px-4 py-2 text-sm font-medium text-slate-200 hover:text-white border border-[#243859] rounded-md cursor-pointer"
                >
                  Sign In
                </button>
              </div>
            </div>
          )}

          {/* Footer helper */}
          <div className="pt-3 border-t border-[#16243d] flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigate('pricing');
              }}
              className="text-blue-400 hover:text-blue-300 underline underline-offset-4 cursor-pointer"
            >
              Compare all plans on Pricing page
            </button>
            <span>Support: {CONTACT_EMAIL}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
