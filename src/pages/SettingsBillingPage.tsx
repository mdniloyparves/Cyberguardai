import React, { useEffect, useState } from 'react';
import { CreditCard, ShieldAlert } from 'lucide-react';
import { SUBSCRIPTION_PLANS, type PlanId } from '../../shared/types';
import { useAuth } from '../contexts/AuthContext';
import { updateUserProfile } from '../services/firestoreService';

export function SettingsBillingPage() {
  const { user, profile, subscription, getIdToken, refreshUserData } = useAuth();
  const [displayName, setDisplayName] = useState(profile?.displayName || '');
  const [organization, setOrganization] = useState(profile?.organization || '');
  const [jobTitle, setJobTitle] = useState(profile?.jobTitle || '');
  const [saving, setSaving] = useState(false);
  const [profileMsg, setProfileMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [billingStatus, setBillingStatus] = useState<string>('');
  const [paymentConnected, setPaymentConnected] = useState(false);
  const [billingNotice, setBillingNotice] = useState<string | null>(null);

  useEffect(() => {
    if (profile) {
      setDisplayName(profile.displayName || '');
      setOrganization(profile.organization || '');
      setJobTitle(profile.jobTitle || '');
    }
  }, [profile]);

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
          if (data.statusMessage) setBillingStatus(data.statusMessage);
          setPaymentConnected(Boolean(data.paymentProviderConnected));
        }
      } catch {
        // Ignore silent status lookup failure
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [getIdToken]);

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

  const handleUpgradeRequest = async (planId: Exclude<PlanId, 'free'>) => {
    setBillingNotice(null);
    try {
      const token = await getIdToken();
      const res = await fetch('/api/billing/checkout-intent', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ planId }),
      });
      const data = await res.json();
      setBillingNotice(data.error || 'Payment provider is not connected.');
    } catch (err) {
      setBillingNotice(err instanceof Error ? err.message : 'Unable to reach billing interface.');
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">Profile &amp; Subscription</h1>
        <p className="text-sm text-slate-400 mt-1">
          Manage your analyst identity, review monthly quota usage, and inspect billing integration status.
        </p>
      </div>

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
            <label className="block text-xs text-slate-400 mb-1">Email (Verified: {user?.emailVerified ? 'Yes' : 'No'})</label>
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
            Assigned Role: <strong className="text-slate-200 uppercase">{profile?.role || 'user'}</strong>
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
          <p
            className={`text-xs ${
              profileMsg.type === 'ok' ? 'text-emerald-400' : 'text-red-400'
            }`}
          >
            {profileMsg.text}
          </p>
        )}
      </form>

      {/* Billing & Plans */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h2 className="text-lg font-semibold text-white">Subscription &amp; Usage Quota</h2>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <CreditCard className="w-4 h-4 text-blue-400" />
            <span>{billingStatus || 'Payment provider interface ready.'}</span>
          </div>
        </div>

        {billingNotice && (
          <div className="bg-amber-950/35 border border-amber-800/60 rounded-md p-4 flex items-start gap-2.5 text-xs text-amber-200">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
            <span>{billingNotice}</span>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
          {Object.values(SUBSCRIPTION_PLANS).map((plan) => {
            const isCurrent = (subscription?.planId || 'free') === plan.id;
            return (
              <div
                key={plan.id}
                className={`bg-[#0a1222] rounded-lg p-6 border flex flex-col justify-between ${
                  isCurrent ? 'border-blue-500/70' : 'border-[#1a2b47]'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between">
                    <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                    {isCurrent && (
                      <span className="text-xs font-medium text-blue-400">Current Plan</span>
                    )}
                  </div>
                  <p className="text-2xl font-semibold text-white font-mono tabular-nums mt-2 mb-4">
                    {plan.monthlyPriceDisplay}
                  </p>
                  <p className="text-xs text-slate-400 font-mono tabular-nums mb-4">
                    Limit: {plan.monthlyScanLimit.toLocaleString()} scans / month
                  </p>
                  <ul className="space-y-1.5 text-xs text-slate-300 mb-6">
                    {plan.features.map((f) => (
                      <li key={f}>• {f}</li>
                    ))}
                  </ul>
                </div>

                {isCurrent ? (
                  <div className="text-xs text-slate-400 font-mono tabular-nums pt-3 border-t border-[#16243d]">
                    Used {subscription?.scansUsedThisPeriod ?? 0} of {plan.monthlyScanLimit} scans
                  </div>
                ) : plan.id !== 'free' ? (
                  <button
                    type="button"
                    disabled={!paymentConnected}
                    onClick={() => void handleUpgradeRequest(plan.id as 'pro' | 'business')}
                    className="w-full py-2 text-xs font-medium bg-[#122038] hover:bg-[#1a2e50] disabled:opacity-50 disabled:cursor-not-allowed text-slate-100 border border-[#243859] rounded-md cursor-pointer"
                  >
                    {paymentConnected ? `Upgrade to ${plan.name}` : `Billing Disabled (${plan.name})`}
                  </button>
                ) : null}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
