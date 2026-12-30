import { useEffect, useState } from 'react';
import { CheckCircle2, Lock, RefreshCw, ShieldAlert, ShieldCheck, XCircle, AlertTriangle } from 'lucide-react';
import { AIRTM_RECEIVER_EMAIL } from '../../shared/types';
import type {
  ContactInquiryStatus,
  IntegrationConfigStatus,
  IntegrationStatusState,
  ProviderHealthStatus,
} from '../../shared/types';
import { AdminAgentShieldTab } from '../components/AdminAgentShieldTab';
import { AdminCloudGuardTab } from '../components/AdminCloudGuardTab';
import { AdminCoditAuditTab } from '../components/AdminCoditAuditTab';
import { AdminContactInbox } from '../components/AdminContactInbox';
import { AdminPhishGuardTab } from '../components/AdminPhishGuardTab';
import { AdminPromptGuardTab } from '../components/AdminPromptGuardTab';
import { AdminVibeCodeTab } from '../components/AdminVibeCodeTab';
import { AdminWebGuardTab } from '../components/AdminWebGuardTab';
import { AdminAttackSurfaceTab } from '../components/AdminAttackSurfaceTab';
import { AdminBotBlockerTab } from '../components/AdminBotBlockerTab';
import { AdminDarkWebTab } from '../components/AdminDarkWebTab';
import { ModelManagementPanel } from '../components/ModelManagementPanel';
import { RiskLabel, scanTypeLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import {
  adminDeleteContactInquiry,
  adminListAirtmPayments,
  adminListAuditLogs,
  adminListContactInquiries,
  adminListProviderSettings,
  adminListScans,
  adminListSubscriptions,
  adminListUsers,
  adminRefundAirtmPayment,
  adminRenewOrResetSubscription,
  adminReviewAirtmPayment,
  adminSaveProviderSetting,
  adminUpdateContactInquiry,
  formatTimestamp,
  type AirtmPaymentDoc,
  type AuditLogDoc,
  type ContactInquiryDoc,
  type ScanDoc,
  type SubscriptionDoc,
  type UserProfileDoc,
} from '../services/firestoreService';

function ConfigStatusBadge({ status }: { status: IntegrationStatusState }) {
  if (status === 'configured') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        Configured
      </span>
    );
  }
  if (status === 'partial') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-300 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        Default / Partial
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
      <XCircle className="w-3.5 h-3.5 shrink-0" />
      Not Configured
    </span>
  );
}

export interface AdminPanelPageProps {
  adminPasscodeToken?: string | null;
  onLockPasscode?: () => void;
  onExitToSite?: () => void;
}

type ComputedAccountStatus = 'Active' | 'Pending' | 'Free Trial' | 'Free Trial (Exhausted)';

function getAccountStatus(
  userProfile: UserProfileDoc,
  sub: SubscriptionDoc | undefined,
  pendingPayment: AirtmPaymentDoc | undefined,
): ComputedAccountStatus {
  if (pendingPayment) return 'Pending';
  if (sub && sub.planId !== 'free' && sub.status === 'active') return 'Active';
  if (!sub && userProfile.plan !== 'free') return 'Active';
  if (sub?.status === 'trial_exhausted') return 'Free Trial (Exhausted)';
  return 'Free Trial';
}

function AccountStatusText({ status }: { status: ComputedAccountStatus }) {
  if (status === 'Active') {
    return <span className="text-xs font-medium text-emerald-400 whitespace-nowrap">Active</span>;
  }
  if (status === 'Pending') {
    return <span className="text-xs font-medium text-amber-300 whitespace-nowrap">Pending</span>;
  }
  if (status === 'Free Trial (Exhausted)') {
    return (
      <span className="text-xs font-medium text-red-300 whitespace-nowrap">
        Free Trial (Exhausted)
      </span>
    );
  }
  return <span className="text-xs font-medium text-blue-300 whitespace-nowrap">Free Trial</span>;
}

export function AdminPanelPage({
  adminPasscodeToken = null,
  onLockPasscode,
  onExitToSite,
}: AdminPanelPageProps = {}) {
  const { user, isAdmin, getIdToken, signInWithGoogle } = useAuth();
  const hasServerAccess = isAdmin || Boolean(adminPasscodeToken);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [verifiedServerAdmin, setVerifiedServerAdmin] = useState(false);
  const [health, setHealth] = useState<ProviderHealthStatus | null>(null);
  const [integrations, setIntegrations] = useState<IntegrationConfigStatus[]>([]);
  const [users, setUsers] = useState<UserProfileDoc[]>([]);
  const [subscriptions, setSubscriptions] = useState<SubscriptionDoc[]>([]);
  const [scans, setScans] = useState<ScanDoc[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogDoc[]>([]);
  const [airtmPayments, setAirtmPayments] = useState<AirtmPaymentDoc[]>([]);
  const [contactInquiries, setContactInquiries] = useState<ContactInquiryDoc[]>([]);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [reviewingId, setReviewingId] = useState<string | null>(null);
  const [renewingUid, setRenewingUid] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [providers, setProviders] = useState<
    Array<{
      id: string;
      providerKey: string;
      displayName: string;
      enabled: boolean;
      endpointConfigured: boolean;
      notes: string;
    }>
  >([]);
  const [tab, setTab] = useState<
    'payments' | 'inbox' | 'agentshield' | 'codit-audit' | 'cloudguard' | 'vibe-code' | 'phishguard-ai' | 'promptguard-ai' | 'webguard-ai' | 'attacksurface-ai' | 'botblocker-ai' | 'darkweb-watchdog' | 'users' | 'providers' | 'models' | 'scans' | 'audit'
  >('payments');

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const token = isAdmin ? await getIdToken() : adminPasscodeToken;
      const res = await fetch('/api/admin/overview', {
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Server denied admin verification.');
      }
      setVerifiedServerAdmin(Boolean(data.verifiedAdmin));
      setHealth(data.providers as ProviderHealthStatus);
      setIntegrations(Array.isArray(data.integrations) ? data.integrations : []);

      if (isAdmin) {
        const [u, sub, sc, au, pr, ap, ci] = await Promise.all([
          adminListUsers(200),
          adminListSubscriptions(200),
          adminListScans(50),
          adminListAuditLogs(50),
          adminListProviderSettings(),
          adminListAirtmPayments(200),
          adminListContactInquiries(200),
        ]);
        setUsers(u);
        setSubscriptions(sub);
        setScans(sc);
        setAuditLogs(au);
        setAirtmPayments(ap);
        setContactInquiries(ci);
        setProviders(
          pr.length > 0
            ? pr
            : [
                {
                  id: 'deepfake_image_ml',
                  providerKey: 'DEEPFAKE_IMAGE_DETECTOR_URL',
                  displayName: 'Python/PyTorch Image Detector',
                  enabled: false,
                  endpointConfigured: Boolean(data.providers?.imageDetectorConnected),
                  notes: 'Optional: set server env var to attach calibrated image deepfake model.',
                },
                {
                  id: 'deepfake_video_ml',
                  providerKey: 'DEEPFAKE_VIDEO_DETECTOR_URL',
                  displayName: 'Python/OpenCV/FFmpeg Video Service',
                  enabled: false,
                  endpointConfigured: Boolean(data.providers?.videoDetectorConnected),
                  notes: 'Optional: set server env var to enable frame extraction and temporal analysis.',
                },
                {
                  id: 'threat_intel_api',
                  providerKey: 'THREAT_INTEL_PROVIDER_URL · THREAT_INTEL_API_KEY',
                  displayName: 'Threat Intelligence Reputation Feed',
                  enabled: false,
                  endpointConfigured: Boolean(data.providers?.threatIntelConnected),
                  notes: 'Optional: secrets stay exclusively in server environment variables.',
                },
                {
                  id: 'payment_provider',
                  providerKey: 'PAYMENT_PROVIDER_SECRET_KEY · PAYMENT_PROVIDER_WEBHOOK_SECRET',
                  displayName: 'Payment Processing Gateway',
                  enabled: false,
                  endpointConfigured: Boolean(data.providers?.paymentProviderConnected),
                  notes: 'Optional during development: billing stays disabled until configured.',
                },
              ],
        );
      } else {
        setUsers([]);
        setSubscriptions([]);
        setScans([]);
        setAuditLogs([]);
        setAirtmPayments([]);
        setContactInquiries([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load admin console.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!hasServerAccess) {
      setLoading(false);
      return;
    }
    void loadAll();
  }, [isAdmin, adminPasscodeToken]);

  if (!hasServerAccess) {
    return (
      <div className="bg-[#0a1222] border border-red-800/60 rounded-lg p-10 text-center max-w-lg mx-auto my-12 space-y-3">
        <ShieldAlert className="w-8 h-8 text-red-400 mx-auto" />
        <h1 className="text-xl font-semibold text-white">Access Restricted</h1>
        <p className="text-sm text-slate-400">
          Administrator privileges require a verified administrator Google account session or a
          valid server-verified admin passcode at <span className="font-mono text-slate-200">/admin</span>.
        </p>
      </div>
    );
  }

  const toggleProvider = async (item: (typeof providers)[number]) => {
    try {
      const updated = { ...item, enabled: !item.enabled };
      await adminSaveProviderSetting(updated);
      setProviders((prev) => prev.map((p) => (p.id === item.id ? updated : p)));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update provider setting.');
    }
  };

  const handleReviewPayment = async (
    payment: AirtmPaymentDoc,
    decision: 'approved' | 'rejected',
  ) => {
    if (!user?.email) {
      setError('Sign in with a verified administrator Google account to approve or reject Firestore payments.');
      return;
    }
    setReviewingId(payment.id);
    setError(null);
    setActionMessage(null);
    try {
      await adminReviewAirtmPayment({
        payment,
        decision,
        adminEmail: user.email,
        adminNote: reviewNotes[payment.id] || '',
      });
      setActionMessage(
        decision === 'approved'
          ? `Approved Airtm TX ${payment.transactionId} and activated ${payment.planId.toUpperCase()} for ${payment.userEmail}.`
          : `Rejected Airtm TX ${payment.transactionId} for ${payment.userEmail}.`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to review Airtm payment.');
    } finally {
      setReviewingId(null);
    }
  };

  const handleRefundPayment = async (payment: AirtmPaymentDoc) => {
    if (!user?.email) {
      setError('Sign in with a verified administrator Google account to issue refunds.');
      return;
    }
    setReviewingId(payment.id);
    setError(null);
    setActionMessage(null);
    try {
      const token = isAdmin ? await getIdToken() : adminPasscodeToken;
      const res = await fetch('/api/admin/billing/refund', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          paymentId: payment.id,
          uid: payment.ownerId,
          planId: payment.planId,
          amountUsd: payment.amountUsd,
          currentPaymentStatus: payment.status,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Server denied refund verification.');
      }
      await adminRefundAirtmPayment({
        payment,
        adminEmail: user.email,
        adminNote: reviewNotes[payment.id] || 'Refund processed by administrator.',
      });
      setActionMessage(
        `Refunded Airtm TX ${payment.transactionId} ($${payment.amountUsd} USD) and revoked paid scan quota.`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to refund payment.');
    } finally {
      setReviewingId(null);
    }
  };

  const handleRenewSubscription = async (
    targetUser: UserProfileDoc,
    sub: SubscriptionDoc | undefined,
  ) => {
    if (!user?.email) {
      setError('Sign in with a verified administrator Google account to renew subscriptions.');
      return;
    }
    const planId = (sub?.planId || targetUser.plan) as 'pro' | 'business';
    if (planId !== 'pro' && planId !== 'business') return;
    setRenewingUid(targetUser.uid);
    setError(null);
    setActionMessage(null);
    try {
      const token = isAdmin ? await getIdToken() : adminPasscodeToken;
      const res = await fetch('/api/admin/billing/renew', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          uid: targetUser.uid,
          planId,
          periodKey: sub?.periodKey,
          currentStatus: sub?.status || 'active',
          forceReset: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Server denied renewal request.');
      }
      await adminRenewOrResetSubscription({
        uid: targetUser.uid,
        planId,
        periodKey: String(data.periodKey),
        currentPeriodEnd: String(data.currentPeriodEnd),
        adminEmail: user.email,
      });
      setActionMessage(
        `Renewed ${planId.toUpperCase()} quota for ${targetUser.email} to 0/${data.monthlyScanLimit} (${data.periodKey}).`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to renew subscription.');
    } finally {
      setRenewingUid(null);
    }
  };

  const handleUpdateInquiry = async (params: {
    inquiry: ContactInquiryDoc;
    status: ContactInquiryStatus;
    adminNotes: string;
  }) => {
    if (!user?.email) {
      setError('Sign in with a verified administrator Google account to manage contact inquiries.');
      return;
    }
    setError(null);
    setActionMessage(null);
    try {
      await adminUpdateContactInquiry({
        inquiryId: params.inquiry.id,
        status: params.status,
        adminNotes: params.adminNotes,
        reviewedBy: user.email,
      });
      setActionMessage(`Updated inquiry from ${params.inquiry.name} (${params.status}).`);
      setContactInquiries((prev) =>
        prev.map((item) =>
          item.id === params.inquiry.id
            ? {
                ...item,
                status: params.status,
                adminNotes: params.adminNotes.trim(),
                reviewedBy: user.email || undefined,
              }
            : item,
        ),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update contact inquiry.');
    }
  };

  const handleDeleteInquiry = async (inquiry: ContactInquiryDoc) => {
    setError(null);
    setActionMessage(null);
    try {
      await adminDeleteContactInquiry(inquiry);
      setActionMessage(`Deleted inquiry from ${inquiry.name}.`);
      setContactInquiries((prev) => prev.filter((item) => item.id !== inquiry.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete contact inquiry.');
    }
  };

  const pendingPaymentsCount = airtmPayments.filter(
    (p) => p.status === 'pending_verification',
  ).length;
  const newInboxCount = contactInquiries.filter((i) => (i.status || 'new') === 'new').length;

  const userRows = users.map((u) => {
    const sub = subscriptions.find((s) => s.ownerId === u.uid);
    const pendingPayment = airtmPayments.find(
      (p) => p.ownerId === u.uid && p.status === 'pending_verification',
    );
    const status = getAccountStatus(u, sub, pendingPayment);
    return { user: u, sub, pendingPayment, status };
  });

  const activePaidCount = userRows.filter((r) => r.status === 'Active').length;
  const freeTrialCount = userRows.filter(
    (r) => r.status === 'Free Trial' || r.status === 'Free Trial (Exhausted)',
  ).length;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-emerald-400 mb-1">
            <ShieldCheck className="w-4 h-4" />
            <span>
              {verifiedServerAdmin
                ? isAdmin
                  ? `Admin Session · ${user?.email}`
                  : 'Passcode-Verified Server Admin Session'
                : 'Checking Role...'}
            </span>
          </div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">Admin Console</h1>
          <p className="text-sm text-slate-400 mt-1">
            Manage users, review Airtm Transaction IDs, activate paid plans, and monitor security integrations.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
          {onLockPasscode && (
            <button
              type="button"
              onClick={onLockPasscode}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Lock</span>
            </button>
          )}
          {onExitToSite && (
            <button
              type="button"
              onClick={onExitToSite}
              className="px-3.5 py-2 text-xs font-medium bg-[#122038] hover:bg-[#1a2e50] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
            >
              Back to Site
            </button>
          )}
        </div>
      </div>

      {!isAdmin && (
        <div className="p-4 bg-blue-950/35 border border-blue-700/60 rounded-lg flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-0.5 text-xs text-blue-100">
            <p className="font-semibold text-white">
              Connect Google Account for Customer Records &amp; Payment Approval
            </p>
            <p className="text-blue-200/80">
              Firestore rules protect user emails, plans, and Airtm payments. Sign in with a
              verified administrator Google account to load users and approve payments with one
              click.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void signInWithGoogle()}
            className="px-4 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer whitespace-nowrap shrink-0"
          >
            Sign in with Google
          </button>
        </div>
      )}

      {actionMessage && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-xs text-emerald-200">
          {actionMessage}
        </div>
      )}

      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Registered Users</p>
          <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-2">
            {loading ? '—' : isAdmin ? users.length : '—'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Free Trial</p>
          <p className="text-3xl font-semibold text-blue-300 font-mono tabular-nums mt-2">
            {loading ? '—' : isAdmin ? freeTrialCount : '—'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Pending Payments</p>
          <p className="text-3xl font-semibold text-amber-300 font-mono tabular-nums mt-2">
            {loading ? '—' : isAdmin ? pendingPaymentsCount : '—'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Active Paid Plans</p>
          <p className="text-3xl font-semibold text-emerald-400 font-mono tabular-nums mt-2">
            {loading ? '—' : isAdmin ? activePaidCount : '—'}
          </p>
        </div>
      </div>

      {/* Quick Health Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
        {[
          { label: 'Gemini AI', ok: health?.geminiConfigured },
          { label: 'Image ML Detector', ok: health?.imageDetectorConnected },
          { label: 'Video ML Service', ok: health?.videoDetectorConnected },
          { label: 'Threat Intel API', ok: health?.threatIntelConnected },
          { label: 'Payment Provider', ok: health?.paymentProviderConnected },
        ].map((svc) => (
          <div key={svc.label} className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
            <p className="text-slate-400">{svc.label}</p>
            <p className={`font-medium mt-1.5 ${svc.ok ? 'text-emerald-400' : 'text-amber-300'}`}>
              {loading ? '—' : svc.ok ? 'Configured' : 'Disabled / Unset'}
            </p>
          </div>
        ))}
      </div>

      {/* Segmented Tabs */}
      <div className="inline-flex flex-wrap bg-[#070e1c] border border-[#1e304d] rounded-md p-1 gap-1">
        {(
          [
            {
              id: 'payments',
              label:
                pendingPaymentsCount > 0
                  ? `Airtm Payments (${pendingPaymentsCount})`
                  : 'Airtm Payments',
            },
            {
              id: 'inbox',
              label: newInboxCount > 0 ? `Inbox (${newInboxCount})` : 'Inbox',
            },
            { id: 'agentshield', label: 'AgentShield AI' },
            { id: 'codit-audit', label: 'Codit Audit' },
            { id: 'cloudguard', label: 'CloudGuard AI' },
            { id: 'vibe-code', label: 'Vibe-Code Security' },
            { id: 'phishguard-ai', label: 'PhishGuard AI' },
            { id: 'promptguard-ai', label: 'PromptGuard AI' },
            { id: 'webguard-ai', label: 'WebGuard AI' },
            { id: 'attacksurface-ai', label: 'AttackSurface AI' },
            { id: 'botblocker-ai', label: 'BotBlocker AI' },
            { id: 'darkweb-watchdog', label: 'DarkWeb Watchdog' },
            { id: 'users', label: 'Users & Plans' },
            { id: 'providers', label: 'Integration Status' },
            { id: 'models', label: 'Model Management' },
            { id: 'scans', label: 'Recent Scans' },
            { id: 'audit', label: 'Audit Logs' },
          ] as const
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
              tab === item.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {tab === 'providers' && (
        <div className="space-y-6">
          {/* Server-Side Environment Configuration Matrix */}
          <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-[#16243d]">
              <h2 className="text-base font-semibold text-white">
                Environment Configuration Status
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Server-side availability indicators only. Secret values and ADMIN_EMAILS entries are
                never returned to browsers.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead>
                  <tr className="border-b border-[#16243d] text-xs text-slate-400">
                    <th className="px-5 py-3 font-medium">Integration</th>
                    <th className="px-5 py-3 font-medium">Environment Variable(s)</th>
                    <th className="px-5 py-3 font-medium">Status</th>
                    <th className="px-5 py-3 font-medium">Behavior</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#132138]">
                  {loading ? (
                    <tr>
                      <td colSpan={4} className="px-5 py-6 text-xs text-slate-500">
                        Checking configuration status...
                      </td>
                    </tr>
                  ) : (
                    integrations.map((cfg) => (
                      <tr key={cfg.id}>
                        <td className="px-5 py-3.5">
                          <p className="text-sm font-medium text-white">{cfg.label}</p>
                          <p className="text-xs text-slate-500 mt-0.5">{cfg.scope}</p>
                        </td>
                        <td className="px-5 py-3.5 text-xs font-mono text-slate-300">
                          {cfg.envVarHint}
                        </td>
                        <td className="px-5 py-3.5">
                          <ConfigStatusBadge status={cfg.status} />
                        </td>
                        <td className="px-5 py-3.5 text-xs text-slate-400 max-w-xs leading-relaxed">
                          {cfg.details}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Toggle Metadata */}
          <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-[#16243d]">
              <h2 className="text-base font-semibold text-white">Adapter Feature Toggles</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Stored in Firestore `provider_settings`. Enabling a toggle never activates an
                unconfigured secret or simulates results.
              </p>
            </div>
            <div className="divide-y divide-[#16243d]">
              {providers.map((item) => (
                <div key={item.id} className="p-5 flex flex-wrap items-center justify-between gap-4">
                  <div className="space-y-1">
                    <p className="text-sm font-medium text-white">{item.displayName}</p>
                    <p className="text-xs font-mono text-slate-400">{item.providerKey}</p>
                    <p className="text-xs text-slate-500">{item.notes}</p>
                  </div>
                  <div className="flex items-center gap-4 text-xs">
                    <span className={item.endpointConfigured ? 'text-emerald-400' : 'text-amber-300'}>
                      {item.endpointConfigured ? 'Env Ready' : 'Env Unset'}
                    </span>
                    <button
                      type="button"
                      onClick={() => void toggleProvider(item)}
                      className={`px-3 py-1.5 rounded-md border cursor-pointer font-medium ${
                        item.enabled
                          ? 'bg-blue-600/20 border-blue-500 text-blue-300'
                          : 'bg-[#070e1c] border-[#243859] text-slate-300'
                      }`}
                    >
                      {item.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === 'payments' && (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Airtm Payment Verification Queue</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Confirm the transfer arrived at{' '}
                <span className="font-mono text-slate-200">{AIRTM_RECEIVER_EMAIL}</span> before
                approving and activating the client&apos;s plan.
              </p>
            </div>
            <span className="text-xs font-mono text-amber-300">
              {pendingPaymentsCount} pending
            </span>
          </div>
          {!isAdmin ? (
            <div className="p-8 text-center text-xs text-slate-400">
              Sign in with a verified administrator Google account above to view submitted Airtm Transaction IDs and approve payments.
            </div>
          ) : airtmPayments.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No Airtm Transaction ID submissions yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead>
                  <tr className="border-b border-[#16243d] text-xs text-slate-400">
                    <th className="px-5 py-3 font-medium">Airtm Transaction ID</th>
                    <th className="px-5 py-3 font-medium">User Email</th>
                    <th className="px-5 py-3 font-medium">Plan &amp; Amount</th>
                    <th className="px-5 py-3 font-medium">Payment Date</th>
                    <th className="px-5 py-3 font-medium">Status</th>
                    <th className="px-5 py-3 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#132138]">
                  {airtmPayments.map((p) => {
                    const isPending = p.status === 'pending_verification';
                    const isBusy = reviewingId === p.id;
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
                        <td className="px-5 py-3.5 text-xs text-blue-300 font-medium whitespace-nowrap capitalize">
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
                          {isPending ? (
                            <div className="inline-flex items-center gap-2 justify-end flex-wrap">
                              <input
                                type="text"
                                maxLength={400}
                                value={reviewNotes[p.id] || ''}
                                onChange={(e) =>
                                  setReviewNotes((prev) => ({ ...prev, [p.id]: e.target.value }))
                                }
                                placeholder="Note (optional)"
                                className="w-32 px-2.5 py-1.5 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white"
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
                            <div className="inline-flex items-center gap-2 justify-end">
                              <span className="text-[11px] text-slate-500">
                                {p.reviewedBy ? `By ${p.reviewedBy}` : 'Approved'}
                              </span>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleRefundPayment(p)}
                                className="px-2.5 py-1 text-xs font-medium bg-[#0f1a2e] hover:bg-red-900/50 border border-[#243859] hover:border-red-700/60 text-slate-300 hover:text-red-200 rounded-md cursor-pointer disabled:opacity-50"
                              >
                                {isBusy ? 'Working...' : 'Refund'}
                              </button>
                            </div>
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
      )}

      {tab === 'inbox' && (
        <AdminContactInbox
          isAdmin={isAdmin}
          inquiries={contactInquiries}
          onUpdate={handleUpdateInquiry}
          onDelete={handleDeleteInquiry}
        />
      )}

      {tab === 'agentshield' && (
        <AdminAgentShieldTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
          getToken={async () => (isAdmin ? getIdToken() : adminPasscodeToken)}
        />
      )}

      {tab === 'codit-audit' && (
        <AdminCoditAuditTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'cloudguard' && (
        <AdminCloudGuardTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'vibe-code' && (
        <AdminVibeCodeTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'phishguard-ai' && (
        <AdminPhishGuardTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'promptguard-ai' && (
        <AdminPromptGuardTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'webguard-ai' && (
        <AdminWebGuardTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'attacksurface-ai' && (
        <AdminAttackSurfaceTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'botblocker-ai' && (
        <AdminBotBlockerTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'darkweb-watchdog' && (
        <AdminDarkWebTab
          isAdmin={isAdmin}
          adminEmail={user?.email ?? null}
        />
      )}

      {tab === 'models' && <ModelManagementPanel adminPasscodeToken={adminPasscodeToken} />}

      {tab === 'users' && (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden overflow-x-auto">
          {!isAdmin ? (
            <div className="p-8 text-center text-xs text-slate-400">
              Sign in with a verified administrator Google account above to view all registered users and subscription statuses.
            </div>
          ) : (
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Name</th>
                  <th className="px-5 py-3 font-medium">Email</th>
                  <th className="px-5 py-3 font-medium">Subscription Status</th>
                  <th className="px-5 py-3 font-medium">Plan</th>
                  <th className="px-5 py-3 font-medium">Pending Airtm TX</th>
                  <th className="px-5 py-3 font-medium text-right">Usage</th>
                  <th className="px-5 py-3 font-medium text-right">Billing Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {userRows.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-5 py-8 text-center text-xs text-slate-500">
                      No registered users found.
                    </td>
                  </tr>
                ) : (
                  userRows.map(({ user: u, sub, pendingPayment, status }) => {
                    const effectivePlan = sub?.planId || u.plan;
                    const isPaid = effectivePlan === 'pro' || effectivePlan === 'business';
                    return (
                      <tr key={u.uid} className="hover:bg-[#0d172b]/60">
                        <td className="px-5 py-3 text-slate-100">{u.displayName}</td>
                        <td className="px-5 py-3 text-xs font-mono text-slate-300">{u.email}</td>
                        <td className="px-5 py-3">
                          <AccountStatusText status={status} />
                        </td>
                        <td className="px-5 py-3 text-xs capitalize text-slate-300">
                          {effectivePlan}
                        </td>
                        <td className="px-5 py-3 text-xs font-mono text-amber-300">
                          {pendingPayment ? pendingPayment.transactionId : '—'}
                        </td>
                        <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-400 text-right">
                          {sub ? `${sub.scansUsedThisPeriod}/${sub.monthlyScanLimit}` : '—'}
                        </td>
                        <td className="px-5 py-3 text-right whitespace-nowrap">
                          {isPaid ? (
                            <button
                              type="button"
                              disabled={renewingUid === u.uid}
                              onClick={() => void handleRenewSubscription(u, sub)}
                              className="px-2.5 py-1 text-xs font-medium bg-[#0f1a2e] hover:bg-blue-600/20 border border-[#243859] hover:border-blue-500 text-blue-300 rounded cursor-pointer disabled:opacity-50"
                            >
                              {renewingUid === u.uid ? 'Resetting...' : 'Renew / Reset Quota'}
                            </button>
                          ) : (
                            <span className="text-[11px] text-slate-600">—</span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          )}
        </div>
      )}

      {tab === 'scans' && (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead>
              <tr className="border-b border-[#16243d] text-xs text-slate-400">
                <th className="px-5 py-3 font-medium">Type</th>
                <th className="px-5 py-3 font-medium">Target</th>
                <th className="px-5 py-3 font-medium">Risk</th>
                <th className="px-5 py-3 font-medium text-right">Created</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132138]">
              {scans.map((s) => (
                <tr key={s.id}>
                  <td className="px-5 py-3 text-xs text-slate-300">{scanTypeLabel(s.scanType)}</td>
                  <td className="px-5 py-3 text-xs font-mono text-white max-w-[280px] truncate">
                    {s.targetLabel}
                  </td>
                  <td className="px-5 py-3">
                    <RiskLabel level={s.riskLevel} />
                  </td>
                  <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-400 text-right">
                    {formatTimestamp(s.createdAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'audit' && (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead>
              <tr className="border-b border-[#16243d] text-xs text-slate-400">
                <th className="px-5 py-3 font-medium">Event</th>
                <th className="px-5 py-3 font-medium">Actor</th>
                <th className="px-5 py-3 font-medium">Details</th>
                <th className="px-5 py-3 font-medium text-right">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132138]">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="px-5 py-3 text-xs font-mono text-blue-300">{log.eventType}</td>
                  <td className="px-5 py-3 text-xs text-slate-300">{log.actorEmail}</td>
                  <td className="px-5 py-3 text-xs text-slate-400 max-w-[320px] truncate">
                    {log.details}
                  </td>
                  <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-400 text-right whitespace-nowrap">
                    {formatTimestamp(log.createdAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
