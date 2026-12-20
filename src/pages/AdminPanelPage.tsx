import { useEffect, useState } from 'react';
import { CheckCircle2, RefreshCw, ShieldAlert, ShieldCheck, XCircle, AlertTriangle } from 'lucide-react';
import type {
  IntegrationConfigStatus,
  IntegrationStatusState,
  ProviderHealthStatus,
} from '../../shared/types';
import { ModelManagementPanel } from '../components/ModelManagementPanel';
import { RiskLabel, scanTypeLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import {
  adminListAuditLogs,
  adminListProviderSettings,
  adminListScans,
  adminListSubscriptions,
  adminListUsers,
  adminSaveProviderSetting,
  formatTimestamp,
  type AuditLogDoc,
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

export function AdminPanelPage() {
  const { isAdmin, getIdToken } = useAuth();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [verifiedServerAdmin, setVerifiedServerAdmin] = useState(false);
  const [health, setHealth] = useState<ProviderHealthStatus | null>(null);
  const [integrations, setIntegrations] = useState<IntegrationConfigStatus[]>([]);
  const [users, setUsers] = useState<UserProfileDoc[]>([]);
  const [subscriptions, setSubscriptions] = useState<SubscriptionDoc[]>([]);
  const [scans, setScans] = useState<ScanDoc[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogDoc[]>([]);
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
  const [tab, setTab] = useState<'providers' | 'models' | 'users' | 'scans' | 'audit'>('providers');

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const token = await getIdToken();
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

      const [u, sub, sc, au, pr] = await Promise.all([
        adminListUsers(50),
        adminListSubscriptions(50),
        adminListScans(50),
        adminListAuditLogs(50),
        adminListProviderSettings(),
      ]);
      setUsers(u);
      setSubscriptions(sub);
      setScans(sc);
      setAuditLogs(au);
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
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load admin console.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    void loadAll();
  }, [isAdmin]);

  if (!isAdmin) {
    return (
      <div className="bg-[#0a1222] border border-red-800/60 rounded-lg p-10 text-center max-w-lg mx-auto my-12 space-y-3">
        <ShieldAlert className="w-8 h-8 text-red-400 mx-auto" />
        <h1 className="text-xl font-semibold text-white">Access Restricted</h1>
        <p className="text-sm text-slate-400">
          Administrator privileges are verified server-side against signed Firebase identity tokens
          and trusted role records. Admin configuration is never exposed to clients.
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

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-emerald-400 mb-1">
            <ShieldCheck className="w-4 h-4" />
            <span>{verifiedServerAdmin ? 'Server-Verified Admin Session' : 'Checking Role...'}</span>
          </div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">Admin Console</h1>
          <p className="text-sm text-slate-400 mt-1">
            Monitor accounts, integration configuration status, scan statistics, and immutable audit logs.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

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

      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Registered Users</p>
          <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-2">
            {loading ? '—' : users.length}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Total Platform Scans</p>
          <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-2">
            {loading ? '—' : scans.length}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Audit Events Recorded</p>
          <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-2">
            {loading ? '—' : auditLogs.length}
          </p>
        </div>
      </div>

      {/* Segmented Tabs */}
      <div className="inline-flex flex-wrap bg-[#070e1c] border border-[#1e304d] rounded-md p-1 gap-1">
        {(
          [
            { id: 'providers', label: 'Integration Status' },
            { id: 'models', label: 'Model Management' },
            { id: 'users', label: 'Users & Plans' },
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

      {tab === 'models' && <ModelManagementPanel />}

      {tab === 'users' && (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead>
              <tr className="border-b border-[#16243d] text-xs text-slate-400">
                <th className="px-5 py-3 font-medium">Name</th>
                <th className="px-5 py-3 font-medium">Email</th>
                <th className="px-5 py-3 font-medium">Role</th>
                <th className="px-5 py-3 font-medium">Plan</th>
                <th className="px-5 py-3 font-medium text-right">Usage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#132138]">
              {users.map((u) => {
                const sub = subscriptions.find((s) => s.ownerId === u.uid);
                return (
                  <tr key={u.uid}>
                    <td className="px-5 py-3 text-slate-100">{u.displayName}</td>
                    <td className="px-5 py-3 text-xs font-mono text-slate-300">{u.email}</td>
                    <td className="px-5 py-3 text-xs uppercase text-slate-300">{u.role}</td>
                    <td className="px-5 py-3 text-xs capitalize text-blue-300">
                      {sub?.planId || u.plan}
                    </td>
                    <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-400 text-right">
                      {sub ? `${sub.scansUsedThisPeriod}/${sub.monthlyScanLimit}` : '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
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
