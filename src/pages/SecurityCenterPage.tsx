import React, { useEffect, useState } from 'react';
import {
  Building2,
  ClipboardCheck,
  Copy,
  KeyRound,
  MonitorSmartphone,
  ShieldCheck,
  Trash2,
  UserPlus,
} from 'lucide-react';
import {
  ALL_API_KEY_SCOPES,
  ALL_ORG_ROLES,
  type ApiKeyScope,
  type OrgRole,
} from '../../shared/enterpriseSecurity';
import { useAuth } from '../contexts/AuthContext';

type SecurityTab = 'mfa' | 'sessions' | 'api-keys' | 'orgs' | 'audit';

interface SecurityOverviewResponse {
  mfa: {
    enrolled: boolean;
    enabled: boolean;
    recoveryCodesRemaining: number;
    enrolledAt: string | null;
  };
  activeSessions: number;
  activeApiKeys: number;
  organizationsCount: number;
  recentAuditCount: number;
  mfaEncryptionEnvConfigured: boolean;
}

interface SessionItem {
  sessionId: string;
  uid: string;
  userAgent: string;
  maskedIp: string;
  createdAt: string;
  lastSeenAt: string;
  revoked: boolean;
  revokedAt: string | null;
}

interface ApiKeyItem {
  keyId: string;
  uid: string;
  label: string;
  prefix: string;
  scopes: ApiKeyScope[];
  status: 'active' | 'revoked';
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
}

interface OrgMember {
  uid: string;
  email: string;
  role: OrgRole;
  addedAt: string;
  addedByUid: string;
}

interface OrgView {
  orgId: string;
  name: string;
  ownerUid: string;
  createdAt: string;
  myRole: OrgRole;
  members: OrgMember[];
}

interface AuditEntry {
  id: string;
  actorUid: string;
  actorEmail: string;
  action: string;
  resource: string;
  outcome: 'allowed' | 'denied';
  detail: string;
  timestamp: string;
}

const SESSION_STORAGE_KEY = 'cyberguard_active_session_id';

export function SecurityCenterPage() {
  const { user, getIdToken } = useAuth();
  const [tab, setTab] = useState<SecurityTab>('mfa');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [overview, setOverview] = useState<SecurityOverviewResponse | null>(null);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [orgs, setOrgs] = useState<OrgView[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);

  // MFA state
  const [enrollData, setEnrollData] = useState<{
    secret: string;
    otpauthUri: string;
    recoveryCodes: string[];
  } | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaBusy, setMfaBusy] = useState(false);

  // Active session id stored per browser tab
  const [currentSessionId, setCurrentSessionId] = useState<string>(() =>
    typeof window !== 'undefined' ? window.sessionStorage.getItem(SESSION_STORAGE_KEY) || '' : '',
  );

  // API key form
  const [newKeyLabel, setNewKeyLabel] = useState('');
  const [newKeyScopes, setNewKeyScopes] = useState<ApiKeyScope[]>(['scan:url', 'threat_intel:lookup']);
  const [newKeyExpiryDays, setNewKeyExpiryDays] = useState<string>('90');
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [keyBusy, setKeyBusy] = useState(false);

  // Org form
  const [newOrgName, setNewOrgName] = useState('');
  const [inviteInputs, setInviteInputs] = useState<
    Record<string, { targetUid: string; targetEmail: string; role: OrgRole }>
  >({});
  const [orgBusy, setOrgBusy] = useState(false);

  const authedFetch = async (url: string, init: RequestInit = {}) => {
    const token = await getIdToken();
    const headers: Record<string, string> = {
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers as Record<string, string> | undefined),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(currentSessionId ? { 'X-CyberGuard-Session': currentSessionId } : {}),
    };
    return fetch(url, { ...init, headers });
  };

  const loadAll = async () => {
    if (!user) return;
    setLoading(true);
    setError(null);
    try {
      const [ovRes, sesRes, keyRes, orgRes, audRes] = await Promise.all([
        authedFetch('/api/security/overview'),
        authedFetch('/api/security/sessions'),
        authedFetch('/api/security/api-keys'),
        authedFetch('/api/orgs'),
        authedFetch('/api/security/audit-logs'),
      ]);
      const [ov, ses, keys, orgData, aud] = await Promise.all([
        ovRes.json(),
        sesRes.json(),
        keyRes.json(),
        orgRes.json(),
        audRes.json(),
      ]);
      if (!ovRes.ok) throw new Error(ov.error || 'Unable to load security overview.');
      setOverview(ov);
      if (sesRes.ok) setSessions(Array.isArray(ses.sessions) ? ses.sessions : []);
      if (keyRes.ok) setApiKeys(Array.isArray(keys.keys) ? keys.keys : []);
      if (orgRes.ok) setOrgs(Array.isArray(orgData.organizations) ? orgData.organizations : []);
      if (audRes.ok) setAuditLogs(Array.isArray(aud.logs) ? aud.logs : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load enterprise security state.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, [user?.uid]);

  const copyText = async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(label);
      window.setTimeout(() => setCopiedId((prev) => (prev === label ? null : prev)), 2000);
    } catch {
      setError('Clipboard access denied by browser.');
    }
  };

  // ── MFA Handlers ──────────────────────────────────────────────────────────
  const handleEnrollMfa = async () => {
    setMfaBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch('/api/security/mfa/enroll', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to start MFA enrollment.');
      setEnrollData(data);
      setNotice('MFA secret generated. Add it to your authenticator app and confirm with a 6-digit code.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA enrollment error.');
    } finally {
      setMfaBusy(false);
    }
  };

  const handleVerifyMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaCode.trim()) return;
    setMfaBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch('/api/security/mfa/verify', {
        method: 'POST',
        body: JSON.stringify({ code: mfaCode.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Verification failed.');
      setMfaCode('');
      setEnrollData(null);
      setNotice(
        data.usedRecoveryCode
          ? 'Verified using a single-use recovery code.'
          : 'TOTP MFA verified and active for your account.',
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA verification error.');
    } finally {
      setMfaBusy(false);
    }
  };

  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaCode.trim()) return;
    setMfaBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch('/api/security/mfa/disable', {
        method: 'POST',
        body: JSON.stringify({ code: mfaCode.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to disable MFA.');
      setMfaCode('');
      setNotice('MFA has been disabled.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to disable MFA.');
    } finally {
      setMfaBusy(false);
    }
  };

  // ── Session Handlers ──────────────────────────────────────────────────────
  const handleRegisterCurrentSession = async () => {
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch('/api/security/sessions/register', {
        method: 'POST',
        body: JSON.stringify({ sessionId: currentSessionId || undefined }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to register session.');
      const sid = String(data.session?.sessionId || '');
      if (sid) {
        setCurrentSessionId(sid);
        window.sessionStorage.setItem(SESSION_STORAGE_KEY, sid);
      }
      setNotice('Current browser session registered and tracked.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to register session.');
    }
  };

  const handleRevokeSession = async (sessionId?: string, revokeOthers = false) => {
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch('/api/security/sessions/revoke', {
        method: 'POST',
        body: JSON.stringify({
          sessionId,
          revokeOthers,
          keepSessionId: currentSessionId || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to revoke session.');
      setNotice(
        revokeOthers
          ? `Revoked ${data.revokedCount ?? 0} other active session(s).`
          : 'Session revoked.',
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke session.');
    }
  };

  // ── API Key Handlers ──────────────────────────────────────────────────────
  const toggleScope = (scope: ApiKeyScope) => {
    setNewKeyScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const handleCreateApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKeyLabel.trim() || newKeyScopes.length === 0) return;
    setKeyBusy(true);
    setError(null);
    setNotice(null);
    setRevealedKey(null);
    try {
      const daysNum = Number(newKeyExpiryDays);
      const res = await authedFetch('/api/security/api-keys', {
        method: 'POST',
        body: JSON.stringify({
          label: newKeyLabel.trim(),
          scopes: newKeyScopes,
          ...(Number.isFinite(daysNum) && daysNum > 0 ? { expiresInDays: Math.min(365, Math.round(daysNum)) } : {}),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to create API key.');
      setRevealedKey(data.plaintextKey || null);
      setNewKeyLabel('');
      setNotice('Scoped API key created. Copy the secret now — only its SHA-256 hash is stored.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API key creation failed.');
    } finally {
      setKeyBusy(false);
    }
  };

  const handleRevokeApiKey = async (keyId: string) => {
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch(`/api/security/api-keys/${encodeURIComponent(keyId)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to revoke API key.');
      setNotice('API key revoked immediately.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API key revocation failed.');
    }
  };

  // ── Organization RBAC Handlers ────────────────────────────────────────────
  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newOrgName.trim().length < 2) return;
    setOrgBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch('/api/orgs', {
        method: 'POST',
        body: JSON.stringify({ name: newOrgName.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to create organization.');
      setNewOrgName('');
      setNotice(`Organization "${data.org?.name || ''}" created with you as Owner.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create organization.');
    } finally {
      setOrgBusy(false);
    }
  };

  const handleInviteMember = async (orgId: string) => {
    const draft = inviteInputs[orgId];
    if (!draft || !draft.targetUid.trim() || !draft.targetEmail.trim()) return;
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch(`/api/orgs/${encodeURIComponent(orgId)}/members`, {
        method: 'POST',
        body: JSON.stringify({
          targetUid: draft.targetUid.trim(),
          targetEmail: draft.targetEmail.trim(),
          role: draft.role || 'viewer',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to add member.');
      setInviteInputs((prev) => ({
        ...prev,
        [orgId]: { targetUid: '', targetEmail: '', role: 'viewer' },
      }));
      setNotice('Member added with enforced RBAC permissions.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to add member.');
    }
  };

  const handleUpdateRole = async (orgId: string, uid: string, role: OrgRole) => {
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch(
        `/api/orgs/${encodeURIComponent(orgId)}/members/${encodeURIComponent(uid)}`,
        {
          method: 'PATCH',
          body: JSON.stringify({ role }),
        },
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to update role.');
      setNotice(`Updated member role to ${role}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Role update failed.');
    }
  };

  const handleRemoveMember = async (orgId: string, uid: string) => {
    setError(null);
    setNotice(null);
    try {
      const res = await authedFetch(
        `/api/orgs/${encodeURIComponent(orgId)}/members/${encodeURIComponent(uid)}`,
        { method: 'DELETE' },
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to remove member.');
      setNotice('Member removed from organization.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Member removal failed.');
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">
          Enterprise Security Center
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Configure TOTP MFA, manage active sessions, issue scoped SHA-256 API keys, control
          organization RBAC roles, and inspect redacted security audit logs.
        </p>
      </div>

      {/* KPI Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">MFA Status</p>
          <p
            className={`text-lg font-semibold mt-2 ${
              overview?.mfa.enabled ? 'text-emerald-400' : 'text-amber-300'
            }`}
          >
            {loading ? '—' : overview?.mfa.enabled ? 'Enabled' : overview?.mfa.enrolled ? 'Pending Verify' : 'Not Enrolled'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Active Sessions</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-white mt-1.5">
            {loading ? '—' : overview?.activeSessions ?? 0}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Active API Keys</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-white mt-1.5">
            {loading ? '—' : overview?.activeApiKeys ?? 0}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5">
          <p className="text-xs text-slate-400">Organizations</p>
          <p className="text-2xl font-semibold font-mono tabular-nums text-white mt-1.5">
            {loading ? '—' : overview?.organizationsCount ?? 0}
          </p>
        </div>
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

      {/* Segmented Tabs */}
      <div className="inline-flex flex-wrap bg-[#070e1c] border border-[#1e304d] rounded-md p-1 gap-1">
        {(
          [
            { id: 'mfa', label: 'TOTP MFA' },
            { id: 'sessions', label: 'Active Sessions' },
            { id: 'api-keys', label: 'Scoped API Keys' },
            { id: 'orgs', label: 'Organizations & RBAC' },
            { id: 'audit', label: 'Security Audit Log' },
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

      {/* ── MFA TAB ── */}
      {tab === 'mfa' && (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-white font-semibold">
                <ShieldCheck className="w-4 h-4 text-blue-400" />
                <h2>Authenticator App (RFC 6238 TOTP)</h2>
              </div>
              <p className="text-xs text-slate-400">
                Secrets are sealed with AES-256-GCM. Recovery codes are single-use and stored as
                SHA-256 digests only.
              </p>
            </div>
            <span className="text-xs text-slate-400">
              Key env:{' '}
              <span
                className={
                  overview?.mfaEncryptionEnvConfigured ? 'text-emerald-400' : 'text-amber-300'
                }
              >
                {overview?.mfaEncryptionEnvConfigured
                  ? 'MFA_ENCRYPTION_KEY configured'
                  : 'Ephemeral session key'}
              </span>
            </span>
          </div>

          {!overview?.mfa.enabled && !enrollData && (
            <button
              type="button"
              disabled={mfaBusy}
              onClick={() => void handleEnrollMfa()}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
            >
              {mfaBusy ? 'Generating...' : 'Begin MFA Enrollment'}
            </button>
          )}

          {enrollData && (
            <div className="space-y-4 bg-[#050a14] border border-[#243859] rounded-md p-5 text-xs">
              <div className="space-y-1">
                <p className="text-slate-300 font-medium">Base32 Setup Secret</p>
                <div className="flex items-center gap-2 flex-wrap">
                  <code className="px-2.5 py-1.5 bg-[#0a1222] border border-[#1a2b47] rounded font-mono text-white">
                    {enrollData.secret}
                  </code>
                  <button
                    type="button"
                    onClick={() => void copyText('mfa-secret', enrollData.secret)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 bg-[#0f1a2e] border border-[#243859] rounded text-slate-200 cursor-pointer"
                  >
                    {copiedId === 'mfa-secret' ? <ClipboardCheck className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedId === 'mfa-secret' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              </div>
              <div className="space-y-1">
                <p className="text-slate-300 font-medium">otpauth:// Provisioning URI</p>
                <p className="font-mono text-[11px] text-slate-400 break-all">
                  {enrollData.otpauthUri}
                </p>
              </div>
              <div className="space-y-1.5">
                <p className="text-amber-300 font-medium">
                  One-Time Recovery Codes (store securely — shown once)
                </p>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-[11px]">
                  {enrollData.recoveryCodes.map((rc) => (
                    <span
                      key={rc}
                      className="px-2.5 py-1 bg-[#0a1222] border border-[#1a2b47] rounded text-slate-200 text-center"
                    >
                      {rc}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          )}

          {(overview?.mfa.enrolled || enrollData) && (
            <form
              onSubmit={overview?.mfa.enabled ? handleDisableMfa : handleVerifyMfa}
              className="flex flex-wrap items-end gap-3 pt-2"
            >
              <div>
                <label className="block text-xs text-slate-400 mb-1">
                  {overview?.mfa.enabled
                    ? 'Enter 6-digit TOTP or recovery code to disable MFA'
                    : 'Enter 6-digit code from authenticator app to activate MFA'}
                </label>
                <input
                  type="text"
                  required
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="123456"
                  maxLength={20}
                  className="w-56 px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm font-mono text-white"
                />
              </div>
              <button
                type="submit"
                disabled={mfaBusy}
                className={`px-4 py-2 text-xs font-medium rounded-md cursor-pointer disabled:opacity-50 ${
                  overview?.mfa.enabled
                    ? 'bg-red-900/60 hover:bg-red-800/80 border border-red-700/60 text-red-100'
                    : 'bg-emerald-600 hover:bg-emerald-500 text-white'
                }`}
              >
                {overview?.mfa.enabled ? 'Disable MFA' : 'Verify & Activate'}
              </button>
              {overview?.mfa.enabled && (
                <span className="text-xs text-slate-400">
                  Recovery codes remaining: {overview.mfa.recoveryCodesRemaining}
                </span>
              )}
            </form>
          )}
        </div>
      )}

      {/* ── SESSIONS TAB ── */}
      {tab === 'sessions' && (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-white font-semibold">
                <MonitorSmartphone className="w-4 h-4 text-blue-400" />
                <h2>Session Registry &amp; Revocation</h2>
              </div>
              <p className="text-xs text-slate-400">
                Revoked session IDs are rejected immediately by protected server endpoints when
                passed via <span className="font-mono text-slate-200">X-CyberGuard-Session</span>.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void handleRegisterCurrentSession()}
                className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
              >
                Register Current Session
              </button>
              {sessions.filter((s) => !s.revoked).length > 1 && (
                <button
                  type="button"
                  onClick={() => void handleRevokeSession(undefined, true)}
                  className="px-3.5 py-2 text-xs font-medium bg-red-900/50 hover:bg-red-800/70 border border-red-700/60 text-red-200 rounded-md cursor-pointer"
                >
                  Revoke Other Sessions
                </button>
              )}
            </div>
          </div>

          {sessions.length === 0 ? (
            <p className="text-xs text-slate-500">
              No sessions registered yet. Click &ldquo;Register Current Session&rdquo; to track this
              browser tab.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead>
                  <tr className="border-b border-[#16243d] text-xs text-slate-400">
                    <th className="py-2.5 pr-4 font-medium">Session ID</th>
                    <th className="py-2.5 pr-4 font-medium">Client</th>
                    <th className="py-2.5 pr-4 font-medium">Masked IP</th>
                    <th className="py-2.5 pr-4 font-medium">Status</th>
                    <th className="py-2.5 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#132138] text-xs">
                  {sessions.map((s) => {
                    const isCurrent = s.sessionId === currentSessionId;
                    return (
                      <tr key={s.sessionId}>
                        <td className="py-3 pr-4 font-mono text-slate-200 whitespace-nowrap">
                          {s.sessionId.slice(0, 12)}…
                          {isCurrent && <span className="ml-2 text-blue-400">(this tab)</span>}
                        </td>
                        <td className="py-3 pr-4 text-slate-400 max-w-xs truncate">{s.userAgent}</td>
                        <td className="py-3 pr-4 font-mono text-slate-300 whitespace-nowrap">
                          {s.maskedIp}
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap">
                          <span className={s.revoked ? 'text-red-400' : 'text-emerald-400'}>
                            {s.revoked ? 'Revoked' : 'Active'}
                          </span>
                        </td>
                        <td className="py-3 text-right">
                          {!s.revoked && (
                            <button
                              type="button"
                              onClick={() => void handleRevokeSession(s.sessionId, false)}
                              className="text-red-300 hover:text-red-200 underline cursor-pointer"
                            >
                              Revoke
                            </button>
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

      {/* ── API KEYS TAB ── */}
      {tab === 'api-keys' && (
        <div className="space-y-6">
          <form
            onSubmit={handleCreateApiKey}
            className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-4"
          >
            <div className="flex items-center gap-2 text-white font-semibold">
              <KeyRound className="w-4 h-4 text-blue-400" />
              <h2>Create Scoped API Key</h2>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="md:col-span-2">
                <label className="block text-xs text-slate-400 mb-1">Key Label</label>
                <input
                  type="text"
                  required
                  maxLength={80}
                  value={newKeyLabel}
                  onChange={(e) => setNewKeyLabel(e.target.value)}
                  placeholder="e.g., SOC CI Pipeline"
                  className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Expires In (Days)</label>
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={newKeyExpiryDays}
                  onChange={(e) => setNewKeyExpiryDays(e.target.value)}
                  className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm font-mono text-white"
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <p className="text-xs text-slate-400">Least-Privilege Scopes</p>
              <div className="flex flex-wrap gap-2">
                {ALL_API_KEY_SCOPES.map((scope) => {
                  const active = newKeyScopes.includes(scope);
                  return (
                    <button
                      key={scope}
                      type="button"
                      onClick={() => toggleScope(scope)}
                      className={`px-3 py-1.5 text-xs font-mono rounded border cursor-pointer ${
                        active
                          ? 'bg-blue-600/20 border-blue-500 text-blue-200'
                          : 'bg-[#050a14] border-[#243859] text-slate-400'
                      }`}
                    >
                      {scope}
                    </button>
                  );
                })}
              </div>
            </div>
            <button
              type="submit"
              disabled={keyBusy || newKeyScopes.length === 0}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
            >
              {keyBusy ? 'Issuing Key...' : 'Generate API Key'}
            </button>

            {revealedKey && (
              <div className="p-4 bg-amber-950/35 border border-amber-700/70 rounded-md space-y-2 text-xs">
                <p className="text-amber-200 font-medium">
                  Copy this API key now. It will never be displayed again.
                </p>
                <div className="flex items-center gap-2 flex-wrap">
                  <code className="px-3 py-1.5 bg-[#050a14] border border-[#243859] rounded font-mono text-white break-all">
                    {revealedKey}
                  </code>
                  <button
                    type="button"
                    onClick={() => void copyText('new-api-key', revealedKey)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 bg-[#0f1a2e] border border-[#243859] rounded text-slate-200 cursor-pointer"
                  >
                    {copiedId === 'new-api-key' ? (
                      <ClipboardCheck className="w-3.5 h-3.5" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>{copiedId === 'new-api-key' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              </div>
            )}
          </form>

          <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead>
                  <tr className="border-b border-[#16243d] text-xs text-slate-400">
                    <th className="px-5 py-3 font-medium">Label</th>
                    <th className="px-5 py-3 font-medium">Prefix</th>
                    <th className="px-5 py-3 font-medium">Scopes</th>
                    <th className="px-5 py-3 font-medium">Status</th>
                    <th className="px-5 py-3 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#132138] text-xs">
                  {apiKeys.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-5 py-6 text-center text-slate-500">
                        No API keys issued yet.
                      </td>
                    </tr>
                  ) : (
                    apiKeys.map((k) => (
                      <tr key={k.keyId}>
                        <td className="px-5 py-3 text-slate-100">{k.label}</td>
                        <td className="px-5 py-3 font-mono text-slate-300">{k.prefix}…</td>
                        <td className="px-5 py-3 font-mono text-[11px] text-slate-400">
                          {k.scopes.join(', ')}
                        </td>
                        <td className="px-5 py-3">
                          <span className={k.status === 'active' ? 'text-emerald-400' : 'text-red-400'}>
                            {k.status === 'active' ? 'Active' : 'Revoked'}
                          </span>
                        </td>
                        <td className="px-5 py-3 text-right">
                          {k.status === 'active' && (
                            <button
                              type="button"
                              onClick={() => void handleRevokeApiKey(k.keyId)}
                              className="inline-flex items-center gap-1 text-red-300 hover:text-red-200 cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                              <span>Revoke</span>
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
        </div>
      )}

      {/* ── ORGANIZATIONS & RBAC TAB ── */}
      {tab === 'orgs' && (
        <div className="space-y-6">
          <form
            onSubmit={handleCreateOrg}
            className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 flex flex-wrap items-end gap-3"
          >
            <div className="flex-1 min-w-[220px]">
              <label className="block text-xs text-slate-400 mb-1">Create Organization Workspace</label>
              <input
                type="text"
                required
                minLength={2}
                maxLength={120}
                value={newOrgName}
                onChange={(e) => setNewOrgName(e.target.value)}
                placeholder="e.g., Northwind SOC Team"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
              />
            </div>
            <button
              type="submit"
              disabled={orgBusy}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
            >
              {orgBusy ? 'Creating...' : 'Create Organization'}
            </button>
          </form>

          {orgs.length === 0 ? (
            <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-8 text-center text-xs text-slate-500">
              <Building2 className="w-7 h-7 text-slate-600 mx-auto mb-2" />
              No organizations yet. Create one above to manage role-based team access.
            </div>
          ) : (
            orgs.map((org) => {
              const canManage = org.myRole === 'owner' || org.myRole === 'admin';
              const draft = inviteInputs[org.orgId] || {
                targetUid: '',
                targetEmail: '',
                role: 'viewer' as OrgRole,
              };
              return (
                <div
                  key={org.orgId}
                  className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#16243d]">
                    <div>
                      <h3 className="text-base font-semibold text-white">{org.name}</h3>
                      <p className="text-xs font-mono text-slate-500">{org.orgId}</p>
                    </div>
                    <span className="text-xs text-blue-300 capitalize">
                      Your role: {org.myRole}
                    </span>
                  </div>

                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left">
                      <thead>
                        <tr className="border-b border-[#16243d] text-slate-400">
                          <th className="py-2 pr-4 font-medium">Member Email</th>
                          <th className="py-2 pr-4 font-medium">UID</th>
                          <th className="py-2 pr-4 font-medium">Role</th>
                          <th className="py-2 text-right font-medium">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#132138]">
                        {org.members.map((m) => (
                          <tr key={m.uid}>
                            <td className="py-2.5 pr-4 text-slate-200">{m.email}</td>
                            <td className="py-2.5 pr-4 font-mono text-slate-400">{m.uid}</td>
                            <td className="py-2.5 pr-4">
                              {canManage ? (
                                <select
                                  value={m.role}
                                  onChange={(e) =>
                                    void handleUpdateRole(
                                      org.orgId,
                                      m.uid,
                                      e.target.value as OrgRole,
                                    )
                                  }
                                  className="px-2 py-1 bg-[#050a14] border border-[#243859] rounded text-xs text-white capitalize"
                                >
                                  {ALL_ORG_ROLES.map((r) => (
                                    <option key={r} value={r}>
                                      {r}
                                    </option>
                                  ))}
                                </select>
                              ) : (
                                <span className="capitalize text-slate-300">{m.role}</span>
                              )}
                            </td>
                            <td className="py-2.5 text-right">
                              {canManage && (
                                <button
                                  type="button"
                                  onClick={() => void handleRemoveMember(org.orgId, m.uid)}
                                  className="text-red-300 hover:text-red-200 underline cursor-pointer"
                                >
                                  Remove
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {canManage && (
                    <div className="pt-3 border-t border-[#16243d] grid grid-cols-1 md:grid-cols-4 gap-2">
                      <input
                        type="text"
                        placeholder="Member UID"
                        value={draft.targetUid}
                        onChange={(e) =>
                          setInviteInputs((prev) => ({
                            ...prev,
                            [org.orgId]: { ...draft, targetUid: e.target.value },
                          }))
                        }
                        className="px-3 py-1.5 bg-[#050a14] border border-[#243859] rounded text-xs text-white font-mono"
                      />
                      <input
                        type="email"
                        placeholder="member@company.com"
                        value={draft.targetEmail}
                        onChange={(e) =>
                          setInviteInputs((prev) => ({
                            ...prev,
                            [org.orgId]: { ...draft, targetEmail: e.target.value },
                          }))
                        }
                        className="px-3 py-1.5 bg-[#050a14] border border-[#243859] rounded text-xs text-white"
                      />
                      <select
                        value={draft.role}
                        onChange={(e) =>
                          setInviteInputs((prev) => ({
                            ...prev,
                            [org.orgId]: { ...draft, role: e.target.value as OrgRole },
                          }))
                        }
                        className="px-3 py-1.5 bg-[#050a14] border border-[#243859] rounded text-xs text-white capitalize"
                      >
                        {ALL_ORG_ROLES.filter((r) => org.myRole === 'owner' || r !== 'owner').map(
                          (r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ),
                        )}
                      </select>
                      <button
                        type="button"
                        onClick={() => void handleInviteMember(org.orgId)}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white rounded cursor-pointer"
                      >
                        <UserPlus className="w-3.5 h-3.5" />
                        <span>Add Member</span>
                      </button>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      )}

      {/* ── AUDIT LOGS TAB ── */}
      {tab === 'audit' && (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Action</th>
                  <th className="px-5 py-3 font-medium">Outcome</th>
                  <th className="px-5 py-3 font-medium">Detail</th>
                  <th className="px-5 py-3 font-medium text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138] text-xs">
                {auditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-5 py-8 text-center text-slate-500">
                      No enterprise security audit events recorded yet.
                    </td>
                  </tr>
                ) : (
                  auditLogs.map((entry) => (
                    <tr key={entry.id}>
                      <td className="px-5 py-3 font-mono text-blue-300 whitespace-nowrap">
                        {entry.action}
                      </td>
                      <td className="px-5 py-3 whitespace-nowrap">
                        <span
                          className={
                            entry.outcome === 'allowed' ? 'text-emerald-400' : 'text-red-400'
                          }
                        >
                          {entry.outcome}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-slate-300 max-w-md">{entry.detail}</td>
                      <td className="px-5 py-3 font-mono tabular-nums text-slate-400 text-right whitespace-nowrap">
                        {new Date(entry.timestamp).toLocaleString()}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
