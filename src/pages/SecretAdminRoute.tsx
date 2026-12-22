import React, { useEffect, useState } from 'react';
import { Lock } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { AdminPanelPage } from './AdminPanelPage';

interface PasscodeStatus {
  envConfigured: boolean;
  policySatisfied: boolean;
  authenticated: boolean;
}

export function SecretAdminRoute({ onExitToSite }: { onExitToSite: () => void }) {
  const { user, isAdmin, signInWithGoogle } = useAuth();
  // Kept strictly in React memory — never stored in localStorage or sessionStorage
  const [passcodeToken, setPasscodeToken] = useState<string | null>(null);
  const [status, setStatus] = useState<PasscodeStatus | null>(null);
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadStatus = async () => {
    try {
      const res = await fetch('/api/admin/passcode/status');
      if (!res.ok) return;
      const data = (await res.json()) as PasscodeStatus;
      setStatus(data);
    } catch {
      setError('Unable to reach server authentication status.');
    }
  };

  useEffect(() => {
    void loadStatus();
  }, []);

  if (isAdmin || passcodeToken) {
    return (
      <div className="min-h-screen bg-[#050a14] text-slate-100 px-4 lg:px-8 py-8">
        <div className="max-w-[1400px] mx-auto">
          <AdminPanelPage
            adminPasscodeToken={passcodeToken}
            onExitToSite={onExitToSite}
            onLockPasscode={
              passcodeToken
                ? () => {
                    void fetch('/api/admin/passcode/logout', { method: 'POST' });
                    setPasscodeToken(null);
                    setPassword('');
                  }
                : undefined
            }
          />
        </div>
      </div>
    );
  }

  const passcodeEnabled = Boolean(status?.envConfigured && status?.policySatisfied);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!passcodeEnabled) {
      setError(
        'Admin passcode sign-in is disabled until a predefined ADMIN_PANEL_PASSWORD (12+ characters) is configured on the server.',
      );
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/admin/passcode/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      const data = (await res.json()) as { token?: string; error?: string };
      if (!res.ok || !data.token) {
        throw new Error(data.error || 'Authentication failed.');
      }
      setPasscodeToken(data.token);
      setPassword('');
      await loadStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to verify admin password.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#050a14] text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-[#0a1222] border border-[#1a2b47] rounded-xl p-8 space-y-6">
        <div className="space-y-2 text-center">
          <div className="w-11 h-11 rounded-lg bg-blue-600/15 border border-blue-500/40 flex items-center justify-center mx-auto">
            <Lock className="w-5 h-5 text-blue-400" />
          </div>
          <h1 className="text-xl font-semibold text-white">Restricted Admin Access</h1>
          <p className="text-xs text-slate-400 leading-relaxed">
            Sign in with a verified administrator Google account to manage users, payments, and
            security controls.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void signInWithGoogle()}
          className="w-full py-2.5 px-4 text-sm font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors cursor-pointer"
        >
          Sign in with Google
        </button>

        {user && !isAdmin && (
          <p className="text-[11px] text-amber-300 text-center">
            Signed in as <span className="font-mono">{user.email}</span> (not an authorized
            administrator). Switch to a verified administrator Google account above.
          </p>
        )}

        <div className="border-t border-[#16243d] pt-5 space-y-4">
          {status !== null && !passcodeEnabled ? (
            <div className="text-xs p-3.5 rounded-md bg-[#070e1c] border border-[#243859] text-slate-400 leading-relaxed">
              {status.envConfigured
                ? 'Passcode sign-in is disabled because ADMIN_PANEL_PASSWORD does not meet the minimum length requirement (12+ characters, non-placeholder).'
                : 'Passcode sign-in is disabled. Set a predefined ADMIN_PANEL_PASSWORD (12+ characters) in server environment variables to enable it.'}
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-3.5">
              <div>
                <label
                  htmlFor="secret-admin-password"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Server Admin Password
                </label>
                <input
                  id="secret-admin-password"
                  type="password"
                  required
                  minLength={1}
                  maxLength={128}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter predefined ADMIN_PANEL_PASSWORD"
                  className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
                />
              </div>

              {error && (
                <div className="text-xs p-3 rounded-md bg-red-950/40 border border-red-800/70 text-red-300">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting || status === null}
                className="w-full py-2.5 px-4 text-sm font-medium bg-[#122038] hover:bg-[#1a2e50] disabled:opacity-50 text-slate-100 border border-[#243859] rounded-md transition-colors cursor-pointer"
              >
                {submitting ? 'Verifying...' : 'Unlock Admin Panel'}
              </button>
            </form>
          )}
        </div>

        <button
          type="button"
          onClick={onExitToSite}
          className="block mx-auto text-xs text-slate-400 hover:text-white cursor-pointer"
        >
          Return to CyberGuard AI
        </button>
      </div>
    </div>
  );
}
