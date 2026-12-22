import React, { useState } from 'react';
import type { PublicRoute } from '../components/PublicLayout';
import { useAuth } from '../contexts/AuthContext';

interface AuthPageProps {
  mode: 'login' | 'register' | 'reset-password';
  onNavigate: (route: PublicRoute | 'dashboard') => void;
}

export function AuthPage({ mode, onNavigate }: AuthPageProps) {
  const { signInWithGoogle, signInWithEmail, registerWithEmail, resetPassword } = useAuth();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleGoogle = async () => {
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      await signInWithGoogle();
      onNavigate('dashboard');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Google sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await signInWithEmail(email, password);
        onNavigate('dashboard');
      } else if (mode === 'register') {
        if (!name.trim()) {
          throw new Error('Please enter your full name.');
        }
        await registerWithEmail(name, email, password);
        onNavigate('dashboard');
      } else {
        await resetPassword(email);
        setNotice('Password reset instructions have been sent if an account matches that email.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-[calc(100vh-12rem)] flex items-center justify-center px-6 py-16">
      <div className="w-full max-w-md bg-[#0a1222] border border-[#1e304d] rounded-lg p-8">
        <div className="flex items-center gap-2.5 mb-6">
          <img
            src="/assets/aistudio/Cyber_guard_acccc523.jpg"
            alt="CyberGuard AI logo"
            className="w-8 h-8 rounded object-cover shrink-0"
          />
          <span className="text-base font-semibold text-white">CyberGuard AI</span>
        </div>

        <h1 className="text-2xl font-semibold text-white mb-2">
          {mode === 'login' && 'Sign in to your console'}
          {mode === 'register' && 'Create your workspace'}
          {mode === 'reset-password' && 'Reset your password'}
        </h1>
        <p className="text-sm text-slate-400 mb-6">
          {mode === 'login' && 'Access your scans, forensic reports, and threat indicators.'}
          {mode === 'register' && 'Start on the Free plan with 25 monthly scans and PDF export.'}
          {mode === 'reset-password' && 'Enter your account email to receive a reset link.'}
        </p>

        {mode !== 'reset-password' && (
          <>
            <button
              type="button"
              disabled={submitting}
              onClick={handleGoogle}
              className="w-full flex items-center justify-center gap-2.5 px-4 py-2.5 bg-white hover:bg-slate-100 text-slate-900 font-medium text-sm rounded-md transition-colors cursor-pointer disabled:opacity-60"
            >
              <svg className="w-4 h-4" viewBox="0 0 24 24" aria-hidden="true">
                <path
                  fill="#4285F4"
                  d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17z"
                />
                <path
                  fill="#34A853"
                  d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24z"
                />
                <path
                  fill="#FBBC05"
                  d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14z"
                />
                <path
                  fill="#EA4335"
                  d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96z"
                />
              </svg>
              <span>Continue with Google</span>
            </button>

            <div className="my-6 flex items-center gap-3 text-xs text-slate-500">
              <div className="h-px flex-1 bg-[#1e304d]" />
              <span>or use email</span>
              <div className="h-px flex-1 bg-[#1e304d]" />
            </div>
          </>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {mode === 'register' && (
            <div>
              <label htmlFor="auth-name" className="block text-sm font-medium text-slate-200 mb-1.5">
                Full Name
              </label>
              <input
                id="auth-name"
                type="text"
                required
                maxLength={120}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
                placeholder="Your name"
              />
            </div>
          )}

          <div>
            <label htmlFor="auth-email" className="block text-sm font-medium text-slate-200 mb-1.5">
              Email Address
            </label>
            <input
              id="auth-email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
              placeholder="analyst@company.com"
            />
          </div>

          {mode !== 'reset-password' && (
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="auth-password" className="block text-sm font-medium text-slate-200">
                  Password
                </label>
                {mode === 'login' && (
                  <button
                    type="button"
                    onClick={() => onNavigate('reset-password')}
                    className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
                  >
                    Forgot password?
                  </button>
                )}
              </div>
              <input
                id="auth-password"
                type="password"
                required
                minLength={6}
                autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
                placeholder="••••••••"
              />
            </div>
          )}

          {error && (
            <div className="text-sm p-3 rounded-md bg-red-950/40 border border-red-800/70 text-red-300">
              {error}
            </div>
          )}

          {notice && (
            <div className="text-sm p-3 rounded-md bg-emerald-950/40 border border-emerald-800/70 text-emerald-300">
              {notice}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white rounded-md transition-colors cursor-pointer"
          >
            {submitting
              ? 'Please wait...'
              : mode === 'login'
                ? 'Sign In'
                : mode === 'register'
                  ? 'Create Account'
                  : 'Send Reset Link'}
          </button>
        </form>

        <div className="mt-6 text-center text-sm text-slate-400">
          {mode === 'login' && (
            <>
              New to CyberGuard AI?{' '}
              <button
                type="button"
                onClick={() => onNavigate('register')}
                className="text-blue-400 hover:text-blue-300 font-medium cursor-pointer"
              >
                Create an account
              </button>
            </>
          )}
          {mode === 'register' && (
            <>
              Already have an account?{' '}
              <button
                type="button"
                onClick={() => onNavigate('login')}
                className="text-blue-400 hover:text-blue-300 font-medium cursor-pointer"
              >
                Sign in
              </button>
            </>
          )}
          {mode === 'reset-password' && (
            <button
              type="button"
              onClick={() => onNavigate('login')}
              className="text-blue-400 hover:text-blue-300 font-medium cursor-pointer"
            >
              Return to sign in
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
