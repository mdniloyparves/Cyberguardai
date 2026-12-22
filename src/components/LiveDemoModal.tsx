import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  Link2,
  MailWarning,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { IndicatorFinding, RiskLevel } from '../../shared/types';
import { useAuth } from '../contexts/AuthContext';
import type { PublicRoute } from './PublicLayout';
import { RiskLabel } from './RiskText';

interface DemoUrlScanResult {
  submittedUrl: string;
  syntaxValid: boolean;
  protocol: string;
  hostname: string;
  riskLevel: RiskLevel;
  indicators: IndicatorFinding[];
  recommendations: string[];
  sourceLabel?: string;
}

interface DemoPhishingResult {
  riskLevel: RiskLevel;
  summary: string;
  indicators: IndicatorFinding[];
  extractedUrls: Array<{
    url: string;
    hostname: string;
    riskLevel: RiskLevel;
    indicatorCount: number;
  }>;
  recommendations: string[];
  sourceLabel?: string;
}

const URL_PRESETS = [
  {
    label: 'Lookalike Login',
    url: 'http://secure-login-verify-account.example.invalid/update-password?session=reset',
  },
  {
    label: 'Credential (@) Trick',
    url: 'https://trusted-bank.com@198.51.100.42:8443/invoice.exe',
  },
  {
    label: 'Punycode Homograph',
    url: 'https://xn--pple-43d.example.invalid/signin',
  },
  {
    label: 'Standard HTTPS',
    url: 'https://example.org/security-overview',
  },
];

const PHISHING_PRESETS = [
  {
    label: 'Urgent Payroll Lure',
    content:
      'URGENT: Dear valued employee, your payroll direct deposit is suspended and expires today. Verify your account immediately or sign in below within 2 hours: http://payroll-verify-update.example.invalid/login',
  },
  {
    label: 'IT Password Reset',
    content:
      'Final notice: Please reset your password and confirm your one-time passcode to avoid your mailbox being locked. Do not share this email: https://secure-mail.example.invalid@198.51.100.12/auth',
  },
  {
    label: 'Normal Team Note',
    content:
      'Hi team, the quarterly architecture review is scheduled for Thursday at 10 AM. Notes will be posted on the internal portal after the meeting.',
  },
];

interface LiveDemoModalProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (route: PublicRoute | 'dashboard') => void;
}

export function LiveDemoModal({ open, onClose, onNavigate }: LiveDemoModalProps) {
  const { user } = useAuth();
  const [tab, setTab] = useState<'url' | 'phishing'>('url');
  const [urlInput, setUrlInput] = useState(URL_PRESETS[0].url);
  const [phishingInput, setPhishingInput] = useState(PHISHING_PRESETS[0].content);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [urlResult, setUrlResult] = useState<DemoUrlScanResult | null>(null);
  const [phishingResult, setPhishingResult] = useState<DemoPhishingResult | null>(null);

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

  const runUrlScan = async (targetUrl?: string) => {
    const value = (targetUrl ?? urlInput).trim();
    if (!value) {
      setError('Enter a URL to inspect.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/demo/url-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: value }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Demo URL scan failed.');
      }
      setUrlResult(data as DemoUrlScanResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to run demo URL scan.');
    } finally {
      setLoading(false);
    }
  };

  const runPhishingScan = async (targetText?: string) => {
    const value = (targetText ?? phishingInput).trim();
    if (value.length < 10) {
      setError('Enter at least 10 characters of sample message text.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/demo/phishing-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: value }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Demo phishing triage failed.');
      }
      setPhishingResult(data as DemoPhishingResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to run demo phishing scan.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="demo-modal-title"
    >
      <div
        className="w-full max-w-2xl max-h-[90vh] overflow-y-auto bg-[#0a1222] border border-[#243859] rounded-lg text-slate-100 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 p-6 border-b border-[#16243d]">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-cyan-400 text-xs font-medium">
              <ShieldCheck className="w-4 h-4" />
              <span>Interactive Sandbox · No Sign-Up Required</span>
            </div>
            <h2 id="demo-modal-title" className="text-xl font-semibold text-white">
              Try CyberGuard AI Live Demo
            </h2>
            <p className="text-xs text-slate-400">
              Test static zero-SSRF URL triage or rule-based phishing message checks right now.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close live demo modal"
            className="p-1.5 text-slate-400 hover:text-white rounded-md hover:bg-[#16243d] cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tabs */}
        <div className="px-6 pt-4 border-b border-[#16243d] flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setTab('url');
              setError(null);
            }}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
              tab === 'url'
                ? 'text-white border-cyan-400'
                : 'text-slate-400 border-transparent hover:text-slate-200'
            }`}
          >
            <Link2 className="w-3.5 h-3.5" />
            <span>URL Scanner</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('phishing');
              setError(null);
            }}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
              tab === 'phishing'
                ? 'text-white border-cyan-400'
                : 'text-slate-400 border-transparent hover:text-slate-200'
            }`}
          >
            <MailWarning className="w-3.5 h-3.5" />
            <span>Phishing Message</span>
          </button>
        </div>

        <div className="p-6 space-y-5">
          {tab === 'url' ? (
            <>
              <div className="space-y-2">
                <p className="text-[11px] text-slate-400">Load a safe sample (RFC 2606):</p>
                <div className="flex flex-wrap gap-2">
                  {URL_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => {
                        setUrlInput(preset.url);
                        void runUrlScan(preset.url);
                      }}
                      className="px-2.5 py-1 text-xs text-slate-200 bg-[#070e1c] hover:bg-[#16243d] border border-[#243859] rounded cursor-pointer"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void runUrlScan();
                }}
                className="flex flex-col sm:flex-row gap-2.5"
              >
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.invalid/login"
                  aria-label="Sample URL to inspect"
                  className="flex-1 px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-xs font-mono text-white focus:outline-none focus:border-cyan-400"
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="px-5 py-2.5 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-md whitespace-nowrap cursor-pointer"
                >
                  {loading ? 'Scanning...' : 'Run Demo Scan'}
                </button>
              </form>

              {error && (
                <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
                  {error}
                </div>
              )}

              {urlResult && (
                <div className="bg-[#070e1c] border border-[#1a2b47] rounded-md p-4 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#16243d]">
                    <div className="min-w-0">
                      <p className="text-xs font-mono text-slate-200 truncate">
                        {urlResult.hostname || urlResult.submittedUrl}
                      </p>
                      <p className="text-[11px] text-slate-500 mt-0.5">
                        {urlResult.sourceLabel || 'Zero-SSRF Static Lexical Demo'}
                      </p>
                    </div>
                    <RiskLabel level={urlResult.riskLevel} />
                  </div>

                  <div className="divide-y divide-[#16243d] border border-[#16243d] rounded bg-[#050a14]">
                    {urlResult.indicators.map((ind, idx) => (
                      <div key={idx} className="p-3 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-slate-100">{ind.label}</span>
                          <span className="text-slate-400 capitalize">{ind.severity}</span>
                        </div>
                        <p className="text-slate-400 leading-relaxed">{ind.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          ) : (
            <>
              <div className="space-y-2">
                <p className="text-[11px] text-slate-400">Load a sample message:</p>
                <div className="flex flex-wrap gap-2">
                  {PHISHING_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() => {
                        setPhishingInput(preset.content);
                        void runPhishingScan(preset.content);
                      }}
                      className="px-2.5 py-1 text-xs text-slate-200 bg-[#070e1c] hover:bg-[#16243d] border border-[#243859] rounded cursor-pointer"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void runPhishingScan();
                }}
                className="space-y-3"
              >
                <textarea
                  rows={4}
                  value={phishingInput}
                  onChange={(e) => setPhishingInput(e.target.value)}
                  aria-label="Sample message text to inspect"
                  className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white focus:outline-none focus:border-cyan-400 resize-y"
                  placeholder="Paste a suspicious email or SMS message..."
                />
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={loading}
                    className="px-5 py-2.5 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
                  >
                    {loading ? 'Analyzing...' : 'Run Demo Phishing Check'}
                  </button>
                </div>
              </form>

              {error && (
                <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
                  {error}
                </div>
              )}

              {phishingResult && (
                <div className="bg-[#070e1c] border border-[#1a2b47] rounded-md p-4 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#16243d]">
                    <p className="text-[11px] text-slate-400">
                      {phishingResult.sourceLabel || 'Static Lexical Demo Triage'}
                    </p>
                    <RiskLabel level={phishingResult.riskLevel} />
                  </div>
                  <p className="text-xs text-slate-200 leading-relaxed">{phishingResult.summary}</p>
                  <div className="divide-y divide-[#16243d] border border-[#16243d] rounded bg-[#050a14]">
                    {phishingResult.indicators.map((ind, idx) => (
                      <div key={idx} className="p-3 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-slate-100">{ind.label}</span>
                          <span className="text-slate-400 capitalize">{ind.severity}</span>
                        </div>
                        <p className="text-slate-400 leading-relaxed">{ind.detail}</p>
                      </div>
                    ))}
                  </div>
                  {phishingResult.extractedUrls.length > 0 && (
                    <div className="space-y-1.5 text-xs">
                      <p className="font-medium text-slate-300">
                        Embedded URLs (inspected without fetching)
                      </p>
                      {phishingResult.extractedUrls.map((u) => (
                        <div
                          key={u.url}
                          className="flex flex-wrap items-center justify-between gap-2 bg-[#050a14] border border-[#16243d] rounded px-3 py-2"
                        >
                          <span className="font-mono text-slate-200 truncate">{u.url}</span>
                          <RiskLabel level={u.riskLevel} />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </>
          )}

          {/* Bottom upgrade / sign-up CTA */}
          <div className="pt-4 border-t border-[#16243d] flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-slate-400">
              Want AI-assisted analysis, saved scan history, and PDF reports?
            </p>
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigate(user ? 'dashboard' : 'register');
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md whitespace-nowrap cursor-pointer"
            >
              <span>{user ? 'Open Full Dashboard' : 'Start Free Workspace'}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
