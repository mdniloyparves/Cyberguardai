import React, { useMemo, useState } from 'react';
import { Check, Copy, Globe, Lock, ShieldCheck, X } from 'lucide-react';
import {
  buildWafIntegrationSnippets,
  isValidDomainName,
  normalizeDomainInput,
} from '../../shared/webGuard';

export interface ProtectWebsiteModalProps {
  open: boolean;
  onClose: () => void;
  onAddDomain?: (domain: string, mode: 'cname' | 'cloudflare' | 'nginx') => Promise<void> | void;
  busy?: boolean;
  limitReached?: boolean;
}

export function ProtectWebsiteModal({
  open,
  onClose,
  onAddDomain,
  busy = false,
  limitReached = false,
}: ProtectWebsiteModalProps) {
  const [domainInput, setDomainInput] = useState('app.example.com');
  const [mode, setMode] = useState<'cname' | 'cloudflare' | 'nginx'>('cname');
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [addedDomain, setAddedDomain] = useState<string | null>(null);

  const normalized = normalizeDomainInput(domainInput);
  const valid = isValidDomainName(normalized);
  const snippets = useMemo(() => buildWafIntegrationSnippets(normalized), [normalized]);

  if (!open) return null;

  const activeSnippet =
    mode === 'cname'
      ? snippets.dnsCname
      : mode === 'cloudflare'
        ? snippets.cloudflareSnippet
        : snippets.nginxConfig;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeSnippet);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setError('Unable to copy automatically. Select the configuration block and copy manually.');
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (limitReached) {
      setError('Domain limit reached for your current plan. Upgrade to protect additional websites.');
      return;
    }
    if (!valid) {
      setError('Enter a valid public domain name (for example, app.example.com).');
      return;
    }
    try {
      await onAddDomain?.(normalized, mode);
      setAddedDomain(normalized);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to register domain right now.');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="w-full max-w-2xl bg-[#081224] border border-cyan-500/40 rounded-xl p-6 space-y-5 max-h-[90vh] overflow-y-auto">
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-cyan-400">
              <Globe className="w-4 h-4" />
              <span className="text-xs font-mono tracking-wide">WAF Edge Onboarding</span>
            </div>
            <h3 className="text-xl font-semibold text-white">Protect Your Website</h3>
            <p className="text-xs text-slate-400">
              Enter your domain to generate reverse-proxy, DNS CNAME, Cloudflare Worker, or Nginx WAF rules.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="wg-domain-input" className="text-xs font-medium text-slate-300">
              Website or API Domain
            </label>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                id="wg-domain-input"
                type="text"
                value={domainInput}
                onChange={(e) => {
                  setDomainInput(e.target.value);
                  setAddedDomain(null);
                  setError(null);
                }}
                placeholder="app.example.com"
                className="flex-1 bg-[#040914] border border-[#1d3254] focus:border-cyan-500 rounded-md px-3 py-2 text-sm text-white font-mono outline-none"
              />
              <button
                type="submit"
                disabled={busy || limitReached}
                className="px-4 py-2 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 disabled:opacity-55 text-white rounded-md cursor-pointer whitespace-nowrap"
              >
                {busy ? 'Onboarding...' : 'Add & Enable WAF'}
              </button>
            </div>
          </div>

          {/* Live SSL & Firewall Status Summary */}
          <div className="flex flex-wrap items-center justify-between gap-3 py-2.5 px-3.5 rounded-lg bg-[#050c19] border border-[#172846] text-xs">
            <div className="flex items-center gap-4 flex-wrap">
              <span className="inline-flex items-center gap-1.5 text-emerald-300">
                <Lock className="w-3.5 h-3.5" />
                <span>SSL/TLS 1.3: {valid ? 'Auto-Provision Ready' : 'Awaiting valid domain'}</span>
              </span>
              <span className="inline-flex items-center gap-1.5 text-cyan-300">
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Firewall: {addedDomain ? 'Protected' : 'OWASP Top 10 Armed'}</span>
              </span>
            </div>
            <span className="font-mono text-slate-400 text-[11px] truncate max-w-[220px]">
              {snippets.cnameTarget}
            </span>
          </div>

          {/* Integration Mode Tabs */}
          <div className="flex items-center gap-1 p-1 bg-[#040914] border border-[#172846] rounded-lg w-fit">
            {(
              [
                { id: 'cname', label: 'DNS CNAME' },
                { id: 'cloudflare', label: 'Cloudflare Worker' },
                { id: 'nginx', label: 'Nginx WAF' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setMode(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  mode === tab.id
                    ? 'bg-cyan-600 text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative rounded-lg bg-[#030712] border border-[#172846] overflow-hidden">
            <div className="flex items-center justify-between px-3.5 py-2 border-b border-[#13223b] text-[11px] text-slate-400">
              <span className="font-mono">
                {mode === 'cname'
                  ? 'DNS Records'
                  : mode === 'cloudflare'
                    ? 'worker.js'
                    : 'nginx.conf'}
              </span>
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="inline-flex items-center gap-1.5 text-cyan-300 hover:text-cyan-200 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy snippet'}</span>
              </button>
            </div>
            <pre className="p-4 text-xs font-mono text-cyan-100/90 overflow-x-auto leading-relaxed">
              <code>{activeSnippet}</code>
            </pre>
          </div>

          {error && (
            <p className="text-xs text-rose-300 bg-rose-950/40 border border-rose-800/60 rounded-md px-3 py-2">
              {error}
            </p>
          )}
          {addedDomain && (
            <p className="text-xs text-emerald-300 bg-emerald-950/40 border border-emerald-800/60 rounded-md px-3 py-2">
              Domain {addedDomain} added with SSL/TLS 1.3 and WebGuard AI OWASP rules ready. Update your DNS or proxy config above to activate edge traffic filtering.
            </p>
          )}
        </form>
      </div>
    </div>
  );
}
