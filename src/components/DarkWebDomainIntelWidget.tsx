import React, { useState } from 'react';
import {
  AlertTriangle,
  Calendar,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Globe,
  Lock,
  Mail,
  RefreshCw,
  Server,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react';
import {
  formatDomainAgeLabel,
  type DarkWebDomainIntel,
  type DomainRiskSignalSeverity,
} from '../../shared/darkWeb';

interface DarkWebDomainIntelWidgetProps {
  intel: DarkWebDomainIntel;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

const SIGNAL_STYLES: Record<DomainRiskSignalSeverity, string> = {
  good: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300',
  warning: 'border-amber-500/35 bg-amber-500/10 text-amber-300',
  critical: 'border-[#EF4444]/45 bg-[#EF4444]/15 text-red-300',
};

function statusLabelTone(status: 'present' | 'missing' | 'unknown' | 'signed' | 'unsigned'): string {
  if (status === 'present' || status === 'signed') {
    return 'text-emerald-300 border-emerald-500/35 bg-emerald-500/10';
  }
  if (status === 'missing' || status === 'unsigned') {
    return 'text-amber-300 border-amber-500/35 bg-amber-500/10';
  }
  return 'text-slate-300 border-slate-700 bg-slate-800/60';
}

export function DarkWebDomainIntelWidget({
  intel,
  loading,
  error,
  onRefresh,
}: DarkWebDomainIntelWidgetProps) {
  const [expanded, setExpanded] = useState(false);
  const [copiedKey, setCopiedKey] = useState<'abuse' | 'report' | null>(null);

  const expiryTone =
    intel.daysUntilExpiry === null
      ? 'text-slate-400'
      : intel.daysUntilExpiry <= 14
        ? 'text-[#EF4444]'
        : intel.daysUntilExpiry <= 45
          ? 'text-amber-400'
          : 'text-emerald-400';

  const handleCopy = async (text: string, key: 'abuse' | 'report') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Clipboard unavailable in restricted browser context
    }
  };

  const handleCopyReport = () => {
    const lines = [
      `WHOIS & Domain Intelligence Report: ${intel.domain}`,
      `Source: ${intel.source === 'live_rdap' ? 'Live RDAP & DNS' : 'Sandbox Preview'}`,
      `Registrar: ${intel.registrar}`,
      `Created: ${intel.createdDate ?? 'Unavailable'}`,
      `Updated: ${intel.updatedDate ?? 'Unavailable'}`,
      `Expires: ${intel.expiresDate ?? 'Unavailable'}`,
      `Domain Age: ${formatDomainAgeLabel(intel.domainAgeDays)}`,
      `DNSSEC: ${intel.dnssec}`,
      `SPF: ${intel.spfStatus} | DMARC: ${intel.dmarcStatus}`,
      `Nameservers: ${intel.nameservers.join(', ') || 'None returned'}`,
      `MX Hosts: ${intel.mxHosts.join(', ') || 'None returned'}`,
      `Registry Status: ${intel.registryStatus.join(', ') || 'Not disclosed'}`,
      `Abuse Contact: ${intel.abuseContact ?? 'Not disclosed'}`,
    ];
    void handleCopy(lines.join('\n'), 'report');
  };

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0">
          <div className="p-2 rounded-lg bg-[#06B6D4]/10 border border-[#06B6D4]/30 shrink-0 mt-0.5">
            <Globe className="w-4 h-4 text-[#06B6D4]" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold text-white">
                WHOIS &amp; Domain Intelligence
              </h3>
              <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-[#070B14] border border-slate-700 text-[#06B6D4] truncate max-w-[220px]">
                {intel.domain}
              </span>
              <span
                className={`font-mono text-[10px] uppercase tracking-wider px-2 py-0.5 rounded border ${
                  intel.source === 'live_rdap'
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                    : 'border-[#8B5CF6]/35 bg-[#8B5CF6]/10 text-purple-300'
                }`}
              >
                {intel.source === 'live_rdap' ? 'Live RDAP & DNS' : 'Sandbox Preview'}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Registration ownership, expiry runway, DNSSEC signing, email spoofing hygiene, and
              nameserver footprint.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopyReport}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 hover:text-white bg-[#070B14] border border-slate-700 hover:border-[#06B6D4]/50 rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            {copiedKey === 'report' ? (
              <Check className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <Copy className="w-3.5 h-3.5" />
            )}
            <span>{copiedKey === 'report' ? 'Copied' : 'Copy Summary'}</span>
          </button>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#06B6D4] hover:text-white bg-[#06B6D4]/10 hover:bg-[#06B6D4]/20 border border-[#06B6D4]/35 disabled:opacity-50 rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{loading ? 'Looking up...' : 'Refresh'}</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Core 4 WHOIS & DNS intelligence cards */}
      <div className={`grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 transition-opacity ${loading ? 'opacity-60' : 'opacity-100'}`}>
        <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3.5 space-y-1.5">
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Registrar</span>
            <ShieldCheck className="w-3.5 h-3.5 text-[#8B5CF6]" />
          </div>
          <p className="text-xs font-semibold text-white leading-snug line-clamp-2">
            {intel.registrar}
          </p>
          <p className="text-[11px] font-mono text-slate-400">
            Age: <span className="text-slate-200">{formatDomainAgeLabel(intel.domainAgeDays)}</span>
            {intel.registrantCountry ? ` · ${intel.registrantCountry}` : ''}
          </p>
        </div>

        <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3.5 space-y-1.5">
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Lifecycle &amp; Expiry</span>
            <Calendar className="w-3.5 h-3.5 text-[#06B6D4]" />
          </div>
          <p className="text-xs font-semibold font-mono text-white">
            Exp: {intel.expiresDate ?? 'Not disclosed'}
          </p>
          <div className="flex flex-wrap items-center justify-between gap-1 text-[11px] font-mono">
            <span className="text-slate-400">Reg: {intel.createdDate ?? '—'}</span>
            {intel.daysUntilExpiry !== null && (
              <span className={expiryTone}>
                {intel.daysUntilExpiry < 0
                  ? 'Expired'
                  : `${intel.daysUntilExpiry}d left`}
              </span>
            )}
          </div>
        </div>

        <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3.5 space-y-1.5">
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>DNSSEC &amp; Abuse</span>
            <Lock className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`text-[10.5px] font-mono uppercase px-1.5 py-0.5 rounded border ${statusLabelTone(
                intel.dnssec,
              )}`}
            >
              DNSSEC: {intel.dnssec}
            </span>
          </div>
          {intel.abuseContact ? (
            <button
              type="button"
              onClick={() => void handleCopy(intel.abuseContact!, 'abuse')}
              className="inline-flex items-center gap-1 text-[11px] font-mono text-[#06B6D4] hover:text-cyan-200 truncate max-w-full cursor-pointer"
              title="Copy abuse contact email"
            >
              <span className="truncate">{intel.abuseContact}</span>
              {copiedKey === 'abuse' ? (
                <Check className="w-3 h-3 text-emerald-400 shrink-0" />
              ) : (
                <Copy className="w-3 h-3 shrink-0" />
              )}
            </button>
          ) : (
            <p className="text-[11px] font-mono text-slate-500">Abuse email not listed</p>
          )}
        </div>

        <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3.5 space-y-1.5">
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Email Spoof Defense</span>
            <Mail className="w-3.5 h-3.5 text-amber-400" />
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <span
              className={`text-[10.5px] font-mono uppercase px-1.5 py-0.5 rounded border ${statusLabelTone(
                intel.spfStatus,
              )}`}
            >
              SPF: {intel.spfStatus}
            </span>
            <span
              className={`text-[10.5px] font-mono uppercase px-1.5 py-0.5 rounded border ${statusLabelTone(
                intel.dmarcStatus,
              )}`}
            >
              DMARC: {intel.dmarcStatus}
            </span>
          </div>
          <p className="text-[11px] font-mono text-slate-400">
            MX hosts: <span className="text-slate-200">{intel.mxHosts.length}</span> · Updated:{' '}
            <span className="text-slate-300">{intel.updatedDate ?? '—'}</span>
          </p>
        </div>
      </div>

      {/* Domain risk signals + collapsible raw DNS/EPP drawer */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <div className="flex flex-wrap items-center gap-2">
          {intel.riskSignals.map((sig) => (
            <span
              key={sig.label}
              className={`inline-flex items-center gap-1 text-[11px] font-mono px-2 py-0.5 rounded border ${SIGNAL_STYLES[sig.severity]}`}
            >
              {sig.severity === 'good' ? (
                <ShieldCheck className="w-3 h-3 shrink-0" />
              ) : (
                <ShieldAlert className="w-3 h-3 shrink-0" />
              )}
              {sig.label}
            </span>
          ))}
        </div>

        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="inline-flex items-center gap-1 text-xs font-mono text-[#8B5CF6] hover:text-purple-300 transition-colors cursor-pointer whitespace-nowrap"
        >
          <Server className="w-3.5 h-3.5" />
          <span>{expanded ? 'Hide DNS & Registry Records' : 'View DNS & Registry Records'}</span>
          {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>
      </div>

      {expanded && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-3 border-t border-slate-800 text-xs">
          <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3 space-y-1.5">
            <p className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Nameservers ({intel.nameservers.length})
            </p>
            {intel.nameservers.length === 0 ? (
              <p className="text-slate-500 font-mono text-[11px]">No nameserver records found.</p>
            ) : (
              <ul className="space-y-1 font-mono text-[11px] text-[#06B6D4]">
                {intel.nameservers.map((ns) => (
                  <li key={ns} className="truncate">
                    {ns}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3 space-y-1.5">
            <p className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              MX Mail Hosts ({intel.mxHosts.length})
            </p>
            {intel.mxHosts.length === 0 ? (
              <p className="text-slate-500 font-mono text-[11px]">No MX records returned.</p>
            ) : (
              <ul className="space-y-1 font-mono text-[11px] text-slate-200">
                {intel.mxHosts.map((mx) => (
                  <li key={mx} className="truncate">
                    {mx}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3 space-y-1.5">
            <p className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              EPP Registry Status ({intel.registryStatus.length})
            </p>
            {intel.registryStatus.length === 0 ? (
              <p className="text-slate-500 font-mono text-[11px]">Not disclosed by registry.</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {intel.registryStatus.map((code) => (
                  <span
                    key={code}
                    className="font-mono text-[10.5px] px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300"
                  >
                    {code}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
