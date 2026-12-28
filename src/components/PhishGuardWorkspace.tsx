import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  AudioLines,
  Check,
  Copy,
  Download,
  Globe,
  Link2,
  MailWarning,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  PHISHGUARD_DEMO_SAMPLES,
  analyzePhishGuardEmail,
  analyzePhishGuardMedia,
  analyzePhishGuardUrl,
  buildPhishGuardTakedownNotice,
  generateLookalikeDomains,
  normalizeBrandDomain,
  type LookalikeDomainCandidate,
  type PhishGuardAuditLogEntry,
  type PhishGuardEmailResult,
  type PhishGuardMediaCheckResult,
  type PhishGuardUrlResult,
  type PhishGuardVerdict,
} from '../../shared/phishGuard';
import { useAuth } from '../contexts/AuthContext';
import { parseJsonResponse } from '../lib/http';
import { exportPhishGuardThreatReportPdf } from '../services/phishGuardReportPdf';
import {
  addPhishGuardBrandWatch,
  listPhishGuardBrandWatches,
  removePhishGuardBrandWatch,
  subscribePhishGuardAuditLogs,
  writePhishGuardAuditLog,
  type PhishGuardBrandWatchDoc,
} from '../services/phishGuardService';

type WorkspaceTab = 'url' | 'email' | 'brand' | 'media';

export interface PhishGuardWorkspaceProps {
  mode: 'live' | 'demo';
  ownerId?: string;
  actorEmail?: string;
  maxBrandDomains?: number; // -1 unlimited, 0 disabled
  onUpgradeClick?: () => void;
}

const VERDICT_STYLES: Record<PhishGuardVerdict, { badge: string; border: string; text: string }> = {
  Safe: {
    badge: 'bg-emerald-950/70 text-emerald-300 border-emerald-600/70',
    border: 'border-emerald-500/40',
    text: 'text-emerald-300',
  },
  Suspicious: {
    badge: 'bg-amber-950/70 text-amber-300 border-amber-600/70',
    border: 'border-amber-500/40',
    text: 'text-amber-300',
  },
  Malicious: {
    badge: 'bg-red-950/70 text-red-300 border-red-600/70',
    border: 'border-red-500/50',
    text: 'text-red-300',
  },
};

const SEV_DOT: Record<string, string> = {
  critical: 'text-red-400',
  high: 'text-amber-300',
  medium: 'text-cyan-300',
  low: 'text-slate-300',
  info: 'text-emerald-300',
};

export function PhishGuardWorkspace({
  mode,
  ownerId = '',
  actorEmail = 'demo@cyberguard.local',
  maxBrandDomains = 5,
  onUpgradeClick,
}: PhishGuardWorkspaceProps) {
  const { getIdToken } = useAuth();
  const [tab, setTab] = useState<WorkspaceTab>('url');

  // URL scanner state
  const [urlInput, setUrlInput] = useState<string>(PHISHGUARD_DEMO_SAMPLES.maliciousUrl);
  const [urlLoading, setUrlLoading] = useState(false);
  const [urlResult, setUrlResult] = useState<PhishGuardUrlResult | null>(null);

  // Email & Header analyzer state
  const [rawHeaders, setRawHeaders] = useState<string>(PHISHGUARD_DEMO_SAMPLES.phishingHeaders);
  const [emailBody, setEmailBody] = useState<string>(PHISHGUARD_DEMO_SAMPLES.phishingBody);
  const [emailLoading, setEmailLoading] = useState(false);
  const [emailResult, setEmailResult] = useState<PhishGuardEmailResult | null>(null);

  // Brand Impersonation Watch state
  const [brandInput, setBrandInput] = useState<string>(PHISHGUARD_DEMO_SAMPLES.brandDomain);
  const [lookalikes, setLookalikes] = useState<LookalikeDomainCandidate[]>(() =>
    generateLookalikeDomains(PHISHGUARD_DEMO_SAMPLES.brandDomain),
  );
  const [brandError, setBrandError] = useState<string | null>(null);
  const [brandWatches, setBrandWatches] = useState<PhishGuardBrandWatchDoc[]>([]);
  const [takedownPreview, setTakedownPreview] = useState<string | null>(null);
  const [copiedTakedown, setCopiedTakedown] = useState(false);

  // Deepfake / Media check state
  const [mediaUrl, setMediaUrl] = useState<string>(PHISHGUARD_DEMO_SAMPLES.mediaUrl);
  const [mediaContext, setMediaContext] = useState<string>(PHISHGUARD_DEMO_SAMPLES.mediaContext);
  const [uploadedFileMeta, setUploadedFileMeta] = useState<{
    name: string;
    type: string;
    size: number;
  } | null>(null);
  const [mediaLoading, setMediaLoading] = useState(false);
  const [mediaResult, setMediaResult] = useState<PhishGuardMediaCheckResult | null>(null);

  // Live audit logs
  const [auditLogs, setAuditLogs] = useState<PhishGuardAuditLogEntry[]>([]);

  useEffect(() => {
    if (mode !== 'live' || !ownerId) return;
    void listPhishGuardBrandWatches(ownerId, 30).then(setBrandWatches);
    const unsub = subscribePhishGuardAuditLogs(ownerId, setAuditLogs, 20);
    return () => unsub();
  }, [mode, ownerId]);

  const handleScanUrl = async (targetUrl?: string) => {
    const value = (targetUrl ?? urlInput).trim();
    if (!value) return;
    setUrlLoading(true);
    try {
      let result: PhishGuardUrlResult;
      if (mode === 'live') {
        const token = await getIdToken();
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        };
        const res = await fetch('/api/phishguard/url-scan', {
          method: 'POST',
          headers,
          body: JSON.stringify({ url: value }),
        });
        result = res.ok
          ? await parseJsonResponse<PhishGuardUrlResult>(res)
          : analyzePhishGuardUrl(value);
        if (ownerId) {
          void writePhishGuardAuditLog({
            ownerId,
            actorEmail,
            eventType: 'phishguard_url_scanned',
            targetResource: result.hostname || value.slice(0, 120),
            details: `Scanned URL (${result.verdict}, risk ${result.riskScore}/100).`,
          });
        }
      } else {
        result = analyzePhishGuardUrl(value);
      }
      setUrlResult(result);
    } catch {
      setUrlResult(analyzePhishGuardUrl(value));
    } finally {
      setUrlLoading(false);
    }
  };

  const handleAnalyzeEmail = async () => {
    if (!emailBody.trim()) return;
    setEmailLoading(true);
    try {
      let result: PhishGuardEmailResult;
      if (mode === 'live') {
        const token = await getIdToken();
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        };
        const res = await fetch('/api/phishguard/email-analyze', {
          method: 'POST',
          headers,
          body: JSON.stringify({ rawHeaders, bodyText: emailBody }),
        });
        result = res.ok
          ? await parseJsonResponse<PhishGuardEmailResult>(res)
          : analyzePhishGuardEmail({ rawHeaders, bodyText: emailBody });
        if (ownerId) {
          void writePhishGuardAuditLog({
            ownerId,
            actorEmail,
            eventType: 'phishguard_email_analyzed',
            targetResource: result.declaredFrom || 'email-submission',
            details: `Email forensic triage completed (${result.verdict}, spoofing: ${result.spoofingDetected ? 'yes' : 'no'}).`,
          });
        }
      } else {
        result = analyzePhishGuardEmail({ rawHeaders, bodyText: emailBody });
      }
      setEmailResult(result);
    } catch {
      setEmailResult(analyzePhishGuardEmail({ rawHeaders, bodyText: emailBody }));
    } finally {
      setEmailLoading(false);
    }
  };

  const handleCheckBrand = () => {
    setBrandError(null);
    setTakedownPreview(null);
    const normalized = normalizeBrandDomain(brandInput);
    if (!normalized) {
      setBrandError('Enter a valid root domain such as company.com.');
      return;
    }
    setLookalikes(generateLookalikeDomains(normalized));
  };

  const handleWatchBrand = async () => {
    setBrandError(null);
    const normalized = normalizeBrandDomain(brandInput);
    if (!normalized) {
      setBrandError('Enter a valid root domain such as company.com.');
      return;
    }
    if (mode !== 'live' || !ownerId) {
      setLookalikes(generateLookalikeDomains(normalized));
      return;
    }
    if (maxBrandDomains === 0) {
      setBrandError('Brand domain monitoring requires Starter, Professional, or Enterprise.');
      return;
    }
    if (maxBrandDomains > 0 && brandWatches.length >= maxBrandDomains) {
      setBrandError(
        `Your current plan allows ${maxBrandDomains} monitored brand domain${maxBrandDomains === 1 ? '' : 's'}. Upgrade to monitor more.`,
      );
      return;
    }
    try {
      const results = generateLookalikeDomains(normalized);
      const highRiskCount = results.filter((r) => r.riskLevel === 'Critical' || r.riskLevel === 'High').length;
      const saved = await addPhishGuardBrandWatch({
        ownerId,
        actorEmail,
        domain: normalized,
        lookalikeCount: results.length,
        highRiskCount,
      });
      setBrandWatches((prev) => [saved, ...prev]);
      setLookalikes(results);
    } catch (err) {
      setBrandError(err instanceof Error ? err.message : 'Unable to save brand watch.');
    }
  };

  const handleRemoveWatch = async (watch: PhishGuardBrandWatchDoc) => {
    if (!ownerId) return;
    await removePhishGuardBrandWatch({
      id: watch.id,
      ownerId,
      actorEmail,
      domain: watch.domain,
    });
    setBrandWatches((prev) => prev.filter((w) => w.id !== watch.id));
  };

  const handleMediaCheck = async () => {
    setMediaLoading(true);
    const payload = uploadedFileMeta
      ? {
          filename: uploadedFileMeta.name,
          mimeType: uploadedFileMeta.type,
          fileSizeBytes: uploadedFileMeta.size,
          contextNote: mediaContext,
        }
      : {
          mediaUrl,
          contextNote: mediaContext,
        };
    try {
      let result: PhishGuardMediaCheckResult;
      if (mode === 'live') {
        const token = await getIdToken();
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        };
        const res = await fetch('/api/phishguard/media-check', {
          method: 'POST',
          headers,
          body: JSON.stringify(payload),
        });
        result = res.ok
          ? await parseJsonResponse<PhishGuardMediaCheckResult>(res)
          : analyzePhishGuardMedia(payload);
        if (ownerId) {
          void writePhishGuardAuditLog({
            ownerId,
            actorEmail,
            eventType: 'phishguard_media_checked',
            targetResource: result.targetLabel.slice(0, 120),
            details: `Media metadata check completed (${result.verdict}, risk ${result.riskScore}/100).`,
          });
        }
      } else {
        result = analyzePhishGuardMedia(payload);
      }
      setMediaResult(result);
    } catch {
      setMediaResult(analyzePhishGuardMedia(payload));
    } finally {
      setMediaLoading(false);
    }
  };

  const handleCopyTakedown = async () => {
    if (!takedownPreview) return;
    try {
      await navigator.clipboard.writeText(takedownPreview);
      setCopiedTakedown(true);
      window.setTimeout(() => setCopiedTakedown(false), 1800);
    } catch {
      setCopiedTakedown(false);
    }
  };

  const tabs: Array<{ id: WorkspaceTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'url', label: 'URL & Domain Scanner', icon: Link2 },
    { id: 'email', label: 'Email & Header Forensics', icon: MailWarning },
    { id: 'brand', label: 'Brand Lookalike Watch', icon: Globe },
    { id: 'media', label: 'Deepfake & Media Check', icon: AudioLines },
  ];

  return (
    <div className="space-y-6">
      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[#16243d] pb-3">
        {tabs.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`px-4 py-2 text-xs font-semibold rounded-md border flex items-center gap-2 transition-colors cursor-pointer ${
                active
                  ? 'bg-cyan-600/20 border-cyan-500/80 text-white'
                  : 'bg-transparent border-transparent text-slate-400 hover:text-white hover:bg-[#0d172b]'
              }`}
            >
              <Icon className={`w-3.5 h-3.5 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: URL & Domain Scanner */}
      {tab === 'url' && (
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 space-y-5 backdrop-blur-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">Suspicious URL &amp; Domain Scanner</h3>
              <p className="text-xs text-slate-400 mt-1">
                Checks phishing patterns, lookalike brands, SSL anomalies, and VirusTotal / Google Safe Browsing reputation.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setUrlInput(PHISHGUARD_DEMO_SAMPLES.maliciousUrl);
                  void handleScanUrl(PHISHGUARD_DEMO_SAMPLES.maliciousUrl);
                }}
                className="px-2.5 py-1 text-[11px] font-medium bg-red-950/50 hover:bg-red-900/60 border border-red-700/50 text-red-200 rounded cursor-pointer"
              >
                Sample Phishing URL
              </button>
              <button
                type="button"
                onClick={() => {
                  setUrlInput(PHISHGUARD_DEMO_SAMPLES.safeUrl);
                  void handleScanUrl(PHISHGUARD_DEMO_SAMPLES.safeUrl);
                }}
                className="px-2.5 py-1 text-[11px] font-medium bg-emerald-950/50 hover:bg-emerald-900/60 border border-emerald-700/50 text-emerald-200 rounded cursor-pointer"
              >
                Sample Safe URL
              </button>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste suspicious link (e.g., https://m1crosoft-login.xyz/verify)"
              className="flex-1 bg-[#050a14] border border-[#223656] focus:border-cyan-500 rounded-md px-3.5 py-2.5 text-sm text-white placeholder-slate-500 outline-none font-mono"
            />
            <button
              type="button"
              disabled={urlLoading}
              onClick={() => void handleScanUrl()}
              className="px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 rounded-md cursor-pointer whitespace-nowrap"
            >
              {urlLoading ? 'Scanning...' : 'Scan URL'}
            </button>
          </div>

          {urlResult && (
            <div className={`bg-[#050a14] border rounded-xl p-5 space-y-4 ${VERDICT_STYLES[urlResult.verdict].border}`}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className={`px-2.5 py-1 text-xs font-semibold border rounded ${VERDICT_STYLES[urlResult.verdict].badge}`}>
                    {urlResult.verdict}
                  </span>
                  <span className="text-sm font-mono font-semibold text-white tabular-nums">
                    Risk {urlResult.riskScore}/100
                  </span>
                  <span className="text-[11px] font-mono text-slate-400">{urlResult.sslStatus}</span>
                  {urlResult.lookalikeTarget && (
                    <span className="text-[11px] font-mono text-red-300">
                      Impersonates: {urlResult.lookalikeTarget}
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() =>
                    exportPhishGuardThreatReportPdf({
                      reportTitle: 'URL & Domain Threat Report',
                      target: urlResult.submittedUrl,
                      verdict: urlResult.verdict,
                      riskScore: urlResult.riskScore,
                      summary: `Automated URL scan verdict: ${urlResult.verdict}. SSL: ${urlResult.sslStatus}. Domain pattern: ${urlResult.domainAgeSignal}.`,
                      engineLabel: urlResult.engineLabel,
                      findings: urlResult.findings,
                      recommendations: urlResult.recommendations,
                      scannedAtIso: urlResult.scannedAtIso,
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px] font-medium bg-[#0f1a2e] hover:bg-[#172846] text-cyan-200 border border-[#243859] rounded cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export PDF Report</span>
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-[#0a1222] border border-[#1a2b47]">
                  <p className="text-slate-500">VirusTotal Feed</p>
                  <p className="font-mono text-slate-200 mt-1">
                    {urlResult.virusTotalVerdict || (mode === 'demo' ? 'Live in Signed-In Mode' : 'Not Configured')}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#0a1222] border border-[#1a2b47]">
                  <p className="text-slate-500">Google Safe Browsing</p>
                  <p className="font-mono text-slate-200 mt-1">
                    {urlResult.safeBrowsingVerdict || (mode === 'demo' ? 'Live in Signed-In Mode' : 'Not Configured')}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#0a1222] border border-[#1a2b47]">
                  <p className="text-slate-500">Domain Age Pattern</p>
                  <p className="font-mono text-slate-200 mt-1">{urlResult.domainAgeSignal}</p>
                </div>
              </div>

              <div className="space-y-2">
                {urlResult.findings.map((f, idx) => (
                  <div key={`${f.label}-${idx}`} className="flex items-start gap-2.5 text-xs">
                    <AlertTriangle className={`w-4 h-4 shrink-0 mt-0.5 ${SEV_DOT[f.severity] || 'text-slate-400'}`} />
                    <div>
                      <p className="font-semibold text-white">{f.label}</p>
                      <p className="text-slate-400 mt-0.5">{f.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
              <p className="text-[11px] font-mono text-slate-500">{urlResult.engineLabel}</p>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: AI Email & Header Forensics */}
      {tab === 'email' && (
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 space-y-5 backdrop-blur-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">AI Email &amp; Message Header Analyzer</h3>
              <p className="text-xs text-slate-400 mt-1">
                Paste suspicious email text, SMS, or raw SMTP headers to detect SPF/DKIM/DMARC spoofing, urgency pressure, and hidden payload links.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setRawHeaders(PHISHGUARD_DEMO_SAMPLES.phishingHeaders);
                setEmailBody(PHISHGUARD_DEMO_SAMPLES.phishingBody);
              }}
              className="px-2.5 py-1 text-[11px] font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-cyan-200 rounded cursor-pointer"
            >
              Load Spoofed Email Sample
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Raw Email Headers (Optional — SPF/DKIM/DMARC)</label>
              <textarea
                rows={7}
                value={rawHeaders}
                onChange={(e) => setRawHeaders(e.target.value)}
                placeholder={'From: "IT Support" <support@company.com>\nReply-To: attacker@fake-login.xyz\nAuthentication-Results: spf=fail dkim=fail dmarc=fail'}
                className="w-full bg-[#050a14] border border-[#223656] focus:border-cyan-500 rounded-md p-3 text-xs text-slate-200 font-mono outline-none"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Email / SMS / Chat Message Content</label>
              <textarea
                rows={7}
                value={emailBody}
                onChange={(e) => setEmailBody(e.target.value)}
                placeholder="Paste the suspicious message body..."
                className="w-full bg-[#050a14] border border-[#223656] focus:border-cyan-500 rounded-md p-3 text-xs text-slate-200 outline-none"
              />
            </div>
          </div>

          <button
            type="button"
            disabled={emailLoading}
            onClick={() => void handleAnalyzeEmail()}
            className="px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 rounded-md cursor-pointer"
          >
            {emailLoading ? 'Analyzing...' : 'Analyze Email & Headers'}
          </button>

          {emailResult && (
            <div className={`bg-[#050a14] border rounded-xl p-5 space-y-4 ${VERDICT_STYLES[emailResult.verdict].border}`}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className={`px-2.5 py-1 text-xs font-semibold border rounded ${VERDICT_STYLES[emailResult.verdict].badge}`}>
                    {emailResult.verdict}
                  </span>
                  <span className="text-sm font-mono font-semibold text-white tabular-nums">
                    Risk {emailResult.riskScore}/100
                  </span>
                  {emailResult.spoofingDetected && (
                    <span className="text-[11px] font-mono text-red-300">Sender Spoofing Detected</span>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() =>
                    exportPhishGuardThreatReportPdf({
                      reportTitle: 'Email & Header Forensics Report',
                      target: emailResult.declaredFrom || 'Submitted Message',
                      verdict: emailResult.verdict,
                      riskScore: emailResult.riskScore,
                      summary: emailResult.summary,
                      engineLabel: emailResult.engineLabel,
                      findings: emailResult.indicators,
                      recommendations: emailResult.recommendations,
                      scannedAtIso: emailResult.scannedAtIso,
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px] font-medium bg-[#0f1a2e] hover:bg-[#172846] text-cyan-200 border border-[#243859] rounded cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export PDF Report</span>
                </button>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{emailResult.summary}</p>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                {emailResult.authChecks.map((check) => {
                  const ok = check.status === 'pass';
                  const bad = check.status === 'fail' || check.status === 'softfail';
                  return (
                    <div
                      key={check.protocol}
                      className={`p-3 rounded-lg border ${
                        ok
                          ? 'bg-emerald-950/30 border-emerald-700/50'
                          : bad
                            ? 'bg-red-950/30 border-red-700/50'
                            : 'bg-[#0a1222] border-[#1a2b47]'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-white">{check.protocol}</span>
                        <span className={`font-mono uppercase text-[11px] ${ok ? 'text-emerald-300' : bad ? 'text-red-300' : 'text-slate-400'}`}>
                          {check.status}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-1">{check.detail}</p>
                    </div>
                  );
                })}
              </div>

              {emailResult.extractedLinks.length > 0 && (
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-white">Extracted Embedded Links</p>
                  <div className="space-y-1">
                    {emailResult.extractedLinks.map((link) => (
                      <div
                        key={link.url}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded bg-[#0a1222] border border-[#1a2b47] text-[11px] font-mono"
                      >
                        <span className="text-slate-300 break-all">{link.url}</span>
                        <span className={`px-2 py-0.5 border rounded ${VERDICT_STYLES[link.verdict].badge}`}>
                          {link.verdict} ({link.riskScore})
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-2">
                {emailResult.indicators.map((ind, idx) => (
                  <div key={`${ind.label}-${idx}`} className="flex items-start gap-2.5 text-xs">
                    <ShieldAlert className={`w-4 h-4 shrink-0 mt-0.5 ${SEV_DOT[ind.severity] || 'text-slate-400'}`} />
                    <div>
                      <p className="font-semibold text-white">{ind.label}</p>
                      <p className="text-slate-400 mt-0.5">{ind.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
              <p className="text-[11px] font-mono text-slate-500">{emailResult.engineLabel}</p>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Brand Impersonation & Lookalike Domain Watch */}
      {tab === 'brand' && (
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 space-y-5 backdrop-blur-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">Brand Impersonation &amp; Lookalike Domain Watch</h3>
              <p className="text-xs text-slate-400 mt-1">
                Detect typo-squatted, homoglyph, and fake login lookalike domains (e.g., <span className="font-mono text-slate-200">c0mpany-login.com</span>) targeting your brand.
              </p>
            </div>
            {mode === 'live' && maxBrandDomains >= 0 && (
              <span className="text-[11px] font-mono text-cyan-300">
                {maxBrandDomains === 0
                  ? 'Upgrade to monitor domains'
                  : `${brandWatches.length}/${maxBrandDomains} watched`}
              </span>
            )}
          </div>

          <div className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={brandInput}
              onChange={(e) => setBrandInput(e.target.value)}
              placeholder="Primary brand domain (e.g., company.com)"
              className="flex-1 bg-[#050a14] border border-[#223656] focus:border-cyan-500 rounded-md px-3.5 py-2.5 text-sm text-white font-mono outline-none"
            />
            <button
              type="button"
              onClick={handleCheckBrand}
              className="px-4 py-2.5 text-xs font-semibold bg-[#0f1a2e] hover:bg-[#172846] text-cyan-200 border border-cyan-500/40 rounded-md cursor-pointer"
            >
              Scan Lookalikes
            </button>
            {mode === 'live' && (
              <button
                type="button"
                onClick={() => void handleWatchBrand()}
                className="px-4 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
              >
                Save to Watchlist
              </button>
            )}
          </div>

          {brandError && (
            <div className="px-3.5 py-2.5 text-xs bg-red-950/50 border border-red-700/60 text-red-200 rounded-md flex items-center justify-between gap-2">
              <span>{brandError}</span>
              {onUpgradeClick && (
                <button
                  type="button"
                  onClick={onUpgradeClick}
                  className="underline text-cyan-300 cursor-pointer shrink-0"
                >
                  View Plans
                </button>
              )}
            </div>
          )}

          {mode === 'live' && brandWatches.length > 0 && (
            <div className="space-y-2">
              <p className="text-xs font-semibold text-white">Active Monitored Domains</p>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {brandWatches.map((w) => (
                  <div
                    key={w.id}
                    className="p-3 rounded-lg bg-[#050a14] border border-cyan-500/30 flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <p className="text-xs font-mono font-semibold text-white truncate">{w.domain}</p>
                      <p className="text-[11px] text-slate-400">
                        {w.highRiskCount} high-risk / {w.lookalikeCount} tracked
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleRemoveWatch(w)}
                      title="Remove domain watch"
                      className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="overflow-x-auto border border-[#1a2b47] rounded-lg">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#050a14] text-slate-400 border-b border-[#1a2b47]">
                <tr>
                  <th className="py-2.5 px-3 font-medium">Lookalike Domain</th>
                  <th className="py-2.5 px-3 font-medium">Technique</th>
                  <th className="py-2.5 px-3 font-medium">Risk</th>
                  <th className="py-2.5 px-3 font-medium">Status</th>
                  <th className="py-2.5 px-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {lookalikes.map((item) => (
                  <tr key={item.domain} className="hover:bg-[#0d182d]/60">
                    <td className="py-2.5 px-3 font-mono text-white">{item.domain}</td>
                    <td className="py-2.5 px-3 text-slate-300">{item.technique}</td>
                    <td className="py-2.5 px-3 font-mono">
                      <span
                        className={
                          item.riskLevel === 'Critical'
                            ? 'text-red-300'
                            : item.riskLevel === 'High'
                              ? 'text-amber-300'
                              : 'text-cyan-300'
                        }
                      >
                        {item.riskLevel} ({item.riskScore})
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-400">{item.status}</td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        type="button"
                        onClick={() =>
                          setTakedownPreview(
                            buildPhishGuardTakedownNotice({
                              primaryDomain: normalizeBrandDomain(brandInput) || brandInput,
                              lookalikeDomain: item.domain,
                              reporterEmail: actorEmail,
                            }),
                          )
                        }
                        className="text-[11px] font-medium text-cyan-300 hover:text-cyan-200 cursor-pointer whitespace-nowrap"
                      >
                        Draft Takedown Notice
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {takedownPreview && (
            <div className="p-4 rounded-lg bg-[#050a14] border border-cyan-500/40 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <p className="text-xs font-semibold text-white">Registrar Takedown Request Template</p>
                <button
                  type="button"
                  onClick={() => void handleCopyTakedown()}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] bg-[#0f1a2e] hover:bg-[#172846] text-cyan-200 border border-[#243859] rounded cursor-pointer"
                >
                  {copiedTakedown ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedTakedown ? 'Copied' : 'Copy Notice'}</span>
                </button>
              </div>
              <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap leading-relaxed">
                {takedownPreview}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: Deepfake & Voice/Media Scam Check */}
      {tab === 'media' && (
        <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 space-y-5 backdrop-blur-sm">
          <div>
            <h3 className="text-sm font-semibold text-white">Deepfake &amp; Voice/Media Scam Check</h3>
            <p className="text-xs text-slate-400 mt-1">
              Upload a suspicious voice note/video file (metadata inspected locally — nothing executed) or paste a media link to screen for AI executive impersonation cues.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <label className="border border-dashed border-[#243859] hover:border-cyan-500/60 rounded-lg p-5 bg-[#050a14]/70 flex flex-col items-center justify-center text-center gap-2 cursor-pointer transition-colors">
              <Upload className="w-6 h-6 text-cyan-400" />
              <span className="text-xs font-medium text-white">
                {uploadedFileMeta ? uploadedFileMeta.name : 'Select Audio / Video / Image File'}
              </span>
              <span className="text-[11px] text-slate-500">
                {uploadedFileMeta
                  ? `${Math.round(uploadedFileMeta.size / 1024)} KB • ${uploadedFileMeta.type || 'unknown mime'}`
                  : 'Inspects filename, double-extension risks, container type & size'}
              </span>
              <input
                type="file"
                accept="audio/*,video/*,image/*"
                className="sr-only"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) {
                    setUploadedFileMeta({ name: f.name, type: f.type, size: f.size });
                  }
                }}
              />
            </label>

            <div className="space-y-3">
              <div className="space-y-1">
                <label className="text-xs font-medium text-slate-300">Or Paste Media Link</label>
                <input
                  type="text"
                  value={mediaUrl}
                  onChange={(e) => {
                    setUploadedFileMeta(null);
                    setMediaUrl(e.target.value);
                  }}
                  placeholder="https://example.xyz/ceo-urgent-voiceclone.mp3"
                  className="w-full bg-[#050a14] border border-[#223656] focus:border-cyan-500 rounded-md px-3 py-2 text-xs text-white font-mono outline-none"
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium text-slate-300">Context / Caller Claim</label>
                <input
                  type="text"
                  value={mediaContext}
                  onChange={(e) => setMediaContext(e.target.value)}
                  placeholder="e.g., Urgent voice note from CEO requesting a wire transfer"
                  className="w-full bg-[#050a14] border border-[#223656] focus:border-cyan-500 rounded-md px-3 py-2 text-xs text-white outline-none"
                />
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={mediaLoading}
            onClick={() => void handleMediaCheck()}
            className="px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 rounded-md cursor-pointer"
          >
            {mediaLoading ? 'Checking...' : 'Run Deepfake & Scam Check'}
          </button>

          {mediaResult && (
            <div className={`bg-[#050a14] border rounded-xl p-5 space-y-4 ${VERDICT_STYLES[mediaResult.verdict].border}`}>
              <div className="flex flex-wrap items-center gap-2.5">
                <span className={`px-2.5 py-1 text-xs font-semibold border rounded ${VERDICT_STYLES[mediaResult.verdict].badge}`}>
                  {mediaResult.verdict}
                </span>
                <span className="text-sm font-mono font-semibold text-white tabular-nums">
                  Risk {mediaResult.riskScore}/100
                </span>
                <span className="text-[11px] font-mono text-slate-400 uppercase">{mediaResult.mediaKind}</span>
              </div>

              <div className="space-y-2">
                {mediaResult.indicators.map((ind, idx) => (
                  <div key={`${ind.label}-${idx}`} className="flex items-start gap-2.5 text-xs">
                    <ShieldCheck className={`w-4 h-4 shrink-0 mt-0.5 ${SEV_DOT[ind.severity] || 'text-slate-400'}`} />
                    <div>
                      <p className="font-semibold text-white">{ind.label}</p>
                      <p className="text-slate-400 mt-0.5">{ind.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-slate-500">{mediaResult.disclaimer}</p>
            </div>
          )}
        </div>
      )}

      {/* Live Audit Trail (Signed-in mode) */}
      {mode === 'live' && auditLogs.length > 0 && (
        <div className="bg-[#0a1222]/80 border border-[#1a2b47] rounded-xl p-5 space-y-3">
          <p className="text-xs font-semibold text-white">Recent PhishGuard AI Activity Log</p>
          <div className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
            {auditLogs.map((log) => (
              <div
                key={log.id}
                className="flex flex-wrap items-center justify-between gap-2 text-[11px] px-3 py-1.5 rounded bg-[#050a14] border border-[#16243d]"
              >
                <span className="text-slate-300">{log.details}</span>
                <span className="font-mono text-slate-500">{log.createdAtIso.slice(0, 19).replace('T', ' ')}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
