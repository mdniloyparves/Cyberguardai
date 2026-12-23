import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { BotMessageSquare, Link2, ShieldCheck } from 'lucide-react';
import type {
  EngineProvenance,
  IndicatorFinding,
  RiskLevel,
  ThreatIntelLookupResponse,
} from '../../shared/types';
import { ScannerReticle } from '../components/MotionGraphics';
import { RiskLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import { parseJsonResponse } from '../lib/http';
import { assertScanQuotaAvailable, createScanRecordAndDetail } from '../services/firestoreService';
import type { AssistantExplainPayload } from './ScanHistoryPage';

interface UrlScanResponse {
  submittedUrl: string;
  syntaxValid: boolean;
  protocol: string;
  hostname: string;
  threatProviderConnected: boolean;
  threatProviderStatus: string;
  verifiedSafe: boolean;
  riskLevel: RiskLevel;
  indicators: IndicatorFinding[];
  recommendations: string[];
  threatIntel?: ThreatIntelLookupResponse | null;
  engineProvenance?: EngineProvenance;
}

interface UrlScannerPageProps {
  initialUrl?: string;
  onConsumeInitialUrl?: () => void;
  onExplainInAssistant?: (payload: AssistantExplainPayload) => void;
}

export function UrlScannerPage({
  initialUrl,
  onConsumeInitialUrl,
  onExplainInAssistant,
}: UrlScannerPageProps) {
  const { user, getIdToken, refreshUserData } = useAuth();
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlScanResponse | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    if (initialUrl) {
      setUrlInput(initialUrl);
      setResult(null);
      setError(null);
      setSavedNotice(false);
      onConsumeInitialUrl?.();
    }
  }, [initialUrl, onConsumeInitialUrl]);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim() || !user) return;
    setLoading(true);
    setError(null);
    setSavedNotice(false);

    try {
      await assertScanQuotaAvailable(user.uid);
      const token = await getIdToken();
      const res = await fetch('/api/scan/url', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ url: urlInput.trim() }),
      });
      const data = await parseJsonResponse<UrlScanResponse>(res, 'URL triage failed.');
      if (
        !data ||
        typeof data !== 'object' ||
        typeof data.submittedUrl !== 'string' ||
        !Array.isArray(data.indicators) ||
        !Array.isArray(data.recommendations)
      ) {
        throw new Error('The server returned an incomplete URL analysis result. Please try again.');
      }

      setResult(data);

      await createScanRecordAndDetail({
        ownerId: user.uid,
        actorEmail: user.email || '',
        scanType: 'url_scan',
        targetLabel: data.hostname || data.submittedUrl.slice(0, 120),
        riskLevel: data.riskLevel,
        engineStatus: data.threatProviderConnected ? 'completed' : 'preliminary_only',
        summary: `Static URL triage for ${data.hostname || data.submittedUrl}. ${data.indicators.length} finding(s). ${data.threatProviderStatus}`,
        detailCollection: 'url_scans',
        detailPayload: {
          submittedUrl: data.submittedUrl,
          hostname: data.hostname,
          protocol: data.protocol,
          syntaxValid: data.syntaxValid,
          threatProviderConnected: data.threatProviderConnected,
          threatProviderStatus: data.threatProviderStatus,
          riskLevel: data.riskLevel,
          indicators: data.indicators,
          recommendations: data.recommendations,
        },
        reportTitle: `URL Triage Report — ${data.hostname || 'Submitted URI'}`,
        reportFindings: data.indicators,
        reportRecommendations: data.recommendations,
        reportLimitations:
          'CyberGuard AI never fetches, opens, or follows redirects to submitted URLs to prevent SSRF. Live domain reputation requires a connected Threat Intelligence API.',
      });
      setSavedNotice(true);
      await refreshUserData();
    } catch (err) {
      if (err instanceof SyntaxError) {
        setError('Received an unexpected response from the server. Please try again.');
      } else {
        setError(err instanceof Error ? err.message : 'Unable to scan URL.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">URL Security Scanner</h1>
        <p className="text-sm text-slate-400 mt-1">
          Static lexical &amp; syntax analysis for suspicious links. Submitted URLs are never
          opened, fetched, or followed by the server.
        </p>
      </div>

      <motion.form
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.36, ease: [0.16, 1, 0.3, 1] }}
        onSubmit={handleScan}
        className="relative overflow-hidden bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-4"
      >
        <ScannerReticle active={loading} />
        <label htmlFor="url-input" className="block text-sm font-medium text-slate-200">
          URL or URI to inspect
        </label>
        <div className="flex flex-col sm:flex-row gap-3">
          <input
            id="url-input"
            type="text"
            required
            maxLength={2048}
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://secure-login.example.invalid/verify"
            className="flex-1 px-4 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm font-mono text-white focus:outline-none focus:border-blue-500"
          />
          <button
            type="submit"
            disabled={loading}
            className="px-6 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md whitespace-nowrap cursor-pointer"
          >
            {loading ? 'Analyzing...' : 'Inspect URL'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-400">
          <span>Try sample pattern:</span>
          <button
            type="button"
            onClick={() =>
              setUrlInput('http://account-verify.login.example.invalid:8080/update@portal')
            }
            className="text-blue-400 hover:text-blue-300 underline cursor-pointer"
          >
            Credential lure example
          </button>
          <button
            type="button"
            onClick={() => setUrlInput('https://xn--pple-43d.example.invalid/signin')}
            className="text-blue-400 hover:text-blue-300 underline cursor-pointer"
          >
            Punycode homograph example
          </button>
        </div>

        {error && (
          <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
            {error}
          </div>
        )}
      </motion.form>

      {result ? (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-[#16243d]">
            <div className="min-w-0">
              <h2 className="text-lg font-semibold text-white">Static Inspection Findings</h2>
              <p className="text-xs font-mono text-slate-400 break-all mt-1">
                {result.submittedUrl}
              </p>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <RiskLabel level={result.riskLevel} />
              {onExplainInAssistant && (
                <button
                  type="button"
                  onClick={() =>
                    onExplainInAssistant({
                      title: `URL Scan — ${result.hostname || result.submittedUrl.slice(0, 60)}`,
                      context: `Scan Type: URL Security Scanner\nURL: ${result.submittedUrl}\nSyntax Valid: ${result.syntaxValid}\nRisk Level: ${result.riskLevel}\nVerified Safe: ${result.verifiedSafe ? 'Yes' : 'No (unverified without live threat intelligence)'}\nThreat Intel Status: ${result.threatProviderStatus}\nIndicators:\n${result.indicators.map((i) => `- [${i.severity}] ${i.label}: ${i.detail}`).join('\n')}`,
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#16243d] border border-[#243859] text-blue-300 rounded-md whitespace-nowrap cursor-pointer"
                >
                  <BotMessageSquare className="w-3.5 h-3.5" />
                  <span>Explain in AI Assistant</span>
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div className="bg-[#050a14] border border-[#16243d] rounded-md p-3.5">
              <p className="text-slate-400 mb-1">Syntax Validation</p>
              <p className="font-medium text-white">{result.syntaxValid ? 'Valid URI' : 'Invalid / Blocked'}</p>
            </div>
            <div className="bg-[#050a14] border border-[#16243d] rounded-md p-3.5">
              <p className="text-slate-400 mb-1">Protocol</p>
              <p className="font-mono text-white">{result.protocol || 'None'}</p>
            </div>
            <div className="bg-[#050a14] border border-[#16243d] rounded-md p-3.5">
              <p className="text-slate-400 mb-1">Parsed Hostname</p>
              <p className="font-mono text-white truncate">{result.hostname || 'None'}</p>
            </div>
          </div>

          <div className="bg-[#070e1c] border border-[#243859] rounded-md p-4 flex items-start gap-3">
            <ShieldCheck className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
            <div className="space-y-1.5 text-xs text-slate-300 leading-relaxed flex-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p>{result.threatProviderStatus}</p>
                {result.engineProvenance && (
                  <span className="font-mono text-[11px] text-slate-400">
                    {result.engineProvenance === 'live_threat_intel'
                      ? 'Live Threat Intel + Static'
                      : 'Deterministic Static Only'}
                  </span>
                )}
              </div>
              {!result.verifiedSafe && (
                <p className="text-amber-300">
                  Not verified safe: static lexical inspection alone cannot prove a destination is
                  benign without live threat intelligence evidence.
                </p>
              )}
              {result.threatIntel && (
                <div className="pt-2 mt-2 border-t border-[#16243d] space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-slate-100">
                      Live Reputation Verdict:{' '}
                      <span
                        className={
                          result.threatIntel.overallVerdict === 'malicious'
                            ? 'text-red-400 uppercase'
                            : result.threatIntel.overallVerdict === 'suspicious'
                              ? 'text-amber-300 uppercase'
                              : result.threatIntel.overallVerdict === 'clean'
                                ? 'text-emerald-400 uppercase'
                                : 'text-slate-400 uppercase'
                        }
                      >
                        {result.threatIntel.overallVerdict}
                      </span>
                    </span>
                    {result.threatIntel.cacheHit && (
                      <span className="text-[11px] text-slate-400 font-mono">Cached</span>
                    )}
                  </div>
                  <p className="text-slate-400">{result.threatIntel.summary}</p>
                </div>
              )}
            </div>
          </div>

          <div className="space-y-2">
            <p className="text-sm font-medium text-white">Detected Indicators</p>
            <div className="divide-y divide-[#16243d] border border-[#16243d] rounded-md">
              {result.indicators.map((ind, idx) => (
                <div key={idx} className="p-4 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-100">{ind.label}</span>
                    <span className="text-slate-400 capitalize">{ind.severity}</span>
                  </div>
                  <p className="text-slate-400 leading-relaxed">{ind.detail}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <p className="text-sm font-medium text-white">Security Recommendations</p>
            <ul className="space-y-1.5 text-xs text-slate-300">
              {result.recommendations.map((rec, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="text-blue-400">•</span>
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          </div>

          {savedNotice && (
            <p className="text-xs text-emerald-400">
              Scan saved to Firestore history and available for PDF export.
            </p>
          )}
        </div>
      ) : (
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-10 text-center text-slate-400">
          <Link2 className="w-8 h-8 text-slate-600 mx-auto mb-3" />
          <p className="text-sm text-slate-300">Enter any URL above to inspect it safely.</p>
          <p className="text-xs text-slate-500 mt-1">
            Zero outbound requests are made to submitted destinations.
          </p>
        </div>
      )}
    </div>
  );
}
