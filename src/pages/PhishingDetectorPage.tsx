import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { AlertTriangle, BotMessageSquare, Info, Link2, MailWarning } from 'lucide-react';
import type { IndicatorFinding, RiskLevel } from '../../shared/types';
import { ScannerReticle } from '../components/MotionGraphics';
import { RiskLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import { assertScanQuotaAvailable, createScanRecordAndDetail } from '../services/firestoreService';
import type { AssistantExplainPayload } from './ScanHistoryPage';

interface PhishingResponse {
  channel: 'email' | 'sms' | 'message';
  suspiciousLinks: string[];
  riskLevel: RiskLevel;
  assessmentSummary: string;
  socialEngineeringIndicators: IndicatorFinding[];
  recommendations: string[];
  sourceLabel: string;
  threatIntelConnected: boolean;
}

interface PhishingDetectorPageProps {
  onInspectUrl?: (url: string) => void;
  onExplainInAssistant?: (payload: AssistantExplainPayload) => void;
}

export function PhishingDetectorPage({
  onInspectUrl,
  onExplainInAssistant,
}: PhishingDetectorPageProps) {
  const { user, getIdToken, refreshUserData, providerHealth } = useAuth();
  const geminiMissing = providerHealth !== null && !providerHealth.geminiConfigured;
  const [channel, setChannel] = useState<'email' | 'sms' | 'message'>('email');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [content, setContent] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PhishingResponse | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!content.trim() || !user) return;
    setLoading(true);
    setError(null);
    setSavedNotice(false);

    try {
      await assertScanQuotaAvailable(user.uid);
      const token = await getIdToken();
      const res = await fetch('/api/scan/phishing', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          channel,
          content: content.trim(),
          ...(channel === 'email' && sender.trim() ? { sender: sender.trim() } : {}),
          ...(channel === 'email' && subject.trim() ? { subject: subject.trim() } : {}),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Phishing language analysis failed.');
      }

      const typed = data as PhishingResponse;
      setResult(typed);

      await createScanRecordAndDetail({
        ownerId: user.uid,
        actorEmail: user.email || '',
        scanType: 'phishing_scan',
        targetLabel: `${channel.toUpperCase()} — ${content.trim().slice(0, 60)}`,
        riskLevel: typed.riskLevel,
        engineStatus: 'preliminary_only',
        summary: typed.assessmentSummary,
        detailCollection: 'phishing_scans',
        detailPayload: {
          channel: typed.channel,
          excerpt: content.trim().slice(0, 4000),
          suspiciousLinks: typed.suspiciousLinks,
          socialEngineeringIndicators: typed.socialEngineeringIndicators,
          riskLevel: typed.riskLevel,
          assessmentSummary: typed.assessmentSummary,
          recommendations: typed.recommendations,
          sourceLabel: typed.sourceLabel,
        },
        reportTitle: `Phishing Assessment (${channel.toUpperCase()})`,
        reportFindings: typed.socialEngineeringIndicators,
        reportRecommendations: typed.recommendations,
        reportLimitations:
          'This report reflects AI-assisted language assessment via Gemini. It is not verified threat intelligence or a definitive determination of sender identity.',
      });
      setSavedNotice(true);
      await refreshUserData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete analysis.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">Phishing Detector</h1>
        <p className="text-sm text-slate-400 mt-1">
          Evaluate suspicious emails, SMS texts, and direct messages for urgency cues,
          impersonation language, and embedded links.
        </p>
      </div>

      {geminiMissing && (
        <div className="bg-[#0a1222] border border-amber-800/60 rounded-lg p-4 flex items-start gap-3 text-xs text-slate-300">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <p className="leading-relaxed">
            <span className="font-medium text-amber-200">Gemini AI not configured.</span> Set{' '}
            <span className="font-mono text-slate-200">GEMINI_API_KEY</span> in Settings &gt; Secrets
            to enable AI phishing language analysis. Other CyberGuard AI modules remain active.
          </p>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <motion.form
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.36, ease: [0.16, 1, 0.3, 1] }}
          onSubmit={handleAnalyze}
          className="relative overflow-hidden lg:col-span-6 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-5"
        >
          <ScannerReticle active={loading} />
          <div className="flex items-center justify-between gap-4">
            <span className="text-sm font-medium text-slate-200">Message Channel</span>
            <div className="inline-flex bg-[#050a14] border border-[#1e304d] rounded-md p-1 gap-1">
              {(['email', 'sms', 'message'] as const).map((item) => (
                <button
                  key={item}
                  type="button"
                  onClick={() => setChannel(item)}
                  className={`px-3 py-1 text-xs font-medium rounded capitalize transition-colors cursor-pointer ${
                    channel === item
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {item}
                </button>
              ))}
            </div>
          </div>

          {channel === 'email' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="phish-sender"
                  className="block text-xs font-medium text-slate-300 mb-1"
                >
                  Sender Address (optional)
                </label>
                <input
                  id="phish-sender"
                  type="text"
                  maxLength={254}
                  value={sender}
                  onChange={(e) => setSender(e.target.value)}
                  placeholder="alerts@payroll-verify.invalid"
                  className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-xs font-mono text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <label
                  htmlFor="phish-subject"
                  className="block text-xs font-medium text-slate-300 mb-1"
                >
                  Subject Line (optional)
                </label>
                <input
                  id="phish-subject"
                  type="text"
                  maxLength={240}
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="Action required: verify payroll"
                  className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>
          )}

          <div>
            <label htmlFor="phish-content" className="block text-sm font-medium text-slate-200 mb-1.5">
              Message Text (redact passwords or private tokens first)
            </label>
            <textarea
              id="phish-content"
              rows={channel === 'email' ? 7 : 9}
              required
              minLength={10}
              maxLength={4000}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Paste the suspicious email, SMS, or direct message body here..."
              className="w-full px-3.5 py-3 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500 resize-y"
            />
          </div>

          <div className="flex items-center justify-between text-xs text-slate-400">
            <button
              type="button"
              onClick={() => {
                setChannel('email');
                setSender('hr-payroll@corp-secure-update.invalid');
                setSubject('URGENT: Payroll Account Suspension Notice');
                setContent(
                  'URGENT: Your corporate payroll account will be suspended within 2 hours due to failed verification. Confirm your credentials immediately at https://payroll-update.example.invalid/auth?session=reset to avoid missed payment.',
                );
              }}
              className="text-blue-400 hover:text-blue-300 underline cursor-pointer"
            >
              Load sample phishing email
            </button>
            <span className="font-mono tabular-nums">{content.length} / 4000</span>
          </div>

          {error && (
            <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading || content.trim().length < 10}
            className="w-full py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
          >
            {loading ? 'Running AI Language Assessment...' : 'Analyze for Phishing'}
          </button>
        </motion.form>

        <div className="lg:col-span-6 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6">
          {!result ? (
            <div className="h-full min-h-[300px] flex flex-col items-center justify-center text-center text-slate-400 p-6">
              <MailWarning className="w-9 h-9 text-slate-600 mb-3" />
              <p className="text-sm text-slate-300 font-medium">No assessment yet</p>
              <p className="text-xs text-slate-500 mt-1 max-w-sm">
                Paste suspicious text to receive Gemini-assisted social engineering analysis and
                extracted link listings.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[#16243d]">
                <div>
                  <h2 className="text-lg font-semibold text-white">Assessment Result</h2>
                  <p className="text-xs text-blue-300 mt-0.5">{result.sourceLabel}</p>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <RiskLabel level={result.riskLevel} />
                  {onExplainInAssistant && (
                    <button
                      type="button"
                      onClick={() =>
                        onExplainInAssistant({
                          title: `Phishing Assessment (${result.channel.toUpperCase()})`,
                          context: `Scan Type: Phishing Detector (${result.channel.toUpperCase()})\nSource: ${result.sourceLabel}\nRisk Level: ${result.riskLevel}\nSummary: ${result.assessmentSummary}\nExtracted Links: ${result.suspiciousLinks.length > 0 ? result.suspiciousLinks.join(', ') : 'None'}\nSocial Engineering Indicators:\n${result.socialEngineeringIndicators.map((i) => `- [${i.severity}] ${i.label}: ${i.detail}`).join('\n')}`,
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

              <div className="bg-[#070e1c] border border-[#243859] rounded-md p-3.5 flex items-start gap-2.5 text-xs text-slate-300">
                <Info className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                <span>
                  This assessment comes from AI language analysis only.{' '}
                  {result.threatIntelConnected
                    ? 'External threat intel lookup enabled.'
                    : 'Verified threat intelligence lookup is not connected.'}
                </span>
              </div>

              <p className="text-sm text-slate-300 leading-relaxed">{result.assessmentSummary}</p>

              {result.suspiciousLinks.length > 0 && (
                <div className="space-y-1.5">
                  <p className="text-xs font-medium text-slate-200">
                    Extracted Links (Not Fetched)
                  </p>
                  <div className="divide-y divide-[#16243d] bg-[#050a14] border border-[#16243d] rounded-md">
                    {result.suspiciousLinks.map((lnk) => (
                      <div
                        key={lnk}
                        className="px-3 py-2.5 flex items-center justify-between gap-3"
                      >
                        <p className="text-xs font-mono text-amber-300 break-all min-w-0">{lnk}</p>
                        {onInspectUrl && (
                          <button
                            type="button"
                            onClick={() => onInspectUrl(lnk)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-blue-300 hover:text-white bg-[#0f1a2e] hover:bg-[#16243d] border border-[#243859] rounded whitespace-nowrap shrink-0 cursor-pointer"
                          >
                            <Link2 className="w-3 h-3" />
                            <span>Inspect URL</span>
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {result.socialEngineeringIndicators.length > 0 && (
                <div className="space-y-2">
                  <p className="text-xs font-medium text-slate-200">Social Engineering Indicators</p>
                  <div className="divide-y divide-[#16243d] border border-[#16243d] rounded-md">
                    {result.socialEngineeringIndicators.map((ind, idx) => (
                      <div key={idx} className="p-3 text-xs space-y-1">
                        <div className="flex justify-between gap-2">
                          <span className="font-medium text-slate-100">{ind.label}</span>
                          <span className="text-slate-400 capitalize">{ind.severity}</span>
                        </div>
                        <p className="text-slate-400">{ind.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-1.5">
                <p className="text-xs font-medium text-slate-200">Recommended Actions</p>
                <ul className="space-y-1 text-xs text-slate-300">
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
                  Assessment saved to history and exportable as PDF from Reports.
                </p>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
