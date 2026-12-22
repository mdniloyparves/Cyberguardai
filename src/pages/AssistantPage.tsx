import React, { useEffect, useState } from 'react';
import { AlertTriangle, BotMessageSquare, FileText, Send, ShieldCheck, X } from 'lucide-react';
import { engineStatusLabel, scanTypeLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import { formatTimestamp, listUserScans, type ScanDoc } from '../services/firestoreService';
import type { AssistantExplainPayload } from './ScanHistoryPage';

interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

interface AssistantPageProps {
  initialContext?: AssistantExplainPayload | null;
  onConsumeInitialContext?: () => void;
}

const STARTER_PROMPTS = [
  'How do I tell if a suspicious login email is phishing without clicking the link?',
  'Outline a first-hour incident response checklist after a user enters credentials on a fake site.',
  'Explain the limitations of relying only on visual inspection to detect deepfake images.',
  'What HTTP security headers should I configure on a Node.js web application?',
];

export function AssistantPage({
  initialContext,
  onConsumeInitialContext,
}: AssistantPageProps) {
  const { user, getIdToken, providerHealth } = useAuth();
  const geminiMissing = providerHealth !== null && !providerHealth.geminiConfigured;
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedScans, setSavedScans] = useState<ScanDoc[]>([]);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [attachedContext, setAttachedContext] = useState<AssistantExplainPayload | null>(null);

  useEffect(() => {
    if (!user?.uid) return;
    let cancelled = false;
    listUserScans(user.uid, 20)
      .then((rows) => {
        if (!cancelled) setSavedScans(rows);
      })
      .catch(() => {
        // Non-blocking: assistant still works without scan history dropdown
      });
    return () => {
      cancelled = true;
    };
  }, [user?.uid]);

  useEffect(() => {
    if (initialContext) {
      setAttachedContext(initialContext);
      setSelectedScanId('');
      onConsumeInitialContext?.();
    }
  }, [initialContext, onConsumeInitialContext]);

  const handleAttachScan = (scanId: string) => {
    setSelectedScanId(scanId);
    if (!scanId) {
      setAttachedContext(null);
      return;
    }
    const found = savedScans.find((s) => s.id === scanId);
    if (!found) return;
    setAttachedContext({
      title: `${scanTypeLabel(found.scanType)} — ${found.targetLabel}`,
      context: `Scan Type: ${scanTypeLabel(found.scanType)}\nTarget: ${found.targetLabel}\nRisk Level: ${found.riskLevel}\nEngine Status: ${engineStatusLabel(found.engineStatus)}\nRecorded: ${formatTimestamp(found.createdAt)}\nSummary: ${found.summary}`,
    });
  };

  const sendMessage = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || loading) return;

    const outgoingContent = (
      attachedContext
        ? `[Attached Scan Report — ${attachedContext.title.slice(0, 160)}]\n${attachedContext.context.slice(0, 4500)}\n\nQuestion: ${trimmed}`
        : trimmed
    ).slice(0, 7900);

    const nextMessages: ChatMessage[] = [...messages, { role: 'user', content: outgoingContent }];
    setMessages(nextMessages);
    setInput('');
    setAttachedContext(null);
    setSelectedScanId('');
    setLoading(true);
    setError(null);

    try {
      const token = await getIdToken();
      const res = await fetch('/api/assistant/chat', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ messages: nextMessages.slice(-20) }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        reply?: string;
        error?: string;
        details?: string;
      };
      if (!res.ok) {
        console.error('CyberGuard AI Assistant error:', {
          status: res.status,
          error: data.error,
          details: data.details,
        });
        throw new Error(data.error || 'Assistant request failed.');
      }
      setMessages((prev) => [...prev, { role: 'assistant', content: String(data.reply || '') }]);
    } catch (err) {
      console.error('CyberGuard AI Assistant request failed:', err);
      setError(err instanceof Error ? err.message : 'Unable to reach assistant.');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void sendMessage(input);
  };

  return (
    <div className="space-y-6 flex flex-col h-[calc(100vh-9rem)] min-h-[540px]">
      <div className="flex flex-wrap items-end justify-between gap-4 shrink-0">
        <div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">AI Security Assistant</h1>
          <p className="text-sm text-slate-400 mt-1">
            Defensive cybersecurity guidance powered by Gemini. Restricted to authorized defensive use.
          </p>
        </div>
        {messages.length > 0 && (
          <button
            type="button"
            onClick={() => {
              setMessages([]);
              setError(null);
            }}
            className="text-xs text-slate-400 hover:text-white border border-[#243859] rounded-md px-3 py-1.5 cursor-pointer"
          >
            Clear conversation
          </button>
        )}
      </div>

      {geminiMissing && (
        <div className="bg-[#0a1222] border border-amber-800/60 rounded-lg p-4 flex items-start gap-3 text-xs text-slate-300 shrink-0">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <p className="leading-relaxed">
            <span className="font-medium text-amber-200">Gemini AI not configured.</span> Set{' '}
            <span className="font-mono text-slate-200">GEMINI_API_KEY</span> in Settings &gt; Secrets
            to enable the AI Security Assistant. URL scanning, IOC management, and report exports
            continue working normally.
          </p>
        </div>
      )}

      <div className="flex-1 bg-[#0a1222] border border-[#1a2b47] rounded-lg flex flex-col overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[#16243d] bg-[#070e1c] flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <FileText className="w-4 h-4 text-slate-400 shrink-0" />
            <label htmlFor="attach-scan-select" className="text-xs text-slate-400 whitespace-nowrap">
              Report context:
            </label>
            <select
              id="attach-scan-select"
              value={selectedScanId}
              onChange={(e) => handleAttachScan(e.target.value)}
              className="px-2.5 py-1 bg-[#050a14] border border-[#243859] rounded text-xs text-slate-200 max-w-[260px]"
            >
              <option value="">Attach a saved scan report...</option>
              {savedScans.map((scan) => (
                <option key={scan.id} value={scan.id}>
                  {scanTypeLabel(scan.scanType)} — {scan.targetLabel.slice(0, 40)}
                </option>
              ))}
            </select>
          </div>
          {attachedContext && (
            <div className="flex items-center gap-2 text-xs">
              <span className="text-blue-300 truncate max-w-[240px]">
                Attached: {attachedContext.title}
              </span>
              <button
                type="button"
                disabled={loading}
                onClick={() =>
                  void sendMessage(
                    'Explain this scan report in plain language, highlight any important limitations, and list practical defensive next steps.',
                  )
                }
                className="px-2.5 py-1 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded text-[11px] font-medium whitespace-nowrap cursor-pointer"
              >
                Explain Report
              </button>
              <button
                type="button"
                aria-label="Remove attached context"
                onClick={() => {
                  setAttachedContext(null);
                  setSelectedScanId('');
                }}
                className="p-1 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {messages.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-center max-w-xl mx-auto space-y-6">
              <div className="space-y-2">
                <BotMessageSquare className="w-9 h-9 text-blue-400 mx-auto" />
                <h2 className="text-lg font-semibold text-white">Ask a defensive security question</h2>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Explain reports, review phishing indicators, plan incident response, or ask for
                  secure coding recommendations. Offensive exploitation requests are declined.
                </p>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 w-full text-left">
                {STARTER_PROMPTS.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    onClick={() => void sendMessage(prompt)}
                    className="p-3.5 text-xs text-slate-300 bg-[#070e1c] hover:bg-[#0f1a2e] border border-[#1e304d] rounded-md transition-colors cursor-pointer leading-relaxed"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((msg, idx) => (
              <div
                key={idx}
                className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                <div
                  className={`max-w-2xl rounded-lg px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
                    msg.role === 'user'
                      ? 'bg-blue-600 text-white'
                      : 'bg-[#070e1c] border border-[#1e304d] text-slate-200'
                  }`}
                >
                  {msg.role === 'assistant' && (
                    <div className="flex items-center gap-1.5 text-[11px] font-medium text-blue-400 mb-1.5">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>CyberGuard Defensive Assistant</span>
                    </div>
                  )}
                  {msg.content}
                </div>
              </div>
            ))
          )}
          {loading && (
            <div className="flex justify-start">
              <div className="bg-[#070e1c] border border-[#1e304d] rounded-lg px-4 py-3 text-xs text-slate-400">
                Preparing defensive guidance...
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="px-6 py-2.5 bg-red-950/40 border-t border-red-800/70 text-xs text-red-300">
            {error}
          </div>
        )}

        <form
          onSubmit={handleSubmit}
          className="p-4 border-t border-[#16243d] bg-[#070e1c] flex items-center gap-3 shrink-0"
        >
          <input
            type="text"
            value={input}
            maxLength={3000}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask about phishing defense, report interpretation, incident response, or secure coding..."
            className="flex-1 px-4 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
          />
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="inline-flex items-center gap-2 px-4 py-2.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-medium rounded-md cursor-pointer shrink-0"
          >
            <Send className="w-4 h-4" />
            <span className="hidden sm:inline">Send</span>
          </button>
        </form>
      </div>
    </div>
  );
}
