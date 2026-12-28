import { useState } from 'react';
import { Check, Copy, KeyRound, Terminal, Trash2, X } from 'lucide-react';
import { buildPromptGuardProxySnippets } from '../../shared/promptGuard';
import {
  createPromptGuardApiKey,
  generatePgLiveApiKey,
  revokePromptGuardApiKey,
  type PromptGuardApiKeyDoc,
} from '../services/promptGuardService';

export interface ConnectLlmModalProps {
  open: boolean;
  mode: 'live' | 'demo';
  ownerId?: string;
  actorEmail?: string;
  keys?: PromptGuardApiKeyDoc[];
  maxEndpoints?: number;
  onKeysChanged?: () => void;
  onClose: () => void;
}

export function ConnectLlmModal({
  open,
  mode,
  ownerId = '',
  actorEmail = 'demo@cyberguard.local',
  keys = [],
  maxEndpoints = 1,
  onKeysChanged,
  onClose,
}: ConnectLlmModalProps) {
  const [name, setName] = useState('Customer Support Chatbot');
  const [provider, setProvider] = useState<PromptGuardApiKeyDoc['provider']>('openai');
  const [snippetTab, setSnippetTab] = useState<'python' | 'node' | 'curl'>('python');
  const [generatedKey, setGeneratedKey] = useState<string | null>(() =>
    mode === 'demo' ? generatePgLiveApiKey() : null,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (!open) return null;

  const snippets = buildPromptGuardProxySnippets(generatedKey || 'pg-live-YOUR_KEY_HERE');

  const handleCopy = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      setCopiedId(null);
    }
  };

  const handleGenerate = async () => {
    setError(null);
    if (mode !== 'live' || !ownerId) {
      setGeneratedKey(generatePgLiveApiKey());
      return;
    }
    if (maxEndpoints >= 0 && keys.length >= maxEndpoints) {
      setError(
        `Your current plan allows ${maxEndpoints} AI endpoint${maxEndpoints === 1 ? '' : 's'}. Upgrade to generate more keys.`,
      );
      return;
    }
    setBusy(true);
    try {
      const { rawKey } = await createPromptGuardApiKey({
        ownerId,
        actorEmail,
        name,
        provider,
      });
      setGeneratedKey(rawKey);
      onKeysChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate API key.');
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (k: PromptGuardApiKeyDoc) => {
    if (!ownerId) return;
    await revokePromptGuardApiKey({
      id: k.id,
      ownerId,
      actorEmail,
      name: k.name,
    });
    onKeysChanged?.();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="w-full max-w-2xl bg-[#0a1024] border border-violet-500/50 rounded-xl overflow-hidden shadow-2xl shadow-violet-950/50 max-h-[90vh] flex flex-col">
        <div className="px-6 py-4 border-b border-[#1f2647] flex items-start justify-between gap-3">
          <div>
            <p className="text-xs font-mono text-violet-400 uppercase tracking-wider flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5" />
              <span>1-Line API Gateway Integration</span>
            </p>
            <h3 className="text-lg font-semibold text-white mt-0.5">Connect Your LLM to PromptGuard AI</h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5 overflow-y-auto">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Endpoint name"
              className="sm:col-span-2 bg-[#050814] border border-[#242c54] focus:border-violet-500 rounded-md px-3 py-2 text-xs text-white outline-none"
            />
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value as PromptGuardApiKeyDoc['provider'])}
              className="bg-[#050814] border border-[#242c54] focus:border-violet-500 rounded-md px-3 py-2 text-xs text-white outline-none"
            >
              <option value="openai">OpenAI</option>
              <option value="gemini">Google Gemini</option>
              <option value="claude">Anthropic Claude</option>
              <option value="llama">Llama / vLLM</option>
            </select>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleGenerate()}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-white rounded-md cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>{busy ? 'Generating...' : generatedKey ? 'Generate New pg-live Key' : 'Generate pg-live API Key'}</span>
            </button>
            <span className="text-[11px] text-slate-400">
              {mode === 'live'
                ? 'Raw key shown once. Only SHA-256 hash & prefix are stored.'
                : 'Preview key for interactive sandbox integration.'}
            </span>
          </div>

          {error && (
            <div className="px-3 py-2 text-xs bg-rose-950/50 border border-rose-700/60 text-rose-200 rounded-md">
              {error}
            </div>
          )}

          {generatedKey && (
            <div className="p-3.5 rounded-lg bg-[#050814] border border-violet-500/40 flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="text-[10px] font-mono text-violet-300 uppercase">Your Gateway API Key (Copy Now)</p>
                <p className="text-xs font-mono text-white break-all mt-0.5">{generatedKey}</p>
              </div>
              <button
                type="button"
                onClick={() => void handleCopy(generatedKey, 'key')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px] bg-[#141936] hover:bg-[#1e2652] text-violet-200 border border-violet-500/40 rounded cursor-pointer shrink-0"
              >
                {copiedId === 'key' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedId === 'key' ? 'Copied' : 'Copy Key'}</span>
              </button>
            </div>
          )}

          {/* Code snippet tabs */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="inline-flex gap-1 p-1 bg-[#050814] border border-[#1f2647] rounded-lg">
                {(['python', 'node', 'curl'] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setSnippetTab(t)}
                    className={`px-3 py-1 text-[11px] font-semibold rounded cursor-pointer uppercase ${
                      snippetTab === t ? 'bg-violet-600 text-white' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => void handleCopy(snippets[snippetTab], 'snippet')}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] text-violet-300 hover:text-white cursor-pointer"
              >
                {copiedId === 'snippet' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedId === 'snippet' ? 'Copied Snippet' : 'Copy Snippet'}</span>
              </button>
            </div>
            <pre className="p-4 rounded-lg bg-[#050814] border border-[#1f2647] text-[11px] font-mono text-violet-100 overflow-x-auto leading-relaxed">
              {snippets[snippetTab]}
            </pre>
          </div>

          {/* Saved keys list (live mode) */}
          {mode === 'live' && keys.length > 0 && (
            <div className="space-y-2 pt-2 border-t border-[#1f2647]">
              <p className="text-xs font-semibold text-white">Active Gateway Keys ({keys.length})</p>
              <div className="space-y-1.5">
                {keys.map((k) => (
                  <div
                    key={k.id}
                    className="px-3 py-2 rounded bg-[#050814] border border-[#1f2647] flex items-center justify-between gap-2 text-xs"
                  >
                    <div>
                      <span className="font-semibold text-white">{k.name}</span>
                      <span className="ml-2 font-mono text-violet-300">{k.keyPrefix}</span>
                      <span className="ml-2 text-[10px] font-mono text-slate-500 uppercase">{k.provider}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleRevoke(k)}
                      title="Revoke key"
                      className="p-1 text-slate-500 hover:text-rose-400 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
