import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Bot,
  Globe,
  Mic,
  MicOff,
  Send,
  Shield,
  Square,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  lang?: string;
  isError?: boolean;
}

interface SpeechRecognitionResultEventLike {
  results: {
    length: number;
    [index: number]: {
      isFinal: boolean;
      [altIndex: number]: {
        transcript: string;
      };
    };
  };
}

interface SpeechRecognitionErrorEventLike {
  error: string;
}

interface SpeechRecognitionLike {
  lang: string;
  interimResults: boolean;
  continuous: boolean;
  maxAlternatives: number;
  start: () => void;
  stop: () => void;
  abort: () => void;
  onresult: ((event: SpeechRecognitionResultEventLike) => void) | null;
  onerror: ((event: SpeechRecognitionErrorEventLike) => void) | null;
  onend: (() => void) | null;
}

type SpeechRecognitionCtor = new () => SpeechRecognitionLike;

declare global {
  interface Window {
    SpeechRecognition?: SpeechRecognitionCtor;
    webkitSpeechRecognition?: SpeechRecognitionCtor;
  }
}

interface LanguageOption {
  code: string;
  label: string;
  shortLabel: string;
  placeholder: string;
}

const LANGUAGE_OPTIONS: LanguageOption[] = [
  { code: 'auto', label: 'Auto-Detect', shortLabel: 'Auto', placeholder: 'Ask in your language...' },
  { code: 'en-US', label: 'English (en-US)', shortLabel: 'EN', placeholder: 'Ask in English...' },
  { code: 'bn-BD', label: 'Bengali (bn-BD)', shortLabel: 'বাংলা', placeholder: 'বাংলায় জিজ্ঞাসা করুন...' },
  { code: 'ar-SA', label: 'Arabic (ar-SA)', shortLabel: 'العربية', placeholder: 'اسأل باللغة العربية...' },
  { code: 'es-ES', label: 'Spanish (es-ES)', shortLabel: 'ES', placeholder: 'Pregunta en español...' },
  { code: 'hi-IN', label: 'Hindi (hi-IN)', shortLabel: 'हिन्दी', placeholder: 'हिंदी में पूछें...' },
  { code: 'fr-FR', label: 'French (fr-FR)', shortLabel: 'FR', placeholder: 'Posez votre question en français...' },
  { code: 'de-DE', label: 'German (de-DE)', shortLabel: 'DE', placeholder: 'Fragen Sie auf Deutsch...' },
  { code: 'zh-CN', label: 'Chinese (zh-CN)', shortLabel: '中文', placeholder: '请用中文提问...' },
  { code: 'ja-JP', label: 'Japanese (ja-JP)', shortLabel: '日本語', placeholder: '日本語で質問してください...' },
  { code: 'ru-RU', label: 'Russian (ru-RU)', shortLabel: 'RU', placeholder: 'Спросите на русском...' },
  { code: 'pt-BR', label: 'Portuguese (pt-BR)', shortLabel: 'PT', placeholder: 'Pergunte em português...' },
];

const WELCOME_MESSAGE: ChatMessage = {
  id: 'welcome',
  role: 'assistant',
  lang: 'en-US',
  content:
    'Welcome to CyberGuard AI! Ask me anything in any language — select Auto-Detect or choose your preferred language above for live translated text and voice answers.',
};

const QUICK_FAQ_CHIPS = [
  'How does Deepfake detection work?',
  'Free trial details',
  'How to activate Pro via Airtm?',
  'Is my data safe?',
];

function detectLocaleFromText(text: string, fallback = 'en-US'): string {
  if (/[\u0980-\u09FF]/.test(text)) return 'bn-BD';
  if (/[\u0600-\u06FF\u0750-\u077F]/.test(text)) return 'ar-SA';
  if (/[\u0900-\u097F]/.test(text)) return 'hi-IN';
  if (/[\u3040-\u30FF]/.test(text)) return 'ja-JP';
  if (/[\u4E00-\u9FFF]/.test(text)) return 'zh-CN';
  if (/[\u0400-\u04FF]/.test(text)) return 'ru-RU';
  const lower = ` ${text.toLowerCase()} `;
  if (/[¿¡ñ]|\b(hola|para|como|cómo|puedes|nuestro|nuestra|gratis|también|solo|con|los|las|una|que)\b/.test(lower)) {
    return 'es-ES';
  }
  if (/[çãõêâ]|\b(olá|você|não|seu|sua|para|com|como|nosso|nossa|gratuito|enviar|ativar|também)\b/.test(lower)) {
    return 'pt-BR';
  }
  if (/[éèêëàùœ]|\b(bonjour|pour|vous|votre|avec|nous|notre|merci|comment|gratuit|essai|est|les|des)\b/.test(lower)) {
    return 'fr-FR';
  }
  if (/[äöüß]|\b(hallo|und|sie|ihr|ihre|für|mit|über|nicht|können|kostenlos|anleitung|oder|das|der|die)\b/.test(lower)) {
    return 'de-DE';
  }
  return fallback;
}

function isRtlText(text: string, lang?: string): boolean {
  return Boolean(lang?.startsWith('ar') || /[\u0600-\u06FF\u0750-\u077F]/.test(text));
}

function cleanTextForSpeech(text: string): string {
  return text
    .replace(/[*_`#>~]/g, '')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

function selectBestVoice(
  voices: SpeechSynthesisVoice[],
  targetLocale: string,
): SpeechSynthesisVoice | null {
  const norm = targetLocale.toLowerCase();
  const baseLang = norm.split('-')[0];
  return (
    voices.find((v) => v.lang.toLowerCase() === norm) ||
    voices.find((v) => v.lang.toLowerCase().replace('_', '-') === norm) ||
    voices.find((v) => v.lang.toLowerCase().startsWith(`${baseLang}-`)) ||
    voices.find((v) => v.lang.toLowerCase() === baseLang) ||
    null
  );
}

export function FloatingAssistantWidget() {
  const [open, setOpen] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([WELCOME_MESSAGE]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [voiceEnabled, setVoiceEnabled] = useState(true);
  const [selectedLang, setSelectedLang] = useState<string>('auto');
  const [isListening, setIsListening] = useState(false);
  const [isSpeaking, setIsSpeaking] = useState(false);
  const [voiceNotice, setVoiceNotice] = useState<string | null>(null);
  const [availableVoices, setAvailableVoices] = useState<SpeechSynthesisVoice[]>([]);

  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);
  const lastInputWasVoiceRef = useRef(false);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const selectedLangOption =
    LANGUAGE_OPTIONS.find((opt) => opt.code === selectedLang) || LANGUAGE_OPTIONS[0];

  const stopSpeaking = useCallback(() => {
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      try {
        window.speechSynthesis.cancel();
      } catch {
        // Ignore synthesis cancel errors in restricted browsers
      }
    }
    setIsSpeaking(false);
  }, []);

  const stopListening = useCallback(() => {
    if (recognitionRef.current) {
      try {
        recognitionRef.current.stop();
      } catch {
        // Ignore already-stopped recognition
      }
      recognitionRef.current = null;
    }
    setIsListening(false);
  }, []);

  // Load browser voices reliably (voices often populate asynchronously)
  useEffect(() => {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return undefined;
    const synth = window.speechSynthesis;
    const loadVoices = () => {
      const list = synth.getVoices();
      if (list.length > 0) setAvailableVoices(list);
    };
    loadVoices();
    synth.addEventListener?.('voiceschanged', loadVoices);
    return () => {
      synth.removeEventListener?.('voiceschanged', loadVoices);
    };
  }, []);

  // Allow page CTAs (such as the FAQ section) to open the floating assistant
  useEffect(() => {
    const handleExternalOpen = () => setOpen(true);
    window.addEventListener('cyberguard:open-assistant', handleExternalOpen);
    return () => window.removeEventListener('cyberguard:open-assistant', handleExternalOpen);
  }, []);

  useEffect(() => {
    if (open) {
      messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
      const timer = window.setTimeout(() => inputRef.current?.focus(), 180);
      return () => window.clearTimeout(timer);
    }
    stopListening();
    stopSpeaking();
    return undefined;
  }, [open, stopListening, stopSpeaking]);

  useEffect(() => {
    if (open) {
      messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, loading, open]);

  useEffect(() => {
    return () => {
      if (recognitionRef.current) {
        try {
          recognitionRef.current.abort();
        } catch {
          // Ignore cleanup errors
        }
      }
      if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
        try {
          window.speechSynthesis.cancel();
        } catch {
          // Ignore cleanup errors
        }
      }
    };
  }, []);

  const speakText = useCallback(
    (rawText: string, targetLocale?: string) => {
      if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;
      const cleaned = cleanTextForSpeech(rawText);
      if (!cleaned) return;

      stopSpeaking();
      try {
        const utterance = new SpeechSynthesisUtterance(cleaned);
        const browserLocale = navigator.language || 'en-US';
        const resolvedLocale =
          targetLocale && targetLocale !== 'auto'
            ? targetLocale
            : detectLocaleFromText(cleaned, browserLocale);

        utterance.lang = resolvedLocale;
        utterance.rate = 1.0;
        utterance.pitch = 1.0;

        const liveVoices =
          availableVoices.length > 0 ? availableVoices : window.speechSynthesis.getVoices();
        const preferred = selectBestVoice(liveVoices, resolvedLocale);
        if (preferred) {
          utterance.voice = preferred;
        }

        utterance.onstart = () => setIsSpeaking(true);
        utterance.onend = () => setIsSpeaking(false);
        utterance.onerror = () => setIsSpeaking(false);

        setIsSpeaking(true);
        window.speechSynthesis.speak(utterance);
      } catch {
        setIsSpeaking(false);
      }
    },
    [availableVoices, stopSpeaking],
  );

  const toggleVoiceReplies = () => {
    setVoiceEnabled((prev) => {
      const next = !prev;
      if (!next) {
        stopSpeaking();
      }
      return next;
    });
  };

  const handleLanguageChange = (nextCode: string) => {
    setSelectedLang(nextCode);
    setVoiceNotice(null);
    if (isListening) {
      stopListening();
    }
  };

  const toggleListening = () => {
    setVoiceNotice(null);
    if (isListening) {
      stopListening();
      return;
    }

    if (typeof window === 'undefined') return;
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRec) {
      setVoiceNotice(
        'Voice input is not supported in this browser. Try Chrome, Edge, or Safari, or type your question.',
      );
      return;
    }

    stopSpeaking();
    try {
      const recognition = new SpeechRec();
      const recLang =
        selectedLang === 'auto' ? navigator.language || 'en-US' : selectedLang;
      recognition.lang = recLang;
      recognition.interimResults = true;
      recognition.continuous = false;
      recognition.maxAlternatives = 1;

      recognition.onresult = (event) => {
        let combined = '';
        for (let i = 0; i < event.results.length; i += 1) {
          combined += event.results[i]?.[0]?.transcript || '';
        }
        const trimmed = combined.trim();
        if (trimmed) {
          lastInputWasVoiceRef.current = true;
          setInput(trimmed);
        }
      };

      recognition.onerror = (event) => {
        if (event.error === 'not-allowed' || event.error === 'service-not-allowed') {
          setVoiceNotice('Microphone permission was denied. Allow mic access to use voice input.');
        } else if (event.error !== 'aborted' && event.error !== 'no-speech') {
          setVoiceNotice('Could not capture voice input. Please try again.');
        }
        setIsListening(false);
        recognitionRef.current = null;
      };

      recognition.onend = () => {
        setIsListening(false);
        recognitionRef.current = null;
      };

      recognitionRef.current = recognition;
      setIsListening(true);
      recognition.start();
    } catch {
      setIsListening(false);
      recognitionRef.current = null;
      setVoiceNotice('Unable to start microphone right now. Please try typing your question.');
    }
  };

  const sendMessage = async (overrideText?: string) => {
    const trimmed = (overrideText ?? input).trim();
    if (!trimmed || loading) return;

    const triggeredViaVoice = !overrideText && lastInputWasVoiceRef.current;
    lastInputWasVoiceRef.current = false;
    stopListening();
    stopSpeaking();
    setVoiceNotice(null);

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: trimmed,
      lang: selectedLang !== 'auto' ? selectedLang : undefined,
    };

    const nextHistory = [...messages, userMsg].filter((m) => !m.isError);
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    try {
      const apiMessages = nextHistory.slice(-12).map((m) => ({
        role: m.role,
        content: m.content.slice(0, 1500),
      }));

      const res = await fetch('/api/support-chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          messages: apiMessages,
          targetLanguage: selectedLang,
          browserLang: typeof navigator !== 'undefined' ? navigator.language : 'en-US',
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        reply?: string;
        detectedLang?: string;
        error?: string;
        details?: string;
      };
      if (!res.ok) {
        const detailedMessage = data.details ? `${data.error} (${data.details})` : data.error;
        console.error('CyberGuard AI Support Chat error:', {
          status: res.status,
          error: data.error,
          details: data.details,
        });
        throw new Error(detailedMessage || 'Unable to reach CyberGuard AI Support Assistant.');
      }

      const replyText =
        (data.reply || '').trim() ||
        'Sorry, I could not generate a response right now. Please try again.';
      const replyLang =
        selectedLang !== 'auto'
          ? selectedLang
          : data.detectedLang || detectLocaleFromText(replyText, navigator.language || 'en-US');

      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: replyText,
          lang: replyLang,
        },
      ]);

      if (voiceEnabled || triggeredViaVoice) {
        speakText(replyText, replyLang);
      }
    } catch (err) {
      console.error('CyberGuard AI Support Chat request failed:', err);
      const errText =
        err instanceof Error
          ? err.message
          : 'Unable to reach the assistant right now. Please try again shortly.';
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          role: 'assistant',
          content: errText,
          isError: true,
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed bottom-5 right-5 z-50 flex flex-col items-end no-print">
      <AnimatePresence>
        {open && (
          <motion.section
            key="cyberguard-floating-chat"
            initial={{ opacity: 0, y: 16, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 12, scale: 0.96 }}
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            aria-label="CyberGuard AI Support and Multi-Language Voice Assistant"
            className="mb-3 w-[calc(100vw-2.5rem)] sm:w-[410px] h-[540px] max-h-[calc(100vh-6.5rem)] flex flex-col bg-[#080f1f]/95 backdrop-blur-md border border-cyan-500/40 rounded-xl shadow-[0_0_32px_rgba(6,182,212,0.18)] overflow-hidden text-slate-100"
          >
            {/* Header */}
            <header className="px-4 py-3 bg-[#050a14]/90 border-b border-cyan-500/25 flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2.5 min-w-0">
                <div className="relative flex items-center justify-center w-9 h-9 rounded-lg bg-cyan-950/70 border border-cyan-400/50 text-cyan-300 shrink-0">
                  {(isListening || isSpeaking) && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-0 rounded-lg border border-cyan-400/70 animate-ping"
                    />
                  )}
                  <Bot className="w-4.5 h-4.5 relative" />
                </div>
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold text-white truncate leading-tight">
                    CyberGuard AI Translator
                  </h2>
                  <p className="text-[11px] text-cyan-300/90 flex items-center gap-1.5 mt-0.5 truncate">
                    {isListening
                      ? 'Listening...'
                      : isSpeaking
                        ? 'Speaking...'
                        : loading
                          ? 'Translating & thinking...'
                          : `Live · ${selectedLangOption.shortLabel}`}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-1 shrink-0">
                {/* Global Language Selector with Globe Icon */}
                <label
                  title="Select reply & voice recognition language"
                  className="inline-flex items-center gap-1 px-1.5 py-1 rounded border border-cyan-500/35 bg-[#0a1529] text-cyan-300 hover:border-cyan-400/60"
                >
                  <Globe className="w-3.5 h-3.5 shrink-0" />
                  <select
                    aria-label="Select chatbot language"
                    value={selectedLang}
                    onChange={(e) => handleLanguageChange(e.target.value)}
                    className="bg-transparent text-[10px] font-medium text-cyan-200 focus:outline-none cursor-pointer max-w-[82px]"
                  >
                    {LANGUAGE_OPTIONS.map((opt) => (
                      <option
                        key={opt.code}
                        value={opt.code}
                        className="bg-[#0a1529] text-slate-100"
                      >
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </label>

                <button
                  type="button"
                  onClick={toggleVoiceReplies}
                  title={voiceEnabled ? 'Mute AI voice replies' : 'Unmute AI voice replies'}
                  aria-label={voiceEnabled ? 'Mute AI voice replies' : 'Unmute AI voice replies'}
                  className={`p-1.5 rounded-md border transition-colors cursor-pointer ${
                    voiceEnabled
                      ? 'border-cyan-500/40 bg-cyan-950/50 text-cyan-300 hover:bg-cyan-900/60'
                      : 'border-[#243859] bg-[#0a1529] text-slate-400 hover:text-white'
                  }`}
                >
                  {voiceEnabled ? (
                    <Volume2 className="w-4 h-4" />
                  ) : (
                    <VolumeX className="w-4 h-4" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  aria-label="Close AI assistant"
                  className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-[#16243d] cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </header>

            {/* Live Voice Activity Bar */}
            {(isListening || isSpeaking) && (
              <div className="px-4 py-2 bg-cyan-950/45 border-b border-cyan-500/30 flex items-center justify-between gap-2 text-xs text-cyan-200 shrink-0">
                <div className="flex items-center gap-2.5">
                  <div className="flex items-end gap-0.5 h-3.5" aria-hidden="true">
                    <span className="w-1 h-2 bg-cyan-400 rounded-full animate-pulse" />
                    <span className="w-1 h-3.5 bg-blue-400 rounded-full animate-pulse [animation-delay:120ms]" />
                    <span className="w-1 h-2.5 bg-cyan-300 rounded-full animate-pulse [animation-delay:240ms]" />
                    <span className="w-1 h-3 bg-blue-400 rounded-full animate-pulse [animation-delay:360ms]" />
                  </div>
                  <span className="font-medium">
                    {isListening
                      ? `Listening (${selectedLangOption.label})...`
                      : 'Speaking response...'}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    if (isListening) stopListening();
                    if (isSpeaking) stopSpeaking();
                  }}
                  className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] rounded border border-cyan-400/40 text-cyan-100 hover:bg-cyan-900/50 cursor-pointer"
                >
                  <Square className="w-2.5 h-2.5 fill-current" />
                  <span>Stop</span>
                </button>
              </div>
            )}

            {/* Message History */}
            <div className="flex-1 overflow-y-auto px-4 py-4 space-y-3.5">
              {messages.map((msg) => {
                const isUser = msg.role === 'user';
                const rtl = isRtlText(msg.content, msg.lang);
                return (
                  <div
                    key={msg.id}
                    className={`flex ${isUser ? 'justify-end' : 'justify-start'}`}
                  >
                    <div
                      dir={rtl ? 'rtl' : 'ltr'}
                      className={`max-w-[85%] rounded-lg px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-wrap break-words ${
                        isUser
                          ? 'bg-gradient-to-br from-blue-600 to-cyan-600 text-white'
                          : msg.isError
                            ? 'bg-red-950/50 border border-red-700/60 text-red-200'
                            : 'bg-[#0c172b] border border-cyan-500/20 text-slate-200'
                      }`}
                    >
                      {!isUser && (
                        <div className="flex items-center justify-between gap-2 text-[10px] font-medium text-cyan-400 mb-1">
                          <span className="inline-flex items-center gap-1.5">
                            <Shield className="w-3 h-3" />
                            <span>CyberGuard AI</span>
                          </span>
                          {msg.lang && msg.id !== 'welcome' && (
                            <span className="font-mono text-[9px] text-cyan-300/70">
                              {msg.lang}
                            </span>
                          )}
                        </div>
                      )}
                      {msg.content}
                    </div>
                  </div>
                );
              })}

              {loading && (
                <div className="flex justify-start">
                  <div className="bg-[#0c172b] border border-cyan-500/20 rounded-lg px-3.5 py-2.5 flex items-center gap-1.5">
                    <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
                    <span className="w-1.5 h-1.5 rounded-full bg-blue-400 animate-pulse [animation-delay:150ms]" />
                    <span className="w-1.5 h-1.5 rounded-full bg-cyan-300 animate-pulse [animation-delay:300ms]" />
                  </div>
                </div>
              )}

              <div ref={messagesEndRef} />
            </div>

            {/* Optional voice notice */}
            {voiceNotice && (
              <div className="px-4 py-2 bg-amber-950/40 border-t border-amber-700/40 text-[11px] text-amber-200 shrink-0">
                {voiceNotice}
              </div>
            )}

            {/* Quick FAQ Chips right above the message input box on a new chat */}
            {messages.length === 1 && !loading && (
              <div
                aria-label="Quick FAQ suggestions"
                className="px-3 pt-2.5 pb-2 bg-[#060d1c] border-t border-cyan-500/20 flex flex-wrap gap-1.5 shrink-0"
              >
                {QUICK_FAQ_CHIPS.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    onClick={() => void sendMessage(prompt)}
                    className="px-2.5 py-1.5 text-[11px] font-medium text-cyan-200 bg-[#0b1830] hover:bg-cyan-950/80 border border-cyan-500/35 hover:border-cyan-400/70 rounded-full transition-colors cursor-pointer"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            )}

            {/* Input Form */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void sendMessage();
              }}
              className="p-3 bg-[#050a14]/95 border-t border-cyan-500/25 flex items-center gap-2 shrink-0"
            >
              <button
                type="button"
                onClick={toggleListening}
                aria-label={isListening ? 'Stop voice input' : 'Start voice input'}
                title={
                  isListening
                    ? 'Stop listening'
                    : `Speak question (${selectedLangOption.label})`
                }
                className={`relative p-2.5 rounded-lg border transition-colors shrink-0 cursor-pointer ${
                  isListening
                    ? 'bg-cyan-500/25 border-cyan-400 text-cyan-200 shadow-[0_0_16px_rgba(34,211,238,0.45)]'
                    : 'bg-[#0b172c] border-[#243859] text-cyan-300 hover:border-cyan-400/60 hover:bg-cyan-950/60'
                }`}
              >
                {isListening && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-0 rounded-lg border border-cyan-300 animate-ping"
                  />
                )}
                {isListening ? (
                  <MicOff className="w-4 h-4 relative" />
                ) : (
                  <Mic className="w-4 h-4 relative" />
                )}
              </button>

              <input
                ref={inputRef}
                type="text"
                dir={selectedLang.startsWith('ar') ? 'rtl' : 'ltr'}
                value={input}
                onChange={(e) => {
                  lastInputWasVoiceRef.current = false;
                  setInput(e.target.value);
                }}
                maxLength={1500}
                placeholder={
                  isListening
                    ? `Listening (${selectedLangOption.shortLabel})... speak now`
                    : selectedLangOption.placeholder
                }
                aria-label="Message CyberGuard AI Assistant"
                className="flex-1 min-w-0 px-3 py-2.5 bg-[#0a1426] border border-[#243859] rounded-lg text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
              />

              <button
                type="submit"
                disabled={!input.trim() || loading}
                aria-label="Send message"
                className="p-2.5 rounded-lg bg-gradient-to-br from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 disabled:opacity-45 text-white shrink-0 transition-colors cursor-pointer"
              >
                <Send className="w-4 h-4" />
              </button>
            </form>
          </motion.section>
        )}
      </AnimatePresence>

      {/* Floating Launcher Button */}
      <motion.button
        type="button"
        whileHover={{ scale: 1.05 }}
        whileTap={{ scale: 0.96 }}
        onClick={() => setOpen((prev) => !prev)}
        aria-label={open ? 'Close CyberGuard AI Assistant' : 'Open CyberGuard AI Assistant'}
        className="relative w-14 h-14 rounded-full bg-gradient-to-br from-[#07152e] via-[#0b2347] to-[#083049] border border-cyan-400/70 text-cyan-200 shadow-[0_0_24px_rgba(34,211,238,0.35)] hover:shadow-[0_0_32px_rgba(34,211,238,0.55)] flex items-center justify-center transition-shadow cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
      >
        {(isListening || isSpeaking) && (
          <span
            aria-hidden="true"
            className="absolute inset-0 rounded-full border-2 border-cyan-400/80 animate-ping"
          />
        )}
        {open ? <X className="w-6 h-6 relative" /> : <Bot className="w-6 h-6 relative" />}
      </motion.button>
    </div>
  );
}
