import { GoogleGenAI } from '@google/genai';

export const DEFAULT_MODEL = 'gemini-helium';

let cachedKey: string | null = null;
let cachedClient: GoogleGenAI | null = null;

function readApiKey(): string {
  const raw = (process.env.GEMINI_API_KEY || '').trim();
  if (!raw || raw === 'MY_GEMINI_API_KEY') return '';
  return raw;
}

export function isGeminiConfigured(): boolean {
  return readApiKey().length > 0;
}

/**
 * Lazily instantiates the server-side Gemini client so missing GEMINI_API_KEY
 * never blocks server startup or breaks non-AI features.
 */
export function getGeminiClient(): GoogleGenAI | null {
  const key = readApiKey();
  if (!key) return null;
  if (!cachedClient || cachedKey !== key) {
    cachedKey = key;
    cachedClient = new GoogleGenAI({
      apiKey: key,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  }
  return cachedClient;
}
