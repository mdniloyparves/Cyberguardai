import { GoogleGenAI } from '@google/genai';

export const DEFAULT_MODEL = 'gemini-helium';

let cachedKey: string | null = null;
let cachedClient: GoogleGenAI | null = null;
let cachedAudioKey: string | null = null;
let cachedAudioClient: GoogleGenAI | null = null;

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

/**
 * Dedicated v1beta client for Gemini 3.8 TTS and audio transcription models.
 */
export function getAudioGeminiClient(): GoogleGenAI | null {
  const key = readApiKey();
  if (!key) return null;
  if (!cachedAudioClient || cachedAudioKey !== key) {
    cachedAudioKey = key;
    cachedAudioClient = new GoogleGenAI({
      apiKey: key,
      apiVersion: 'v1beta',
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  }
  return cachedAudioClient;
}

export const CHAT_PRIMARY_MODEL = 'gemini-3.5-flash-lite';

export async function runConversationalChat(params: {
  systemInstruction: string;
  transcript: string;
}): Promise<{ reply: string; model: string }> {
  const client = getGeminiClient();
  if (!client || !isGeminiConfigured()) {
    const err = new Error('GEMINI_API_KEY is not configured on this server.');
    (err as Error & { code?: string }).code = 'GEMINI_NOT_CONFIGURED';
    throw err;
  }

  const candidateModels = [CHAT_PRIMARY_MODEL, DEFAULT_MODEL];
  let lastError: unknown = null;

  for (const model of candidateModels) {
    try {
      const interaction = await client.interactions.create({
        model,
        system_instruction: params.systemInstruction,
        input: params.transcript,
        store: false,
      });
      const text = (interaction.output_text || '').trim();
      if (text) {
        return { reply: text, model };
      }
      lastError = new Error(`Model ${model} returned an empty conversational response.`);
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`[Gemini Chat] ${model} failed:`, msg);
      // Auth/quota errors won't recover on fallback model
      if (
        msg.includes('API_KEY_INVALID') ||
        msg.includes('PERMISSION_DENIED') ||
        msg.includes('RESOURCE_EXHAUSTED')
      ) {
        break;
      }
    }
  }

  throw lastError instanceof Error
    ? lastError
    : new Error('Unable to generate a conversational response.');
}
