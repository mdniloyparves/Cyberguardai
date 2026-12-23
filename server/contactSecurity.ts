import crypto from 'crypto';
import dns from 'node:dns';
import https from 'node:https';
import net from 'net';
import { z } from 'zod';
import {
  CONTACT_EMAIL,
  FIELD_LIMITS,
  type ContactNotifyResponse,
  type ContactSecurityConfigResponse,
  type ContactValidationResponse,
} from '../shared/types.ts';

// Ephemeral HMAC key fallback (never written to disk or .env.example)
const CONTACT_SECURITY_SECRET =
  (process.env.CONTACT_SECURITY_SECRET || '').trim() ||
  (process.env.ADMIN_SESSION_SECRET || '').trim() ||
  crypto.randomBytes(32).toString('hex');

const CHALLENGE_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const MIN_HUMAN_SUBMIT_MS = 2500; // 2.5 seconds minimum form fill time
const RECEIPT_TTL_MS = 10 * 60 * 1000; // 10 minutes to commit Firestore + notify
const EMAIL_RATE_WINDOW_MS = 60 * 60 * 1000; // 1 hour
const EMAIL_MAX_PER_WINDOW = 3;
const DUPLICATE_WINDOW_MS = 24 * 60 * 60 * 1000; // 24 hours
const MAX_TRACKED_ENTRIES = 5000;

const APP_CHECK_JWKS_URL = 'https://firebaseappcheck.googleapis.com/v1/jwks';

const usedChallengeNonces = new Map<string, number>(); // nonce -> expiresAtMs
const recentEmailSubmissions = new Map<string, number[]>(); // emailHash -> timestamps
const recentDedupKeys = new Map<string, number>(); // dedupKey -> expiresAtMs

interface StoredReceipt {
  inquiryId: string;
  contentHash: string;
  dedupKey: string;
  emailHash: string;
  spamScore: number;
  sanitized: {
    name: string;
    email: string;
    company: string;
    message: string;
  };
  verificationMode: ContactValidationResponse['verificationMode'];
  expiresAt: number;
  consumed: boolean;
}

const pendingReceipts = new Map<string, StoredReceipt>();

function pruneMap(map: Map<string, number>, now: number): void {
  if (map.size < 250 && map.size < MAX_TRACKED_ENTRIES) return;
  for (const [k, exp] of map) {
    if (exp <= now) map.delete(k);
  }
  if (map.size > MAX_TRACKED_ENTRIES) {
    const excess = map.size - MAX_TRACKED_ENTRIES;
    let removed = 0;
    for (const k of map.keys()) {
      map.delete(k);
      removed += 1;
      if (removed >= excess) break;
    }
  }
}

function pruneReceipts(now: number): void {
  if (pendingReceipts.size < 100) return;
  for (const [k, rec] of pendingReceipts) {
    if (rec.expiresAt <= now || rec.consumed) pendingReceipts.delete(k);
  }
}

function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function signPayload(payloadB64: string): string {
  return crypto
    .createHmac('sha256', CONTACT_SECURITY_SECRET)
    .update(payloadB64)
    .digest('base64url');
}

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function getContactEnvConfig() {
  const turnstileSiteKey = (
    process.env.VITE_TURNSTILE_SITE_KEY ||
    process.env.TURNSTILE_SITE_KEY ||
    ''
  ).trim();
  const turnstileSecretKey = (process.env.TURNSTILE_SECRET_KEY || '').trim();
  const turnstileEnabled = Boolean(turnstileSiteKey && turnstileSecretKey);
  const appCheckEnabled =
    (process.env.FIREBASE_APP_CHECK_ENABLED || '').trim().toLowerCase() === 'true';
  const resendApiKey = (process.env.RESEND_API_KEY || '').trim();
  const webhookUrl = (process.env.CONTACT_WEBHOOK_URL || '').trim();
  const notificationTo = (process.env.CONTACT_NOTIFICATION_TO || CONTACT_EMAIL)
    .trim()
    .toLowerCase();
  const notificationFrom = (
    process.env.CONTACT_NOTIFICATION_FROM || 'CyberGuard AI <onboarding@resend.dev>'
  ).trim();

  const notificationConfigured = Boolean(resendApiKey || isValidSafeWebhookUrl(webhookUrl));

  return {
    turnstileSiteKey,
    turnstileSecretKey,
    turnstileEnabled,
    appCheckEnabled,
    resendApiKey,
    webhookUrl,
    notificationTo:
      notificationTo && notificationTo.includes('@') ? notificationTo : CONTACT_EMAIL,
    notificationFrom,
    notificationConfigured,
  };
}

function parseNonCanonicalIpv4(hostname: string): string | null {
  const host = hostname.trim().toLowerCase();
  // Pure decimal integer IPv4 (e.g. 2130706433)
  if (/^\d+$/.test(host)) {
    const n = Number(host);
    if (Number.isInteger(n) && n >= 0 && n <= 0xffffffff) {
      return [
        (n >>> 24) & 255,
        (n >>> 16) & 255,
        (n >>> 8) & 255,
        n & 255,
      ].join('.');
    }
    return null;
  }
  // Pure hex integer IPv4 (e.g. 0x7f000001)
  if (/^0x[0-9a-f]+$/.test(host)) {
    const n = Number.parseInt(host, 16);
    if (Number.isInteger(n) && n >= 0 && n <= 0xffffffff) {
      return [
        (n >>> 24) & 255,
        (n >>> 16) & 255,
        (n >>> 8) & 255,
        n & 255,
      ].join('.');
    }
    return null;
  }
  // Dotted octal/hex/shortened IPv4 (e.g. 0177.0.0.1, 0x7f.0.0.1, 127.1)
  if (/^[0-9a-fx]+(?:\.[0-9a-fx]+){1,3}$/.test(host)) {
    const rawParts = host.split('.');
    const parsedParts: number[] = [];
    for (const part of rawParts) {
      let val: number;
      if (/^0x[0-9a-f]+$/.test(part)) val = Number.parseInt(part, 16);
      else if (/^0[0-7]+$/.test(part)) val = Number.parseInt(part, 8);
      else if (/^\d+$/.test(part)) val = Number.parseInt(part, 10);
      else return null;
      if (!Number.isFinite(val) || val < 0) return null;
      parsedParts.push(val);
    }
    if (parsedParts.length === 4) {
      if (parsedParts.every((p) => p <= 255)) return parsedParts.join('.');
      return null;
    }
    if (parsedParts.length === 3 && parsedParts[0] <= 255 && parsedParts[1] <= 255 && parsedParts[2] <= 0xffff) {
      return `${parsedParts[0]}.${parsedParts[1]}.${(parsedParts[2] >>> 8) & 255}.${parsedParts[2] & 255}`;
    }
    if (parsedParts.length === 2 && parsedParts[0] <= 255 && parsedParts[1] <= 0xffffff) {
      return `${parsedParts[0]}.${(parsedParts[1] >>> 16) & 255}.${(parsedParts[1] >>> 8) & 255}.${parsedParts[1] & 255}`;
    }
  }
  return null;
}

function extractEmbeddedIpv4FromIpv6(ip: string): string | null {
  const lower = ip.toLowerCase();
  // Dotted form ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:127.0.0.1
  const dottedMatch = lower.match(/(?:^|:)ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dottedMatch) return dottedMatch[1];
  // Hex form ::ffff:7f00:0001 or ::ffff:a9fe:a9fe
  const hexMatch = lower.match(/(?:^|:)ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = Number.parseInt(hexMatch[1], 16);
    const lo = Number.parseInt(hexMatch[2], 16);
    return `${(hi >>> 8) & 255}.${hi & 255}.${(lo >>> 8) & 255}.${lo & 255}`;
  }
  // NAT64 well-known prefix 64:ff9b::
  const nat64Dotted = lower.match(/^64:ff9b::(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (nat64Dotted) return nat64Dotted[1];
  const nat64Hex = lower.match(/^64:ff9b::([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (nat64Hex) {
    const hi = Number.parseInt(nat64Hex[1], 16);
    const lo = Number.parseInt(nat64Hex[2], 16);
    return `${(hi >>> 8) & 255}.${hi & 255}.${(lo >>> 8) & 255}.${lo & 255}`;
  }
  return null;
}

export function isBlockedIpAddress(rawIp: string): boolean {
  const host = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!host) return true;
  const canonicalV4 = net.isIP(host) === 4 ? host : parseNonCanonicalIpv4(host);
  if (canonicalV4 && net.isIP(canonicalV4) === 4) {
    const parts = canonicalV4.split('.').map(Number);
    if (parts[0] === 0 || parts[0] === 10 || parts[0] === 127) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true; // CGNAT 100.64.0.0/10
    if (parts[0] === 169 && parts[1] === 254) return true; // Link-local / Cloud metadata
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true; // RFC1918
    if (parts[0] === 192 && parts[1] === 0 && (parts[2] === 0 || parts[2] === 2)) return true; // IETF/TEST-NET-1
    if (parts[0] === 192 && parts[1] === 168) return true; // RFC1918
    if (parts[0] === 198 && (parts[1] === 18 || parts[1] === 19)) return true; // Benchmarking
    if (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) return true; // TEST-NET-2
    if (parts[0] === 203 && parts[1] === 0 && parts[2] === 113) return true; // TEST-NET-3
    if (parts[0] >= 224) return true; // Multicast & Reserved
    return false;
  }
  if (net.isIP(host) === 6) {
    if (host === '::' || host === '::1') return true;
    if (host.startsWith('fc') || host.startsWith('fd')) return true; // Unique local fc00::/7
    if (/^fe[89ab][0-9a-f]?:/.test(host)) return true; // Link-local fe80::/10
    if (host.startsWith('ff')) return true; // Multicast ff00::/8
    if (host.startsWith('2001:db8:')) return true; // Documentation
    if (host.startsWith('::ffff:') || host.includes(':ffff:') || host.startsWith('64:ff9b::')) {
      const embedded = extractEmbeddedIpv4FromIpv6(host);
      return embedded ? isBlockedIpAddress(embedded) : true; // Fail closed on unparseable mapped form
    }
    // Check 2002::/16 6to4 mapped addresses
    if (host.startsWith('2002:')) return true;
    return false;
  }
  return false;
}

export function isPrivateOrBlockedHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host === 'metadata' ||
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === 'instance-data' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.invalid')
  ) {
    return true;
  }
  if (net.isIP(host) !== 0) {
    return isBlockedIpAddress(host);
  }
  const nonCanonical = parseNonCanonicalIpv4(host);
  if (nonCanonical) {
    return isBlockedIpAddress(nonCanonical);
  }
  return false;
}

export function isValidSafeWebhookUrl(raw: string): boolean {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    if (isPrivateOrBlockedHost(parsed.hostname)) return false;
    return true;
  } catch {
    return false;
  }
}

export async function validateWebhookDestinationWithDns(
  raw: string,
  lookupFn: (
    hostname: string,
    options: { all: true; verbatim: true },
  ) => Promise<Array<{ address: string; family: number }>> = dns.promises.lookup,
): Promise<{ ok: true; url: URL; pinnedAddress: string; pinnedFamily: 4 | 6 } | { ok: false; reason: string }> {
  if (!isValidSafeWebhookUrl(raw)) {
    return { ok: false, reason: 'Webhook URL failed HTTPS/host safety validation.' };
  }
  const url = new URL(raw);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const ipVer = net.isIP(host);
  if (ipVer === 4 || ipVer === 6) {
    if (isBlockedIpAddress(host)) {
      return { ok: false, reason: 'Webhook IP address is blocked.' };
    }
    return { ok: true, url, pinnedAddress: host, pinnedFamily: ipVer };
  }
  try {
    const records = await lookupFn(host, { all: true, verbatim: true });
    if (!Array.isArray(records) || records.length === 0) {
      return { ok: false, reason: 'Webhook hostname did not resolve.' };
    }
    for (const rec of records) {
      if (isBlockedIpAddress(rec.address)) {
        return { ok: false, reason: `Webhook hostname resolved to a blocked IP range.` };
      }
    }
    const primary = records[0];
    return {
      ok: true,
      url,
      pinnedAddress: primary.address,
      pinnedFamily: primary.family === 6 ? 6 : 4,
    };
  } catch {
    return { ok: false, reason: 'Webhook DNS resolution failed.' };
  }
}

/**
 * Posts JSON to an HTTPS webhook with DNS validation and pinned socket lookup
 * to prevent DNS rebinding (TOCTOU) and blocks all HTTP redirects (3xx).
 */
export async function safePinnedWebhookPost(params: {
  rawUrl: string;
  body: Record<string, unknown>;
  timeoutMs?: number;
}): Promise<{ ok: boolean; status: number }> {
  const checked = await validateWebhookDestinationWithDns(params.rawUrl);
  if (!checked.ok) {
    throw new Error(checked.reason);
  }
  const payload = JSON.stringify(params.body);
  const timeoutMs = params.timeoutMs ?? 8000;

  return await new Promise((resolve, reject) => {
    const req = https.request(
      {
        protocol: 'https:',
        hostname: checked.url.hostname.replace(/^\[|\]$/g, ''),
        port: checked.url.port ? Number(checked.url.port) : 443,
        path: `${checked.url.pathname}${checked.url.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
        // Pin DNS resolution to the exact pre-validated IP address
        lookup: (_hostname, _opts, cb) => {
          cb(null, checked.pinnedAddress, checked.pinnedFamily);
        },
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        res.resume();
        if (status >= 300 && status < 400) {
          reject(new Error('Webhook redirect blocked for SSRF safety.'));
          return;
        }
        resolve({ ok: status >= 200 && status < 300, status });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error('Webhook request timed out.'));
    });
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

export function issueContactChallengeToken(): string {
  const payload = Buffer.from(
    JSON.stringify({
      typ: 'contact_challenge',
      iat: Date.now(),
      nonce: crypto.randomBytes(16).toString('hex'),
    }),
    'utf8',
  ).toString('base64url');
  return `${payload}.${signPayload(payload)}`;
}

export function buildContactSecurityConfig(): ContactSecurityConfigResponse {
  const cfg = getContactEnvConfig();
  return {
    challengeToken: issueContactChallengeToken(),
    turnstileEnabled: cfg.turnstileEnabled,
    turnstileSiteKey: cfg.turnstileEnabled ? cfg.turnstileSiteKey : '',
    appCheckEnabled: cfg.appCheckEnabled,
    minSubmitMs: MIN_HUMAN_SUBMIT_MS,
    notificationConfigured: cfg.notificationConfigured,
  };
}

export function verifyAndConsumeChallengeToken(
  token: string,
  now = Date.now(),
): { ok: true } | { ok: false; reason: string; status: number } {
  const parts = token.split('.');
  if (parts.length !== 2) {
    return { ok: false, status: 400, reason: 'Invalid form security token. Please refresh and retry.' };
  }
  const [payloadB64, sigB64] = parts;
  const expectedSig = signPayload(payloadB64);
  if (!safeEqualStrings(sigB64, expectedSig)) {
    return { ok: false, status: 400, reason: 'Form security check failed. Please refresh and retry.' };
  }

  let parsed: { typ?: string; iat?: number; nonce?: string };
  try {
    parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      typ?: string;
      iat?: number;
      nonce?: string;
    };
  } catch {
    return { ok: false, status: 400, reason: 'Malformed form security token.' };
  }

  if (
    parsed.typ !== 'contact_challenge' ||
    typeof parsed.iat !== 'number' ||
    typeof parsed.nonce !== 'string' ||
    parsed.nonce.length < 16
  ) {
    return { ok: false, status: 400, reason: 'Invalid form security token payload.' };
  }

  const age = now - parsed.iat;
  if (age < 0 || age > CHALLENGE_TTL_MS) {
    return { ok: false, status: 400, reason: 'This form session expired. Please refresh and submit again.' };
  }
  if (age < MIN_HUMAN_SUBMIT_MS) {
    return {
      ok: false,
      status: 429,
      reason: 'Submission received too quickly. Please wait a moment and try again.',
    };
  }

  pruneMap(usedChallengeNonces, now);
  if (usedChallengeNonces.has(parsed.nonce)) {
    return {
      ok: false,
      status: 409,
      reason: 'This form submission was already processed. Please wait before sending another message.',
    };
  }
  usedChallengeNonces.set(parsed.nonce, now + CHALLENGE_TTL_MS);
  return { ok: true };
}

function stripSingleLineControlChars(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
}

function stripMessageControlChars(value: string): string {
  return value
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
    .trim();
}

const STRICT_EMAIL_REGEX = /^[^\s@<>(),;:"'[\]\\]+@[^\s@<>(),;:"'[\]\\]+\.[^\s@<>(),;:"'[\]\\]{2,}$/;

export const contactValidationBodySchema = z.object({
  name: z
    .string()
    .transform(stripSingleLineControlChars)
    .pipe(
      z
        .string()
        .min(2, 'Please enter your full name (at least 2 characters).')
        .max(FIELD_LIMITS.CONTACT_NAME_MAX, 'Name must be 120 characters or fewer.'),
    ),
  email: z
    .string()
    .trim()
    .toLowerCase()
    .max(254, 'Email address must be 254 characters or fewer.')
    .refine((v) => !/[\r\n]/.test(v) && STRICT_EMAIL_REGEX.test(v), {
      message: 'Please provide a valid email address.',
    }),
  company: z
    .string()
    .optional()
    .default('')
    .transform(stripSingleLineControlChars)
    .pipe(z.string().max(FIELD_LIMITS.CONTACT_COMPANY_MAX, 'Organization name is too long.')),
  message: z
    .string()
    .transform(stripMessageControlChars)
    .pipe(
      z
        .string()
        .min(10, 'Please enter a message of at least 10 characters.')
        .max(FIELD_LIMITS.CONTACT_MSG_MAX, 'Message must be 2,000 characters or fewer.'),
    ),
  website: z.string().max(500).optional().default(''),
  challengeToken: z.string().min(10, 'Missing form security token. Please refresh the page.').max(1024),
  turnstileToken: z.string().max(4096).optional().default(''),
});

export interface SpamAssessment {
  score: number;
  blocked: boolean;
  reasons: string[];
}

const SPAM_PHRASES: RegExp[] = [
  /\b(buy\s+viagra|cialis|casino\s+bonus|online\s+gambling|porn|escort\s+service)\b/i,
  /\b(guaranteed\s+crypto\s+profit|double\s+your\s+bitcoin|wire\s+transfer\s+reward|lottery\s+winner)\b/i,
  /\b(rank\s*#?1\s+on\s+google|seo\s+backlinks\s+package|bulk\s+email\s+blast|buy\s+followers)\b/i,
  /\b(telegram:\s*@|whatsapp\s+me\s+at\s+\+?\d{9,}\s+for\s+(crypto|loan|investment))\b/i,
];

const DISPOSABLE_EMAIL_DOMAINS = new Set([
  'mailinator.com',
  'tempmail.com',
  '10minutemail.com',
  'guerrillamail.com',
  'throwawaymail.com',
  'yopmail.com',
  'sharklasers.com',
]);

export function evaluateSpamRisk(input: {
  name: string;
  email: string;
  company: string;
  message: string;
}): SpamAssessment {
  let score = 0;
  const reasons: string[] = [];
  const combined = `${input.name} ${input.company} ${input.message}`;

  // Excessive links
  const urlMatches = combined.match(/https?:\/\/[^\s]+/gi) || [];
  if (urlMatches.length >= 4) {
    score += 55;
    reasons.push('excessive_links');
  } else if (urlMatches.length >= 2) {
    score += 20;
    reasons.push('multiple_links');
  }

  // Known spam / scam phrases
  for (const rx of SPAM_PHRASES) {
    if (rx.test(combined)) {
      score += 45;
      reasons.push('spam_phrase');
    }
  }

  // Repeated junk characters (e.g., "aaaaaaaaaa")
  if (/(.)\1{9,}/.test(input.message)) {
    score += 35;
    reasons.push('repeated_chars');
  }

  // Raw HTML or script tag injection attempt in contact text
  if (/<script\b|<iframe\b|javascript:|onerror\s*=|onload\s*=/i.test(combined)) {
    score += 50;
    reasons.push('markup_injection');
  }

  // Email domain check
  const domain = input.email.split('@')[1] || '';
  if (DISPOSABLE_EMAIL_DOMAINS.has(domain)) {
    score += 30;
    reasons.push('disposable_email');
  }

  // All-caps shouting on long messages
  const alphaChars = input.message.replace(/[^a-zA-Z]/g, '');
  if (alphaChars.length >= 40) {
    const upperRatio = alphaChars.replace(/[^A-Z]/g, '').length / alphaChars.length;
    if (upperRatio > 0.85) {
      score += 20;
      reasons.push('excessive_caps');
    }
  }

  const bounded = Math.min(100, score);
  return {
    score: bounded,
    blocked: bounded >= 70,
    reasons,
  };
}

export function checkAndRecordEmailRateLimit(emailHash: string, now = Date.now()): boolean {
  const history = (recentEmailSubmissions.get(emailHash) || []).filter(
    (ts) => now - ts < EMAIL_RATE_WINDOW_MS,
  );
  if (history.length >= EMAIL_MAX_PER_WINDOW) {
    recentEmailSubmissions.set(emailHash, history);
    return false;
  }
  history.push(now);
  recentEmailSubmissions.set(emailHash, history);
  return true;
}

export function buildContentAndDedupHashes(email: string, message: string, now = Date.now()) {
  const normalizedMsg = message.toLowerCase().replace(/\s+/g, ' ').trim();
  const normalizedEmail = email.toLowerCase().trim();
  const utcDay = new Date(now).toISOString().slice(0, 10);
  const contentHash = sha256Hex(`${normalizedEmail}|${normalizedMsg}`);
  const dedupKey = sha256Hex(`${normalizedEmail}|${normalizedMsg}|${utcDay}`);
  return { contentHash, dedupKey };
}

export function isDuplicateAndRecord(dedupKey: string, now = Date.now()): boolean {
  pruneMap(recentDedupKeys, now);
  const existingExp = recentDedupKeys.get(dedupKey);
  if (existingExp && existingExp > now) {
    return true;
  }
  recentDedupKeys.set(dedupKey, now + DUPLICATE_WINDOW_MS);
  return false;
}

export async function verifyTurnstileToken(params: {
  token: string;
  secretKey: string;
  remoteIp?: string;
}): Promise<{ ok: boolean; error?: string }> {
  if (!params.token || params.token.trim().length < 10) {
    return { ok: false, error: 'Please complete the human verification challenge.' };
  }
  try {
    const form = new URLSearchParams();
    form.set('secret', params.secretKey);
    form.set('response', params.token.trim());
    if (params.remoteIp) {
      form.set('remoteip', params.remoteIp);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!res.ok) {
      return { ok: false, error: 'Human verification service returned an error. Please retry.' };
    }
    const data = (await res.json()) as { success?: boolean; 'error-codes'?: string[] };
    if (!data.success) {
      return { ok: false, error: 'Human verification failed. Please complete the check again.' };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: 'Unable to reach human verification service. Please retry.' };
  }
}

let appCheckJwksCache: { keys: Array<{ kid?: string; n?: string; e?: string; kty?: string }>; expiresAt: number } | null = null;

async function fetchAppCheckJwks() {
  const now = Date.now();
  if (appCheckJwksCache && now < appCheckJwksCache.expiresAt) {
    return appCheckJwksCache.keys;
  }
  const res = await fetch(APP_CHECK_JWKS_URL);
  if (!res.ok) throw new Error('Unable to fetch App Check verification keys.');
  const json = (await res.json()) as { keys?: Array<{ kid?: string; n?: string; e?: string; kty?: string }> };
  const keys = Array.isArray(json.keys) ? json.keys : [];
  appCheckJwksCache = { keys, expiresAt: now + 60 * 60 * 1000 };
  return keys;
}

export async function verifyFirebaseAppCheckToken(
  token: string,
  expectedProjectNumber: string,
): Promise<{ ok: boolean; error?: string }> {
  if (!token) {
    return { ok: false, error: 'Missing Firebase App Check token.' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { ok: false, error: 'Invalid App Check token format.' };
  }
  try {
    const [headerB64, payloadB64, sigB64] = parts;
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== 'RS256' || !header.kid) {
      return { ok: false, error: 'Unsupported App Check token algorithm.' };
    }
    const keys = await fetchAppCheckJwks();
    const jwk = keys.find((k) => k.kid === header.kid && k.kty === 'RSA');
    if (!jwk || !jwk.n || !jwk.e) {
      return { ok: false, error: 'App Check signing key not recognized.' };
    }
    const pubKey = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(`${headerB64}.${payloadB64}`);
    verifier.end();
    if (!verifier.verify(pubKey, Buffer.from(sigB64, 'base64url'))) {
      return { ok: false, error: 'Invalid App Check signature.' };
    }
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      aud?: string[];
      iss?: string;
      exp?: number;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
      return { ok: false, error: 'App Check token expired.' };
    }
    const expectedIss = `https://firebaseappcheck.googleapis.com/${expectedProjectNumber}`;
    if (payload.iss !== expectedIss) {
      return { ok: false, error: 'App Check token issuer mismatch.' };
    }
    if (!Array.isArray(payload.aud) || !payload.aud.includes(`projects/${expectedProjectNumber}`)) {
      return { ok: false, error: 'App Check token audience mismatch.' };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: 'App Check verification failed.' };
  }
}

export function generateInquiryId(): string {
  return `inq_${crypto.randomBytes(12).toString('hex')}`;
}

export function issueSubmissionReceipt(params: {
  inquiryId: string;
  contentHash: string;
  dedupKey: string;
  emailHash: string;
  spamScore: number;
  sanitized: StoredReceipt['sanitized'];
  verificationMode: StoredReceipt['verificationMode'];
}): string {
  const now = Date.now();
  pruneReceipts(now);
  const receiptId = crypto.randomBytes(18).toString('base64url');
  const receipt: StoredReceipt = {
    ...params,
    expiresAt: now + RECEIPT_TTL_MS,
    consumed: false,
  };
  pendingReceipts.set(receiptId, receipt);
  const payload = Buffer.from(
    JSON.stringify({ typ: 'contact_receipt', rid: receiptId, iid: params.inquiryId, exp: receipt.expiresAt }),
    'utf8',
  ).toString('base64url');
  return `${payload}.${signPayload(payload)}`;
}

export function consumeSubmissionReceipt(
  receiptToken: string,
  inquiryId: string,
  now = Date.now(),
): { ok: true; receipt: StoredReceipt } | { ok: false; status: number; error: string } {
  const parts = receiptToken.split('.');
  if (parts.length !== 2) {
    return { ok: false, status: 400, error: 'Invalid submission receipt token.' };
  }
  const [payloadB64, sigB64] = parts;
  if (!safeEqualStrings(sigB64, signPayload(payloadB64))) {
    return { ok: false, status: 403, error: 'Submission receipt verification failed.' };
  }
  let parsed: { typ?: string; rid?: string; iid?: string; exp?: number };
  try {
    parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      typ?: string;
      rid?: string;
      iid?: string;
      exp?: number;
    };
  } catch {
    return { ok: false, status: 400, error: 'Malformed submission receipt token.' };
  }
  if (
    parsed.typ !== 'contact_receipt' ||
    typeof parsed.rid !== 'string' ||
    parsed.iid !== inquiryId ||
    typeof parsed.exp !== 'number' ||
    parsed.exp <= now
  ) {
    return { ok: false, status: 400, error: 'Submission receipt expired or mismatched.' };
  }
  const stored = pendingReceipts.get(parsed.rid);
  if (!stored) {
    return { ok: false, status: 404, error: 'Submission receipt not found or already expired.' };
  }
  if (stored.consumed) {
    return { ok: false, status: 409, error: 'Notification already processed for this inquiry.' };
  }
  if (stored.expiresAt <= now || stored.inquiryId !== inquiryId) {
    pendingReceipts.delete(parsed.rid);
    return { ok: false, status: 400, error: 'Submission receipt is no longer valid.' };
  }
  stored.consumed = true;
  return { ok: true, receipt: stored };
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export async function dispatchContactNotificationEmail(
  receipt: StoredReceipt,
): Promise<ContactNotifyResponse> {
  const cfg = getContactEnvConfig();
  const safeName = escapeHtml(receipt.sanitized.name);
  const safeEmail = escapeHtml(receipt.sanitized.email);
  const safeCompany = escapeHtml(receipt.sanitized.company || 'Not provided');
  const safeMessage = escapeHtml(receipt.sanitized.message).replace(/\n/g, '<br/>');
  const subject = `[CyberGuard AI Contact] ${receipt.sanitized.name.slice(0, 60)}`;

  // Option 1: Resend API (server-side secret RESEND_API_KEY)
  if (cfg.resendApiKey) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${cfg.resendApiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: cfg.notificationFrom,
          to: [cfg.notificationTo],
          reply_to: receipt.sanitized.email,
          subject,
          text: [
            `New CyberGuard AI Contact Inquiry (${receipt.inquiryId})`,
            `Name: ${receipt.sanitized.name}`,
            `Email: ${receipt.sanitized.email}`,
            `Organization: ${receipt.sanitized.company || 'Not provided'}`,
            `Spam Score: ${receipt.spamScore}/100`,
            '',
            receipt.sanitized.message,
          ].join('\n'),
          html: `
            <div style="font-family:sans-serif;max-width:600px;color:#0f172a;">
              <h2 style="margin:0 0 12px;">New CyberGuard AI Contact Inquiry</h2>
              <p><strong>ID:</strong> ${escapeHtml(receipt.inquiryId)}</p>
              <p><strong>Name:</strong> ${safeName}</p>
              <p><strong>Email:</strong> ${safeEmail}</p>
              <p><strong>Organization:</strong> ${safeCompany}</p>
              <p><strong>Spam Score:</strong> ${receipt.spamScore}/100</p>
              <hr style="border:none;border-top:1px solid #cbd5e1;margin:16px 0;" />
              <p style="white-space:normal;line-height:1.6;">${safeMessage}</p>
            </div>
          `,
        }),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!res.ok) {
        return {
          ok: false,
          sent: false,
          status: 'failed',
          channel: 'resend',
          message: 'Inquiry stored in Firestore, but email notification delivery failed.',
        };
      }
      return {
        ok: true,
        sent: true,
        status: 'sent',
        channel: 'resend',
        message: 'Inquiry stored and notification email sent.',
      };
    } catch {
      return {
        ok: false,
        sent: false,
        status: 'failed',
        channel: 'resend',
        message: 'Inquiry stored in Firestore, but email notification timed out.',
      };
    }
  }

  // Option 2: HTTPS Webhook (strictly SSRF-checked via isValidSafeWebhookUrl)
  if (cfg.webhookUrl && isValidSafeWebhookUrl(cfg.webhookUrl)) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);
      const res = await fetch(cfg.webhookUrl, {
        method: 'POST',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          event: 'contact_inquiry_stored',
          inquiryId: receipt.inquiryId,
          name: receipt.sanitized.name,
          email: receipt.sanitized.email,
          company: receipt.sanitized.company,
          message: receipt.sanitized.message,
          spamScore: receipt.spamScore,
          storedInFirestore: true,
          timestamp: new Date().toISOString(),
        }),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!res.ok) {
        return {
          ok: false,
          sent: false,
          status: 'failed',
          channel: 'webhook',
          message: 'Inquiry stored in Firestore, but notification webhook failed.',
        };
      }
      return {
        ok: true,
        sent: true,
        status: 'sent',
        channel: 'webhook',
        message: 'Inquiry stored and notification dispatched.',
      };
    } catch {
      return {
        ok: false,
        sent: false,
        status: 'failed',
        channel: 'webhook',
        message: 'Inquiry stored in Firestore, but notification webhook timed out.',
      };
    }
  }

  return {
    ok: true,
    sent: false,
    status: 'provider_not_configured',
    channel: 'none',
    message: 'Inquiry stored securely in the Admin Inbox. Email alerts will send once RESEND_API_KEY or CONTACT_WEBHOOK_URL is configured.',
  };
}

export function sweepContactSecurityState(now = Date.now()): { pruned: number } {
  let pruned = 0;
  for (const map of [usedChallengeNonces, recentDedupKeys]) {
    for (const [k, exp] of map) {
      if (exp <= now) {
        map.delete(k);
        pruned += 1;
      }
    }
  }
  for (const [k, rec] of pendingReceipts) {
    if (rec.expiresAt <= now || rec.consumed) {
      pendingReceipts.delete(k);
      pruned += 1;
    }
  }
  for (const [emailHash, list] of recentEmailSubmissions) {
    const kept = list.filter((ts) => now - ts < 60 * 60 * 1000);
    if (kept.length === 0) {
      recentEmailSubmissions.delete(emailHash);
      pruned += 1;
    } else if (kept.length !== list.length) {
      recentEmailSubmissions.set(emailHash, kept);
    }
  }
  return { pruned };
}
