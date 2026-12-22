import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { NextFunction, Request, Response } from 'express';
import { isSessionRevoked } from './enterpriseSecurity.ts';

const CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

interface VerifiedUser {
  uid: string;
  email: string;
  emailVerified: boolean;
  isAdmin: boolean;
  authMode?: 'firebase' | 'passcode';
}

export interface AuthenticatedRequest extends Request {
  user?: VerifiedUser;
}

const PASSCODE_TOKEN_PREFIX = 'adm.';
const PASSCODE_TOKEN_TTL_SEC = 2 * 60 * 60; // 2 hours
const MIN_ADMIN_PASSWORD_LENGTH = 12;
const DISALLOWED_PASSWORDS = new Set([
  'password',
  'password1234',
  'admin1234567',
  'changeme1234',
  '123456789012',
  'admin_panel_password',
]);

// Canonical server-side default admin emails (mirrors firestore.rules isAdmin()).
// Never returned to browser clients.
const DEFAULT_ADMIN_EMAILS: readonly string[] = [
  'growbizaiautomation@gmail.com',
  'niloyparves69@gmail.com',
];

// Ephemeral signing key fallback (never written to disk or .env.example)
const ADMIN_SESSION_SECRET =
  (process.env.ADMIN_SESSION_SECRET || '').trim() || crypto.randomBytes(32).toString('hex');

function getEnvAdminPassword(): string {
  return (process.env.ADMIN_PANEL_PASSWORD || '').trim();
}

function isStrongAdminPassword(password: string): boolean {
  if (password.length < MIN_ADMIN_PASSWORD_LENGTH) return false;
  if (DISALLOWED_PASSWORDS.has(password.toLowerCase())) return false;
  return true;
}

export function getAdminPasscodeStatus(): {
  envConfigured: boolean;
  policySatisfied: boolean;
} {
  const envPass = getEnvAdminPassword();
  return {
    envConfigured: envPass.length > 0,
    policySatisfied: isStrongAdminPassword(envPass),
  };
}

function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function verifyAdminPasscode(password: string): boolean {
  const envPass = getEnvAdminPassword();
  if (!isStrongAdminPassword(envPass)) return false;
  const a = crypto.createHash('sha256').update(password).digest('hex');
  const b = crypto.createHash('sha256').update(envPass).digest('hex');
  return safeEqualStrings(a, b);
}

export function mintAdminPasscodeToken(): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(
    JSON.stringify({
      sub: 'admin-passcode-session',
      iat: nowSec,
      exp: nowSec + PASSCODE_TOKEN_TTL_SEC,
      role: 'admin',
    }),
    'utf8',
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', ADMIN_SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${PASSCODE_TOKEN_PREFIX}${payload}.${sig}`;
}

export function verifyAdminPasscodeToken(token: string): VerifiedUser | null {
  if (!token.startsWith(PASSCODE_TOKEN_PREFIX)) return null;
  const body = token.slice(PASSCODE_TOKEN_PREFIX.length);
  const parts = body.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  const expectedSig = crypto
    .createHmac('sha256', ADMIN_SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
  if (!safeEqualStrings(sigB64, expectedSig)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      sub?: string;
      exp?: number;
      role?: string;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    if (parsed.role !== 'admin' || typeof parsed.exp !== 'number' || parsed.exp <= nowSec) {
      return null;
    }
    return {
      uid: parsed.sub || 'admin-passcode-session',
      email: '',
      emailVerified: false,
      isAdmin: true,
      authMode: 'passcode',
    };
  } catch {
    return null;
  }
}

function getAllowedProjectIds(): Set<string> {
  const ids = new Set<string>();
  try {
    const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (fs.existsSync(configPath)) {
      const raw = fs.readFileSync(configPath, 'utf-8');
      const parsed = JSON.parse(raw) as { projectId?: string };
      const fromConfig = (parsed.projectId || '').trim();
      if (fromConfig) ids.add(fromConfig);
    }
  } catch {
    // Ignore unreadable config file and fall back to env var
  }
  const fromEnv = (process.env.FIREBASE_PROJECT_ID || '').trim();
  if (fromEnv) ids.add(fromEnv);
  return ids;
}

/**
 * Evaluates server-side admin authorization exclusively on the backend.
 * Neither default nor ADMIN_EMAILS values are ever returned to clients.
 */
function getAdminEmails(): Set<string> {
  const set = new Set<string>(DEFAULT_ADMIN_EMAILS);
  const extra = process.env.ADMIN_EMAILS || '';
  for (const item of extra.split(',')) {
    const normalized = item.trim().toLowerCase();
    if (normalized && normalized.includes('@')) {
      set.add(normalized);
    }
  }
  return set;
}

let certsCache: { certs: Record<string, string>; expiresAt: number } | null = null;

async function fetchGoogleCerts(): Promise<Record<string, string>> {
  const now = Date.now();
  if (certsCache && now < certsCache.expiresAt) {
    return certsCache.certs;
  }
  try {
    const res = await fetch(CERTS_URL, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) {
      throw new Error('Unable to load identity verification certificates.');
    }
    const certs = (await res.json()) as Record<string, string>;
    const cacheControl = res.headers.get('cache-control') || '';
    const match = cacheControl.match(/max-age=(\d+)/i);
    const ttlMs = match ? Math.min(Number(match[1]) * 1000, 6 * 60 * 60 * 1000) : 60 * 60 * 1000;
    certsCache = { certs, expiresAt: now + ttlMs };
    return certs;
  } catch (err) {
    // Gracefully reuse previously cached Google certs during short upstream blips
    if (certsCache && now < certsCache.expiresAt + 30 * 60 * 1000) {
      return certsCache.certs;
    }
    throw err instanceof Error
      ? err
      : new Error('Unable to load identity verification certificates.');
  }
}

function base64UrlDecode(segment: string): Buffer {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

export async function verifyFirebaseIdToken(token: string): Promise<VerifiedUser> {
  const allowedProjectIds = getAllowedProjectIds();
  if (allowedProjectIds.size === 0) {
    throw new Error('Firebase project configuration is not available on the server.');
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid authentication token format.');
  }

  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(base64UrlDecode(headerB64).toString('utf8')) as {
    alg?: string;
    kid?: string;
  };
  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported token signing algorithm.');
  }

  const certs = await fetchGoogleCerts();
  const certPem = certs[header.kid];
  if (!certPem) {
    throw new Error('Token signing key not recognized.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const isValidSig = verifier.verify(certPem, base64UrlDecode(sigB64));
  if (!isValidSig) {
    throw new Error('Invalid token signature.');
  }

  const payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8')) as {
    aud?: string;
    iss?: string;
    sub?: string;
    exp?: number;
    iat?: number;
    email?: string;
    email_verified?: boolean;
  };

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Authentication token has expired.');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) {
    throw new Error('Invalid token issue time.');
  }
  if (!payload.aud || !allowedProjectIds.has(payload.aud)) {
    throw new Error('Token audience does not match this project. Please sign out and sign back in.');
  }
  if (payload.iss !== `https://securetoken.google.com/${payload.aud}`) {
    throw new Error('Token issuer does not match this project. Please sign out and sign back in.');
  }
  if (!payload.sub || payload.sub.length > 128) {
    throw new Error('Invalid token subject.');
  }

  const email = typeof payload.email === 'string' ? payload.email.toLowerCase() : '';
  const emailVerified = payload.email_verified === true;
  const adminEmails = getAdminEmails();

  return {
    uid: payload.sub,
    email,
    emailVerified,
    isAdmin: emailVerified && adminEmails.has(email),
    authMode: 'firebase',
  };
}

export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in to continue.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Missing bearer token.' });
    return;
  }
  if (token.startsWith(PASSCODE_TOKEN_PREFIX)) {
    res.status(401).json({ error: 'A signed-in Firebase account is required for this endpoint.' });
    return;
  }
  try {
    req.user = await verifyFirebaseIdToken(token);
    const sessionHeader = req.headers['x-cyberguard-session'];
    const sessionId = typeof sessionHeader === 'string' ? sessionHeader.trim() : '';
    if (sessionId && isSessionRevoked(req.user.uid, sessionId)) {
      res.status(401).json({ error: 'This session has been revoked. Please sign in again.' });
      return;
    }
    next();
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Token verification failed.';
    res.status(401).json({ error: message });
  }
}

/**
 * Authenticates server-only /api/admin/* routes using either:
 * 1. A cryptographically verified Firebase ID token whose verified email is in the server allowlist, OR
 * 2. A valid HMAC-signed admin passcode session minted from predefined ADMIN_PANEL_PASSWORD.
 * Client-side role fields never grant access.
 */
export async function requireAdminAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in to continue.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Missing bearer token.' });
    return;
  }
  if (token.startsWith(PASSCODE_TOKEN_PREFIX)) {
    const status = getAdminPasscodeStatus();
    if (!status.envConfigured || !status.policySatisfied) {
      res.status(401).json({ error: 'Admin passcode authentication is disabled on this server.' });
      return;
    }
    const passcodeUser = verifyAdminPasscodeToken(token);
    if (!passcodeUser) {
      res.status(401).json({ error: 'Invalid or expired admin passcode session.' });
      return;
    }
    req.user = passcodeUser;
    next();
    return;
  }
  try {
    req.user = await verifyFirebaseIdToken(token);
    if (!req.user.isAdmin) {
      res.status(403).json({ error: 'Administrator privileges required for this resource.' });
      return;
    }
    next();
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Token verification failed.';
    res.status(401).json({ error: message });
  }
}

export function requireAdmin(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction,
): void {
  if (!req.user || !req.user.isAdmin) {
    res.status(403).json({ error: 'Administrator privileges required for this resource.' });
    return;
  }
  next();
}
