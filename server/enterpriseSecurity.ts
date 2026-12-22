import crypto from 'crypto';
import {
  ALL_ORG_ROLES,
  canAssignOrgRole,
  canRemoveOrgMember,
  hasOrgPermission,
  validateApiKeyScopes,
  type ApiKeyScope,
  type OrgRole,
} from '../shared/enterpriseSecurity.ts';

// ── Ephemeral/Env AES-256-GCM Secret Sealing (for TOTP secrets at rest) ──────
const fallbackMfaKey = crypto.randomBytes(32);

function getMfaEncryptionKey(): Buffer {
  const raw = (process.env.MFA_ENCRYPTION_KEY || '').trim();
  if (raw && raw.length >= 16 && !raw.startsWith('REPLACE_')) {
    return crypto.createHash('sha256').update(raw).digest();
  }
  return fallbackMfaKey;
}

function sealSecret(plaintext: string): string {
  const key = getMfaEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}.${tag.toString('hex')}.${enc.toString('hex')}`;
}

function unsealSecret(sealed: string): string {
  const parts = sealed.split('.');
  if (parts.length !== 3) throw new Error('Invalid sealed secret format.');
  const [ivHex, tagHex, encHex] = parts;
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    getMfaEncryptionKey(),
    Buffer.from(ivHex, 'hex'),
  );
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(encHex, 'hex')),
    decipher.final(),
  ]);
  return plain.toString('utf8');
}

// ── RFC 4648 Base32 Helpers ───────────────────────────────────────────────────
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function encodeBase32(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function decodeBase32(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/=+$/g, '').replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

// ── RFC 6238 TOTP MFA ─────────────────────────────────────────────────────────
export function generateTotpCode(secretBase32: string, timestampMs = Date.now(), stepSeconds = 30): string {
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  counterBuf.writeUInt32BE(counter >>> 0, 4);
  const key = decodeBase32(secretBase32);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

interface UserMfaState {
  enabled: boolean;
  sealedSecret: string;
  recoveryCodeHashes: string[];
  lastAcceptedStep: number;
  enrolledAt: string;
}

const mfaByUser = new Map<string, UserMfaState>();

function hashRecoveryCode(code: string): string {
  const normalized = code.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  return crypto.createHash('sha256').update(`mfa-rc:${normalized}`).digest('hex');
}

function generateRecoveryCodes(count = 8): string[] {
  const out: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase();
    out.push(`${raw.slice(0, 5)}-${raw.slice(5, 10)}`);
  }
  return out;
}

export function enrollUserMfa(uid: string, accountLabel: string): {
  secret: string;
  otpauthUri: string;
  recoveryCodes: string[];
} {
  const secret = encodeBase32(crypto.randomBytes(20));
  const recoveryCodes = generateRecoveryCodes(8);
  mfaByUser.set(uid, {
    enabled: false,
    sealedSecret: sealSecret(secret),
    recoveryCodeHashes: recoveryCodes.map(hashRecoveryCode),
    lastAcceptedStep: -1,
    enrolledAt: new Date().toISOString(),
  });

  const issuer = 'CyberGuard AI';
  const label = encodeURIComponent(`${issuer}:${accountLabel}`);
  const otpauthUri = `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;

  appendAuditLog({
    actorUid: uid,
    actorEmail: accountLabel,
    action: 'mfa.enroll_initiated',
    resource: `user:${uid}`,
    outcome: 'allowed',
    detail: 'Initiated TOTP MFA enrollment (pending verification).',
  });

  return { secret, otpauthUri, recoveryCodes };
}

export function verifyTotpCode(
  uid: string,
  code: string,
  options: { activateIfPending?: boolean; nowMs?: number } = {},
): { ok: boolean; usedRecoveryCode?: boolean; error?: string } {
  const state = mfaByUser.get(uid);
  if (!state) {
    return { ok: false, error: 'MFA is not enrolled for this account.' };
  }

  const trimmed = (code || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'Verification code is required.' };
  }

  const nowMs = options.nowMs ?? Date.now();
  const currentStep = Math.floor(nowMs / 1000 / 30);

  // Check 6-digit TOTP with ±1 step drift and replay protection
  if (/^\d{6}$/.test(trimmed)) {
    const secret = unsealSecret(state.sealedSecret);
    for (const drift of [-1, 0, 1]) {
      const step = currentStep + drift;
      if (step <= state.lastAcceptedStep) continue;
      const expected = generateTotpCode(secret, step * 30 * 1000);
      const a = Buffer.from(expected, 'utf8');
      const b = Buffer.from(trimmed, 'utf8');
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        state.lastAcceptedStep = step;
        if (options.activateIfPending && !state.enabled) {
          state.enabled = true;
        }
        return { ok: true, usedRecoveryCode: false };
      }
    }
    return { ok: false, error: 'Invalid or already-used authenticator code.' };
  }

  // Check single-use recovery code
  const candidateHash = hashRecoveryCode(trimmed);
  const idx = state.recoveryCodeHashes.findIndex((stored) => {
    const a = Buffer.from(stored, 'hex');
    const b = Buffer.from(candidateHash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
  if (idx !== -1) {
    state.recoveryCodeHashes.splice(idx, 1);
    if (options.activateIfPending && !state.enabled) {
      state.enabled = true;
    }
    return { ok: true, usedRecoveryCode: true };
  }

  return { ok: false, error: 'Invalid verification or recovery code.' };
}

export function disableUserMfa(uid: string, code: string, actorEmail: string): { ok: boolean; error?: string } {
  const state = mfaByUser.get(uid);
  if (!state || !state.enabled) {
    return { ok: false, error: 'MFA is not currently enabled.' };
  }
  const verified = verifyTotpCode(uid, code);
  if (!verified.ok) return verified;

  mfaByUser.delete(uid);
  appendAuditLog({
    actorUid: uid,
    actorEmail,
    action: 'mfa.disabled',
    resource: `user:${uid}`,
    outcome: 'allowed',
    detail: 'MFA disabled after valid TOTP/recovery verification.',
  });
  return { ok: true };
}

export function getUserMfaStatus(uid: string): {
  enrolled: boolean;
  enabled: boolean;
  recoveryCodesRemaining: number;
  enrolledAt: string | null;
} {
  const state = mfaByUser.get(uid);
  if (!state) {
    return { enrolled: false, enabled: false, recoveryCodesRemaining: 0, enrolledAt: null };
  }
  return {
    enrolled: true,
    enabled: state.enabled,
    recoveryCodesRemaining: state.recoveryCodeHashes.length,
    enrolledAt: state.enrolledAt,
  };
}

// ── Session Registry & Revocation ─────────────────────────────────────────────
export interface UserSessionRecord {
  sessionId: string;
  uid: string;
  userAgent: string;
  maskedIp: string;
  createdAt: string;
  lastSeenAt: string;
  revoked: boolean;
  revokedAt: string | null;
}

const sessionsByUser = new Map<string, Map<string, UserSessionRecord>>();

function maskIpAddress(ip: string): string {
  const clean = (ip || 'unknown').split(',')[0].trim();
  if (/^\d+\.\d+\.\d+\.\d+$/.test(clean)) {
    const parts = clean.split('.');
    return `${parts[0]}.${parts[1]}.x.x`;
  }
  if (clean.includes(':')) {
    return `${clean.split(':').slice(0, 3).join(':')}:*`;
  }
  return 'unknown';
}

function sanitizeUserAgent(ua: string): string {
  const clean = (ua || 'Unknown client').replace(/[\r\n\t]/g, ' ').trim();
  return clean.slice(0, 120);
}

export function registerOrTouchSession(params: {
  uid: string;
  sessionId?: string;
  userAgent: string;
  ip: string;
}): UserSessionRecord {
  let map = sessionsByUser.get(params.uid);
  if (!map) {
    map = new Map();
    sessionsByUser.set(params.uid, map);
  }
  const now = new Date().toISOString();
  const id =
    params.sessionId && /^[a-zA-Z0-9_-]{8,64}$/.test(params.sessionId)
      ? params.sessionId
      : `sess_${crypto.randomBytes(12).toString('hex')}`;

  const existing = map.get(id);
  if (existing && !existing.revoked) {
    existing.lastSeenAt = now;
    existing.userAgent = sanitizeUserAgent(params.userAgent);
    return existing;
  }

  const record: UserSessionRecord = {
    sessionId: id,
    uid: params.uid,
    userAgent: sanitizeUserAgent(params.userAgent),
    maskedIp: maskIpAddress(params.ip),
    createdAt: now,
    lastSeenAt: now,
    revoked: false,
    revokedAt: null,
  };
  map.set(id, record);

  // Keep max 20 sessions per user
  if (map.size > 20) {
    const oldestKey = map.keys().next().value;
    if (oldestKey) map.delete(oldestKey);
  }
  return record;
}

export function listUserSessions(uid: string): UserSessionRecord[] {
  const map = sessionsByUser.get(uid);
  if (!map) return [];
  return Array.from(map.values()).sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt));
}

export function isSessionRevoked(uid: string, sessionId: string | undefined): boolean {
  if (!sessionId) return false;
  const map = sessionsByUser.get(uid);
  if (!map) return false;
  const rec = map.get(sessionId);
  return Boolean(rec && rec.revoked);
}

export function revokeUserSession(params: {
  uid: string;
  actorEmail: string;
  sessionId?: string;
  revokeOthers?: boolean;
  keepSessionId?: string;
}): { revokedCount: number } {
  const map = sessionsByUser.get(params.uid);
  if (!map) return { revokedCount: 0 };

  const now = new Date().toISOString();
  let count = 0;

  if (params.revokeOthers) {
    for (const rec of map.values()) {
      if (rec.sessionId !== params.keepSessionId && !rec.revoked) {
        rec.revoked = true;
        rec.revokedAt = now;
        count++;
      }
    }
  } else if (params.sessionId) {
    const rec = map.get(params.sessionId);
    if (rec && !rec.revoked) {
      rec.revoked = true;
      rec.revokedAt = now;
      count = 1;
    }
  }

  if (count > 0) {
    appendAuditLog({
      actorUid: params.uid,
      actorEmail: params.actorEmail,
      action: params.revokeOthers ? 'session.revoke_others' : 'session.revoke',
      resource: params.revokeOthers ? `user:${params.uid}` : `session:${params.sessionId}`,
      outcome: 'allowed',
      detail: `Revoked ${count} session(s).`,
    });
  }

  return { revokedCount: count };
}

// ── Scoped API Keys (SHA-256 hash stored only; plaintext shown once) ─────────
export interface StoredApiKey {
  keyId: string;
  uid: string;
  label: string;
  prefix: string;
  keyHash: string;
  scopes: ApiKeyScope[];
  status: 'active' | 'revoked';
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
}

export type PublicApiKeyView = Omit<StoredApiKey, 'keyHash'>;

const apiKeysById = new Map<string, StoredApiKey>();

function hashApiKey(plaintext: string): string {
  return crypto.createHash('sha256').update(plaintext).digest('hex');
}

export function createScopedApiKey(params: {
  uid: string;
  actorEmail: string;
  label: string;
  scopes: unknown;
  expiresInDays?: number;
}): { ok: true; key: PublicApiKeyView; plaintextKey: string } | { ok: false; error: string } {
  const safeLabel = (params.label || '').trim().slice(0, 80);
  if (!safeLabel) return { ok: false, error: 'API key label is required.' };

  const scopes = validateApiKeyScopes(params.scopes);
  if (scopes.length === 0) {
    return { ok: false, error: 'Select at least one valid API key scope.' };
  }

  const userKeys = Array.from(apiKeysById.values()).filter((k) => k.uid === params.uid && k.status === 'active');
  if (userKeys.length >= 10) {
    return { ok: false, error: 'Maximum of 10 active API keys allowed per account.' };
  }

  const randomHex = crypto.randomBytes(16).toString('hex'); // 32 hex chars
  const plaintextKey = `cg_live_${randomHex}`;
  const prefix = plaintextKey.slice(0, 16); // cg_live_ + 8 hex
  const keyId = `key_${crypto.randomBytes(8).toString('hex')}`;
  const now = new Date();
  const expiresAt =
    typeof params.expiresInDays === 'number' && params.expiresInDays > 0 && params.expiresInDays <= 365
      ? new Date(now.getTime() + params.expiresInDays * 24 * 60 * 60 * 1000).toISOString()
      : null;

  const stored: StoredApiKey = {
    keyId,
    uid: params.uid,
    label: safeLabel,
    prefix,
    keyHash: hashApiKey(plaintextKey),
    scopes,
    status: 'active',
    createdAt: now.toISOString(),
    expiresAt,
    revokedAt: null,
    lastUsedAt: null,
  };
  apiKeysById.set(keyId, stored);

  appendAuditLog({
    actorUid: params.uid,
    actorEmail: params.actorEmail,
    action: 'api_key.created',
    resource: `api_key:${keyId}`,
    outcome: 'allowed',
    detail: `Created scoped API key "${safeLabel}" (${scopes.join(', ')}).`,
  });

  const { keyHash: _redacted, ...view } = stored;
  return { ok: true, key: view, plaintextKey };
}

export function listUserApiKeys(uid: string): PublicApiKeyView[] {
  return Array.from(apiKeysById.values())
    .filter((k) => k.uid === uid)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .map(({ keyHash: _redacted, ...view }) => view);
}

export function revokeUserApiKey(uid: string, actorEmail: string, keyId: string): { ok: boolean; error?: string } {
  const rec = apiKeysById.get(keyId);
  if (!rec || rec.uid !== uid) {
    return { ok: false, error: 'API key not found.' };
  }
  if (rec.status === 'revoked') {
    return { ok: true };
  }
  rec.status = 'revoked';
  rec.revokedAt = new Date().toISOString();

  appendAuditLog({
    actorUid: uid,
    actorEmail,
    action: 'api_key.revoked',
    resource: `api_key:${keyId}`,
    outcome: 'allowed',
    detail: `Revoked API key "${rec.label}".`,
  });
  return { ok: true };
}

export function verifyApiKey(plaintext: string, requiredScope?: ApiKeyScope): {
  ok: boolean;
  uid?: string;
  keyId?: string;
  scopes?: ApiKeyScope[];
  error?: string;
} {
  if (!plaintext || !plaintext.startsWith('cg_live_')) {
    return { ok: false, error: 'Invalid API key format.' };
  }
  const candidateHash = Buffer.from(hashApiKey(plaintext), 'hex');
  for (const rec of apiKeysById.values()) {
    const storedHash = Buffer.from(rec.keyHash, 'hex');
    if (storedHash.length === candidateHash.length && crypto.timingSafeEqual(storedHash, candidateHash)) {
      if (rec.status !== 'active') return { ok: false, error: 'API key has been revoked.' };
      if (rec.expiresAt && Date.now() >= new Date(rec.expiresAt).getTime()) {
        return { ok: false, error: 'API key has expired.' };
      }
      if (requiredScope && !rec.scopes.includes(requiredScope)) {
        return { ok: false, error: `API key missing required scope: ${requiredScope}.` };
      }
      rec.lastUsedAt = new Date().toISOString();
      return { ok: true, uid: rec.uid, keyId: rec.keyId, scopes: rec.scopes };
    }
  }
  return { ok: false, error: 'API key not recognized.' };
}

// ── Organization RBAC ─────────────────────────────────────────────────────────
export interface OrganizationRecord {
  orgId: string;
  name: string;
  ownerUid: string;
  createdAt: string;
}

export interface OrgMemberRecord {
  uid: string;
  email: string;
  role: OrgRole;
  addedAt: string;
  addedByUid: string;
}

const orgsById = new Map<string, OrganizationRecord>();
const orgMembersByOrg = new Map<string, Map<string, OrgMemberRecord>>();

export function createOrganization(params: {
  ownerUid: string;
  ownerEmail: string;
  name: string;
}): { ok: true; org: OrganizationRecord; member: OrgMemberRecord } | { ok: false; error: string } {
  const safeName = (params.name || '').trim().slice(0, 120);
  if (safeName.length < 2) {
    return { ok: false, error: 'Organization name must be at least 2 characters.' };
  }
  const orgId = `org_${crypto.randomBytes(8).toString('hex')}`;
  const now = new Date().toISOString();
  const org: OrganizationRecord = { orgId, name: safeName, ownerUid: params.ownerUid, createdAt: now };
  const member: OrgMemberRecord = {
    uid: params.ownerUid,
    email: params.ownerEmail.toLowerCase(),
    role: 'owner',
    addedAt: now,
    addedByUid: params.ownerUid,
  };
  orgsById.set(orgId, org);
  orgMembersByOrg.set(orgId, new Map([[params.ownerUid, member]]));

  appendAuditLog({
    actorUid: params.ownerUid,
    actorEmail: params.ownerEmail,
    action: 'org.created',
    resource: `org:${orgId}`,
    outcome: 'allowed',
    detail: `Created organization "${safeName}".`,
  });

  return { ok: true, org, member };
}

export function listUserOrganizations(uid: string): Array<OrganizationRecord & { myRole: OrgRole; members: OrgMemberRecord[] }> {
  const result: Array<OrganizationRecord & { myRole: OrgRole; members: OrgMemberRecord[] }> = [];
  for (const [orgId, org] of orgsById) {
    const membersMap = orgMembersByOrg.get(orgId);
    const mine = membersMap?.get(uid);
    if (mine && membersMap) {
      result.push({
        ...org,
        myRole: mine.role,
        members: Array.from(membersMap.values()),
      });
    }
  }
  return result.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function addOrInviteOrgMember(params: {
  orgId: string;
  actorUid: string;
  actorEmail: string;
  targetUid: string;
  targetEmail: string;
  role: OrgRole;
}): { ok: true; member: OrgMemberRecord } | { ok: false; status: number; error: string } {
  const members = orgMembersByOrg.get(params.orgId);
  if (!members) return { ok: false, status: 404, error: 'Organization not found.' };

  const actor = members.get(params.actorUid);
  if (!actor || !hasOrgPermission(actor.role, 'members:manage')) {
    return { ok: false, status: 403, error: 'Insufficient role permissions to manage members.' };
  }
  if (!ALL_ORG_ROLES.includes(params.role)) {
    return { ok: false, status: 400, error: 'Invalid organization role.' };
  }
  const safeUid = (params.targetUid || '').trim();
  const safeEmail = (params.targetEmail || '').trim().toLowerCase();
  if (!safeUid || !/^[a-zA-Z0-9._@-]{3,128}$/.test(safeUid) || !safeEmail.includes('@')) {
    return { ok: false, status: 400, error: 'Valid target member UID and email are required.' };
  }

  const existing = members.get(safeUid);
  if (!canAssignOrgRole(actor.role, existing?.role ?? null, params.role)) {
    return { ok: false, status: 403, error: 'You cannot assign this organization role.' };
  }

  const member: OrgMemberRecord = {
    uid: safeUid,
    email: safeEmail,
    role: params.role,
    addedAt: new Date().toISOString(),
    addedByUid: params.actorUid,
  };
  members.set(safeUid, member);

  appendAuditLog({
    actorUid: params.actorUid,
    actorEmail: params.actorEmail,
    action: 'org.member_added',
    resource: `org:${params.orgId}`,
    outcome: 'allowed',
    detail: `Added/updated ${safeEmail} with role "${params.role}".`,
  });

  return { ok: true, member };
}

export function updateOrgMemberRole(params: {
  orgId: string;
  actorUid: string;
  actorEmail: string;
  targetUid: string;
  nextRole: OrgRole;
}): { ok: true; member: OrgMemberRecord } | { ok: false; status: number; error: string } {
  const members = orgMembersByOrg.get(params.orgId);
  if (!members) return { ok: false, status: 404, error: 'Organization not found.' };

  const actor = members.get(params.actorUid);
  if (!actor || !hasOrgPermission(actor.role, 'members:manage')) {
    return { ok: false, status: 403, error: 'Insufficient role permissions.' };
  }
  const target = members.get(params.targetUid);
  if (!target) return { ok: false, status: 404, error: 'Member not found.' };
  if (!canAssignOrgRole(actor.role, target.role, params.nextRole)) {
    return { ok: false, status: 403, error: 'Role escalation or owner modification denied.' };
  }

  if (target.role === 'owner' && params.nextRole !== 'owner') {
    const ownerCount = Array.from(members.values()).filter((m) => m.role === 'owner').length;
    if (ownerCount <= 1) {
      return { ok: false, status: 400, error: 'Cannot demote the last remaining owner.' };
    }
  }

  target.role = params.nextRole;
  appendAuditLog({
    actorUid: params.actorUid,
    actorEmail: params.actorEmail,
    action: 'org.member_role_updated',
    resource: `org:${params.orgId}`,
    outcome: 'allowed',
    detail: `Changed ${target.email} role to "${params.nextRole}".`,
  });
  return { ok: true, member: target };
}

export function removeOrgMember(params: {
  orgId: string;
  actorUid: string;
  actorEmail: string;
  targetUid: string;
}): { ok: true } | { ok: false; status: number; error: string } {
  const members = orgMembersByOrg.get(params.orgId);
  if (!members) return { ok: false, status: 404, error: 'Organization not found.' };

  const actor = members.get(params.actorUid);
  if (!actor) return { ok: false, status: 403, error: 'Not a member of this organization.' };

  const target = members.get(params.targetUid);
  if (!target) return { ok: false, status: 404, error: 'Member not found.' };

  const ownerCount = Array.from(members.values()).filter((m) => m.role === 'owner').length;
  const check = canRemoveOrgMember(actor.role, target.role, ownerCount);
  if (!check.allowed) {
    return { ok: false, status: 403, error: check.reason || 'Member removal denied.' };
  }

  members.delete(params.targetUid);
  appendAuditLog({
    actorUid: params.actorUid,
    actorEmail: params.actorEmail,
    action: 'org.member_removed',
    resource: `org:${params.orgId}`,
    outcome: 'allowed',
    detail: `Removed ${target.email} from organization.`,
  });
  return { ok: true };
}

// ── Immutable Audit Log Buffer (with secret scrubbing) ────────────────────────
export interface SecurityAuditLogEntry {
  id: string;
  actorUid: string;
  actorEmail: string;
  action: string;
  resource: string;
  outcome: 'allowed' | 'denied';
  detail: string;
  timestamp: string;
}

const MAX_AUDIT_LOGS = 1000;
const auditLogs: SecurityAuditLogEntry[] = [];

function scrubSensitiveText(raw: string): string {
  return (raw || '')
    .replace(/cg_live_[a-f0-9]{16,}/gi, 'cg_live_[REDACTED]')
    .replace(/(bearer\s+)[a-zA-Z0-9._-]+/gi, '$1[REDACTED]')
    .replace(/(api[_-]?key|secret|password|token)=([^&\s]+)/gi, '$1=[REDACTED]')
    .slice(0, 320);
}

export function appendAuditLog(entry: Omit<SecurityAuditLogEntry, 'id' | 'timestamp'>): SecurityAuditLogEntry {
  const rec: SecurityAuditLogEntry = {
    id: `aud_${crypto.randomBytes(8).toString('hex')}`,
    actorUid: entry.actorUid,
    actorEmail: scrubSensitiveText(entry.actorEmail),
    action: entry.action.slice(0, 80),
    resource: scrubSensitiveText(entry.resource).slice(0, 120),
    outcome: entry.outcome,
    detail: scrubSensitiveText(entry.detail),
    timestamp: new Date().toISOString(),
  };
  auditLogs.unshift(rec);
  if (auditLogs.length > MAX_AUDIT_LOGS) {
    auditLogs.length = MAX_AUDIT_LOGS;
  }
  return rec;
}

export function listAuditLogsForUser(uid: string, isAdmin: boolean, limit = 100): SecurityAuditLogEntry[] {
  const safeLimit = Math.max(1, Math.min(limit, 250));
  if (isAdmin) return auditLogs.slice(0, safeLimit);
  return auditLogs.filter((l) => l.actorUid === uid).slice(0, safeLimit);
}

export function getSecurityOverview(uid: string, isAdmin: boolean) {
  return {
    mfa: getUserMfaStatus(uid),
    activeSessions: listUserSessions(uid).filter((s) => !s.revoked).length,
    activeApiKeys: listUserApiKeys(uid).filter((k) => k.status === 'active').length,
    organizationsCount: listUserOrganizations(uid).length,
    recentAuditCount: listAuditLogsForUser(uid, isAdmin, 50).length,
    mfaEncryptionEnvConfigured: Boolean(
      (process.env.MFA_ENCRYPTION_KEY || '').trim().length >= 16,
    ),
  };
}

export function resetEnterpriseSecurityTestState(): void {
  mfaByUser.clear();
  sessionsByUser.clear();
  apiKeysById.clear();
  orgsById.clear();
  orgMembersByOrg.clear();
  auditLogs.length = 0;
}

export function sweepEnterpriseSecurityState(nowMs = Date.now()): { prunedSessions: number } {
  const maxRevokedAgeMs = 7 * 24 * 60 * 60 * 1000;
  let prunedSessions = 0;
  for (const [uid, map] of sessionsByUser) {
    for (const [sid, session] of map) {
      if (session.revoked && session.revokedAt) {
        const ageMs = nowMs - Date.parse(session.revokedAt);
        if (Number.isFinite(ageMs) && ageMs > maxRevokedAgeMs) {
          map.delete(sid);
          prunedSessions += 1;
        }
      }
    }
    if (map.size === 0) {
      sessionsByUser.delete(uid);
    }
  }
  return { prunedSessions };
}
