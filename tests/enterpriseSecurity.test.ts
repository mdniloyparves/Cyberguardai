import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  addOrInviteOrgMember,
  appendAuditLog,
  createOrganization,
  createScopedApiKey,
  decodeBase32,
  disableUserMfa,
  encodeBase32,
  enrollUserMfa,
  generateTotpCode,
  isSessionRevoked,
  listAuditLogsForUser,
  listUserApiKeys,
  listUserSessions,
  registerOrTouchSession,
  removeOrgMember,
  resetEnterpriseSecurityTestState,
  revokeUserApiKey,
  revokeUserSession,
  updateOrgMemberRole,
  verifyApiKey,
  verifyTotpCode,
} from '../server/enterpriseSecurity.ts';

function testBase32AndTotpMfaLifecycle() {
  resetEnterpriseSecurityTestState();
  const sample = crypto.randomBytes(20);
  const encoded = encodeBase32(sample);
  assert.deepEqual(decodeBase32(encoded), sample);

  const uid = 'mfa_user_1';
  const enrolled = enrollUserMfa(uid, 'user@example.com');
  assert.equal(enrolled.recoveryCodes.length, 8);

  const nowMs = Math.floor(Date.now() / 30000) * 30000;
  const code = generateTotpCode(enrolled.secret, nowMs);
  assert.match(code, /^\d{6}$/);

  // First verify activates MFA
  const ok1 = verifyTotpCode(uid, code, { activateIfPending: true, nowMs });
  assert.equal(ok1.ok, true);

  // Replay of the exact same step is blocked
  const replay = verifyTotpCode(uid, code, { nowMs });
  assert.equal(replay.ok, false);

  // Recovery code works once, then fails on reuse
  const rc = enrolled.recoveryCodes[0];
  const rcOk = verifyTotpCode(uid, rc, { nowMs: nowMs + 60000 });
  assert.equal(rcOk.ok, true);
  assert.equal(rcOk.usedRecoveryCode, true);
  const rcReuse = verifyTotpCode(uid, rc, { nowMs: nowMs + 90000 });
  assert.equal(rcReuse.ok, false);

  // Disable requires valid code
  const badDisable = disableUserMfa(uid, '000000', 'user@example.com');
  assert.equal(badDisable.ok, false);
  const nextCode = generateTotpCode(enrolled.secret, nowMs + 120000);
  assert.equal(verifyTotpCode(uid, nextCode, { nowMs: nowMs + 120000 }).ok, true);
  const goodDisable = disableUserMfa(uid, enrolled.recoveryCodes[1], 'user@example.com');
  assert.equal(goodDisable.ok, true);
}

function testSessionRegistryAndRevocation() {
  resetEnterpriseSecurityTestState();
  const uid = 'sess_user_1';
  const s1 = registerOrTouchSession({ uid, userAgent: 'Chrome/130', ip: '203.0.113.10' });
  const s2 = registerOrTouchSession({ uid, userAgent: 'Firefox/131', ip: '203.0.113.25' });
  assert.equal(listUserSessions(uid).length, 2);
  assert.equal(isSessionRevoked(uid, s1.sessionId), false);
  assert.ok(s1.maskedIp !== '203.0.113.10'); // IP is masked

  // Revoke s2 while keeping s1
  const out = revokeUserSession({
    uid,
    actorEmail: 'sess@example.com',
    revokeOthers: true,
    keepSessionId: s1.sessionId,
  });
  assert.equal(out.revokedCount, 1);
  assert.equal(isSessionRevoked(uid, s1.sessionId), false);
  assert.equal(isSessionRevoked(uid, s2.sessionId), true);
}

function testScopedApiKeys() {
  resetEnterpriseSecurityTestState();
  const uid = 'key_user_1';
  const created = createScopedApiKey({
    uid,
    actorEmail: 'dev@example.com',
    label: 'CI Runner',
    scopes: ['scan:url', 'threat_intel:lookup'],
    expiresInDays: 30,
  });
  assert.equal(created.ok, true);
  if (!created.ok) return;

  assert.match(created.plaintextKey, /^cg_live_[a-f0-9]{32}$/);
  // Public listing must NOT include plaintext key or hash
  const listed = listUserApiKeys(uid);
  assert.equal(listed.length, 1);
  assert.equal('keyHash' in (listed[0] as object), false);

  // Scope enforcement
  assert.equal(verifyApiKey(created.plaintextKey, 'scan:url').ok, true);
  assert.equal(verifyApiKey(created.plaintextKey, 'scan:malware').ok, false);

  // Revocation immediately invalidates the key
  assert.equal(revokeUserApiKey(uid, 'dev@example.com', created.key.keyId).ok, true);
  assert.equal(verifyApiKey(created.plaintextKey, 'scan:url').ok, false);
}

function testOrgRbacAndAuditScrubbing() {
  resetEnterpriseSecurityTestState();
  const created = createOrganization({
    ownerUid: 'owner_1',
    ownerEmail: 'owner@example.com',
    name: 'Acme SOC',
  });
  assert.equal(created.ok, true);
  if (!created.ok) return;
  const orgId = created.org.orgId;

  // Owner adds an admin
  const addAdmin = addOrInviteOrgMember({
    orgId,
    actorUid: 'owner_1',
    actorEmail: 'owner@example.com',
    targetUid: 'admin_1',
    targetEmail: 'admin@example.com',
    role: 'admin',
  });
  assert.equal(addAdmin.ok, true);

  // Admin cannot escalate someone to owner
  const badEscalate = addOrInviteOrgMember({
    orgId,
    actorUid: 'admin_1',
    actorEmail: 'admin@example.com',
    targetUid: 'user_2',
    targetEmail: 'u2@example.com',
    role: 'owner',
  });
  assert.equal(badEscalate.ok, false);

  // Admin cannot demote owner
  const badDemote = updateOrgMemberRole({
    orgId,
    actorUid: 'admin_1',
    actorEmail: 'admin@example.com',
    targetUid: 'owner_1',
    nextRole: 'viewer',
  });
  assert.equal(badDemote.ok, false);

  // Owner cannot remove the last remaining owner
  const removeLastOwner = removeOrgMember({
    orgId,
    actorUid: 'owner_1',
    actorEmail: 'owner@example.com',
    targetUid: 'owner_1',
  });
  assert.equal(removeLastOwner.ok, false);

  // Audit log redacts API keys
  const fakeKey = 'cg_live_' + 'a'.repeat(32);
  appendAuditLog({
    actorUid: 'owner_1',
    actorEmail: 'owner@example.com',
    action: 'test.scrub',
    resource: 'key:1',
    outcome: 'allowed',
    detail: `Accidentally leaked ${fakeKey} in detail`,
  });
  const logs = listAuditLogsForUser('owner_1', false, 20);
  const scrubbed = logs.find((l) => l.action === 'test.scrub');
  assert.ok(scrubbed);
  assert.equal(scrubbed.detail.includes(fakeKey), false);
}

function run() {
  testBase32AndTotpMfaLifecycle();
  testSessionRegistryAndRevocation();
  testScopedApiKeys();
  testOrgRbacAndAuditScrubbing();
  console.log('PASS tests/enterpriseSecurity.test.ts (4/4 test groups)');
}

run();
