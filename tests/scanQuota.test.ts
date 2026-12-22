import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import type { Response } from 'express';
import type { AuthenticatedRequest } from '../server/auth.ts';
import {
  acquireUserScanSlot,
  checkAndRecordUserScanRateLimit,
  getActiveScanCountsForTest,
  runWithUserScanGuard,
} from '../server/scanQuota.ts';
import {
  evaluateSubscriptionQuota,
  getCurrentPeriodKey,
  PERIOD_KEY_PATTERN,
  type QuotaSubscriptionState,
} from '../shared/scanQuotaPolicy.ts';

function mockRes() {
  let statusCode = 200;
  let body: unknown = null;
  const res = {
    status(code: number) {
      statusCode = code;
      return res;
    },
    json(payload: unknown) {
      body = payload;
      return res;
    },
  };
  return {
    res: res as unknown as Response,
    getStatus: () => statusCode,
    getBody: () => body,
  };
}

async function testConcurrencyLocks() {
  const uid = 'user_concurrency_1';

  // First slot succeeds on url_scan
  const slot1 = acquireUserScanSlot(uid, 'url_scan');
  assert.equal(slot1.ok, true);

  // Parallel duplicate call on SAME endpoint blocked (429)
  const slotSame = acquireUserScanSlot(uid, 'url_scan');
  assert.equal(slotSame.ok, false);
  if (!slotSame.ok) assert.equal(slotSame.status, 429);

  // Different endpoint allowed up to global max (2)
  const slot2 = acquireUserScanSlot(uid, 'phishing_scan');
  assert.equal(slot2.ok, true);

  // 3rd simultaneous scan across any endpoint blocked (429)
  const slot3 = acquireUserScanSlot(uid, 'deepfake_image');
  assert.equal(slot3.ok, false);
  if (!slot3.ok) assert.equal(slot3.status, 429);

  // Independent user is not blocked
  const otherUserSlot = acquireUserScanSlot('user_other_2', 'url_scan');
  assert.equal(otherUserSlot.ok, true);
  if (otherUserSlot.ok) otherUserSlot.release();

  // Release restores capacity cleanly (and is idempotent)
  if (slot1.ok) {
    slot1.release();
    slot1.release();
  }
  if (slot2.ok) slot2.release();
  assert.deepEqual(getActiveScanCountsForTest(uid, 'url_scan'), { global: 0, endpoint: 0 });

  // Guard releases lock even when handler throws
  const m = mockRes();
  await assert.rejects(
    runWithUserScanGuard(
      { user: { uid: 'user_throw_3', email: 't@x.com', emailVerified: true, isAdmin: false } } as AuthenticatedRequest,
      m.res,
      'url_scan',
      async () => {
        throw new Error('upstream_boom');
      },
    ),
    /upstream_boom/,
  );
  assert.deepEqual(getActiveScanCountsForTest('user_throw_3', 'url_scan'), { global: 0, endpoint: 0 });
  console.log('PASS: Concurrency locks prevent parallel burst bypasses and release on errors');
}

function testPerUidRateLimits() {
  const uid = 'user_rl_minute';
  const t0 = 1_700_000_000_000;

  for (let i = 0; i < 10; i++) {
    const r = checkAndRecordUserScanRateLimit(uid, t0 + i * 100);
    assert.equal(r.ok, true, `Expected request ${i + 1}/10 to succeed`);
  }
  const blockedMin = checkAndRecordUserScanRateLimit(uid, t0 + 2000);
  assert.equal(blockedMin.ok, false);
  if (!blockedMin.ok) assert.equal(blockedMin.status, 429);

  // After 61 seconds, minute window allows more up to hourly cap (60)
  const uidHour = 'user_rl_hour';
  for (let batch = 0; batch < 6; batch++) {
    for (let i = 0; i < 10; i++) {
      const r = checkAndRecordUserScanRateLimit(uidHour, t0 + batch * 70_000 + i * 100);
      assert.equal(r.ok, true, `Expected hourly request ${batch * 10 + i + 1}/60 to succeed`);
    }
  }
  const blockedHour = checkAndRecordUserScanRateLimit(uidHour, t0 + 6 * 70_000);
  assert.equal(blockedHour.ok, false);
  if (!blockedHour.ok) assert.equal(blockedHour.status, 429);
  console.log('PASS: Per-UID minute (10/min) and hourly (60/hr) scan rate limits enforced');
}

function testQuotaPolicyAndPeriodKey() {
  const key = getCurrentPeriodKey(new Date('2026-12-22T07:00:00Z'));
  assert.equal(key, '2026-12');
  assert.equal(PERIOD_KEY_PATTERN.test(key), true);

  const baseSub: QuotaSubscriptionState = {
    ownerId: 'alice',
    planId: 'free',
    status: 'active',
    monthlyScanLimit: 25,
    scansUsedThisPeriod: 24,
    paymentProviderConnected: false,
    periodKey: key,
  };

  assert.equal(evaluateSubscriptionQuota(null).code, 'missing_subscription');
  assert.equal(evaluateSubscriptionQuota({ ...baseSub, status: 'trial_exhausted' }).code, 'trial_exhausted');
  assert.equal(evaluateSubscriptionQuota({ ...baseSub, status: 'canceled' }).code, 'inactive');
  assert.equal(evaluateSubscriptionQuota({ ...baseSub, scansUsedThisPeriod: 24.5 }).code, 'inactive');
  assert.equal(evaluateSubscriptionQuota({ ...baseSub, scansUsedThisPeriod: 25 }).code, 'quota_exceeded');
  assert.equal(evaluateSubscriptionQuota(baseSub).allowed, true);
  console.log('PASS: Quota policy blocks missing, exhausted, inactive, fractional, and over-limit accounts');
}

async function testAtomicTransactionRaceSimulation() {
  // Simulates Firestore optimistic concurrency + serializable commit validation
  // mirroring our createScanRecordAndDetail runTransaction() + firestore.rules invariants.
  let version = 1;
  let sub: QuotaSubscriptionState = {
    ownerId: 'alice',
    planId: 'free',
    status: 'active',
    monthlyScanLimit: 25,
    scansUsedThisPeriod: 24,
    paymentProviderConnected: false,
    periodKey: '2026-12',
  };
  const scans = new Map<string, { ownerId: string }>();
  const usageLogs = new Map<string, { resourceId: string; ownerId: string }>();

  async function runAtomicScan(scanId: string): Promise<'committed' | 'quota_blocked'> {
    for (let attempt = 0; attempt < 5; attempt++) {
      const readVersion = version;
      const snapshot = { ...sub };

      // Yield to interleave all 10 parallel callers onto the same pre-commit snapshot
      await new Promise((r) => setTimeout(r, 5));

      const check = evaluateSubscriptionQuota(snapshot);
      if (!check.allowed) return 'quota_blocked';

      // Optimistic conflict check (matches Firestore transaction retry semantics)
      if (readVersion !== version) continue;

      const nextCount = snapshot.scansUsedThisPeriod + 1;
      if (nextCount > snapshot.monthlyScanLimit || scans.has(scanId)) {
        return 'quota_blocked';
      }

      // Atomic commit of subscription counter + lastScanId + scan + 1:1 usage log
      version += 1;
      sub = { ...snapshot, scansUsedThisPeriod: nextCount, lastScanId: scanId };
      scans.set(scanId, { ownerId: snapshot.ownerId });
      usageLogs.set(scanId, { resourceId: scanId, ownerId: snapshot.ownerId });
      return 'committed';
    }
    return 'quota_blocked';
  }

  const outcomes = await Promise.all(
    Array.from({ length: 10 }, (_, idx) => runAtomicScan(`scan_race_${idx}`)),
  );
  const committed = outcomes.filter((o) => o === 'committed').length;
  const blocked = outcomes.filter((o) => o === 'quota_blocked').length;

  assert.equal(committed, 1, 'Only 1 of 10 concurrent scans at 24/25 may commit');
  assert.equal(blocked, 9, 'Remaining 9 concurrent scans must be blocked');
  assert.equal(sub.scansUsedThisPeriod, 25);
  assert.equal(scans.size, 1);
  assert.equal(usageLogs.size, 1);
  assert.ok(sub.lastScanId && scans.has(sub.lastScanId));
  console.log('PASS: 10-way concurrent race at 24/25 committed exactly 1 scan and blocked 9');
}

function testFirestoreRulesHardening() {
  const rulesPath = path.resolve(process.cwd(), 'firestore.rules');
  const rules = fs.readFileSync(rulesPath, 'utf-8');

  assert.ok(rules.includes('data.monthlyScanLimit is int'), 'monthlyScanLimit must require int');
  assert.ok(rules.includes('data.scansUsedThisPeriod is int'), 'scansUsedThisPeriod must require int');
  assert.ok(
    rules.includes('getAfter(/databases/$(database)/documents/subscriptions/$(request.auth.uid)).data.scansUsedThisPeriod'),
    'scans create must verify atomic getAfter increment',
  );
  assert.ok(
    rules.includes('getAfter(/databases/$(database)/documents/subscriptions/$(request.auth.uid)).data.lastScanId == scanId'),
    'scans create must bind lastScanId to scanId to block batch stuffing',
  );
  assert.ok(
    rules.includes('existsAfter(/databases/$(database)/documents/usage_logs/$(scanId))'),
    'scans create must require atomic 1:1 usage_logs/{scanId}',
  );
  assert.ok(
    rules.includes('!exists(/databases/$(database)/documents/scans/$(incoming().lastScanId))'),
    'subscriptions update must block replaying existing scanId',
  );
  assert.ok(
    rules.includes("incoming().diff(existing()).affectedKeys().hasOnly(['scansUsedThisPeriod', 'lastScanId', 'updatedAt'])"),
    'non-admin subscription update must restrict affected keys',
  );
  assert.ok(
    rules.includes("(!('periodKey' in existing()) || incoming().periodKey == existing().periodKey)"),
    'non-admin users must not alter periodKey to reset monthly quotas',
  );
  assert.ok(
    rules.includes('logId == incoming().resourceId'),
    'usage_logs create must enforce 1:1 doc ID matching resourceId for scan_executed',
  );
  console.log('PASS: firestore.rules contains all atomic scan quota & anti-stuffing invariants');
}

async function main() {
  await testConcurrencyLocks();
  testPerUidRateLimits();
  testQuotaPolicyAndPeriodKey();
  await testAtomicTransactionRaceSimulation();
  testFirestoreRulesHardening();
  console.log('ALL_SCAN_QUOTA_TESTS_PASSED');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
