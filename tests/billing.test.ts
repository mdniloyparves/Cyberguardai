import assert from 'node:assert/strict';
import {
  computeMonthlyResetResult,
  computeWebhookSignature,
  dispatchAirtmPaymentNotificationEmail,
  processBillingWebhookEvent,
  resetBillingTestState,
  validateAdminRefundRequest,
  verifyWebhookSignature,
} from '../server/billing.ts';
import {
  canTransitionPaymentStatus,
  canTransitionSubscriptionStatus,
  isExpectedPlanAmountUsd,
  type BillingSubscriptionSnapshot,
} from '../shared/billingPolicy.ts';

const TEST_SECRET = 'test_webhook_secret_at_least_32_chars_long';

function makeSub(overrides: Partial<BillingSubscriptionSnapshot> = {}): BillingSubscriptionSnapshot {
  return {
    ownerId: 'user_billing_1',
    planId: 'free',
    status: 'pending_provider',
    monthlyScanLimit: 25,
    scansUsedThisPeriod: 0,
    paymentProviderConnected: false,
    periodKey: '2026-12',
    ...overrides,
  };
}

function testWebhookSignatureVerification() {
  resetBillingTestState();
  const prev = process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET;
  const raw = Buffer.from(JSON.stringify({ id: 'evt_1', type: 'payment.succeeded', uid: 'user_1' }));
  const nowMs = Date.now();
  const ts = Math.floor(nowMs / 1000);

  // Missing secret fails closed with 503
  delete process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET;
  const missingRes = verifyWebhookSignature(raw, `t=${ts},v1=abc`, nowMs);
  assert.equal(missingRes.ok, false);
  if (!missingRes.ok) assert.equal(missingRes.status, 503);

  // Weak secret (<16 chars) fails closed with 503
  process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET = 'too_short';
  const weakRes = verifyWebhookSignature(raw, `t=${ts},v1=abc`, nowMs);
  assert.equal(weakRes.ok, false);
  if (!weakRes.ok) assert.equal(weakRes.status, 503);

  // Valid secret + valid HMAC passes
  process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET = TEST_SECRET;
  const sig = computeWebhookSignature(raw, ts, TEST_SECRET);
  const okRes = verifyWebhookSignature(raw, `t=${ts},v1=${sig}`, nowMs);
  assert.equal(okRes.ok, true);

  // Tampered body fails with 401
  const badBody = Buffer.from(JSON.stringify({ id: 'evt_1', type: 'payment.succeeded', uid: 'user_9' }));
  const badRes = verifyWebhookSignature(badBody, `t=${ts},v1=${sig}`, nowMs);
  assert.equal(badRes.ok, false);
  if (!badRes.ok) assert.equal(badRes.status, 401);

  // Expired timestamp (>300s replay window) fails with 401
  const staleTs = ts - 400;
  const staleSig = computeWebhookSignature(raw, staleTs, TEST_SECRET);
  const staleRes = verifyWebhookSignature(raw, `t=${staleTs},v1=${staleSig}`, nowMs);
  assert.equal(staleRes.ok, false);
  if (!staleRes.ok) assert.equal(staleRes.status, 401);

  if (prev === undefined) delete process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET;
  else process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET = prev;
}

function testWebhookIdempotencyAndAmountChecks() {
  resetBillingTestState();
  const baseSub = makeSub();

  // Wrong plan amount rejected (400)
  const badAmount = processBillingWebhookEvent(
    {
      id: 'evt_bad_amt',
      type: 'payment.succeeded',
      uid: 'user_billing_1',
      planId: 'pro',
      amountUsd: 1,
      transactionId: 'TX_BAD_1',
    },
    baseSub,
  );
  assert.equal(badAmount.status, 400);

  // Valid payment succeeds (200)
  const first = processBillingWebhookEvent(
    {
      id: 'evt_ok_1',
      type: 'payment.succeeded',
      uid: 'user_billing_1',
      planId: 'pro',
      amountUsd: 49,
      transactionId: 'TX_OK_100',
    },
    baseSub,
  );
  assert.equal(first.status, 200);
  assert.equal(first.body.duplicate, false);

  // Duplicate event ID is idempotent (200, duplicate: true)
  const dupEvt = processBillingWebhookEvent(
    {
      id: 'evt_ok_1',
      type: 'payment.succeeded',
      uid: 'user_billing_1',
      planId: 'pro',
      amountUsd: 49,
      transactionId: 'TX_OK_100',
    },
    baseSub,
  );
  assert.equal(dupEvt.status, 200);
  assert.equal(dupEvt.body.duplicate, true);

  // Duplicate transaction reference under a NEW event ID is blocked (409)
  const dupTx = processBillingWebhookEvent(
    {
      id: 'evt_ok_2',
      type: 'payment.succeeded',
      uid: 'user_billing_1',
      planId: 'pro',
      amountUsd: 49,
      transactionId: 'TX_OK_100',
    },
    baseSub,
  );
  assert.equal(dupTx.status, 409);
}

function testLifecycleTransitionsAndRefunds() {
  assert.equal(isExpectedPlanAmountUsd('pro', 49), true);
  assert.equal(isExpectedPlanAmountUsd('business', 249), true);
  assert.equal(isExpectedPlanAmountUsd('pro', 47), false);

  assert.equal(canTransitionSubscriptionStatus('pending_provider', 'active'), true);
  assert.equal(canTransitionSubscriptionStatus('active', 'canceled'), true);
  assert.equal(canTransitionSubscriptionStatus('active', 'refunded'), true);
  assert.equal(canTransitionSubscriptionStatus('refunded', 'pending_provider'), false);
  assert.equal(canTransitionSubscriptionStatus('canceled', 'trial_exhausted'), false);

  assert.equal(canTransitionPaymentStatus('pending_verification', 'approved'), true);
  assert.equal(canTransitionPaymentStatus('approved', 'refunded'), true);
  assert.equal(canTransitionPaymentStatus('rejected', 'refunded'), false);

  assert.equal(
    validateAdminRefundRequest({
      currentPaymentStatus: 'approved',
      paymentPlanId: 'pro',
      amountUsd: 49,
    }).ok,
    true,
  );
  assert.equal(
    validateAdminRefundRequest({
      currentPaymentStatus: 'pending_verification',
      paymentPlanId: 'pro',
      amountUsd: 49,
    }).ok,
    false,
  );
  assert.equal(
    validateAdminRefundRequest({
      currentPaymentStatus: 'approved',
      paymentPlanId: 'pro',
      amountUsd: 10,
    }).ok,
    false,
  );
}

function testMonthlyQuotaResetRules() {
  // Free trial must NEVER reset monthly
  const freeCheck = computeMonthlyResetResult(
    makeSub({ planId: 'free', status: 'active', periodKey: '2025-01' }),
    new Date('2026-12-15T00:00:00Z'),
  );
  assert.equal(freeCheck.eligible, false);

  // Canceled paid plan must NOT auto-reset
  const canceledCheck = computeMonthlyResetResult(
    makeSub({ planId: 'pro', status: 'canceled', periodKey: '2025-01' }),
    new Date('2026-12-15T00:00:00Z'),
  );
  assert.equal(canceledCheck.eligible, false);

  // Active paid plan from previous month IS eligible
  const activeNewMonth = computeMonthlyResetResult(
    makeSub({ planId: 'pro', status: 'active', periodKey: '2026-11', monthlyScanLimit: 500, scansUsedThisPeriod: 490 }),
    new Date('2026-12-15T00:00:00Z'),
  );
  assert.equal(activeNewMonth.eligible, true);
  assert.equal(activeNewMonth.nextPeriodKey, '2026-12');
}

async function testAirtmServerSideNotification() {
  resetBillingTestState();
  const prevResend = process.env.RESEND_API_KEY;
  const prevWebhook = process.env.CONTACT_WEBHOOK_URL;
  const prevFetch = globalThis.fetch;

  try {
    delete process.env.RESEND_API_KEY;
    delete process.env.CONTACT_WEBHOOK_URL;

    const unconfigured = await dispatchAirtmPaymentNotificationEmail({
      txHash: 'a'.repeat(64),
      userUid: 'uid_test_1',
      userEmail: 'buyer@example.com',
      planId: 'pro',
      transactionId: 'AIRTM-123456',
      receiverEmail: 'receiver@example.com',
    });
    assert.equal(unconfigured.ok, true);
    assert.equal(unconfigured.sent, false);
    assert.equal(unconfigured.status, 'provider_not_configured');

    // Mock Resend delivery and verify HTML escaping + dedup
    process.env.RESEND_API_KEY = 're_test_mock_key_not_real';
    let fetchCalls = 0;
    let capturedHtml = '';
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      fetchCalls += 1;
      const body = JSON.parse(String(init?.body || '{}')) as { html?: string };
      capturedHtml = body.html || '';
      return new Response(JSON.stringify({ id: 'email_mock_1' }), { status: 200 });
    }) as typeof fetch;

    const sent = await dispatchAirtmPaymentNotificationEmail({
      txHash: 'b'.repeat(64),
      userUid: 'uid_test_2',
      userEmail: 'buyer@example.com',
      planId: 'business',
      transactionId: 'AIRTM-999888',
      receiverEmail: 'receiver@example.com',
      notes: '<script>alert(1)</script> urgent',
    });
    assert.equal(sent.ok, true);
    assert.equal(sent.sent, true);
    assert.equal(sent.status, 'sent');
    assert.equal(sent.channel, 'resend');
    assert.equal(fetchCalls, 1);
    assert.ok(capturedHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(!capturedHtml.includes('<script>'));

    const dup = await dispatchAirtmPaymentNotificationEmail({
      txHash: 'b'.repeat(64),
      userUid: 'uid_test_2',
      userEmail: 'buyer@example.com',
      planId: 'business',
      transactionId: 'AIRTM-999888',
      receiverEmail: 'receiver@example.com',
    });
    assert.equal(dup.ok, true);
    assert.equal(dup.sent, false);
    assert.equal(dup.status, 'duplicate_skipped');
    assert.equal(fetchCalls, 1);
  } finally {
    globalThis.fetch = prevFetch;
    if (prevResend === undefined) delete process.env.RESEND_API_KEY;
    else process.env.RESEND_API_KEY = prevResend;
    if (prevWebhook === undefined) delete process.env.CONTACT_WEBHOOK_URL;
    else process.env.CONTACT_WEBHOOK_URL = prevWebhook;
  }
}

async function run() {
  testWebhookSignatureVerification();
  testWebhookIdempotencyAndAmountChecks();
  testLifecycleTransitionsAndRefunds();
  testMonthlyQuotaResetRules();
  await testAirtmServerSideNotification();
  console.log('PASS tests/billing.test.ts (5/5 test groups)');
}

void run();
