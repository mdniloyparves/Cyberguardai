import crypto from 'crypto';
import {
  applyLifecycleEventToSubscription,
  canTransitionPaymentStatus,
  computeNextPeriodEndIso,
  evaluateMonthlyQuotaReset,
  isExpectedPlanAmountUsd,
  type BillingPaymentStatus,
  type BillingSubscriptionSnapshot,
  type BillingWebhookEventType,
} from '../shared/billingPolicy.ts';
import { SUBSCRIPTION_PLANS, type PlanId } from '../shared/types.ts';
import { getContactEnvConfig, isValidSafeWebhookUrl } from './contactSecurity.ts';

const WEBHOOK_TOLERANCE_SECONDS = 300;
const MIN_SECRET_LENGTH = 16;
const MAX_PROCESSED_EVENTS = 5000;
const MAX_EVENT_LOG_ENTRIES = 500;

export interface VerifiedWebhookResult {
  ok: boolean;
  status: number;
  error?: string;
  timestamp?: number;
}

export interface BillingWebhookPayload {
  id: string;
  type: BillingWebhookEventType;
  uid: string;
  planId?: PlanId;
  amountUsd?: number;
  currency?: string;
  paymentId?: string;
  transactionId?: string;
  reason?: string;
  occurredAt?: string;
}

export interface BillingEventRecord {
  id: string;
  eventId: string;
  eventType: BillingWebhookEventType;
  uid: string;
  planId: PlanId | null;
  paymentId: string | null;
  transactionId: string | null;
  amountUsd: number | null;
  status: 'processed' | 'duplicate' | 'rejected';
  summary: string;
  recordedAt: string;
}

export interface BillingReceipt {
  receiptId: string;
  action: 'cancel' | 'refund' | 'renew' | 'webhook';
  uid: string;
  planId: PlanId;
  status: string;
  periodKey: string;
  currentPeriodEnd: string | null;
  monthlyScanLimit: number;
  scansUsedThisPeriod: number;
  cancelAtPeriodEnd: boolean;
  issuedAt: string;
  signature: string;
}

const processedEventIds = new Map<string, number>();
const processedTransactionIds = new Map<string, string>();
const notifiedAirtmTxHashes = new Map<string, number>();
const billingEventLog: BillingEventRecord[] = [];
const ephemeralSigningKey = crypto.randomBytes(32);

function getWebhookSecret(): string {
  const raw = (process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET || '').trim();
  if (!raw || raw.length < MIN_SECRET_LENGTH || raw.startsWith('REPLACE_')) {
    return '';
  }
  return raw;
}

export function isBillingWebhookConfigured(): boolean {
  return getWebhookSecret().length >= MIN_SECRET_LENGTH;
}

function getReceiptSigningKey(): Buffer {
  const secret = getWebhookSecret();
  if (secret) {
    return crypto.createHash('sha256').update(`receipt:${secret}`).digest();
  }
  return ephemeralSigningKey;
}

function pruneProcessedMap(map: Map<string, number>, nowMs: number): void {
  if (map.size < MAX_PROCESSED_EVENTS) return;
  const maxAgeMs = 7 * 24 * 60 * 60 * 1000;
  for (const [key, ts] of map) {
    if (nowMs - ts > maxAgeMs) {
      map.delete(key);
    }
  }
  if (map.size >= MAX_PROCESSED_EVENTS) {
    const firstKey = map.keys().next().value;
    if (firstKey) map.delete(firstKey);
  }
}

export function computeWebhookSignature(rawBody: string | Buffer, timestampSec: number, secret: string): string {
  const payload = Buffer.concat([
    Buffer.from(`${timestampSec}.`, 'utf8'),
    typeof rawBody === 'string' ? Buffer.from(rawBody, 'utf8') : rawBody,
  ]);
  const digest = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `t=${timestampSec},v1=${digest}`;
}

export function verifyWebhookSignature(
  rawBody: Buffer | undefined,
  signatureHeader: string | undefined,
  nowMs = Date.now(),
): VerifiedWebhookResult {
  const secret = getWebhookSecret();
  if (!secret) {
    return {
      ok: false,
      status: 503,
      error: 'Billing webhook signature secret is not configured on this server.',
    };
  }

  if (!rawBody || rawBody.length === 0) {
    return { ok: false, status: 400, error: 'Missing raw request body for signature verification.' };
  }

  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { ok: false, status: 401, error: 'Missing webhook signature header.' };
  }

  const parts = new Map<string, string>();
  for (const segment of signatureHeader.split(',')) {
    const [k, v] = segment.split('=');
    if (k && v) {
      parts.set(k.trim(), v.trim());
    }
  }

  const tsRaw = parts.get('t');
  const sigHex = parts.get('v1');
  if (!tsRaw || !sigHex || !/^\d+$/.test(tsRaw) || !/^[a-f0-9]{64}$/i.test(sigHex)) {
    return { ok: false, status: 401, error: 'Malformed webhook signature header.' };
  }

  const timestampSec = Number(tsRaw);
  const nowSec = Math.floor(nowMs / 1000);
  if (Math.abs(nowSec - timestampSec) > WEBHOOK_TOLERANCE_SECONDS) {
    return { ok: false, status: 401, error: 'Webhook signature timestamp outside replay window.' };
  }

  const expectedPayload = Buffer.concat([Buffer.from(`${timestampSec}.`, 'utf8'), rawBody]);
  const expectedHex = crypto.createHmac('sha256', secret).update(expectedPayload).digest('hex');

  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const providedBuf = Buffer.from(sigHex.toLowerCase(), 'hex');
  if (expectedBuf.length !== providedBuf.length || !crypto.timingSafeEqual(expectedBuf, providedBuf)) {
    return { ok: false, status: 401, error: 'Invalid webhook signature.' };
  }

  return { ok: true, status: 200, timestamp: timestampSec };
}

function recordBillingEvent(entry: BillingEventRecord): void {
  billingEventLog.unshift(entry);
  if (billingEventLog.length > MAX_EVENT_LOG_ENTRIES) {
    billingEventLog.length = MAX_EVENT_LOG_ENTRIES;
  }
}

export function listBillingEvents(limit = 50): BillingEventRecord[] {
  const safeLimit = Math.max(1, Math.min(limit, 200));
  return billingEventLog.slice(0, safeLimit);
}

const VALID_EVENT_TYPES = new Set<BillingWebhookEventType>([
  'payment.succeeded',
  'payment.failed',
  'payment.refunded',
  'subscription.renewed',
  'subscription.canceled',
  'subscription.expired',
]);

export function parseBillingWebhookPayload(raw: unknown):
  | { ok: true; payload: BillingWebhookPayload }
  | { ok: false; error: string } {
  if (!raw || typeof raw !== 'object') {
    return { ok: false, error: 'Webhook payload must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === 'string' ? obj.id.trim() : '';
  const type = typeof obj.type === 'string' ? obj.type.trim() : '';
  const uid = typeof obj.uid === 'string' ? obj.uid.trim() : '';

  if (!id || id.length > 128 || !/^[a-zA-Z0-9._:-]+$/.test(id)) {
    return { ok: false, error: 'Invalid or missing webhook event id.' };
  }
  if (!VALID_EVENT_TYPES.has(type as BillingWebhookEventType)) {
    return { ok: false, error: `Unsupported billing event type: ${type || 'empty'}` };
  }
  if (!uid || uid.length > 128 || !/^[a-zA-Z0-9_-]+$/.test(uid)) {
    return { ok: false, error: 'Invalid or missing user identifier (uid).' };
  }

  let planId: PlanId | undefined;
  if (obj.planId !== undefined) {
    if (obj.planId !== 'free' && obj.planId !== 'pro' && obj.planId !== 'business') {
      return { ok: false, error: 'Invalid planId in webhook payload.' };
    }
    planId = obj.planId;
  }

  let amountUsd: number | undefined;
  if (obj.amountUsd !== undefined) {
    if (typeof obj.amountUsd !== 'number' || !Number.isFinite(obj.amountUsd) || obj.amountUsd < 0) {
      return { ok: false, error: 'amountUsd must be a non-negative finite number.' };
    }
    amountUsd = obj.amountUsd;
  }

  const currency = typeof obj.currency === 'string' ? obj.currency.trim().toUpperCase() : undefined;
  if (currency && currency !== 'USD') {
    return { ok: false, error: `Unsupported currency: ${currency}. Expected USD.` };
  }

  const paymentId =
    typeof obj.paymentId === 'string' && obj.paymentId.trim()
      ? obj.paymentId.trim().slice(0, 128)
      : undefined;
  const transactionId =
    typeof obj.transactionId === 'string' && obj.transactionId.trim()
      ? obj.transactionId.trim().slice(0, 64)
      : undefined;
  const reason =
    typeof obj.reason === 'string' && obj.reason.trim()
      ? obj.reason.trim().slice(0, 240)
      : undefined;

  return {
    ok: true,
    payload: {
      id,
      type: type as BillingWebhookEventType,
      uid,
      planId,
      amountUsd,
      currency: currency ?? 'USD',
      paymentId,
      transactionId,
      reason,
      occurredAt: typeof obj.occurredAt === 'string' ? obj.occurredAt : new Date().toISOString(),
    },
  };
}

export function issueSignedBillingReceipt(params: {
  action: BillingReceipt['action'];
  uid: string;
  planId: PlanId;
  status: string;
  periodKey: string;
  currentPeriodEnd: string | null;
  monthlyScanLimit: number;
  scansUsedThisPeriod: number;
  cancelAtPeriodEnd: boolean;
}): BillingReceipt {
  const receiptId = `rcpt_${crypto.randomBytes(12).toString('hex')}`;
  const issuedAt = new Date().toISOString();
  const canonical = JSON.stringify({
    receiptId,
    action: params.action,
    uid: params.uid,
    planId: params.planId,
    status: params.status,
    periodKey: params.periodKey,
    currentPeriodEnd: params.currentPeriodEnd,
    monthlyScanLimit: params.monthlyScanLimit,
    scansUsedThisPeriod: params.scansUsedThisPeriod,
    cancelAtPeriodEnd: params.cancelAtPeriodEnd,
    issuedAt,
  });
  const signature = crypto
    .createHmac('sha256', getReceiptSigningKey())
    .update(canonical)
    .digest('hex');

  return {
    receiptId,
    ...params,
    issuedAt,
    signature,
  };
}

export function processBillingWebhookEvent(
  payload: BillingWebhookPayload,
  currentSub: BillingSubscriptionSnapshot,
  now = new Date(),
): {
  status: number;
  body: Record<string, unknown>;
} {
  const nowMs = now.getTime();
  pruneProcessedMap(processedEventIds, nowMs);

  // Idempotency guard for webhook event ID
  if (processedEventIds.has(payload.id)) {
    const rec: BillingEventRecord = {
      id: `evt_${crypto.randomBytes(8).toString('hex')}`,
      eventId: payload.id,
      eventType: payload.type,
      uid: payload.uid,
      planId: payload.planId ?? null,
      paymentId: payload.paymentId ?? null,
      transactionId: payload.transactionId ?? null,
      amountUsd: payload.amountUsd ?? null,
      status: 'duplicate',
      summary: 'Duplicate webhook event ignored (idempotency enforced).',
      recordedAt: now.toISOString(),
    };
    recordBillingEvent(rec);
    return {
      status: 200,
      body: { ok: true, duplicate: true, eventId: payload.id, message: rec.summary },
    };
  }

  // Duplicate transaction reference protection for payment.succeeded / subscription.renewed
  if (
    (payload.type === 'payment.succeeded' || payload.type === 'subscription.renewed') &&
    payload.transactionId
  ) {
    const existingEventId = processedTransactionIds.get(payload.transactionId.toLowerCase());
    if (existingEventId) {
      recordBillingEvent({
        id: `evt_${crypto.randomBytes(8).toString('hex')}`,
        eventId: payload.id,
        eventType: payload.type,
        uid: payload.uid,
        planId: payload.planId ?? null,
        paymentId: payload.paymentId ?? null,
        transactionId: payload.transactionId,
        amountUsd: payload.amountUsd ?? null,
        status: 'duplicate',
        summary: `Transaction reference already consumed by event ${existingEventId}.`,
        recordedAt: now.toISOString(),
      });
      return {
        status: 409,
        body: { ok: false, duplicate: true, error: 'Duplicate transaction reference rejected.' },
      };
    }
  }

  // Enforce exact server-side plan amount verification on payment events
  if (payload.type === 'payment.succeeded' || payload.type === 'subscription.renewed') {
    const targetPlan = payload.planId;
    if (!targetPlan || (targetPlan !== 'pro' && targetPlan !== 'business')) {
      recordBillingEvent({
        id: `evt_${crypto.randomBytes(8).toString('hex')}`,
        eventId: payload.id,
        eventType: payload.type,
        uid: payload.uid,
        planId: targetPlan ?? null,
        paymentId: payload.paymentId ?? null,
        transactionId: payload.transactionId ?? null,
        amountUsd: payload.amountUsd ?? null,
        status: 'rejected',
        summary: 'Missing or invalid paid planId for payment activation/renewal.',
        recordedAt: now.toISOString(),
      });
      return {
        status: 400,
        body: { ok: false, error: 'Paid planId (pro or business) is required.' },
      };
    }
    if (payload.amountUsd === undefined || !isExpectedPlanAmountUsd(targetPlan, payload.amountUsd)) {
      const expected = SUBSCRIPTION_PLANS[targetPlan].monthlyPriceUsd;
      recordBillingEvent({
        id: `evt_${crypto.randomBytes(8).toString('hex')}`,
        eventId: payload.id,
        eventType: payload.type,
        uid: payload.uid,
        planId: targetPlan,
        paymentId: payload.paymentId ?? null,
        transactionId: payload.transactionId ?? null,
        amountUsd: payload.amountUsd ?? null,
        status: 'rejected',
        summary: `Amount mismatch: expected $${expected} USD for ${targetPlan}.`,
        recordedAt: now.toISOString(),
      });
      return {
        status: 400,
        body: {
          ok: false,
          error: `Amount verification failed. Expected $${expected} USD for ${targetPlan}.`,
        },
      };
    }
  }

  const transition = applyLifecycleEventToSubscription(currentSub, payload.type, {
    planId: payload.planId,
    paymentId: payload.paymentId,
    now,
  });

  if (!transition.ok) {
    recordBillingEvent({
      id: `evt_${crypto.randomBytes(8).toString('hex')}`,
      eventId: payload.id,
      eventType: payload.type,
      uid: payload.uid,
      planId: payload.planId ?? null,
      paymentId: payload.paymentId ?? null,
      transactionId: payload.transactionId ?? null,
      amountUsd: payload.amountUsd ?? null,
      status: 'rejected',
      summary: transition.reason,
      recordedAt: now.toISOString(),
    });
    return {
      status: 409,
      body: { ok: false, error: transition.reason },
    };
  }

  processedEventIds.set(payload.id, nowMs);
  if (
    (payload.type === 'payment.succeeded' || payload.type === 'subscription.renewed') &&
    payload.transactionId
  ) {
    processedTransactionIds.set(payload.transactionId.toLowerCase(), payload.id);
  }

  const record: BillingEventRecord = {
    id: `evt_${crypto.randomBytes(8).toString('hex')}`,
    eventId: payload.id,
    eventType: payload.type,
    uid: payload.uid,
    planId: transition.next.planId,
    paymentId: payload.paymentId ?? null,
    transactionId: payload.transactionId ?? null,
    amountUsd: payload.amountUsd ?? null,
    status: 'processed',
    summary: transition.actionSummary,
    recordedAt: now.toISOString(),
  };
  recordBillingEvent(record);

  const receipt = issueSignedBillingReceipt({
    action: 'webhook',
    uid: payload.uid,
    planId: transition.next.planId,
    status: transition.next.status,
    periodKey: transition.next.periodKey || '',
    currentPeriodEnd: transition.next.currentPeriodEnd ?? null,
    monthlyScanLimit: transition.next.monthlyScanLimit,
    scansUsedThisPeriod: transition.next.scansUsedThisPeriod,
    cancelAtPeriodEnd: Boolean(transition.next.cancelAtPeriodEnd),
  });

  return {
    status: 200,
    body: {
      ok: true,
      duplicate: false,
      event: record,
      subscription: transition.next,
      receipt,
    },
  };
}

export function validateAdminRefundRequest(params: {
  currentPaymentStatus: BillingPaymentStatus;
  paymentPlanId: PlanId;
  amountUsd: number;
}): { ok: true } | { ok: false; error: string } {
  if (!canTransitionPaymentStatus(params.currentPaymentStatus, 'refunded')) {
    return {
      ok: false,
      error: `Cannot refund a payment with status "${params.currentPaymentStatus}". Only approved payments can be refunded.`,
    };
  }
  if (!isExpectedPlanAmountUsd(params.paymentPlanId, params.amountUsd)) {
    return {
      ok: false,
      error: 'Payment amount does not match the registered plan price.',
    };
  }
  return { ok: true };
}

export function computeMonthlyResetResult(sub: BillingSubscriptionSnapshot, now = new Date()) {
  return {
    ...evaluateMonthlyQuotaReset(sub, now),
    computedAt: now.toISOString(),
    suggestedNextPeriodEnd: computeNextPeriodEndIso(now),
  };
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface AirtmNotifyResult {
  ok: boolean;
  sent: boolean;
  status: 'sent' | 'duplicate_skipped' | 'provider_not_configured' | 'failed';
  channel: 'resend' | 'webhook' | 'none';
  message: string;
}

/**
 * Dispatches an Airtm subscription payment notification strictly server-side
 * via Resend API or an SSRF-checked HTTPS webhook (never from client-side formsubmit.co).
 * Deduplicates by transaction ID SHA-256 hash to prevent notification spam.
 */
export async function dispatchAirtmPaymentNotificationEmail(params: {
  txHash: string;
  userUid: string;
  userEmail: string;
  planId: 'pro' | 'business';
  transactionId: string;
  receiverEmail: string;
  notes?: string;
  nowMs?: number;
}): Promise<AirtmNotifyResult> {
  const nowMs = params.nowMs ?? Date.now();
  const dedupWindowMs = 24 * 60 * 60 * 1000;
  const previousTs = notifiedAirtmTxHashes.get(params.txHash);
  if (previousTs && nowMs - previousTs < dedupWindowMs) {
    return {
      ok: true,
      sent: false,
      status: 'duplicate_skipped',
      channel: 'none',
      message: 'A notification for this Transaction ID has already been processed.',
    };
  }

  const plan = SUBSCRIPTION_PLANS[params.planId];
  const cfg = getContactEnvConfig();
  const safeNotes = (params.notes || '').trim().slice(0, 400);
  const subject = `[CyberGuard AI Billing] New ${plan.name} Airtm Submission ($${plan.monthlyPriceUsd})`;

  // Option 1: Resend API (server-side secret RESEND_API_KEY)
  if (cfg.resendApiKey) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${cfg.resendApiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: cfg.notificationFrom,
          to: [cfg.notificationTo],
          reply_to: params.userEmail,
          subject,
          text: [
            'New CyberGuard AI Airtm Subscription Payment Submitted',
            `User Email: ${params.userEmail}`,
            `User UID: ${params.userUid}`,
            `Selected Plan: ${plan.name} ($${plan.monthlyPriceUsd} USD)`,
            `Receiver Email: ${params.receiverEmail}`,
            `Transaction ID: ${params.transactionId}`,
            safeNotes ? `Notes: ${safeNotes}` : '',
          ]
            .filter(Boolean)
            .join('\n'),
          html: `
            <div style="font-family:sans-serif;max-width:600px;color:#0f172a;">
              <h2 style="margin:0 0 12px;">New CyberGuard AI Airtm Payment</h2>
              <p><strong>User Email:</strong> ${escapeHtml(params.userEmail)}</p>
              <p><strong>User UID:</strong> ${escapeHtml(params.userUid)}</p>
              <p><strong>Selected Plan:</strong> ${escapeHtml(plan.name)} ($${plan.monthlyPriceUsd} USD)</p>
              <p><strong>Receiver Email:</strong> ${escapeHtml(params.receiverEmail)}</p>
              <p><strong>Transaction ID:</strong> ${escapeHtml(params.transactionId)}</p>
              ${safeNotes ? `<p><strong>Notes:</strong> ${escapeHtml(safeNotes)}</p>` : ''}
            </div>
          `,
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        return {
          ok: false,
          sent: false,
          status: 'failed',
          channel: 'resend',
          message: 'Payment submitted, but admin notification email could not be delivered.',
        };
      }
      pruneProcessedMap(notifiedAirtmTxHashes, nowMs);
      notifiedAirtmTxHashes.set(params.txHash, nowMs);
      return {
        ok: true,
        sent: true,
        status: 'sent',
        channel: 'resend',
        message: 'Payment submitted and admin notification email sent.',
      };
    } catch {
      return {
        ok: false,
        sent: false,
        status: 'failed',
        channel: 'resend',
        message: 'Payment submitted, but admin notification email timed out.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  // Option 2: HTTPS Webhook (strictly SSRF-checked via isValidSafeWebhookUrl)
  if (cfg.webhookUrl && isValidSafeWebhookUrl(cfg.webhookUrl)) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const res = await fetch(cfg.webhookUrl, {
        method: 'POST',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          event: 'airtm_payment_submitted',
          userUid: params.userUid,
          userEmail: params.userEmail,
          planId: plan.id,
          planName: plan.name,
          amountUsd: plan.monthlyPriceUsd,
          receiverEmail: params.receiverEmail,
          transactionId: params.transactionId,
          txHash: params.txHash,
          notes: safeNotes,
          timestamp: new Date(nowMs).toISOString(),
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        return {
          ok: false,
          sent: false,
          status: 'failed',
          channel: 'webhook',
          message: 'Payment submitted, but admin notification webhook failed.',
        };
      }
      pruneProcessedMap(notifiedAirtmTxHashes, nowMs);
      notifiedAirtmTxHashes.set(params.txHash, nowMs);
      return {
        ok: true,
        sent: true,
        status: 'sent',
        channel: 'webhook',
        message: 'Payment submitted and admin notification dispatched.',
      };
    } catch {
      return {
        ok: false,
        sent: false,
        status: 'failed',
        channel: 'webhook',
        message: 'Payment submitted, but admin notification webhook timed out.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    ok: true,
    sent: false,
    status: 'provider_not_configured',
    channel: 'none',
    message:
      'Payment submitted securely for admin review. Email alerts will send once RESEND_API_KEY or CONTACT_WEBHOOK_URL is configured.',
  };
}

export function resetBillingTestState(): void {
  processedEventIds.clear();
  processedTransactionIds.clear();
  notifiedAirtmTxHashes.clear();
  billingEventLog.length = 0;
}

export function sweepBillingState(nowMs = Date.now()): { pruned: number } {
  const maxAgeMs = 7 * 24 * 60 * 60 * 1000;
  let pruned = 0;
  for (const [key, ts] of processedEventIds) {
    if (nowMs - ts > maxAgeMs) {
      processedEventIds.delete(key);
      pruned += 1;
    }
  }
  const notifyMaxAgeMs = 24 * 60 * 60 * 1000;
  for (const [key, ts] of notifiedAirtmTxHashes) {
    if (nowMs - ts > notifyMaxAgeMs) {
      notifiedAirtmTxHashes.delete(key);
      pruned += 1;
    }
  }
  while (processedTransactionIds.size > MAX_PROCESSED_EVENTS) {
    const oldest = processedTransactionIds.keys().next().value;
    if (!oldest) break;
    processedTransactionIds.delete(oldest);
    pruned += 1;
  }
  return { pruned };
}
