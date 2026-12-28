import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
  writeBatch,
  type Unsubscribe,
} from 'firebase/firestore';
import {
  PROMPTGUARD_PLANS,
  createDefaultPromptGuardPolicy,
  generatePromptGuardKeyPrefix,
  getPromptGuardAmountUsd,
  type PromptGuardAuditEventType,
  type PromptGuardAuditLogEntry,
  type PromptGuardBillingCycle,
  type PromptGuardPaymentStatus,
  type PromptGuardPlanId,
  type PromptGuardPolicy,
  type PromptGuardSubscriptionStatus,
} from '../../shared/promptGuard';
import { getCurrentPeriodKey } from '../../shared/scanQuotaPolicy';
import { AIRTM_RECEIVER_EMAIL, AIRTM_TRANSACTION_ID_PATTERN } from '../../shared/types';
import {
  auth,
  db,
  handleFirestoreError,
  isFirestoreOfflineError,
  OperationType,
} from '../lib/firebase';
import { formatReadableError } from '../lib/http';
import {
  clampQueryLimit,
  isMissingIndexError,
  sha256Hex,
  sortByCreatedAtDesc,
} from './firestoreService';

export interface PromptGuardSubDoc {
  ownerId: string;
  userEmail: string;
  planId: PromptGuardPlanId;
  billingCycle: PromptGuardBillingCycle;
  status: PromptGuardSubscriptionStatus;
  monthlyPromptLimit: number;
  maxEndpoints: number;
  maxSeats: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface PromptGuardPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: Exclude<PromptGuardPlanId, 'free'>;
  billingCycle: PromptGuardBillingCycle;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: PromptGuardPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface PromptGuardApiKeyDoc {
  id: string;
  ownerId: string;
  name: string;
  provider: 'openai' | 'gemini' | 'claude' | 'llama';
  keyPrefix: string;
  keyHash: string;
  status: 'active' | 'revoked';
  createdAt: Timestamp | null;
}

export interface PromptGuardTrialEligibility {
  eligible: boolean;
  reason: 'available' | 'uid_already_claimed' | 'email_already_claimed';
  uidClaimed: boolean;
  emailClaimed: boolean;
}

function getFirestoreErrorCode(err: unknown): string {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    return String((err as { code?: unknown }).code || '').toLowerCase();
  }
  return '';
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function generatePgLiveApiKey(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  const chars = Array.from(bytes, (b) => (b % 36).toString(36)).join('');
  return `pg-live-${chars}`;
}

export async function writePromptGuardAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: PromptGuardAuditEventType;
  targetResource: string;
  details: string;
}): Promise<PromptGuardAuditLogEntry | null> {
  const actorEmail = normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254);
  const targetResource = params.targetResource.slice(0, 200);
  const details = params.details.slice(0, 800);
  const ref = doc(collection(db, 'promptguard_audit_logs'));
  try {
    await setDoc(ref, {
      ownerId: params.ownerId,
      actorEmail,
      eventType: params.eventType,
      targetResource,
      details,
      createdAt: serverTimestamp(),
    });
    return {
      id: ref.id,
      ownerId: params.ownerId,
      actorEmail,
      eventType: params.eventType,
      targetResource,
      details,
      createdAtIso: new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

export function subscribePromptGuardAuditLogs(
  ownerId: string,
  onData: (entries: PromptGuardAuditLogEntry[]) => void,
  maxItems = 30,
): Unsubscribe {
  const q = query(
    collection(db, 'promptguard_audit_logs'),
    where('ownerId', '==', ownerId),
    limit(clampQueryLimit(maxItems, 100)),
  );
  return onSnapshot(
    q,
    (snap) => {
      const mapped = snap.docs.map((d) => {
        const data = d.data() as {
          ownerId: string;
          actorEmail: string;
          eventType: PromptGuardAuditEventType;
          targetResource: string;
          details: string;
          createdAt?: Timestamp | null;
        };
        const ts =
          data.createdAt && typeof data.createdAt.toDate === 'function'
            ? data.createdAt.toDate()
            : null;
        return {
          id: d.id,
          ownerId: data.ownerId,
          actorEmail: data.actorEmail,
          eventType: data.eventType,
          targetResource: data.targetResource,
          details: data.details,
          createdAtIso:
            ts && !Number.isNaN(ts.getTime()) ? ts.toISOString() : new Date().toISOString(),
        };
      });
      mapped.sort((a, b) => b.createdAtIso.localeCompare(a.createdAtIso));
      onData(mapped);
    },
    () => onData([]),
  );
}

export async function getPromptGuardSubscription(uid: string): Promise<PromptGuardSubDoc | null> {
  const ref = doc(db, 'promptguard_subscriptions', uid);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) return null;
    return snap.data() as PromptGuardSubDoc;
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, `promptguard_subscriptions/${uid}`);
  }
}

export async function checkPromptGuardTrialEligibility(
  uid: string,
  email: string,
): Promise<PromptGuardTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  const emailHash = cleanEmail ? await sha256Hex(cleanEmail) : '';
  try {
    const [uidSnap, emailSnap] = await Promise.all([
      getDoc(doc(db, 'promptguard_trial_claims', uid)).catch(() => null),
      emailHash ? getDoc(doc(db, 'promptguard_email_claims', emailHash)).catch(() => null) : null,
    ]);
    const uidClaimed = Boolean(uidSnap && uidSnap.exists());
    const emailClaimed = Boolean(emailSnap && emailSnap.exists());
    if (uidClaimed) {
      return { eligible: false, reason: 'uid_already_claimed', uidClaimed: true, emailClaimed };
    }
    if (emailClaimed) {
      return { eligible: false, reason: 'email_already_claimed', uidClaimed: false, emailClaimed: true };
    }
    return { eligible: true, reason: 'available', uidClaimed: false, emailClaimed: false };
  } catch {
    return { eligible: true, reason: 'available', uidClaimed: false, emailClaimed: false };
  }
}

export async function claimPromptGuardFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<PromptGuardSubDoc> {
  const cleanEmail = normalizeEmail(params.email);
  if (!params.uid || !cleanEmail) {
    throw new Error('Please sign in to activate your one-time PromptGuard AI Free plan.');
  }

  const freePlan = PROMPTGUARD_PLANS.free;
  const emailHash = await sha256Hex(cleanEmail);
  const periodKey = getCurrentPeriodKey();

  const subRef = doc(db, 'promptguard_subscriptions', params.uid);
  const existingSub = await getDoc(subRef).catch(() => null);
  if (existingSub?.exists()) {
    const data = existingSub.data() as PromptGuardSubDoc;
    if (data.freeTrialClaimed) {
      throw new Error(
        'The one-time PromptGuard AI Free plan has already been claimed by this account. Upgrade to Starter, Professional, or Enterprise to continue.',
      );
    }
    return data;
  }

  const eligibility = await checkPromptGuardTrialEligibility(params.uid, cleanEmail);
  if (!eligibility.eligible) {
    throw new Error(
      eligibility.reason === 'email_already_claimed'
        ? 'This email address has already claimed the one-time PromptGuard AI Free plan.'
        : 'This user account has already claimed the one-time PromptGuard AI Free plan.',
    );
  }

  const payload = {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: 'free' as PromptGuardPlanId,
    billingCycle: 'monthly' as PromptGuardBillingCycle,
    status: 'active' as PromptGuardSubscriptionStatus,
    monthlyPromptLimit: freePlan.monthlyPromptLimit,
    maxEndpoints: freePlan.maxEndpoints,
    maxSeats: freePlan.maxSeats,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    const batch = writeBatch(db);
    batch.set(subRef, payload);
    batch.set(doc(db, 'promptguard_trial_claims', params.uid), {
      ownerId: params.uid,
      email: cleanEmail,
      emailHash,
      claimedAt: serverTimestamp(),
    });
    batch.set(doc(db, 'promptguard_email_claims', emailHash), {
      ownerId: params.uid,
      email: cleanEmail,
      emailHash,
      claimedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    if (isFirestoreOfflineError(err)) {
      throw new Error('Unable to reach Firestore right now. Please check your connection.');
    }
    const code = getFirestoreErrorCode(err);
    if (code === 'permission-denied' || code === 'already-exists') {
      throw new Error(
        'The one-time PromptGuard AI Free plan has already been claimed by this account or email address.',
      );
    }
    throw new Error(formatReadableError(err, 'Failed to claim PromptGuard AI Free plan.'));
  }

  void writePromptGuardAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'promptguard_free_trial_claimed',
    targetResource: `promptguard_subscriptions/${params.uid}`,
    details: 'Claimed one-time PromptGuard AI Free plan (2,500 prompts/mo, 1 endpoint).',
  });

  return {
    ...payload,
    createdAt: null,
    updatedAt: null,
  };
}

export async function submitPromptGuardPayment(params: {
  uid: string;
  email: string;
  planId: Exclude<PromptGuardPlanId, 'free'>;
  billingCycle: PromptGuardBillingCycle;
  transactionId: string;
  notes?: string;
}): Promise<string> {
  const cleanEmail = normalizeEmail(params.email);
  const cleanTx = params.transactionId.trim();
  if (!params.uid || !cleanEmail) {
    throw new Error('Please sign in before submitting a payment.');
  }
  if (!AIRTM_TRANSACTION_ID_PATTERN.test(cleanTx)) {
    throw new Error(
      'Enter a valid Airtm Transaction ID (6–64 alphanumeric characters, dashes, or underscores).',
    );
  }
  if (auth.currentUser && !auth.currentUser.emailVerified) {
    throw new Error('Please verify your email address before submitting a manual Airtm payment.');
  }

  const plan = PROMPTGUARD_PLANS[params.planId];
  const amountUsd = getPromptGuardAmountUsd(params.planId, params.billingCycle);
  const txHash = await sha256Hex(cleanTx.toLowerCase());
  const claimRef = doc(db, 'promptguard_tx_claims', txHash);
  const payRef = doc(collection(db, 'promptguard_payments'));

  const existingClaim = await getDoc(claimRef).catch(() => null);
  if (existingClaim?.exists()) {
    throw new Error(
      `Duplicate Transaction ID: "${cleanTx}" has already been submitted for PromptGuard AI.`,
    );
  }

  const cleanNotes = (params.notes || '').trim().slice(0, 400);
  const payPayload: Record<string, unknown> = {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: params.planId,
    billingCycle: params.billingCycle,
    amountUsd,
    receiverEmail: AIRTM_RECEIVER_EMAIL,
    transactionId: cleanTx,
    txHash,
    status: 'pending_verification',
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
  if (cleanNotes) payPayload.notes = cleanNotes;

  try {
    const batch = writeBatch(db);
    batch.set(payRef, payPayload);
    batch.set(claimRef, {
      ownerId: params.uid,
      paymentId: payRef.id,
      transactionId: cleanTx,
      createdAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    const code = getFirestoreErrorCode(err);
    if (code === 'already-exists' || code === 'permission-denied') {
      throw new Error(
        `Duplicate Transaction ID: "${cleanTx}" has already been submitted or your account needs email verification.`,
      );
    }
    throw new Error(formatReadableError(err, 'Failed to submit PromptGuard AI payment.'));
  }

  void writePromptGuardAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'promptguard_payment_submitted',
    targetResource: `promptguard_payments/${payRef.id}`,
    details: `Submitted Airtm TX ${cleanTx} for PromptGuard AI ${plan.name} (${params.billingCycle}, $${amountUsd} USD).`,
  });

  return payRef.id;
}

export async function listUserPromptGuardPayments(
  uid: string,
  maxItems = 50,
): Promise<PromptGuardPaymentDoc[]> {
  try {
    const q = query(
      collection(db, 'promptguard_payments'),
      where('ownerId', '==', uid),
      limit(clampQueryLimit(maxItems, 100)),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<PromptGuardPaymentDoc, 'id'>) })),
    );
  } catch (err) {
    if (isMissingIndexError(err)) return [];
    handleFirestoreError(err, OperationType.LIST, 'promptguard_payments');
  }
}

export async function loadPromptGuardPolicy(ownerId: string): Promise<PromptGuardPolicy> {
  try {
    const snap = await getDoc(doc(db, 'promptguard_policies', ownerId));
    if (!snap.exists()) return createDefaultPromptGuardPolicy();
    const d = snap.data() as { policy?: PromptGuardPolicy };
    return d.policy || createDefaultPromptGuardPolicy();
  } catch {
    return createDefaultPromptGuardPolicy();
  }
}

export async function savePromptGuardPolicy(params: {
  ownerId: string;
  actorEmail: string;
  policy: PromptGuardPolicy;
}): Promise<void> {
  await setDoc(doc(db, 'promptguard_policies', params.ownerId), {
    ownerId: params.ownerId,
    policy: {
      categories: params.policy.categories,
      competitorKeywords: params.policy.competitorKeywords.slice(0, 30),
      customBlockedTerms: params.policy.customBlockedTerms.slice(0, 30),
    },
    updatedAt: serverTimestamp(),
  });
  void writePromptGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: 'promptguard_policy_updated',
    targetResource: `promptguard_policies/${params.ownerId}`,
    details: 'Updated PromptGuard AI guardrail categories, sensitivity sliders, and keyword blocklists.',
  });
}

export async function listPromptGuardApiKeys(ownerId: string): Promise<PromptGuardApiKeyDoc[]> {
  try {
    const q = query(
      collection(db, 'promptguard_api_keys'),
      where('ownerId', '==', ownerId),
      limit(50),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<PromptGuardApiKeyDoc, 'id'>) })),
    );
  } catch {
    return [];
  }
}

export async function createPromptGuardApiKey(params: {
  ownerId: string;
  actorEmail: string;
  name: string;
  provider: PromptGuardApiKeyDoc['provider'];
}): Promise<{ record: PromptGuardApiKeyDoc; rawKey: string }> {
  const rawKey = generatePgLiveApiKey();
  const keyHash = await sha256Hex(rawKey);
  const keyPrefix = generatePromptGuardKeyPrefix(rawKey);
  const safeName = params.name.trim().slice(0, 80) || 'Production LLM Gateway';
  const ref = doc(collection(db, 'promptguard_api_keys'));
  await setDoc(ref, {
    ownerId: params.ownerId,
    name: safeName,
    provider: params.provider,
    keyPrefix,
    keyHash,
    status: 'active',
    createdAt: serverTimestamp(),
  });
  void writePromptGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: 'promptguard_api_key_created',
    targetResource: `promptguard_api_keys/${ref.id}`,
    details: `Created gateway key "${safeName}" (${keyPrefix}) for ${params.provider}.`,
  });
  return {
    rawKey,
    record: {
      id: ref.id,
      ownerId: params.ownerId,
      name: safeName,
      provider: params.provider,
      keyPrefix,
      keyHash,
      status: 'active',
      createdAt: null,
    },
  };
}

export async function revokePromptGuardApiKey(params: {
  id: string;
  ownerId: string;
  actorEmail: string;
  name: string;
}): Promise<void> {
  await deleteDoc(doc(db, 'promptguard_api_keys', params.id));
  void writePromptGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: 'promptguard_api_key_revoked',
    targetResource: `promptguard_api_keys/${params.id}`,
    details: `Revoked gateway key "${params.name}".`,
  });
}

// ---------- Admin Actions ----------

export async function adminListPromptGuardSubscriptions(maxItems = 200): Promise<PromptGuardSubDoc[]> {
  try {
    const q = query(collection(db, 'promptguard_subscriptions'), limit(clampQueryLimit(maxItems, 500)));
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(snap.docs.map((d) => d.data() as PromptGuardSubDoc));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'promptguard_subscriptions');
  }
}

export async function adminListPromptGuardPayments(maxItems = 200): Promise<PromptGuardPaymentDoc[]> {
  try {
    const q = query(collection(db, 'promptguard_payments'), limit(clampQueryLimit(maxItems, 500)));
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<PromptGuardPaymentDoc, 'id'>) })),
    );
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'promptguard_payments');
  }
}

export async function adminReviewPromptGuardPayment(params: {
  payment: PromptGuardPaymentDoc;
  decision: 'approved' | 'rejected';
  adminEmail: string;
  adminNote?: string;
}): Promise<void> {
  const { payment, decision, adminEmail } = params;
  const note = (params.adminNote || '').trim().slice(0, 400);
  const payRef = doc(db, 'promptguard_payments', payment.id);
  const subRef = doc(db, 'promptguard_subscriptions', payment.ownerId);

  const payUpdate: Record<string, unknown> = {
    status: decision,
    reviewedBy: normalizeEmail(adminEmail),
    updatedAt: serverTimestamp(),
  };
  if (note) payUpdate.adminNote = note;

  if (decision === 'approved') {
    const plan = PROMPTGUARD_PLANS[payment.planId];
    const existingSub = await getDoc(subRef).catch(() => null);
    const batch = writeBatch(db);
    batch.update(payRef, payUpdate);
    if (existingSub?.exists()) {
      batch.update(subRef, {
        planId: payment.planId,
        billingCycle: payment.billingCycle,
        status: 'active',
        monthlyPromptLimit: plan.monthlyPromptLimit,
        maxEndpoints: plan.maxEndpoints,
        maxSeats: plan.maxSeats,
        periodKey: getCurrentPeriodKey(),
        lastPaymentId: payment.id,
        updatedAt: serverTimestamp(),
      });
    } else {
      batch.set(subRef, {
        ownerId: payment.ownerId,
        userEmail: payment.userEmail,
        planId: payment.planId,
        billingCycle: payment.billingCycle,
        status: 'active',
        monthlyPromptLimit: plan.monthlyPromptLimit,
        maxEndpoints: plan.maxEndpoints,
        maxSeats: plan.maxSeats,
        freeTrialClaimed: false,
        periodKey: getCurrentPeriodKey(),
        lastPaymentId: payment.id,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
    await batch.commit();
  } else {
    await updateDoc(payRef, payUpdate);
  }

  void writePromptGuardAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType:
      decision === 'approved' ? 'promptguard_payment_approved' : 'promptguard_payment_rejected',
    targetResource: `promptguard_payments/${payment.id}`,
    details: `${decision === 'approved' ? 'Approved' : 'Rejected'} Airtm TX ${payment.transactionId} (${payment.planId}, $${payment.amountUsd} USD).`,
  });
}

export async function adminRefundPromptGuardPayment(params: {
  payment: PromptGuardPaymentDoc;
  adminEmail: string;
  adminNote?: string;
}): Promise<void> {
  const { payment, adminEmail } = params;
  const note = (params.adminNote || 'Refunded by administrator.').trim().slice(0, 400);
  const batch = writeBatch(db);
  batch.update(doc(db, 'promptguard_payments', payment.id), {
    status: 'refunded',
    reviewedBy: normalizeEmail(adminEmail),
    adminNote: note,
    updatedAt: serverTimestamp(),
  });
  const subRef = doc(db, 'promptguard_subscriptions', payment.ownerId);
  const subSnap = await getDoc(subRef).catch(() => null);
  if (subSnap?.exists()) {
    batch.update(subRef, { status: 'refunded', updatedAt: serverTimestamp() });
  }
  await batch.commit();

  void writePromptGuardAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: 'promptguard_payment_refunded',
    targetResource: `promptguard_payments/${payment.id}`,
    details: `Refunded Airtm TX ${payment.transactionId} ($${payment.amountUsd} USD).`,
  });
}

export async function adminUpdatePromptGuardSubscription(params: {
  sub: PromptGuardSubDoc;
  planId: PromptGuardPlanId;
  billingCycle: PromptGuardBillingCycle;
  status: PromptGuardSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const plan = PROMPTGUARD_PLANS[params.planId];
  await updateDoc(doc(db, 'promptguard_subscriptions', params.sub.ownerId), {
    planId: params.planId,
    billingCycle: params.billingCycle,
    status: params.status,
    monthlyPromptLimit: plan.monthlyPromptLimit,
    maxEndpoints: plan.maxEndpoints,
    maxSeats: plan.maxSeats,
    periodKey: getCurrentPeriodKey(),
    updatedAt: serverTimestamp(),
  });
  void writePromptGuardAuditLog({
    ownerId: params.sub.ownerId,
    actorEmail: params.adminEmail,
    eventType: 'promptguard_subscription_updated',
    targetResource: `promptguard_subscriptions/${params.sub.ownerId}`,
    details: `Updated PromptGuard AI subscription to ${plan.name} (${params.billingCycle}, ${params.status}).`,
  });
}
