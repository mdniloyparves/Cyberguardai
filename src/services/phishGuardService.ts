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
  PHISHGUARD_PLANS,
  getPhishGuardAmountUsd,
  normalizeBrandDomain,
  type PhishGuardAuditEventType,
  type PhishGuardAuditLogEntry,
  type PhishGuardBillingCycle,
  type PhishGuardPaymentStatus,
  type PhishGuardPlanId,
  type PhishGuardSubscriptionStatus,
} from '../../shared/phishGuard';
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

export interface PhishGuardSubDoc {
  ownerId: string;
  userEmail: string;
  planId: PhishGuardPlanId;
  billingCycle: PhishGuardBillingCycle;
  status: PhishGuardSubscriptionStatus;
  monthlyScanLimit: number;
  maxBrandDomains: number;
  maxSeats: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface PhishGuardPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: Exclude<PhishGuardPlanId, 'free'>;
  billingCycle: PhishGuardBillingCycle;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: PhishGuardPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface PhishGuardBrandWatchDoc {
  id: string;
  ownerId: string;
  domain: string;
  lookalikeCount: number;
  highRiskCount: number;
  status: 'active' | 'paused';
  lastScannedAtIso: string;
  createdAt: Timestamp | null;
}

export interface PhishGuardTrialEligibility {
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

export async function writePhishGuardAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: PhishGuardAuditEventType;
  targetResource: string;
  details: string;
}): Promise<PhishGuardAuditLogEntry | null> {
  const actorEmail = normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254);
  const targetResource = params.targetResource.slice(0, 200);
  const details = params.details.slice(0, 800);
  const ref = doc(collection(db, 'phishguard_audit_logs'));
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

export function subscribePhishGuardAuditLogs(
  ownerId: string,
  onData: (entries: PhishGuardAuditLogEntry[]) => void,
  maxItems = 40,
): Unsubscribe {
  const safeLimit = clampQueryLimit(maxItems, 100);
  const q = query(
    collection(db, 'phishguard_audit_logs'),
    where('ownerId', '==', ownerId),
    limit(safeLimit),
  );
  return onSnapshot(
    q,
    (snap) => {
      const mapped = snap.docs.map((d) => {
        const data = d.data() as {
          ownerId: string;
          actorEmail: string;
          eventType: PhishGuardAuditEventType;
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
    () => {
      onData([]);
    },
  );
}

export async function getPhishGuardSubscription(uid: string): Promise<PhishGuardSubDoc | null> {
  const ref = doc(db, 'phishguard_subscriptions', uid);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) return null;
    return snap.data() as PhishGuardSubDoc;
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, `phishguard_subscriptions/${uid}`);
  }
}

export async function checkPhishGuardTrialEligibility(
  uid: string,
  email: string,
): Promise<PhishGuardTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  const emailHash = cleanEmail ? await sha256Hex(cleanEmail) : '';
  try {
    const [uidSnap, emailSnap] = await Promise.all([
      getDoc(doc(db, 'phishguard_trial_claims', uid)).catch(() => null),
      emailHash ? getDoc(doc(db, 'phishguard_email_claims', emailHash)).catch(() => null) : null,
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

export async function claimPhishGuardFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<PhishGuardSubDoc> {
  const cleanEmail = normalizeEmail(params.email);
  if (!params.uid || !cleanEmail) {
    throw new Error('Please sign in to activate your one-time PhishGuard AI Free plan.');
  }

  const freePlan = PHISHGUARD_PLANS.free;
  const emailHash = await sha256Hex(cleanEmail);
  const periodKey = getCurrentPeriodKey();

  const subRef = doc(db, 'phishguard_subscriptions', params.uid);
  const existingSub = await getDoc(subRef).catch(() => null);
  if (existingSub?.exists()) {
    const data = existingSub.data() as PhishGuardSubDoc;
    if (data.freeTrialClaimed) {
      throw new Error(
        'The one-time PhishGuard AI Free plan has already been claimed by this account. Upgrade to Starter, Professional, or Enterprise to continue.',
      );
    }
    return data;
  }

  const uidClaimRef = doc(db, 'phishguard_trial_claims', params.uid);
  const emailClaimRef = doc(db, 'phishguard_email_claims', emailHash);
  const eligibility = await checkPhishGuardTrialEligibility(params.uid, cleanEmail);
  if (!eligibility.eligible) {
    throw new Error(
      eligibility.reason === 'email_already_claimed'
        ? 'This email address has already claimed the one-time PhishGuard AI Free plan.'
        : 'This user account has already claimed the one-time PhishGuard AI Free plan.',
    );
  }

  const payload = {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: 'free' as PhishGuardPlanId,
    billingCycle: 'monthly' as PhishGuardBillingCycle,
    status: 'active' as PhishGuardSubscriptionStatus,
    monthlyScanLimit: freePlan.monthlyScanLimit,
    maxBrandDomains: freePlan.maxBrandDomains,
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
    batch.set(uidClaimRef, {
      ownerId: params.uid,
      email: cleanEmail,
      emailHash,
      claimedAt: serverTimestamp(),
    });
    batch.set(emailClaimRef, {
      ownerId: params.uid,
      email: cleanEmail,
      emailHash,
      claimedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    if (isFirestoreOfflineError(err)) {
      throw new Error('Unable to reach Firestore right now. Please check your connection and try again.');
    }
    const code = getFirestoreErrorCode(err);
    if (code === 'permission-denied' || code === 'already-exists') {
      throw new Error(
        'The one-time PhishGuard AI Free plan has already been claimed by this account or email address.',
      );
    }
    throw new Error(formatReadableError(err, 'Failed to claim PhishGuard AI Free plan.'));
  }

  void writePhishGuardAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'phishguard_free_trial_claimed',
    targetResource: `phishguard_subscriptions/${params.uid}`,
    details: 'Claimed one-time PhishGuard AI Free plan (15 scans/mo, 1 seat).',
  });

  return {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: 'free',
    billingCycle: 'monthly',
    status: 'active',
    monthlyScanLimit: freePlan.monthlyScanLimit,
    maxBrandDomains: freePlan.maxBrandDomains,
    maxSeats: freePlan.maxSeats,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: null,
    updatedAt: null,
  };
}

export async function submitPhishGuardPayment(params: {
  uid: string;
  email: string;
  planId: Exclude<PhishGuardPlanId, 'free'>;
  billingCycle: PhishGuardBillingCycle;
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

  const plan = PHISHGUARD_PLANS[params.planId];
  const amountUsd = getPhishGuardAmountUsd(params.planId, params.billingCycle);
  const txHash = await sha256Hex(cleanTx.toLowerCase());
  const claimRef = doc(db, 'phishguard_tx_claims', txHash);
  const payRef = doc(collection(db, 'phishguard_payments'));

  const existingClaim = await getDoc(claimRef).catch(() => null);
  if (existingClaim?.exists()) {
    throw new Error(
      `Duplicate Transaction ID: "${cleanTx}" has already been submitted for PhishGuard AI.`,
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
  if (cleanNotes) {
    payPayload.notes = cleanNotes;
  }

  try {
    const batch = writeBatch(db);
    batch.set(payRef, payPayload);
    batch.set(claimRef, {
      ownerId: params.uid,
      paymentId: payRef.id,
      transactionId: cleanTx,
      txHash,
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
    throw new Error(formatReadableError(err, 'Failed to submit PhishGuard AI payment.'));
  }

  void writePhishGuardAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'phishguard_payment_submitted',
    targetResource: `phishguard_payments/${payRef.id}`,
    details: `Submitted Airtm TX ${cleanTx} for PhishGuard AI ${plan.name} (${params.billingCycle}, $${amountUsd} USD).`,
  });

  return payRef.id;
}

export async function listUserPhishGuardPayments(
  uid: string,
  maxItems = 50,
): Promise<PhishGuardPaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxItems, 100);
  try {
    const q = query(
      collection(db, 'phishguard_payments'),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<PhishGuardPaymentDoc, 'id'>) })),
    );
  } catch (err) {
    if (isMissingIndexError(err)) {
      return [];
    }
    handleFirestoreError(err, OperationType.LIST, 'phishguard_payments');
  }
}

export async function listPhishGuardBrandWatches(
  uid: string,
  maxItems = 50,
): Promise<PhishGuardBrandWatchDoc[]> {
  const safeLimit = clampQueryLimit(maxItems, 100);
  try {
    const q = query(
      collection(db, 'phishguard_brand_watches'),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<PhishGuardBrandWatchDoc, 'id'>) })),
    );
  } catch {
    return [];
  }
}

export async function addPhishGuardBrandWatch(params: {
  ownerId: string;
  actorEmail: string;
  domain: string;
  lookalikeCount: number;
  highRiskCount: number;
}): Promise<PhishGuardBrandWatchDoc> {
  const normalized = normalizeBrandDomain(params.domain);
  if (!normalized) {
    throw new Error('Enter a valid root domain (for example, company.com).');
  }
  const ref = doc(collection(db, 'phishguard_brand_watches'));
  const scannedAtIso = new Date().toISOString();
  await setDoc(ref, {
    ownerId: params.ownerId,
    domain: normalized,
    lookalikeCount: Math.max(0, Math.min(500, params.lookalikeCount)),
    highRiskCount: Math.max(0, Math.min(500, params.highRiskCount)),
    status: 'active',
    lastScannedAtIso: scannedAtIso,
    createdAt: serverTimestamp(),
  });
  void writePhishGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: 'phishguard_domain_watched',
    targetResource: `phishguard_brand_watches/${ref.id}`,
    details: `Started brand impersonation watch for ${normalized} (${params.highRiskCount} high-risk lookalike patterns).`,
  });
  return {
    id: ref.id,
    ownerId: params.ownerId,
    domain: normalized,
    lookalikeCount: params.lookalikeCount,
    highRiskCount: params.highRiskCount,
    status: 'active',
    lastScannedAtIso: scannedAtIso,
    createdAt: null,
  };
}

export async function removePhishGuardBrandWatch(params: {
  id: string;
  ownerId: string;
  actorEmail: string;
  domain: string;
}): Promise<void> {
  await deleteDoc(doc(db, 'phishguard_brand_watches', params.id));
  void writePhishGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: 'phishguard_domain_removed',
    targetResource: `phishguard_brand_watches/${params.id}`,
    details: `Removed brand watch for ${params.domain}.`,
  });
}

// ---------- Admin Actions ----------

export async function adminListPhishGuardSubscriptions(maxItems = 200): Promise<PhishGuardSubDoc[]> {
  try {
    const q = query(collection(db, 'phishguard_subscriptions'), limit(clampQueryLimit(maxItems, 500)));
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(snap.docs.map((d) => d.data() as PhishGuardSubDoc));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'phishguard_subscriptions');
  }
}

export async function adminListPhishGuardPayments(maxItems = 200): Promise<PhishGuardPaymentDoc[]> {
  try {
    const q = query(collection(db, 'phishguard_payments'), limit(clampQueryLimit(maxItems, 500)));
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<PhishGuardPaymentDoc, 'id'>) })),
    );
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'phishguard_payments');
  }
}

export async function adminReviewPhishGuardPayment(params: {
  payment: PhishGuardPaymentDoc;
  decision: 'approved' | 'rejected';
  adminEmail: string;
  adminNote?: string;
}): Promise<void> {
  const { payment, decision, adminEmail } = params;
  const note = (params.adminNote || '').trim().slice(0, 400);
  const payRef = doc(db, 'phishguard_payments', payment.id);
  const subRef = doc(db, 'phishguard_subscriptions', payment.ownerId);

  const payUpdate: Record<string, unknown> = {
    status: decision,
    reviewedBy: normalizeEmail(adminEmail),
    updatedAt: serverTimestamp(),
  };
  if (note) payUpdate.adminNote = note;

  if (decision === 'approved') {
    const plan = PHISHGUARD_PLANS[payment.planId];
    const existingSub = await getDoc(subRef).catch(() => null);
    const batch = writeBatch(db);
    batch.update(payRef, payUpdate);
    if (existingSub?.exists()) {
      batch.update(subRef, {
        planId: payment.planId,
        billingCycle: payment.billingCycle,
        status: 'active',
        monthlyScanLimit: plan.monthlyScanLimit,
        maxBrandDomains: plan.maxBrandDomains,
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
        monthlyScanLimit: plan.monthlyScanLimit,
        maxBrandDomains: plan.maxBrandDomains,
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

  void writePhishGuardAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType:
      decision === 'approved' ? 'phishguard_payment_approved' : 'phishguard_payment_rejected',
    targetResource: `phishguard_payments/${payment.id}`,
    details: `${decision === 'approved' ? 'Approved' : 'Rejected'} Airtm TX ${payment.transactionId} (${payment.planId}, $${payment.amountUsd} USD).`,
  });
}

export async function adminRefundPhishGuardPayment(params: {
  payment: PhishGuardPaymentDoc;
  adminEmail: string;
  adminNote?: string;
}): Promise<void> {
  const { payment, adminEmail } = params;
  const note = (params.adminNote || 'Refunded by administrator.').trim().slice(0, 400);
  const payRef = doc(db, 'phishguard_payments', payment.id);
  const subRef = doc(db, 'phishguard_subscriptions', payment.ownerId);
  const batch = writeBatch(db);
  batch.update(payRef, {
    status: 'refunded',
    reviewedBy: normalizeEmail(adminEmail),
    adminNote: note,
    updatedAt: serverTimestamp(),
  });
  const subSnap = await getDoc(subRef).catch(() => null);
  if (subSnap?.exists()) {
    batch.update(subRef, {
      status: 'refunded',
      updatedAt: serverTimestamp(),
    });
  }
  await batch.commit();

  void writePhishGuardAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: 'phishguard_payment_refunded',
    targetResource: `phishguard_payments/${payment.id}`,
    details: `Refunded Airtm TX ${payment.transactionId} ($${payment.amountUsd} USD).`,
  });
}

export async function adminUpdatePhishGuardSubscription(params: {
  sub: PhishGuardSubDoc;
  planId: PhishGuardPlanId;
  billingCycle: PhishGuardBillingCycle;
  status: PhishGuardSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const plan = PHISHGUARD_PLANS[params.planId];
  await updateDoc(doc(db, 'phishguard_subscriptions', params.sub.ownerId), {
    planId: params.planId,
    billingCycle: params.billingCycle,
    status: params.status,
    monthlyScanLimit: plan.monthlyScanLimit,
    maxBrandDomains: plan.maxBrandDomains,
    maxSeats: plan.maxSeats,
    periodKey: getCurrentPeriodKey(),
    updatedAt: serverTimestamp(),
  });
  void writePhishGuardAuditLog({
    ownerId: params.sub.ownerId,
    actorEmail: params.adminEmail,
    eventType: 'phishguard_subscription_updated',
    targetResource: `phishguard_subscriptions/${params.sub.ownerId}`,
    details: `Updated PhishGuard AI subscription to ${plan.name} (${params.billingCycle}, ${params.status}).`,
  });
}
