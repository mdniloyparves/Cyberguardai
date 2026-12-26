import {
  collection,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import {
  CODIT_AUDIT_PLANS,
  type CoditAuditPaymentStatus,
  type CoditAuditPlanId,
  type CoditAuditSubscriptionStatus,
} from '../../shared/coditAudit';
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

export interface CoditAuditSubDoc {
  ownerId: string;
  userEmail: string;
  planId: CoditAuditPlanId;
  status: CoditAuditSubscriptionStatus;
  maxRepos: number;
  maxLocPerMonth: number;
  maxAudits: number;
  auditsUsedThisPeriod: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface CoditAuditPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: Exclude<CoditAuditPlanId, 'free'>;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: CoditAuditPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface CoditAuditTrialEligibility {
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

export async function writeCoditAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: string;
  targetResource: string;
  details: string;
}): Promise<void> {
  try {
    const ref = doc(collection(db, 'codit_audit_audit_logs'));
    await setDoc(ref, {
      ownerId: params.ownerId,
      actorEmail: normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254),
      eventType: params.eventType.slice(0, 80),
      targetResource: params.targetResource.slice(0, 200),
      details: params.details.slice(0, 800),
      createdAt: serverTimestamp(),
    });
  } catch {
    // Audit logging is best-effort and must never mask primary user actions
  }
}

export async function getCoditAuditSubscription(uid: string): Promise<CoditAuditSubDoc | null> {
  const ref = doc(db, 'codit_audit_subscriptions', uid);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) return null;
    return snap.data() as CoditAuditSubDoc;
  } catch (err) {
    if (isFirestoreOfflineError(err)) return null;
    handleFirestoreError(err, OperationType.GET, `codit_audit_subscriptions/${uid}`);
  }
}

export async function checkCoditAuditTrialEligibility(
  uid: string,
  email: string,
): Promise<CoditAuditTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  if (!uid || !cleanEmail) {
    return { eligible: false, reason: 'uid_already_claimed', uidClaimed: false, emailClaimed: false };
  }
  const emailHash = await sha256Hex(cleanEmail);
  let uidClaimed = false;
  let emailClaimed = false;
  try {
    const [uidSnap, emailSnap] = await Promise.all([
      getDoc(doc(db, 'codit_audit_trial_claims', uid)).catch(() => null),
      getDoc(doc(db, 'codit_audit_email_claims', emailHash)).catch(() => null),
    ]);
    uidClaimed = Boolean(uidSnap && uidSnap.exists());
    emailClaimed = Boolean(emailSnap && emailSnap.exists());
  } catch {
    return { eligible: true, reason: 'available', uidClaimed: false, emailClaimed: false };
  }
  if (uidClaimed) {
    return { eligible: false, reason: 'uid_already_claimed', uidClaimed, emailClaimed };
  }
  if (emailClaimed) {
    return { eligible: false, reason: 'email_already_claimed', uidClaimed, emailClaimed };
  }
  return { eligible: true, reason: 'available', uidClaimed: false, emailClaimed: false };
}

/**
 * Atomically claims the strictly one-time Free Trial for Codit Audit per UID and email SHA-256 hash.
 */
export async function claimCoditAuditFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<CoditAuditSubDoc> {
  const currentUser = auth.currentUser;
  if (!currentUser || currentUser.uid !== params.uid) {
    throw new Error('Please sign in to claim your one-time Codit Audit free trial.');
  }
  const canonicalEmail = normalizeEmail(currentUser.email || params.email);
  if (!canonicalEmail || !canonicalEmail.includes('@')) {
    throw new Error('A valid account email address is required to claim the Codit Audit free trial.');
  }

  const subRef = doc(db, 'codit_audit_subscriptions', params.uid);
  const existingSub = await getDoc(subRef);
  if (existingSub.exists()) {
    const data = existingSub.data() as CoditAuditSubDoc;
    if (data.freeTrialClaimed) {
      throw new Error(
        'The one-time Codit Audit Free Trial has already been claimed by this account. Please choose Starter, Professional, or Enterprise to continue.',
      );
    }
    return data;
  }

  const emailHash = await sha256Hex(canonicalEmail);
  const uidClaimRef = doc(db, 'codit_audit_trial_claims', params.uid);
  const emailClaimRef = doc(db, 'codit_audit_email_claims', emailHash);

  const eligibility = await checkCoditAuditTrialEligibility(params.uid, canonicalEmail);
  if (!eligibility.eligible) {
    throw new Error(
      eligibility.reason === 'email_already_claimed'
        ? 'This email address has already claimed the one-time Codit Audit Free Trial. Upgrade to a paid plan to continue.'
        : 'This user account has already claimed the one-time Codit Audit Free Trial. Upgrade to a paid plan to continue.',
    );
  }

  const freePlan = CODIT_AUDIT_PLANS.free;
  const periodKey = getCurrentPeriodKey();

  try {
    const batch = writeBatch(db);
    batch.set(subRef, {
      ownerId: params.uid,
      userEmail: canonicalEmail,
      planId: 'free',
      status: 'active',
      maxRepos: freePlan.maxRepos,
      maxLocPerMonth: freePlan.maxLocPerMonth,
      maxAudits: freePlan.maxAudits,
      auditsUsedThisPeriod: 0,
      freeTrialClaimed: true,
      freeTrialEmailHash: emailHash,
      periodKey,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    batch.set(uidClaimRef, {
      ownerId: params.uid,
      email: canonicalEmail,
      emailHash,
      claimedAt: serverTimestamp(),
    });
    batch.set(emailClaimRef, {
      ownerId: params.uid,
      email: canonicalEmail,
      emailHash,
      claimedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    const code = getFirestoreErrorCode(err);
    if (code === 'permission-denied') {
      throw new Error(
        'Could not claim the one-time Codit Audit Free Trial: either this account/email has already used it, or Firestore denied the write. Ensure your email is verified and rules are deployed.',
      );
    }
    throw new Error(formatReadableError(err, 'Failed to claim Codit Audit Free Trial.'));
  }

  void writeCoditAuditLog({
    ownerId: params.uid,
    actorEmail: canonicalEmail,
    eventType: 'codit_audit_free_trial_claimed',
    targetResource: `codit_audit_subscriptions/${params.uid}`,
    details: 'Claimed one-time Codit Audit Free Trial (1 repo / 5,000 LOC / 1 audit).',
  });

  return {
    ownerId: params.uid,
    userEmail: canonicalEmail,
    planId: 'free',
    status: 'active',
    maxRepos: freePlan.maxRepos,
    maxLocPerMonth: freePlan.maxLocPerMonth,
    maxAudits: freePlan.maxAudits,
    auditsUsedThisPeriod: 0,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: Timestamp.now(),
    updatedAt: Timestamp.now(),
  };
}

/**
 * Submits an Airtm Transaction ID for a paid Codit Audit tier (Starter, Professional, Enterprise).
 * Atomically reserves the TxID SHA-256 hash in `codit_audit_tx_claims` to prevent duplicate replays.
 */
export async function submitCoditAuditPayment(params: {
  uid: string;
  email: string;
  planId: Exclude<CoditAuditPlanId, 'free'>;
  transactionId: string;
  notes?: string;
}): Promise<CoditAuditPaymentDoc> {
  const currentUser = auth.currentUser;
  if (!currentUser || currentUser.uid !== params.uid) {
    throw new Error('Authentication session expired. Please sign in again and retry.');
  }
  if (!currentUser.emailVerified) {
    throw new Error(
      'Please verify your email address before submitting an Airtm payment. Use the verification banner at the top of the console.',
    );
  }

  const canonicalEmail = normalizeEmail(currentUser.email || params.email);
  const cleanTx = params.transactionId.trim();
  const cleanNotes = (params.notes || '').trim().slice(0, 400);

  if (!AIRTM_TRANSACTION_ID_PATTERN.test(cleanTx)) {
    throw new Error(
      'Invalid Airtm Transaction ID. Enter 6–64 alphanumeric characters, hyphens, or underscores.',
    );
  }

  const plan = CODIT_AUDIT_PLANS[params.planId];
  const txHash = await sha256Hex(cleanTx.toLowerCase());
  const claimRef = doc(db, 'codit_audit_tx_claims', txHash);
  const payRef = doc(collection(db, 'codit_audit_payments'));

  try {
    const existingClaim = await getDoc(claimRef);
    if (existingClaim.exists()) {
      throw new Error(
        `Duplicate Transaction ID: "${cleanTx}" has already been submitted for Codit Audit.`,
      );
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Duplicate Transaction ID:')) {
      throw err;
    }
    const code = getFirestoreErrorCode(err);
    if (code === 'permission-denied') {
      // Another user may own this claim; let the atomic batch confirm or return clear error below
    } else if (code === 'unavailable') {
      throw new Error(
        'Database temporarily unavailable while checking Transaction ID uniqueness. Please check your connection and try again.',
      );
    }
  }

  try {
    const batch = writeBatch(db);
    batch.set(payRef, {
      ownerId: params.uid,
      userEmail: canonicalEmail,
      planId: params.planId,
      amountUsd: plan.monthlyPriceUsd,
      receiverEmail: AIRTM_RECEIVER_EMAIL,
      transactionId: cleanTx,
      txHash,
      ...(cleanNotes ? { notes: cleanNotes } : {}),
      status: 'pending_verification',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    batch.set(claimRef, {
      ownerId: params.uid,
      paymentId: payRef.id,
      transactionId: cleanTx,
      createdAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    const code = getFirestoreErrorCode(err);
    if (code === 'already-exists') {
      throw new Error(
        `Duplicate Transaction ID: "${cleanTx}" has already been submitted for Codit Audit.`,
      );
    }
    if (code === 'permission-denied') {
      throw new Error(
        `Permission denied saving Codit Audit Airtm submission "${cleanTx}". Make sure it is not a duplicate Transaction ID and that Firestore security rules are deployed.`,
      );
    }
    if (code === 'unavailable') {
      throw new Error('Network error: Firestore is currently unreachable. Please try again.');
    }
    throw new Error(formatReadableError(err, 'Failed to submit Codit Audit Airtm payment.'));
  }

  void writeCoditAuditLog({
    ownerId: params.uid,
    actorEmail: canonicalEmail,
    eventType: 'codit_audit_payment_submitted',
    targetResource: `codit_audit_payments/${payRef.id}`,
    details: `Submitted Airtm TX ${cleanTx} for Codit Audit ${plan.name} ($${plan.monthlyPriceUsd}/mo).`,
  });

  return {
    id: payRef.id,
    ownerId: params.uid,
    userEmail: canonicalEmail,
    planId: params.planId,
    amountUsd: plan.monthlyPriceUsd,
    receiverEmail: AIRTM_RECEIVER_EMAIL,
    transactionId: cleanTx,
    txHash,
    ...(cleanNotes ? { notes: cleanNotes } : {}),
    status: 'pending_verification',
    createdAt: Timestamp.now(),
    updatedAt: Timestamp.now(),
  };
}

export async function listUserCoditAuditPayments(
  uid: string,
  maxRows = 50,
): Promise<CoditAuditPaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'codit_audit_payments'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map(
      (d) => ({ id: d.id, ...(d.data() as Omit<CoditAuditPaymentDoc, 'id'>) }),
    );
  } catch (err) {
    if (isFirestoreOfflineError(err)) return [];
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'codit_audit_payments');
    }
    const qFallback = query(
      collection(db, 'codit_audit_payments'),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<CoditAuditPaymentDoc, 'id'>) })),
    );
  }
}

// ---------- Admin Functions ----------
export async function adminListCoditAuditSubscriptions(
  maxRows = 200,
): Promise<CoditAuditSubDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'codit_audit_subscriptions'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as CoditAuditSubDoc);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'codit_audit_subscriptions');
  }
}

export async function adminListCoditAuditPayments(
  maxRows = 200,
): Promise<CoditAuditPaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'codit_audit_payments'),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map(
      (d) => ({ id: d.id, ...(d.data() as Omit<CoditAuditPaymentDoc, 'id'>) }),
    );
  } catch (err) {
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'codit_audit_payments');
    }
    const qFallback = query(collection(db, 'codit_audit_payments'), limit(safeLimit));
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<CoditAuditPaymentDoc, 'id'>) })),
    );
  }
}

export async function adminReviewCoditAuditPayment(params: {
  payment: CoditAuditPaymentDoc;
  decision: 'approved' | 'rejected';
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const payRef = doc(db, 'codit_audit_payments', params.payment.id);
  const subRef = doc(db, 'codit_audit_subscriptions', params.payment.ownerId);
  const cleanNote = params.adminNote.trim().slice(0, 400);
  const reviewer = normalizeEmail(params.adminEmail);
  const periodKey = getCurrentPeriodKey();

  try {
    if (params.decision === 'approved') {
      const plan = CODIT_AUDIT_PLANS[params.payment.planId];
      const existingSub = await getDoc(subRef);
      const batch = writeBatch(db);
      batch.update(payRef, {
        status: 'approved',
        adminNote: cleanNote || 'Verified via Airtm ledger and activated.',
        reviewedBy: reviewer,
        updatedAt: serverTimestamp(),
      });
      if (existingSub.exists()) {
        batch.update(subRef, {
          planId: params.payment.planId,
          status: 'active',
          maxRepos: plan.maxRepos,
          maxLocPerMonth: plan.maxLocPerMonth,
          maxAudits: plan.maxAudits,
          auditsUsedThisPeriod: 0,
          periodKey,
          lastPaymentId: params.payment.id,
          updatedAt: serverTimestamp(),
        });
      } else {
        batch.set(subRef, {
          ownerId: params.payment.ownerId,
          userEmail: params.payment.userEmail,
          planId: params.payment.planId,
          status: 'active',
          maxRepos: plan.maxRepos,
          maxLocPerMonth: plan.maxLocPerMonth,
          maxAudits: plan.maxAudits,
          auditsUsedThisPeriod: 0,
          freeTrialClaimed: false,
          periodKey,
          lastPaymentId: params.payment.id,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      }
      await batch.commit();
    } else {
      await updateDoc(payRef, {
        status: 'rejected',
        adminNote: cleanNote || 'Transaction ID could not be verified on Airtm.',
        reviewedBy: reviewer,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `codit_audit_payments/${params.payment.id}`);
  }

  void writeCoditAuditLog({
    ownerId: params.payment.ownerId,
    actorEmail: reviewer,
    eventType:
      params.decision === 'approved'
        ? 'codit_audit_payment_approved'
        : 'codit_audit_payment_rejected',
    targetResource: `codit_audit_payments/${params.payment.id}`,
    details: `${params.decision === 'approved' ? 'Approved' : 'Rejected'} Codit Audit Airtm TX ${params.payment.transactionId} (${params.payment.planId}).`,
  });
}

export async function adminRefundCoditAuditPayment(params: {
  payment: CoditAuditPaymentDoc;
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const payRef = doc(db, 'codit_audit_payments', params.payment.id);
  const subRef = doc(db, 'codit_audit_subscriptions', params.payment.ownerId);
  const reviewer = normalizeEmail(params.adminEmail);
  const cleanNote = params.adminNote.trim().slice(0, 400);
  const freePlan = CODIT_AUDIT_PLANS.free;

  try {
    const subSnap = await getDoc(subRef);
    const batch = writeBatch(db);
    batch.update(payRef, {
      status: 'refunded',
      adminNote: cleanNote || 'Refunded via Codit Audit admin panel.',
      reviewedBy: reviewer,
      updatedAt: serverTimestamp(),
    });
    if (subSnap.exists()) {
      batch.update(subRef, {
        planId: 'free',
        status: 'refunded',
        maxRepos: freePlan.maxRepos,
        maxLocPerMonth: freePlan.maxLocPerMonth,
        maxAudits: 0,
        updatedAt: serverTimestamp(),
      });
    }
    await batch.commit();
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `codit_audit_payments/${params.payment.id}`);
  }

  void writeCoditAuditLog({
    ownerId: params.payment.ownerId,
    actorEmail: reviewer,
    eventType: 'codit_audit_payment_refunded',
    targetResource: `codit_audit_payments/${params.payment.id}`,
    details: `Refunded Codit Audit Airtm TX ${params.payment.transactionId} ($${params.payment.amountUsd} USD).`,
  });
}

export async function adminUpdateCoditAuditSubscription(params: {
  ownerId: string;
  planId: CoditAuditPlanId;
  status: CoditAuditSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const subRef = doc(db, 'codit_audit_subscriptions', params.ownerId);
  const plan = CODIT_AUDIT_PLANS[params.planId];
  try {
    await updateDoc(subRef, {
      planId: params.planId,
      status: params.status,
      maxRepos: plan.maxRepos,
      maxLocPerMonth: plan.maxLocPerMonth,
      maxAudits: plan.maxAudits,
      auditsUsedThisPeriod: 0,
      periodKey: getCurrentPeriodKey(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `codit_audit_subscriptions/${params.ownerId}`);
  }

  void writeCoditAuditLog({
    ownerId: params.ownerId,
    actorEmail: normalizeEmail(params.adminEmail),
    eventType: 'codit_audit_subscription_updated',
    targetResource: `codit_audit_subscriptions/${params.ownerId}`,
    details: `Admin set Codit Audit plan to ${plan.name} (${params.status}) and reset period audit counter.`,
  });
}
