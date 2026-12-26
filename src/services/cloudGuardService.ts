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
  CLOUDGUARD_PLANS,
  getCloudGuardAmountUsd,
  type CloudGuardBillingCycle,
  type CloudGuardPaymentStatus,
  type CloudGuardPlanId,
  type CloudGuardSubscriptionStatus,
} from '../../shared/cloudGuard';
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

export interface CloudGuardSubDoc {
  ownerId: string;
  userEmail: string;
  planId: CloudGuardPlanId;
  billingCycle: CloudGuardBillingCycle;
  status: CloudGuardSubscriptionStatus;
  maxCloudAccounts: number;
  maxAssets: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface CloudGuardPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: Exclude<CloudGuardPlanId, 'free'>;
  billingCycle: CloudGuardBillingCycle;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: CloudGuardPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface CloudGuardTrialEligibility {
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

export async function writeCloudGuardAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType:
    | 'cloudguard_free_trial_claimed'
    | 'cloudguard_payment_submitted'
    | 'cloudguard_payment_approved'
    | 'cloudguard_payment_rejected'
    | 'cloudguard_payment_refunded'
    | 'cloudguard_subscription_updated';
  targetResource: string;
  details: string;
}): Promise<void> {
  try {
    const ref = doc(collection(db, 'cloudguard_audit_logs'));
    await setDoc(ref, {
      ownerId: params.ownerId,
      actorEmail: normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254),
      eventType: params.eventType,
      targetResource: params.targetResource.slice(0, 200),
      details: params.details.slice(0, 800),
      createdAt: serverTimestamp(),
    });
  } catch {
    // Audit logging is best-effort and must never mask primary user actions
  }
}

export async function getCloudGuardSubscription(uid: string): Promise<CloudGuardSubDoc | null> {
  const ref = doc(db, 'cloudguard_subscriptions', uid);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) return null;
    return snap.data() as CloudGuardSubDoc;
  } catch (err) {
    if (isFirestoreOfflineError(err)) return null;
    handleFirestoreError(err, OperationType.GET, `cloudguard_subscriptions/${uid}`);
  }
}

export async function checkCloudGuardTrialEligibility(
  uid: string,
  email: string,
): Promise<CloudGuardTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  if (!uid || !cleanEmail) {
    return { eligible: false, reason: 'uid_already_claimed', uidClaimed: false, emailClaimed: false };
  }
  const emailHash = await sha256Hex(cleanEmail);
  let uidClaimed = false;
  let emailClaimed = false;
  try {
    const [uidSnap, emailSnap] = await Promise.all([
      getDoc(doc(db, 'cloudguard_trial_claims', uid)).catch(() => null),
      getDoc(doc(db, 'cloudguard_email_claims', emailHash)).catch(() => null),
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
 * Atomically claims the strictly one-time Free Trial for CloudGuard AI per UID and email SHA-256 hash.
 */
export async function claimCloudGuardFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<CloudGuardSubDoc> {
  const currentUser = auth.currentUser;
  if (!currentUser || currentUser.uid !== params.uid) {
    throw new Error('Please sign in to claim your one-time CloudGuard AI free trial.');
  }
  const canonicalEmail = normalizeEmail(currentUser.email || params.email);
  if (!canonicalEmail || !canonicalEmail.includes('@')) {
    throw new Error('A valid account email address is required to claim the CloudGuard AI free trial.');
  }

  const subRef = doc(db, 'cloudguard_subscriptions', params.uid);
  const existingSub = await getDoc(subRef);
  if (existingSub.exists()) {
    const data = existingSub.data() as CloudGuardSubDoc;
    if (data.freeTrialClaimed) {
      throw new Error(
        'The one-time CloudGuard AI Free Trial has already been claimed by this account. Please choose Starter, Professional, or Enterprise to continue.',
      );
    }
    return data;
  }

  const emailHash = await sha256Hex(canonicalEmail);
  const uidClaimRef = doc(db, 'cloudguard_trial_claims', params.uid);
  const emailClaimRef = doc(db, 'cloudguard_email_claims', emailHash);

  const eligibility = await checkCloudGuardTrialEligibility(params.uid, canonicalEmail);
  if (!eligibility.eligible) {
    throw new Error(
      eligibility.reason === 'email_already_claimed'
        ? 'This email address has already claimed the one-time CloudGuard AI Free Trial. Upgrade to a paid plan to continue.'
        : 'This user account has already claimed the one-time CloudGuard AI Free Trial. Upgrade to a paid plan to continue.',
    );
  }

  const freePlan = CLOUDGUARD_PLANS.free;
  const periodKey = getCurrentPeriodKey();

  try {
    const batch = writeBatch(db);
    batch.set(subRef, {
      ownerId: params.uid,
      userEmail: canonicalEmail,
      planId: 'free',
      billingCycle: 'monthly',
      status: 'active',
      maxCloudAccounts: freePlan.maxCloudAccounts,
      maxAssets: freePlan.maxAssets,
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
        'Could not claim the one-time CloudGuard AI Free Trial: either this account/email has already used it, or Firestore denied the write. Ensure rules are deployed.',
      );
    }
    throw new Error(formatReadableError(err, 'Failed to claim CloudGuard AI Free Trial.'));
  }

  void writeCloudGuardAuditLog({
    ownerId: params.uid,
    actorEmail: canonicalEmail,
    eventType: 'cloudguard_free_trial_claimed',
    targetResource: `cloudguard_subscriptions/${params.uid}`,
    details: 'Claimed one-time CloudGuard AI Free Trial (1 cloud account / 25 assets / weekly scans).',
  });

  return {
    ownerId: params.uid,
    userEmail: canonicalEmail,
    planId: 'free',
    billingCycle: 'monthly',
    status: 'active',
    maxCloudAccounts: freePlan.maxCloudAccounts,
    maxAssets: freePlan.maxAssets,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: Timestamp.now(),
    updatedAt: Timestamp.now(),
  };
}

/**
 * Submits an Airtm Transaction ID for a paid CloudGuard AI tier (Starter, Professional, Enterprise).
 * Atomically reserves the TxID SHA-256 hash in `cloudguard_tx_claims` to prevent duplicate replays.
 */
export async function submitCloudGuardPayment(params: {
  uid: string;
  email: string;
  planId: Exclude<CloudGuardPlanId, 'free'>;
  billingCycle: CloudGuardBillingCycle;
  transactionId: string;
  notes?: string;
}): Promise<CloudGuardPaymentDoc> {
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

  const plan = CLOUDGUARD_PLANS[params.planId];
  const amountUsd = getCloudGuardAmountUsd(params.planId, params.billingCycle);
  const txHash = await sha256Hex(cleanTx.toLowerCase());
  const claimRef = doc(db, 'cloudguard_tx_claims', txHash);
  const payRef = doc(collection(db, 'cloudguard_payments'));

  try {
    const existingClaim = await getDoc(claimRef);
    if (existingClaim.exists()) {
      throw new Error(
        `Duplicate Transaction ID: "${cleanTx}" has already been submitted for CloudGuard AI.`,
      );
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Duplicate Transaction ID:')) {
      throw err;
    }
    const code = getFirestoreErrorCode(err);
    if (code === 'permission-denied') {
      // Another user may own this claim; atomic batch confirms or returns clear error below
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
      billingCycle: params.billingCycle,
      amountUsd,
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
        `Duplicate Transaction ID: "${cleanTx}" has already been submitted for CloudGuard AI.`,
      );
    }
    if (code === 'permission-denied') {
      throw new Error(
        `Permission denied saving CloudGuard AI Airtm submission "${cleanTx}". Make sure it is not a duplicate Transaction ID and that Firestore security rules are deployed.`,
      );
    }
    if (code === 'unavailable') {
      throw new Error('Network error: Firestore is currently unreachable. Please try again.');
    }
    throw new Error(formatReadableError(err, 'Failed to submit CloudGuard AI Airtm payment.'));
  }

  void writeCloudGuardAuditLog({
    ownerId: params.uid,
    actorEmail: canonicalEmail,
    eventType: 'cloudguard_payment_submitted',
    targetResource: `cloudguard_payments/${payRef.id}`,
    details: `Submitted Airtm TX ${cleanTx} for CloudGuard AI ${plan.name} (${params.billingCycle}, $${amountUsd} USD).`,
  });

  return {
    id: payRef.id,
    ownerId: params.uid,
    userEmail: canonicalEmail,
    planId: params.planId,
    billingCycle: params.billingCycle,
    amountUsd,
    receiverEmail: AIRTM_RECEIVER_EMAIL,
    transactionId: cleanTx,
    txHash,
    ...(cleanNotes ? { notes: cleanNotes } : {}),
    status: 'pending_verification',
    createdAt: Timestamp.now(),
    updatedAt: Timestamp.now(),
  };
}

export async function listUserCloudGuardPayments(
  uid: string,
  maxRows = 50,
): Promise<CloudGuardPaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'cloudguard_payments'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map(
      (d) => ({ id: d.id, ...(d.data() as Omit<CloudGuardPaymentDoc, 'id'>) }),
    );
  } catch (err) {
    if (isFirestoreOfflineError(err)) return [];
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'cloudguard_payments');
    }
    const qFallback = query(
      collection(db, 'cloudguard_payments'),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<CloudGuardPaymentDoc, 'id'>) })),
    );
  }
}

// ---------- Admin Functions ----------
export async function adminListCloudGuardSubscriptions(
  maxRows = 200,
): Promise<CloudGuardSubDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'cloudguard_subscriptions'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as CloudGuardSubDoc);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'cloudguard_subscriptions');
  }
}

export async function adminListCloudGuardPayments(
  maxRows = 200,
): Promise<CloudGuardPaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'cloudguard_payments'),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map(
      (d) => ({ id: d.id, ...(d.data() as Omit<CloudGuardPaymentDoc, 'id'>) }),
    );
  } catch (err) {
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'cloudguard_payments');
    }
    const qFallback = query(collection(db, 'cloudguard_payments'), limit(safeLimit));
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<CloudGuardPaymentDoc, 'id'>) })),
    );
  }
}

export async function adminReviewCloudGuardPayment(params: {
  payment: CloudGuardPaymentDoc;
  decision: 'approved' | 'rejected';
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const payRef = doc(db, 'cloudguard_payments', params.payment.id);
  const subRef = doc(db, 'cloudguard_subscriptions', params.payment.ownerId);
  const cleanNote = params.adminNote.trim().slice(0, 400);
  const reviewer = normalizeEmail(params.adminEmail);
  const periodKey = getCurrentPeriodKey();

  try {
    if (params.decision === 'approved') {
      const plan = CLOUDGUARD_PLANS[params.payment.planId];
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
          billingCycle: params.payment.billingCycle,
          status: 'active',
          maxCloudAccounts: plan.maxCloudAccounts,
          maxAssets: plan.maxAssets,
          periodKey,
          lastPaymentId: params.payment.id,
          updatedAt: serverTimestamp(),
        });
      } else {
        batch.set(subRef, {
          ownerId: params.payment.ownerId,
          userEmail: params.payment.userEmail,
          planId: params.payment.planId,
          billingCycle: params.payment.billingCycle,
          status: 'active',
          maxCloudAccounts: plan.maxCloudAccounts,
          maxAssets: plan.maxAssets,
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
    handleFirestoreError(err, OperationType.UPDATE, `cloudguard_payments/${params.payment.id}`);
  }

  void writeCloudGuardAuditLog({
    ownerId: params.payment.ownerId,
    actorEmail: reviewer,
    eventType:
      params.decision === 'approved'
        ? 'cloudguard_payment_approved'
        : 'cloudguard_payment_rejected',
    targetResource: `cloudguard_payments/${params.payment.id}`,
    details: `${params.decision === 'approved' ? 'Approved' : 'Rejected'} CloudGuard AI Airtm TX ${params.payment.transactionId} (${params.payment.planId}, ${params.payment.billingCycle}).`,
  });
}

export async function adminRefundCloudGuardPayment(params: {
  payment: CloudGuardPaymentDoc;
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const payRef = doc(db, 'cloudguard_payments', params.payment.id);
  const subRef = doc(db, 'cloudguard_subscriptions', params.payment.ownerId);
  const reviewer = normalizeEmail(params.adminEmail);
  const cleanNote = params.adminNote.trim().slice(0, 400);
  const freePlan = CLOUDGUARD_PLANS.free;

  try {
    const subSnap = await getDoc(subRef);
    const batch = writeBatch(db);
    batch.update(payRef, {
      status: 'refunded',
      adminNote: cleanNote || 'Refunded via CloudGuard AI admin panel.',
      reviewedBy: reviewer,
      updatedAt: serverTimestamp(),
    });
    if (subSnap.exists()) {
      batch.update(subRef, {
        planId: 'free',
        billingCycle: 'monthly',
        status: 'refunded',
        maxCloudAccounts: freePlan.maxCloudAccounts,
        maxAssets: freePlan.maxAssets,
        updatedAt: serverTimestamp(),
      });
    }
    await batch.commit();
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `cloudguard_payments/${params.payment.id}`);
  }

  void writeCloudGuardAuditLog({
    ownerId: params.payment.ownerId,
    actorEmail: reviewer,
    eventType: 'cloudguard_payment_refunded',
    targetResource: `cloudguard_payments/${params.payment.id}`,
    details: `Refunded CloudGuard AI Airtm TX ${params.payment.transactionId} ($${params.payment.amountUsd} USD).`,
  });
}

export async function adminUpdateCloudGuardSubscription(params: {
  ownerId: string;
  planId: CloudGuardPlanId;
  billingCycle: CloudGuardBillingCycle;
  status: CloudGuardSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const subRef = doc(db, 'cloudguard_subscriptions', params.ownerId);
  const plan = CLOUDGUARD_PLANS[params.planId];
  try {
    await updateDoc(subRef, {
      planId: params.planId,
      billingCycle: params.billingCycle,
      status: params.status,
      maxCloudAccounts: plan.maxCloudAccounts,
      maxAssets: plan.maxAssets,
      periodKey: getCurrentPeriodKey(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `cloudguard_subscriptions/${params.ownerId}`);
  }

  void writeCloudGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: normalizeEmail(params.adminEmail),
    eventType: 'cloudguard_subscription_updated',
    targetResource: `cloudguard_subscriptions/${params.ownerId}`,
    details: `Admin set CloudGuard AI plan to ${plan.name} (${params.billingCycle}, ${params.status}).`,
  });
}
