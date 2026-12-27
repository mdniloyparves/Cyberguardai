import {
  collection,
  doc,
  getDoc,
  getDocs,
  limit,
  onSnapshot,
  orderBy,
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
  VIBE_CODE_PLANS,
  getVibeCodeAmountUsd,
  type VibeCodeAuditEventType,
  type VibeCodeAuditLogEntry,
  type VibeCodeBillingCycle,
  type VibeCodePaymentStatus,
  type VibeCodePlanId,
  type VibeCodeSubscriptionStatus,
} from '../../shared/vibeCode';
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

export interface VibeCodeSubDoc {
  ownerId: string;
  userEmail: string;
  planId: VibeCodePlanId;
  billingCycle: VibeCodeBillingCycle;
  status: VibeCodeSubscriptionStatus;
  maxProjects: number;
  monthlyScanLimit: number;
  maxLinesPerScan: number;
  maxSeats: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface VibeCodePaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: Exclude<VibeCodePlanId, 'free'>;
  billingCycle: VibeCodeBillingCycle;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: VibeCodePaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface VibeCodeTrialEligibility {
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

export async function writeVibeCodeAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: VibeCodeAuditEventType;
  targetResource: string;
  details: string;
}): Promise<VibeCodeAuditLogEntry | null> {
  const actorEmail = normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254);
  const targetResource = params.targetResource.slice(0, 200);
  const details = params.details.slice(0, 800);
  const ref = doc(collection(db, 'vibecode_audit_logs'));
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
      source: 'firestore',
    };
  } catch {
    // Best-effort audit log
    return null;
  }
}

interface RawVibeCodeAuditDoc {
  ownerId: string;
  actorEmail: string;
  eventType: VibeCodeAuditEventType;
  targetResource: string;
  details: string;
  createdAt?: Timestamp | null;
}

function mapRawAuditDoc(id: string, data: RawVibeCodeAuditDoc): VibeCodeAuditLogEntry {
  const ts =
    data.createdAt && typeof data.createdAt.toDate === 'function'
      ? data.createdAt.toDate()
      : null;
  return {
    id,
    ownerId: data.ownerId,
    actorEmail: data.actorEmail,
    eventType: data.eventType,
    targetResource: data.targetResource,
    details: data.details,
    createdAtIso: ts && !Number.isNaN(ts.getTime()) ? ts.toISOString() : new Date().toISOString(),
    source: 'firestore',
  };
}

export function subscribeVibeCodeAuditLogs(params: {
  uid: string;
  maxRows?: number;
  onUpdate: (entries: VibeCodeAuditLogEntry[]) => void;
  onError?: (message: string) => void;
}): Unsubscribe {
  const safeLimit = clampQueryLimit(params.maxRows ?? 100);
  let activeUnsub: Unsubscribe | null = null;
  let cancelled = false;

  const subscribeFallback = () => {
    if (cancelled) return;
    const qFallback = query(
      collection(db, 'vibecode_audit_logs'),
      where('ownerId', '==', params.uid),
      limit(safeLimit),
    );
    activeUnsub = onSnapshot(
      qFallback,
      (snap) => {
        const docs = sortByCreatedAtDesc(
          snap.docs.map((d) => ({
            id: d.id,
            ...(d.data() as RawVibeCodeAuditDoc),
            createdAt: (d.data() as RawVibeCodeAuditDoc).createdAt ?? null,
          })),
        );
        params.onUpdate(docs.map((d) => mapRawAuditDoc(d.id, d)));
      },
      (err) => {
        params.onError?.(formatReadableError(err, 'Unable to stream audit logs.'));
      },
    );
  };

  const qPrimary = query(
    collection(db, 'vibecode_audit_logs'),
    where('ownerId', '==', params.uid),
    orderBy('createdAt', 'desc'),
    limit(safeLimit),
  );

  activeUnsub = onSnapshot(
    qPrimary,
    (snap) => {
      params.onUpdate(
        snap.docs.map((d) => mapRawAuditDoc(d.id, d.data() as RawVibeCodeAuditDoc)),
      );
    },
    (err) => {
      if (isMissingIndexError(err)) {
        activeUnsub?.();
        subscribeFallback();
        return;
      }
      params.onError?.(formatReadableError(err, 'Unable to stream audit logs.'));
    },
  );

  return () => {
    cancelled = true;
    activeUnsub?.();
  };
}

export async function getVibeCodeSubscription(uid: string): Promise<VibeCodeSubDoc | null> {
  const ref = doc(db, 'vibecode_subscriptions', uid);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) return null;
    return snap.data() as VibeCodeSubDoc;
  } catch (err) {
    if (isFirestoreOfflineError(err)) return null;
    handleFirestoreError(err, OperationType.GET, `vibecode_subscriptions/${uid}`);
  }
}

export async function checkVibeCodeTrialEligibility(
  uid: string,
  email: string,
): Promise<VibeCodeTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  if (!uid || !cleanEmail) {
    return { eligible: false, reason: 'uid_already_claimed', uidClaimed: false, emailClaimed: false };
  }
  const emailHash = await sha256Hex(cleanEmail);
  let uidClaimed = false;
  let emailClaimed = false;
  try {
    const [uidSnap, emailSnap] = await Promise.all([
      getDoc(doc(db, 'vibecode_trial_claims', uid)).catch(() => null),
      getDoc(doc(db, 'vibecode_email_claims', emailHash)).catch(() => null),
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
 * Atomically claims the strictly one-time Free tier for Vibe-Code Maintenance & Security
 * per UID and email SHA-256 hash.
 */
export async function claimVibeCodeFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<VibeCodeSubDoc> {
  const currentUser = auth.currentUser;
  if (!currentUser || currentUser.uid !== params.uid) {
    throw new Error('Please sign in to activate your one-time Vibe-Code Security free plan.');
  }
  const canonicalEmail = normalizeEmail(currentUser.email || params.email);
  if (!canonicalEmail || !canonicalEmail.includes('@')) {
    throw new Error('A valid account email address is required to claim the free trial.');
  }

  const subRef = doc(db, 'vibecode_subscriptions', params.uid);
  const existingSub = await getDoc(subRef);
  if (existingSub.exists()) {
    const data = existingSub.data() as VibeCodeSubDoc;
    if (data.freeTrialClaimed) {
      throw new Error(
        'The one-time Vibe-Code Security Free plan has already been claimed by this account. Upgrade to Starter, Professional, or Enterprise to continue.',
      );
    }
    return data;
  }

  const emailHash = await sha256Hex(canonicalEmail);
  const uidClaimRef = doc(db, 'vibecode_trial_claims', params.uid);
  const emailClaimRef = doc(db, 'vibecode_email_claims', emailHash);

  const eligibility = await checkVibeCodeTrialEligibility(params.uid, canonicalEmail);
  if (!eligibility.eligible) {
    throw new Error(
      eligibility.reason === 'email_already_claimed'
        ? 'This email address has already claimed the one-time Vibe-Code Security Free plan.'
        : 'This user account has already claimed the one-time Vibe-Code Security Free plan.',
    );
  }

  const freePlan = VIBE_CODE_PLANS.free;
  const periodKey = getCurrentPeriodKey();

  try {
    const batch = writeBatch(db);
    batch.set(subRef, {
      ownerId: params.uid,
      userEmail: canonicalEmail,
      planId: 'free',
      billingCycle: 'monthly',
      status: 'active',
      maxProjects: freePlan.maxProjects,
      monthlyScanLimit: freePlan.monthlyScanLimit,
      maxLinesPerScan: freePlan.maxLinesPerScan,
      maxSeats: freePlan.maxSeats,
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
        'Could not claim the one-time Free plan: either this account/email already used it, or Firestore rules need to be deployed.',
      );
    }
    throw new Error(formatReadableError(err, 'Failed to claim Vibe-Code Security Free plan.'));
  }

  void writeVibeCodeAuditLog({
    ownerId: params.uid,
    actorEmail: canonicalEmail,
    eventType: 'vibecode_free_trial_claimed',
    targetResource: `vibecode_subscriptions/${params.uid}`,
    details: 'Claimed one-time Vibe-Code Maintenance & Security Free plan (1 project / 3 scans / 5,000 LOC).',
  });

  return {
    ownerId: params.uid,
    userEmail: canonicalEmail,
    planId: 'free',
    billingCycle: 'monthly',
    status: 'active',
    maxProjects: freePlan.maxProjects,
    monthlyScanLimit: freePlan.monthlyScanLimit,
    maxLinesPerScan: freePlan.maxLinesPerScan,
    maxSeats: freePlan.maxSeats,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: Timestamp.now(),
    updatedAt: Timestamp.now(),
  };
}

/**
 * Submits an Airtm Transaction ID for a paid Vibe-Code Maintenance & Security plan.
 * Atomically reserves TxID SHA-256 hash in `vibecode_tx_claims`.
 */
export async function submitVibeCodePayment(params: {
  uid: string;
  email: string;
  planId: Exclude<VibeCodePlanId, 'free'>;
  billingCycle: VibeCodeBillingCycle;
  transactionId: string;
  notes?: string;
}): Promise<VibeCodePaymentDoc> {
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

  const plan = VIBE_CODE_PLANS[params.planId];
  const amountUsd = getVibeCodeAmountUsd(params.planId, params.billingCycle);
  const txHash = await sha256Hex(cleanTx.toLowerCase());
  const claimRef = doc(db, 'vibecode_tx_claims', txHash);
  const payRef = doc(collection(db, 'vibecode_payments'));

  try {
    const existingClaim = await getDoc(claimRef);
    if (existingClaim.exists()) {
      throw new Error(
        `Duplicate Transaction ID: "${cleanTx}" has already been submitted for Vibe-Code Maintenance & Security.`,
      );
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Duplicate Transaction ID:')) {
      throw err;
    }
    const code = getFirestoreErrorCode(err);
    if (code === 'unavailable') {
      throw new Error('Database temporarily unavailable. Please check your connection and try again.');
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
        `Duplicate Transaction ID: "${cleanTx}" has already been submitted for Vibe-Code Maintenance & Security.`,
      );
    }
    if (code === 'permission-denied') {
      throw new Error(
        `Permission denied saving Airtm submission "${cleanTx}". Make sure it is not a duplicate and Firestore rules are deployed.`,
      );
    }
    if (code === 'unavailable') {
      throw new Error('Network error: Firestore is currently unreachable. Please try again.');
    }
    throw new Error(formatReadableError(err, 'Failed to submit Airtm payment.'));
  }

  void writeVibeCodeAuditLog({
    ownerId: params.uid,
    actorEmail: canonicalEmail,
    eventType: 'vibecode_payment_submitted',
    targetResource: `vibecode_payments/${payRef.id}`,
    details: `Submitted Airtm TX ${cleanTx} for Vibe-Code ${plan.name} (${params.billingCycle}, $${amountUsd} USD).`,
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

export async function listUserVibeCodePayments(
  uid: string,
  maxRows = 50,
): Promise<VibeCodePaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'vibecode_payments'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map(
      (d) => ({ id: d.id, ...(d.data() as Omit<VibeCodePaymentDoc, 'id'>) }),
    );
  } catch (err) {
    if (isFirestoreOfflineError(err)) return [];
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'vibecode_payments');
    }
    const qFallback = query(
      collection(db, 'vibecode_payments'),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<VibeCodePaymentDoc, 'id'>) })),
    );
  }
}

// ---------- Admin Functions ----------
export async function adminListVibeCodeSubscriptions(
  maxRows = 200,
): Promise<VibeCodeSubDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'vibecode_subscriptions'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as VibeCodeSubDoc);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'vibecode_subscriptions');
  }
}

export async function adminListVibeCodePayments(
  maxRows = 200,
): Promise<VibeCodePaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'vibecode_payments'),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map(
      (d) => ({ id: d.id, ...(d.data() as Omit<VibeCodePaymentDoc, 'id'>) }),
    );
  } catch (err) {
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'vibecode_payments');
    }
    const qFallback = query(collection(db, 'vibecode_payments'), limit(safeLimit));
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<VibeCodePaymentDoc, 'id'>) })),
    );
  }
}

export async function adminReviewVibeCodePayment(params: {
  payment: VibeCodePaymentDoc;
  decision: 'approved' | 'rejected';
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const payRef = doc(db, 'vibecode_payments', params.payment.id);
  const subRef = doc(db, 'vibecode_subscriptions', params.payment.ownerId);
  const cleanNote = params.adminNote.trim().slice(0, 400);
  const reviewer = normalizeEmail(params.adminEmail);
  const periodKey = getCurrentPeriodKey();

  try {
    if (params.decision === 'approved') {
      const plan = VIBE_CODE_PLANS[params.payment.planId];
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
          maxProjects: plan.maxProjects,
          monthlyScanLimit: plan.monthlyScanLimit,
          maxLinesPerScan: plan.maxLinesPerScan,
          maxSeats: plan.maxSeats,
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
          maxProjects: plan.maxProjects,
          monthlyScanLimit: plan.monthlyScanLimit,
          maxLinesPerScan: plan.maxLinesPerScan,
          maxSeats: plan.maxSeats,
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
    handleFirestoreError(err, OperationType.UPDATE, `vibecode_payments/${params.payment.id}`);
  }

  void writeVibeCodeAuditLog({
    ownerId: params.payment.ownerId,
    actorEmail: reviewer,
    eventType:
      params.decision === 'approved'
        ? 'vibecode_payment_approved'
        : 'vibecode_payment_rejected',
    targetResource: `vibecode_payments/${params.payment.id}`,
    details: `${params.decision === 'approved' ? 'Approved' : 'Rejected'} Vibe-Code TX ${params.payment.transactionId} (${params.payment.planId}, ${params.payment.billingCycle}).`,
  });
}

export async function adminRefundVibeCodePayment(params: {
  payment: VibeCodePaymentDoc;
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const payRef = doc(db, 'vibecode_payments', params.payment.id);
  const subRef = doc(db, 'vibecode_subscriptions', params.payment.ownerId);
  const reviewer = normalizeEmail(params.adminEmail);
  const cleanNote = params.adminNote.trim().slice(0, 400);
  const freePlan = VIBE_CODE_PLANS.free;

  try {
    const subSnap = await getDoc(subRef);
    const batch = writeBatch(db);
    batch.update(payRef, {
      status: 'refunded',
      adminNote: cleanNote || 'Refunded via Vibe-Code Security admin panel.',
      reviewedBy: reviewer,
      updatedAt: serverTimestamp(),
    });
    if (subSnap.exists()) {
      batch.update(subRef, {
        planId: 'free',
        billingCycle: 'monthly',
        status: 'refunded',
        maxProjects: freePlan.maxProjects,
        monthlyScanLimit: freePlan.monthlyScanLimit,
        maxLinesPerScan: freePlan.maxLinesPerScan,
        maxSeats: freePlan.maxSeats,
        updatedAt: serverTimestamp(),
      });
    }
    await batch.commit();
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `vibecode_payments/${params.payment.id}`);
  }

  void writeVibeCodeAuditLog({
    ownerId: params.payment.ownerId,
    actorEmail: reviewer,
    eventType: 'vibecode_payment_refunded',
    targetResource: `vibecode_payments/${params.payment.id}`,
    details: `Refunded Vibe-Code Airtm TX ${params.payment.transactionId} ($${params.payment.amountUsd} USD).`,
  });
}

export async function adminUpdateVibeCodeSubscription(params: {
  ownerId: string;
  planId: VibeCodePlanId;
  billingCycle: VibeCodeBillingCycle;
  status: VibeCodeSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const subRef = doc(db, 'vibecode_subscriptions', params.ownerId);
  const plan = VIBE_CODE_PLANS[params.planId];
  try {
    await updateDoc(subRef, {
      planId: params.planId,
      billingCycle: params.billingCycle,
      status: params.status,
      maxProjects: plan.maxProjects,
      monthlyScanLimit: plan.monthlyScanLimit,
      maxLinesPerScan: plan.maxLinesPerScan,
      maxSeats: plan.maxSeats,
      periodKey: getCurrentPeriodKey(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `vibecode_subscriptions/${params.ownerId}`);
  }

  void writeVibeCodeAuditLog({
    ownerId: params.ownerId,
    actorEmail: normalizeEmail(params.adminEmail),
    eventType: 'vibecode_subscription_updated',
    targetResource: `vibecode_subscriptions/${params.ownerId}`,
    details: `Admin set Vibe-Code plan to ${plan.name} (${params.billingCycle}, ${params.status}).`,
  });
}
