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
  ATTACK_SURFACE_PLANS,
  getAttackSurfaceAmountUsd,
  normalizeEasDomain,
  type AttackSurfaceAuditEventType,
  type AttackSurfaceAuditLogEntry,
  type AttackSurfaceBillingCycle,
  type AttackSurfacePaymentStatus,
  type AttackSurfacePlanId,
  type AttackSurfaceScanResult,
  type AttackSurfaceSubscriptionStatus,
} from '../../shared/attackSurface';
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

export interface AttackSurfaceSubDoc {
  ownerId: string;
  userEmail: string;
  planId: AttackSurfacePlanId;
  billingCycle: AttackSurfaceBillingCycle;
  status: AttackSurfaceSubscriptionStatus;
  maxDomains: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface AttackSurfacePaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: 'starter' | 'professional';
  billingCycle: AttackSurfaceBillingCycle;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: AttackSurfacePaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface AttackSurfaceSavedScanDoc {
  id: string;
  ownerId: string;
  rootDomain: string;
  overallRiskScore: number;
  riskGrade: AttackSurfaceScanResult['riskGrade'];
  assetCount: number;
  criticalCount: number;
  highCount: number;
  shadowItCount: number;
  expiringCertsCount: number;
  createdAt: Timestamp | null;
}

export interface AttackSurfaceTrialEligibility {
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

export async function writeAttackSurfaceAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: AttackSurfaceAuditEventType;
  targetResource: string;
  details: string;
}): Promise<AttackSurfaceAuditLogEntry | null> {
  const actorEmail = normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254);
  const targetResource = params.targetResource.slice(0, 200);
  const details = params.details.slice(0, 800);
  const logRef = doc(collection(db, 'attacksurface_audit_logs'));

  try {
    await setDoc(logRef, {
      ownerId: params.ownerId,
      actorEmail,
      eventType: params.eventType,
      targetResource,
      details,
      createdAt: serverTimestamp(),
    });
    return {
      id: logRef.id,
      ownerId: params.ownerId,
      actorEmail,
      eventType: params.eventType,
      targetResource,
      details,
      createdAtIso: new Date().toISOString(),
    };
  } catch (err) {
    console.warn('AttackSurface audit log skipped:', formatReadableError(err));
    return null;
  }
}

export async function getAttackSurfaceSubscription(
  uid: string,
): Promise<AttackSurfaceSubDoc | null> {
  const path = `attacksurface_subscriptions/${uid}`;
  try {
    const snap = await getDoc(doc(db, 'attacksurface_subscriptions', uid));
    if (!snap.exists()) return null;
    return snap.data() as AttackSurfaceSubDoc;
  } catch (err) {
    if (isFirestoreOfflineError(err)) return null;
    handleFirestoreError(err, OperationType.GET, path);
  }
}

export async function checkAttackSurfaceTrialEligibility(
  uid: string,
  email: string,
): Promise<AttackSurfaceTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  const emailHash = cleanEmail ? await sha256Hex(cleanEmail) : '';
  let uidClaimed = false;
  let emailClaimed = false;

  try {
    const uidSnap = await getDoc(doc(db, 'attacksurface_trial_claims', uid));
    uidClaimed = uidSnap.exists();
  } catch (err) {
    if (!isFirestoreOfflineError(err)) {
      const code = getFirestoreErrorCode(err);
      if (code !== 'permission-denied') throw err;
    }
  }

  if (emailHash) {
    try {
      const emailSnap = await getDoc(doc(db, 'attacksurface_email_claims', emailHash));
      emailClaimed = emailSnap.exists();
    } catch (err) {
      if (!isFirestoreOfflineError(err)) {
        const code = getFirestoreErrorCode(err);
        if (code !== 'permission-denied') throw err;
      }
    }
  }

  if (uidClaimed) {
    return { eligible: false, reason: 'uid_already_claimed', uidClaimed, emailClaimed };
  }
  if (emailClaimed) {
    return { eligible: false, reason: 'email_already_claimed', uidClaimed, emailClaimed };
  }
  return { eligible: true, reason: 'available', uidClaimed, emailClaimed };
}

export async function claimAttackSurfaceFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<AttackSurfaceSubDoc> {
  const cleanEmail = normalizeEmail(params.email);
  if (!cleanEmail || !cleanEmail.includes('@')) {
    throw new Error('A valid account email is required to claim the one-time Free plan.');
  }
  const emailHash = await sha256Hex(cleanEmail);
  const freePlan = ATTACK_SURFACE_PLANS.free;
  const periodKey = getCurrentPeriodKey();

  const subRef = doc(db, 'attacksurface_subscriptions', params.uid);
  const trialRef = doc(db, 'attacksurface_trial_claims', params.uid);
  const emailRef = doc(db, 'attacksurface_email_claims', emailHash);

  const batch = writeBatch(db);
  batch.set(trialRef, {
    ownerId: params.uid,
    email: cleanEmail,
    emailHash,
    claimedAt: serverTimestamp(),
  });
  batch.set(emailRef, {
    ownerId: params.uid,
    email: cleanEmail,
    emailHash,
    claimedAt: serverTimestamp(),
  });
  batch.set(subRef, {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: 'free',
    billingCycle: 'monthly',
    status: 'active',
    maxDomains: freePlan.maxDomains,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  });

  try {
    await batch.commit();
  } catch (err) {
    const code = getFirestoreErrorCode(err);
    if (code === 'permission-denied' || code === 'already-exists') {
      throw new Error(
        'The one-time AttackSurface AI Free plan has already been claimed for this account or email address.',
      );
    }
    throw new Error(formatReadableError(err));
  }

  await writeAttackSurfaceAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'attacksurface_free_trial_claimed',
    targetResource: `sub/${params.uid}`,
    details: 'Claimed strictly one-time Free plan (1 root domain, weekly scans).',
  });

  return {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: 'free',
    billingCycle: 'monthly',
    status: 'active',
    maxDomains: freePlan.maxDomains,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: null,
    updatedAt: null,
  };
}

export async function submitAttackSurfacePayment(params: {
  uid: string;
  email: string;
  planId: 'starter' | 'professional';
  billingCycle: AttackSurfaceBillingCycle;
  transactionId: string;
  notes?: string;
}): Promise<AttackSurfacePaymentDoc> {
  const cleanEmail = normalizeEmail(params.email);
  const cleanTx = params.transactionId.trim();
  if (!AIRTM_TRANSACTION_ID_PATTERN.test(cleanTx)) {
    throw new Error(
      'Enter a valid Airtm Transaction ID (6–64 alphanumeric characters, dashes, or underscores).',
    );
  }
  const amountUsd = getAttackSurfaceAmountUsd(params.planId, params.billingCycle);
  const txHash = await sha256Hex(cleanTx.toLowerCase());

  const paymentRef = doc(collection(db, 'attacksurface_payments'));
  const claimRef = doc(db, 'attacksurface_tx_claims', txHash);
  const cleanNotes = (params.notes || '').trim().slice(0, 400);

  const batch = writeBatch(db);
  batch.set(claimRef, {
    ownerId: params.uid,
    paymentId: paymentRef.id,
    transactionId: cleanTx,
    createdAt: serverTimestamp(),
  });
  batch.set(paymentRef, {
    ownerId: params.uid,
    userEmail: cleanEmail,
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

  try {
    await batch.commit();
  } catch (err) {
    const code = getFirestoreErrorCode(err);
    if (code === 'permission-denied' || code === 'already-exists') {
      throw new Error(
        'This Airtm Transaction ID was already submitted or requires a verified account email.',
      );
    }
    throw new Error(formatReadableError(err));
  }

  await writeAttackSurfaceAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'attacksurface_payment_submitted',
    targetResource: `payment/${paymentRef.id}`,
    details: `Submitted ${params.planId} (${params.billingCycle}) $${amountUsd} USD via Airtm.`,
  });

  return {
    id: paymentRef.id,
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: params.planId,
    billingCycle: params.billingCycle,
    amountUsd,
    receiverEmail: AIRTM_RECEIVER_EMAIL,
    transactionId: cleanTx,
    txHash,
    notes: cleanNotes || undefined,
    status: 'pending_verification',
    createdAt: null,
    updatedAt: null,
  };
}

export async function listUserAttackSurfacePayments(
  uid: string,
  maxItems = 50,
): Promise<AttackSurfacePaymentDoc[]> {
  try {
    const q = query(
      collection(db, 'attacksurface_payments'),
      where('ownerId', '==', uid),
      limit(clampQueryLimit(maxItems)),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AttackSurfacePaymentDoc, 'id'>) })),
    );
  } catch (err) {
    if (isFirestoreOfflineError(err) || isMissingIndexError(err)) return [];
    throw new Error(formatReadableError(err));
  }
}

export async function saveAttackSurfaceScan(params: {
  uid: string;
  email: string;
  scan: AttackSurfaceScanResult;
}): Promise<AttackSurfaceSavedScanDoc> {
  const cleanDomain = normalizeEasDomain(params.scan.rootDomain);
  const scanRef = doc(collection(db, 'attacksurface_scans'));
  const payload = {
    ownerId: params.uid,
    rootDomain: cleanDomain,
    overallRiskScore: Math.round(params.scan.overallRiskScore),
    riskGrade: params.scan.riskGrade,
    assetCount: params.scan.assets.length,
    criticalCount: params.scan.severityCounts.critical,
    highCount: params.scan.severityCounts.high,
    shadowItCount: params.scan.shadowItCount,
    expiringCertsCount: params.scan.expiringCertsCount,
    createdAt: serverTimestamp(),
  };

  await setDoc(scanRef, payload);

  await writeAttackSurfaceAuditLog({
    ownerId: params.uid,
    actorEmail: params.email,
    eventType: 'attacksurface_scan_completed',
    targetResource: cleanDomain,
    details: `Discovered ${params.scan.assets.length} assets (score ${params.scan.overallRiskScore}/100, ${params.scan.severityCounts.critical} critical).`,
  });

  return {
    id: scanRef.id,
    ...payload,
    createdAt: null,
  };
}

export async function deleteAttackSurfaceScan(scanId: string): Promise<void> {
  await deleteDoc(doc(db, 'attacksurface_scans', scanId));
}

export function subscribeUserAttackSurfaceScans(
  uid: string,
  onData: (items: AttackSurfaceSavedScanDoc[]) => void,
): Unsubscribe {
  const q = query(
    collection(db, 'attacksurface_scans'),
    where('ownerId', '==', uid),
    limit(50),
  );
  return onSnapshot(
    q,
    (snap) => {
      const items = sortByCreatedAtDesc(
        snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AttackSurfaceSavedScanDoc, 'id'>) })),
      );
      onData(items);
    },
    (err) => {
      if (!isFirestoreOfflineError(err)) {
        console.warn('AttackSurface scans subscription error:', formatReadableError(err));
      }
      onData([]);
    },
  );
}

export function subscribeUserAttackSurfaceAuditLogs(
  uid: string,
  onData: (items: AttackSurfaceAuditLogEntry[]) => void,
): Unsubscribe {
  const q = query(
    collection(db, 'attacksurface_audit_logs'),
    where('ownerId', '==', uid),
    limit(40),
  );
  return onSnapshot(
    q,
    (snap) => {
      const raw = sortByCreatedAtDesc(
        snap.docs.map((d) => {
          const data = d.data() as {
            ownerId: string;
            actorEmail: string;
            eventType: AttackSurfaceAuditEventType;
            targetResource: string;
            details: string;
            createdAt: Timestamp | null;
          };
          return {
            id: d.id,
            ownerId: data.ownerId,
            actorEmail: data.actorEmail,
            eventType: data.eventType,
            targetResource: data.targetResource,
            details: data.details,
            createdAt: data.createdAt,
            createdAtIso: data.createdAt?.toDate
              ? data.createdAt.toDate().toISOString()
              : new Date().toISOString(),
          };
        }),
      );
      onData(raw.map(({ createdAt: _c, ...rest }) => rest));
    },
    () => onData([]),
  );
}

// ---------- Admin Management ----------

export async function adminListAttackSurfaceSubscriptions(
  maxItems = 200,
): Promise<AttackSurfaceSubDoc[]> {
  const q = query(collection(db, 'attacksurface_subscriptions'), limit(clampQueryLimit(maxItems)));
  const snap = await getDocs(q);
  return sortByCreatedAtDesc(snap.docs.map((d) => d.data() as AttackSurfaceSubDoc));
}

export async function adminListAttackSurfacePayments(
  maxItems = 200,
): Promise<AttackSurfacePaymentDoc[]> {
  const q = query(collection(db, 'attacksurface_payments'), limit(clampQueryLimit(maxItems)));
  const snap = await getDocs(q);
  return sortByCreatedAtDesc(
    snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AttackSurfacePaymentDoc, 'id'>) })),
  );
}

export async function adminReviewAttackSurfacePayment(params: {
  payment: AttackSurfacePaymentDoc;
  decision: 'approved' | 'rejected';
  adminNote?: string;
  adminEmail: string;
}): Promise<void> {
  const { payment, decision, adminEmail } = params;
  const note = (params.adminNote || '').trim().slice(0, 400);
  const payRef = doc(db, 'attacksurface_payments', payment.id);

  await updateDoc(payRef, {
    status: decision,
    ...(note ? { adminNote: note } : {}),
    reviewedBy: adminEmail,
    updatedAt: serverTimestamp(),
  });

  if (decision === 'approved') {
    const plan = ATTACK_SURFACE_PLANS[payment.planId];
    const subRef = doc(db, 'attacksurface_subscriptions', payment.ownerId);
    const existing = await getDoc(subRef);
    const periodKey = getCurrentPeriodKey();

    if (existing.exists()) {
      await updateDoc(subRef, {
        planId: payment.planId,
        billingCycle: payment.billingCycle,
        status: 'active',
        maxDomains: plan.maxDomains,
        periodKey,
        lastPaymentId: payment.id,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(subRef, {
        ownerId: payment.ownerId,
        userEmail: payment.userEmail,
        planId: payment.planId,
        billingCycle: payment.billingCycle,
        status: 'active',
        maxDomains: plan.maxDomains,
        freeTrialClaimed: false,
        periodKey,
        lastPaymentId: payment.id,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  }

  await writeAttackSurfaceAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType:
      decision === 'approved' ? 'attacksurface_payment_approved' : 'attacksurface_payment_rejected',
    targetResource: `payment/${payment.id}`,
    details: `${decision === 'approved' ? 'Approved' : 'Rejected'} ${payment.planId} (${payment.billingCycle}) $${payment.amountUsd}.${note ? ` Note: ${note}` : ''}`,
  });
}

export async function adminRefundAttackSurfacePayment(params: {
  payment: AttackSurfacePaymentDoc;
  adminNote?: string;
  adminEmail: string;
}): Promise<void> {
  const { payment, adminEmail } = params;
  const note = (params.adminNote || 'Refunded by administrator.').trim().slice(0, 400);
  await updateDoc(doc(db, 'attacksurface_payments', payment.id), {
    status: 'refunded',
    adminNote: note,
    reviewedBy: adminEmail,
    updatedAt: serverTimestamp(),
  });
  const subRef = doc(db, 'attacksurface_subscriptions', payment.ownerId);
  const subSnap = await getDoc(subRef);
  if (subSnap.exists()) {
    await updateDoc(subRef, {
      status: 'refunded',
      updatedAt: serverTimestamp(),
    });
  }
  await writeAttackSurfaceAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: 'attacksurface_payment_refunded',
    targetResource: `payment/${payment.id}`,
    details: `Refunded $${payment.amountUsd} USD. ${note}`,
  });
}

export async function adminUpdateAttackSurfaceSubscription(params: {
  sub: AttackSurfaceSubDoc;
  planId: AttackSurfacePlanId;
  billingCycle: AttackSurfaceBillingCycle;
  status: AttackSurfaceSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const plan = ATTACK_SURFACE_PLANS[params.planId];
  await updateDoc(doc(db, 'attacksurface_subscriptions', params.sub.ownerId), {
    planId: params.planId,
    billingCycle: params.billingCycle,
    status: params.status,
    maxDomains: plan.maxDomains,
    periodKey: getCurrentPeriodKey(),
    updatedAt: serverTimestamp(),
  });
  await writeAttackSurfaceAuditLog({
    ownerId: params.sub.ownerId,
    actorEmail: params.adminEmail,
    eventType: 'attacksurface_subscription_updated',
    targetResource: `sub/${params.sub.ownerId}`,
    details: `Admin set plan=${params.planId}, cycle=${params.billingCycle}, status=${params.status}.`,
  });
}

export async function getAuthBearerHeader(): Promise<Record<string, string>> {
  const current = auth.currentUser;
  if (!current) return {};
  try {
    const token = await current.getIdToken();
    return { Authorization: `Bearer ${token}` };
  } catch {
    return {};
  }
}
