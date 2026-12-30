import {
  collection,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import {
  createDefaultDarkWebAlertChannels,
  createSeedWatchlist,
  DARKWEB_PLANS,
  getDarkWebAmountUsd,
  type DarkWebAlertChannels,
  type DarkWebAuditEventType,
  type DarkWebAuditLogEntry,
  type DarkWebBillingCycle,
  type DarkWebPaymentStatus,
  type DarkWebPlanId,
  type DarkWebSubscriptionStatus,
  type DarkWebWatchItem,
} from '../../shared/darkWeb';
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

export interface DarkWebSubDoc {
  ownerId: string;
  userEmail: string;
  planId: DarkWebPlanId;
  billingCycle: DarkWebBillingCycle;
  status: DarkWebSubscriptionStatus;
  maxDomains: number;
  maxEmails: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface DarkWebPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: Exclude<DarkWebPlanId, 'free'>;
  billingCycle: DarkWebBillingCycle;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: DarkWebPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface DarkWebTrialEligibility {
  eligible: boolean;
  reason: 'available' | 'uid_already_claimed' | 'email_already_claimed';
  uidClaimed: boolean;
  emailClaimed: boolean;
}

export interface DarkWebWatchlistConfig {
  items: DarkWebWatchItem[];
  alertChannels: DarkWebAlertChannels;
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

export async function writeDarkWebAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: DarkWebAuditEventType;
  targetResource: string;
  details: string;
}): Promise<DarkWebAuditLogEntry | null> {
  const actorEmail = normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254);
  const targetResource = params.targetResource.slice(0, 200);
  const details = params.details.slice(0, 800);
  const logRef = doc(collection(db, 'darkweb_audit_logs'));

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
    console.warn('DarkWeb audit log skipped:', formatReadableError(err));
    return null;
  }
}

export async function getDarkWebSubscription(uid: string): Promise<DarkWebSubDoc | null> {
  try {
    const snap = await getDoc(doc(db, 'darkweb_subscriptions', uid));
    if (!snap.exists()) return null;
    return snap.data() as DarkWebSubDoc;
  } catch (err) {
    if (isFirestoreOfflineError(err)) return null;
    handleFirestoreError(err, OperationType.GET, `darkweb_subscriptions/${uid}`);
  }
}

export async function checkDarkWebTrialEligibility(
  uid: string,
  email: string,
): Promise<DarkWebTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  const emailHash = cleanEmail ? await sha256Hex(cleanEmail) : '';
  let uidClaimed = false;
  let emailClaimed = false;

  try {
    const uidSnap = await getDoc(doc(db, 'darkweb_trial_claims', uid));
    uidClaimed = uidSnap.exists();
  } catch (err) {
    if (!isFirestoreOfflineError(err) && getFirestoreErrorCode(err) !== 'permission-denied') {
      throw err;
    }
  }

  if (emailHash) {
    try {
      const emailSnap = await getDoc(doc(db, 'darkweb_email_claims', emailHash));
      emailClaimed = emailSnap.exists();
    } catch (err) {
      if (!isFirestoreOfflineError(err) && getFirestoreErrorCode(err) !== 'permission-denied') {
        throw err;
      }
    }
  }

  if (uidClaimed) return { eligible: false, reason: 'uid_already_claimed', uidClaimed, emailClaimed };
  if (emailClaimed) return { eligible: false, reason: 'email_already_claimed', uidClaimed, emailClaimed };
  return { eligible: true, reason: 'available', uidClaimed, emailClaimed };
}

export async function claimDarkWebFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<DarkWebSubDoc> {
  const cleanEmail = normalizeEmail(params.email);
  if (!cleanEmail || !cleanEmail.includes('@')) {
    throw new Error('A valid account email is required to claim the one-time Free plan.');
  }
  const emailHash = await sha256Hex(cleanEmail);
  const freePlan = DARKWEB_PLANS.free;
  const periodKey = getCurrentPeriodKey();

  const subRef = doc(db, 'darkweb_subscriptions', params.uid);
  const trialRef = doc(db, 'darkweb_trial_claims', params.uid);
  const emailRef = doc(db, 'darkweb_email_claims', emailHash);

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
    maxEmails: freePlan.maxEmails,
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
        'The one-time DarkWeb Watchdog Free plan has already been claimed for this account or email address.',
      );
    }
    throw new Error(formatReadableError(err));
  }

  await writeDarkWebAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'darkweb_free_trial_claimed',
    targetResource: `sub/${params.uid}`,
    details: 'Claimed one-time Free plan (3 one-time email checks, 1 monitored email).',
  });

  return {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: 'free',
    billingCycle: 'monthly',
    status: 'active',
    maxDomains: freePlan.maxDomains,
    maxEmails: freePlan.maxEmails,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: null,
    updatedAt: null,
  };
}

export async function submitDarkWebPayment(params: {
  uid: string;
  email: string;
  planId: Exclude<DarkWebPlanId, 'free'>;
  billingCycle: DarkWebBillingCycle;
  transactionId: string;
  notes?: string;
}): Promise<DarkWebPaymentDoc> {
  const cleanEmail = normalizeEmail(params.email);
  const cleanTx = params.transactionId.trim();
  if (!AIRTM_TRANSACTION_ID_PATTERN.test(cleanTx)) {
    throw new Error(
      'Enter a valid Airtm Transaction ID (6–64 alphanumeric characters, dashes, or underscores).',
    );
  }
  const amountUsd = getDarkWebAmountUsd(params.planId, params.billingCycle);
  const txHash = await sha256Hex(cleanTx.toLowerCase());
  const cleanNotes = (params.notes || '').trim().slice(0, 400);

  const paymentRef = doc(collection(db, 'darkweb_payments'));
  const claimRef = doc(db, 'darkweb_tx_claims', txHash);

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
        'This Transaction ID was already submitted or requires a verified account email.',
      );
    }
    throw new Error(formatReadableError(err));
  }

  await writeDarkWebAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'darkweb_payment_submitted',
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

export async function listUserDarkWebPayments(
  uid: string,
  maxItems = 50,
): Promise<DarkWebPaymentDoc[]> {
  try {
    const q = query(
      collection(db, 'darkweb_payments'),
      where('ownerId', '==', uid),
      limit(clampQueryLimit(maxItems)),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<DarkWebPaymentDoc, 'id'>) })),
    );
  } catch (err) {
    if (isFirestoreOfflineError(err) || isMissingIndexError(err)) return [];
    throw new Error(formatReadableError(err));
  }
}

export async function getDarkWebWatchlistConfig(uid: string): Promise<DarkWebWatchlistConfig> {
  try {
    const snap = await getDoc(doc(db, 'darkweb_watchlists', uid));
    if (!snap.exists()) {
      return {
        items: createSeedWatchlist(),
        alertChannels: createDefaultDarkWebAlertChannels(),
      };
    }
    const data = snap.data() as Partial<DarkWebWatchlistConfig>;
    return {
      items: Array.isArray(data.items) ? data.items.slice(0, 30) : createSeedWatchlist(),
      alertChannels: {
        ...createDefaultDarkWebAlertChannels(),
        ...(data.alertChannels || {}),
      },
    };
  } catch {
    return {
      items: createSeedWatchlist(),
      alertChannels: createDefaultDarkWebAlertChannels(),
    };
  }
}

export async function saveDarkWebWatchlistConfig(params: {
  uid: string;
  email: string;
  items: DarkWebWatchItem[];
  alertChannels: DarkWebAlertChannels;
  details: string;
}): Promise<void> {
  await setDoc(doc(db, 'darkweb_watchlists', params.uid), {
    ownerId: params.uid,
    items: params.items.slice(0, 30),
    alertChannels: {
      emailAlerts: Boolean(params.alertChannels.emailAlerts),
      webhookAlerts: Boolean(params.alertChannels.webhookAlerts),
      telegramAlerts: Boolean(params.alertChannels.telegramAlerts),
    },
    updatedAt: serverTimestamp(),
  });
  await writeDarkWebAuditLog({
    ownerId: params.uid,
    actorEmail: params.email,
    eventType: 'darkweb_watchlist_updated',
    targetResource: `watchlist/${params.uid}`,
    details: params.details,
  });
}

// ---------- Admin Actions ----------

export async function adminListDarkWebSubscriptions(maxItems = 200): Promise<DarkWebSubDoc[]> {
  const q = query(collection(db, 'darkweb_subscriptions'), limit(clampQueryLimit(maxItems)));
  const snap = await getDocs(q);
  return sortByCreatedAtDesc(snap.docs.map((d) => d.data() as DarkWebSubDoc));
}

export async function adminListDarkWebPayments(maxItems = 200): Promise<DarkWebPaymentDoc[]> {
  const q = query(collection(db, 'darkweb_payments'), limit(clampQueryLimit(maxItems)));
  const snap = await getDocs(q);
  return sortByCreatedAtDesc(
    snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<DarkWebPaymentDoc, 'id'>) })),
  );
}

export async function adminReviewDarkWebPayment(params: {
  payment: DarkWebPaymentDoc;
  decision: 'approved' | 'rejected';
  adminNote?: string;
  adminEmail: string;
}): Promise<void> {
  const { payment, decision, adminEmail } = params;
  const note = (params.adminNote || '').trim().slice(0, 400);
  await updateDoc(doc(db, 'darkweb_payments', payment.id), {
    status: decision,
    ...(note ? { adminNote: note } : {}),
    reviewedBy: adminEmail,
    updatedAt: serverTimestamp(),
  });

  if (decision === 'approved') {
    const plan = DARKWEB_PLANS[payment.planId];
    const subRef = doc(db, 'darkweb_subscriptions', payment.ownerId);
    const existing = await getDoc(subRef);
    const periodKey = getCurrentPeriodKey();

    if (existing.exists()) {
      await updateDoc(subRef, {
        planId: payment.planId,
        billingCycle: payment.billingCycle,
        status: 'active',
        maxDomains: plan.maxDomains,
        maxEmails: plan.maxEmails,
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
        maxEmails: plan.maxEmails,
        freeTrialClaimed: false,
        periodKey,
        lastPaymentId: payment.id,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  }

  await writeDarkWebAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: decision === 'approved' ? 'darkweb_payment_approved' : 'darkweb_payment_rejected',
    targetResource: `payment/${payment.id}`,
    details: `${decision === 'approved' ? 'Approved' : 'Rejected'} ${payment.planId} (${payment.billingCycle}) $${payment.amountUsd}.${note ? ` Note: ${note}` : ''}`,
  });
}

export async function adminRefundDarkWebPayment(params: {
  payment: DarkWebPaymentDoc;
  adminNote?: string;
  adminEmail: string;
}): Promise<void> {
  const { payment, adminEmail } = params;
  const note = (params.adminNote || 'Refunded by administrator.').trim().slice(0, 400);
  await updateDoc(doc(db, 'darkweb_payments', payment.id), {
    status: 'refunded',
    adminNote: note,
    reviewedBy: adminEmail,
    updatedAt: serverTimestamp(),
  });
  const subRef = doc(db, 'darkweb_subscriptions', payment.ownerId);
  const subSnap = await getDoc(subRef);
  if (subSnap.exists()) {
    await updateDoc(subRef, { status: 'refunded', updatedAt: serverTimestamp() });
  }
  await writeDarkWebAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: 'darkweb_payment_refunded',
    targetResource: `payment/${payment.id}`,
    details: `Refunded $${payment.amountUsd} USD. ${note}`,
  });
}

export async function adminUpdateDarkWebSubscription(params: {
  sub: DarkWebSubDoc;
  planId: DarkWebPlanId;
  billingCycle: DarkWebBillingCycle;
  status: DarkWebSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const plan = DARKWEB_PLANS[params.planId];
  await updateDoc(doc(db, 'darkweb_subscriptions', params.sub.ownerId), {
    planId: params.planId,
    billingCycle: params.billingCycle,
    status: params.status,
    maxDomains: plan.maxDomains,
    maxEmails: plan.maxEmails,
    periodKey: getCurrentPeriodKey(),
    updatedAt: serverTimestamp(),
  });
  await writeDarkWebAuditLog({
    ownerId: params.sub.ownerId,
    actorEmail: params.adminEmail,
    eventType: 'darkweb_subscription_updated',
    targetResource: `sub/${params.sub.ownerId}`,
    details: `Admin set plan=${params.planId}, cycle=${params.billingCycle}, status=${params.status}.`,
  });
}

export async function getDarkWebAuthHeader(): Promise<Record<string, string>> {
  const current = auth.currentUser;
  if (!current) return {};
  try {
    const token = await current.getIdToken();
    return { Authorization: `Bearer ${token}` };
  } catch {
    return {};
  }
}
