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
  WEBGUARD_PLANS,
  createDefaultWebGuardRules,
  getWebGuardAmountUsd,
  normalizeDomainInput,
  type WebGuardAuditEventType,
  type WebGuardAuditLogEntry,
  type WebGuardBillingCycle,
  type WebGuardMitigationRules,
  type WebGuardPaymentStatus,
  type WebGuardPlanId,
  type WebGuardSubscriptionStatus,
} from '../../shared/webGuard';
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

export interface WebGuardSubDoc {
  ownerId: string;
  userEmail: string;
  planId: WebGuardPlanId;
  billingCycle: WebGuardBillingCycle;
  status: WebGuardSubscriptionStatus;
  maxDomains: number;
  monthlyRequestLimit: number;
  maxSeats: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface WebGuardPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: Exclude<WebGuardPlanId, 'free'>;
  billingCycle: WebGuardBillingCycle;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: WebGuardPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface WebGuardDomainDoc {
  id: string;
  ownerId: string;
  domain: string;
  mode: 'cname' | 'cloudflare' | 'nginx';
  sslStatus: 'active' | 'pending_dns';
  firewallStatus: 'protected' | 'monitoring';
  createdAt: Timestamp | null;
}

export interface WebGuardTrialEligibility {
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

export async function writeWebGuardAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: WebGuardAuditEventType;
  targetResource: string;
  details: string;
}): Promise<WebGuardAuditLogEntry | null> {
  const actorEmail = normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254);
  const targetResource = params.targetResource.slice(0, 200);
  const details = params.details.slice(0, 800);
  const ref = doc(collection(db, 'webguard_audit_logs'));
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

export function subscribeWebGuardAuditLogs(
  ownerId: string,
  onData: (entries: WebGuardAuditLogEntry[]) => void,
  maxItems = 30,
): Unsubscribe {
  const q = query(
    collection(db, 'webguard_audit_logs'),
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
          eventType: WebGuardAuditEventType;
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

export async function getWebGuardSubscription(uid: string): Promise<WebGuardSubDoc | null> {
  const ref = doc(db, 'webguard_subscriptions', uid);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) return null;
    return snap.data() as WebGuardSubDoc;
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, `webguard_subscriptions/${uid}`);
  }
}

export async function checkWebGuardTrialEligibility(
  uid: string,
  email: string,
): Promise<WebGuardTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  const emailHash = cleanEmail ? await sha256Hex(cleanEmail) : '';
  try {
    const [uidSnap, emailSnap] = await Promise.all([
      getDoc(doc(db, 'webguard_trial_claims', uid)).catch(() => null),
      emailHash ? getDoc(doc(db, 'webguard_email_claims', emailHash)).catch(() => null) : null,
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

export async function claimWebGuardFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<WebGuardSubDoc> {
  const cleanEmail = normalizeEmail(params.email);
  if (!params.uid || !cleanEmail) {
    throw new Error('Please sign in to activate your one-time WebGuard AI Free plan.');
  }

  const freePlan = WEBGUARD_PLANS.free;
  const emailHash = await sha256Hex(cleanEmail);
  const periodKey = getCurrentPeriodKey();

  const subRef = doc(db, 'webguard_subscriptions', params.uid);
  const existingSub = await getDoc(subRef).catch(() => null);
  if (existingSub?.exists()) {
    const data = existingSub.data() as WebGuardSubDoc;
    if (data.freeTrialClaimed) {
      throw new Error(
        'The one-time WebGuard AI Free plan has already been claimed by this account. Upgrade to Starter, Professional, or Enterprise to continue.',
      );
    }
    return data;
  }

  const eligibility = await checkWebGuardTrialEligibility(params.uid, cleanEmail);
  if (!eligibility.eligible) {
    throw new Error(
      eligibility.reason === 'email_already_claimed'
        ? 'This email address has already claimed the one-time WebGuard AI Free plan.'
        : 'This user account has already claimed the one-time WebGuard AI Free plan.',
    );
  }

  const payload = {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: 'free' as WebGuardPlanId,
    billingCycle: 'monthly' as WebGuardBillingCycle,
    status: 'active' as WebGuardSubscriptionStatus,
    maxDomains: freePlan.maxDomains,
    monthlyRequestLimit: freePlan.monthlyRequestLimit,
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
    batch.set(doc(db, 'webguard_trial_claims', params.uid), {
      ownerId: params.uid,
      email: cleanEmail,
      emailHash,
      claimedAt: serverTimestamp(),
    });
    batch.set(doc(db, 'webguard_email_claims', emailHash), {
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
        'The one-time WebGuard AI Free plan has already been claimed by this account or email address.',
      );
    }
    throw new Error(formatReadableError(err, 'Failed to claim WebGuard AI Free plan.'));
  }

  void writeWebGuardAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'webguard_free_trial_claimed',
    targetResource: `webguard_subscriptions/${params.uid}`,
    details: 'Claimed one-time WebGuard AI Free plan (1 website, 50,000 requests/mo).',
  });

  return {
    ...payload,
    createdAt: null,
    updatedAt: null,
  };
}

export async function submitWebGuardPayment(params: {
  uid: string;
  email: string;
  planId: Exclude<WebGuardPlanId, 'free'>;
  billingCycle: WebGuardBillingCycle;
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

  const plan = WEBGUARD_PLANS[params.planId];
  const amountUsd = getWebGuardAmountUsd(params.planId, params.billingCycle);
  const txHash = await sha256Hex(cleanTx.toLowerCase());
  const claimRef = doc(db, 'webguard_tx_claims', txHash);
  const payRef = doc(collection(db, 'webguard_payments'));

  const existingClaim = await getDoc(claimRef).catch(() => null);
  if (existingClaim?.exists()) {
    throw new Error(
      `Duplicate Transaction ID: "${cleanTx}" has already been submitted for WebGuard AI.`,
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
    throw new Error(formatReadableError(err, 'Failed to submit WebGuard AI payment.'));
  }

  void writeWebGuardAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'webguard_payment_submitted',
    targetResource: `webguard_payments/${payRef.id}`,
    details: `Submitted Airtm TX ${cleanTx} for WebGuard AI ${plan.name} (${params.billingCycle}, $${amountUsd} USD).`,
  });

  return payRef.id;
}

export async function listUserWebGuardPayments(
  uid: string,
  maxItems = 50,
): Promise<WebGuardPaymentDoc[]> {
  try {
    const q = query(
      collection(db, 'webguard_payments'),
      where('ownerId', '==', uid),
      limit(clampQueryLimit(maxItems, 100)),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<WebGuardPaymentDoc, 'id'>) })),
    );
  } catch (err) {
    if (isMissingIndexError(err)) return [];
    handleFirestoreError(err, OperationType.LIST, 'webguard_payments');
  }
}

export async function loadWebGuardRules(ownerId: string): Promise<WebGuardMitigationRules> {
  try {
    const snap = await getDoc(doc(db, 'webguard_rules', ownerId));
    if (!snap.exists()) return createDefaultWebGuardRules();
    const d = snap.data() as { rules?: WebGuardMitigationRules };
    return d.rules || createDefaultWebGuardRules();
  } catch {
    return createDefaultWebGuardRules();
  }
}

export async function saveWebGuardRules(params: {
  ownerId: string;
  actorEmail: string;
  rules: WebGuardMitigationRules;
  eventType?: WebGuardAuditEventType;
  details?: string;
}): Promise<void> {
  await setDoc(doc(db, 'webguard_rules', params.ownerId), {
    ownerId: params.ownerId,
    rules: {
      jsChallenge: params.rules.jsChallenge,
      rateLimiting: params.rules.rateLimiting,
      geoBlocking: params.rules.geoBlocking,
      blockedCountries: params.rules.blockedCountries.slice(0, 25),
      bannedIps: params.rules.bannedIps.slice(0, 50),
      whitelistedIps: params.rules.whitelistedIps.slice(0, 50),
    },
    updatedAt: serverTimestamp(),
  });
  void writeWebGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: params.eventType || 'webguard_rule_toggled',
    targetResource: `webguard_rules/${params.ownerId}`,
    details: params.details || 'Updated WebGuard AI WAF mitigation & IP access rules.',
  });
}

export async function listWebGuardDomains(ownerId: string): Promise<WebGuardDomainDoc[]> {
  try {
    const q = query(
      collection(db, 'webguard_domains'),
      where('ownerId', '==', ownerId),
      limit(50),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<WebGuardDomainDoc, 'id'>) })),
    );
  } catch {
    return [];
  }
}

export async function addWebGuardDomain(params: {
  ownerId: string;
  actorEmail: string;
  domain: string;
  mode: WebGuardDomainDoc['mode'];
}): Promise<WebGuardDomainDoc> {
  const cleanDomain = normalizeDomainInput(params.domain);
  const ref = doc(collection(db, 'webguard_domains'));
  const payload = {
    ownerId: params.ownerId,
    domain: cleanDomain,
    mode: params.mode,
    sslStatus: 'active' as const,
    firewallStatus: 'protected' as const,
    createdAt: serverTimestamp(),
  };
  await setDoc(ref, payload);
  void writeWebGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: 'webguard_domain_onboarded',
    targetResource: cleanDomain,
    details: `Onboarded ${cleanDomain} via ${params.mode.toUpperCase()} WAF integration.`,
  });
  return {
    id: ref.id,
    ownerId: params.ownerId,
    domain: cleanDomain,
    mode: params.mode,
    sslStatus: 'active',
    firewallStatus: 'protected',
    createdAt: null,
  };
}

export async function removeWebGuardDomain(params: {
  id: string;
  ownerId: string;
  actorEmail: string;
  domain: string;
}): Promise<void> {
  await deleteDoc(doc(db, 'webguard_domains', params.id));
  void writeWebGuardAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: 'webguard_domain_removed',
    targetResource: params.domain,
    details: `Removed domain ${params.domain} from WebGuard AI protection.`,
  });
}

// ---------- Admin Actions ----------

export async function adminListWebGuardSubscriptions(maxItems = 200): Promise<WebGuardSubDoc[]> {
  try {
    const q = query(collection(db, 'webguard_subscriptions'), limit(clampQueryLimit(maxItems, 500)));
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(snap.docs.map((d) => d.data() as WebGuardSubDoc));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'webguard_subscriptions');
  }
}

export async function adminListWebGuardPayments(maxItems = 200): Promise<WebGuardPaymentDoc[]> {
  try {
    const q = query(collection(db, 'webguard_payments'), limit(clampQueryLimit(maxItems, 500)));
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<WebGuardPaymentDoc, 'id'>) })),
    );
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'webguard_payments');
  }
}

export async function adminReviewWebGuardPayment(params: {
  payment: WebGuardPaymentDoc;
  decision: 'approved' | 'rejected';
  adminEmail: string;
  adminNote?: string;
}): Promise<void> {
  const { payment, decision, adminEmail } = params;
  const note = (params.adminNote || '').trim().slice(0, 400);
  const payRef = doc(db, 'webguard_payments', payment.id);
  const subRef = doc(db, 'webguard_subscriptions', payment.ownerId);

  const payUpdate: Record<string, unknown> = {
    status: decision,
    reviewedBy: normalizeEmail(adminEmail),
    updatedAt: serverTimestamp(),
  };
  if (note) payUpdate.adminNote = note;

  if (decision === 'approved') {
    const plan = WEBGUARD_PLANS[payment.planId];
    const existingSub = await getDoc(subRef).catch(() => null);
    const batch = writeBatch(db);
    batch.update(payRef, payUpdate);
    if (existingSub?.exists()) {
      batch.update(subRef, {
        planId: payment.planId,
        billingCycle: payment.billingCycle,
        status: 'active',
        maxDomains: plan.maxDomains,
        monthlyRequestLimit: plan.monthlyRequestLimit,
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
        maxDomains: plan.maxDomains,
        monthlyRequestLimit: plan.monthlyRequestLimit,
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

  void writeWebGuardAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType:
      decision === 'approved' ? 'webguard_payment_approved' : 'webguard_payment_rejected',
    targetResource: `webguard_payments/${payment.id}`,
    details: `${decision === 'approved' ? 'Approved' : 'Rejected'} Airtm TX ${payment.transactionId} (${payment.planId}, $${payment.amountUsd} USD).`,
  });
}

export async function adminRefundWebGuardPayment(params: {
  payment: WebGuardPaymentDoc;
  adminEmail: string;
  adminNote?: string;
}): Promise<void> {
  const { payment, adminEmail } = params;
  const note = (params.adminNote || 'Refunded by administrator.').trim().slice(0, 400);
  const batch = writeBatch(db);
  batch.update(doc(db, 'webguard_payments', payment.id), {
    status: 'refunded',
    reviewedBy: normalizeEmail(adminEmail),
    adminNote: note,
    updatedAt: serverTimestamp(),
  });
  const subRef = doc(db, 'webguard_subscriptions', payment.ownerId);
  const subSnap = await getDoc(subRef).catch(() => null);
  if (subSnap?.exists()) {
    batch.update(subRef, { status: 'refunded', updatedAt: serverTimestamp() });
  }
  await batch.commit();

  void writeWebGuardAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: 'webguard_payment_refunded',
    targetResource: `webguard_payments/${payment.id}`,
    details: `Refunded Airtm TX ${payment.transactionId} ($${payment.amountUsd} USD).`,
  });
}

export async function adminUpdateWebGuardSubscription(params: {
  sub: WebGuardSubDoc;
  planId: WebGuardPlanId;
  billingCycle: WebGuardBillingCycle;
  status: WebGuardSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const plan = WEBGUARD_PLANS[params.planId];
  await updateDoc(doc(db, 'webguard_subscriptions', params.sub.ownerId), {
    planId: params.planId,
    billingCycle: params.billingCycle,
    status: params.status,
    maxDomains: plan.maxDomains,
    monthlyRequestLimit: plan.monthlyRequestLimit,
    maxSeats: plan.maxSeats,
    periodKey: getCurrentPeriodKey(),
    updatedAt: serverTimestamp(),
  });
  void writeWebGuardAuditLog({
    ownerId: params.sub.ownerId,
    actorEmail: params.adminEmail,
    eventType: 'webguard_subscription_updated',
    targetResource: `webguard_subscriptions/${params.sub.ownerId}`,
    details: `Updated WebGuard AI subscription to ${plan.name} (${params.billingCycle}, ${params.status}).`,
  });
}
