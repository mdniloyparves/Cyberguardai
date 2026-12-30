import {
  collection,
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
  BOTBLOCKER_MAX_CUSTOM_RULES,
  BOTBLOCKER_PLANS,
  createDefaultBotBlockerRules,
  createDefaultBotBlockerWebhookConfig,
  createSeedCustomRules,
  generateBotBlockerKeyPrefix,
  getBotBlockerAmountUsd,
  type BotBlockerAuditEventType,
  type BotBlockerAuditLogEntry,
  type BotBlockerBillingCycle,
  type BotBlockerCustomRule,
  type BotBlockerPaymentStatus,
  type BotBlockerPlanId,
  type BotBlockerRules,
  type BotBlockerSubscriptionStatus,
  type BotBlockerWebhookConfig,
} from '../../shared/botBlocker';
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

export interface BotBlockerSubDoc {
  ownerId: string;
  userEmail: string;
  planId: BotBlockerPlanId;
  billingCycle: BotBlockerBillingCycle;
  status: BotBlockerSubscriptionStatus;
  monthlyRequestLimit: number;
  maxDomains: number;
  freeTrialClaimed: boolean;
  freeTrialEmailHash?: string;
  periodKey: string;
  lastPaymentId?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface BotBlockerPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: Exclude<BotBlockerPlanId, 'free'>;
  billingCycle: BotBlockerBillingCycle;
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: BotBlockerPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface BotBlockerApiKeyDoc {
  id: string;
  ownerId: string;
  label: string;
  domain: string;
  keyPrefix: string;
  keyHash: string;
  status: 'active' | 'revoked';
  createdAt: Timestamp | null;
}

export interface BotBlockerTrialEligibility {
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

export async function writeBotBlockerAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: BotBlockerAuditEventType;
  targetResource: string;
  details: string;
}): Promise<BotBlockerAuditLogEntry | null> {
  const actorEmail = normalizeEmail(params.actorEmail || 'unknown@cyberguard.local').slice(0, 254);
  const targetResource = params.targetResource.slice(0, 200);
  const details = params.details.slice(0, 800);
  const logRef = doc(collection(db, 'botblocker_audit_logs'));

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
    console.warn('BotBlocker audit log skipped:', formatReadableError(err));
    return null;
  }
}

export async function getBotBlockerSubscription(uid: string): Promise<BotBlockerSubDoc | null> {
  try {
    const snap = await getDoc(doc(db, 'botblocker_subscriptions', uid));
    if (!snap.exists()) return null;
    return snap.data() as BotBlockerSubDoc;
  } catch (err) {
    if (isFirestoreOfflineError(err)) return null;
    handleFirestoreError(err, OperationType.GET, `botblocker_subscriptions/${uid}`);
  }
}

export async function checkBotBlockerTrialEligibility(
  uid: string,
  email: string,
): Promise<BotBlockerTrialEligibility> {
  const cleanEmail = normalizeEmail(email);
  const emailHash = cleanEmail ? await sha256Hex(cleanEmail) : '';
  let uidClaimed = false;
  let emailClaimed = false;

  try {
    const uidSnap = await getDoc(doc(db, 'botblocker_trial_claims', uid));
    uidClaimed = uidSnap.exists();
  } catch (err) {
    if (!isFirestoreOfflineError(err) && getFirestoreErrorCode(err) !== 'permission-denied') {
      throw err;
    }
  }

  if (emailHash) {
    try {
      const emailSnap = await getDoc(doc(db, 'botblocker_email_claims', emailHash));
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

export async function claimBotBlockerFreeTrial(params: {
  uid: string;
  email: string;
}): Promise<BotBlockerSubDoc> {
  const cleanEmail = normalizeEmail(params.email);
  if (!cleanEmail || !cleanEmail.includes('@')) {
    throw new Error('A valid account email is required to claim the one-time Free plan.');
  }
  const emailHash = await sha256Hex(cleanEmail);
  const freePlan = BOTBLOCKER_PLANS.free;
  const periodKey = getCurrentPeriodKey();

  const subRef = doc(db, 'botblocker_subscriptions', params.uid);
  const trialRef = doc(db, 'botblocker_trial_claims', params.uid);
  const emailRef = doc(db, 'botblocker_email_claims', emailHash);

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
    monthlyRequestLimit: freePlan.monthlyRequestLimit,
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
        'The one-time BotBlocker AI Free plan has already been claimed for this account or email address.',
      );
    }
    throw new Error(formatReadableError(err));
  }

  await writeBotBlockerAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'botblocker_free_trial_claimed',
    targetResource: `sub/${params.uid}`,
    details: 'Claimed one-time Free plan (1,000 requests/mo, 1 protected domain).',
  });

  return {
    ownerId: params.uid,
    userEmail: cleanEmail,
    planId: 'free',
    billingCycle: 'monthly',
    status: 'active',
    monthlyRequestLimit: freePlan.monthlyRequestLimit,
    maxDomains: freePlan.maxDomains,
    freeTrialClaimed: true,
    freeTrialEmailHash: emailHash,
    periodKey,
    createdAt: null,
    updatedAt: null,
  };
}

export async function submitBotBlockerPayment(params: {
  uid: string;
  email: string;
  planId: Exclude<BotBlockerPlanId, 'free'>;
  billingCycle: BotBlockerBillingCycle;
  transactionId: string;
  notes?: string;
}): Promise<BotBlockerPaymentDoc> {
  const cleanEmail = normalizeEmail(params.email);
  const cleanTx = params.transactionId.trim();
  if (!AIRTM_TRANSACTION_ID_PATTERN.test(cleanTx)) {
    throw new Error(
      'Enter a valid Airtm Transaction ID (6–64 alphanumeric characters, dashes, or underscores).',
    );
  }
  const amountUsd = getBotBlockerAmountUsd(params.planId, params.billingCycle);
  const txHash = await sha256Hex(cleanTx.toLowerCase());
  const cleanNotes = (params.notes || '').trim().slice(0, 400);

  const paymentRef = doc(collection(db, 'botblocker_payments'));
  const claimRef = doc(db, 'botblocker_tx_claims', txHash);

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

  await writeBotBlockerAuditLog({
    ownerId: params.uid,
    actorEmail: cleanEmail,
    eventType: 'botblocker_payment_submitted',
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

export async function listUserBotBlockerPayments(
  uid: string,
  maxItems = 50,
): Promise<BotBlockerPaymentDoc[]> {
  try {
    const q = query(
      collection(db, 'botblocker_payments'),
      where('ownerId', '==', uid),
      limit(clampQueryLimit(maxItems)),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<BotBlockerPaymentDoc, 'id'>) })),
    );
  } catch (err) {
    if (isFirestoreOfflineError(err) || isMissingIndexError(err)) return [];
    throw new Error(formatReadableError(err));
  }
}

export interface BotBlockerRuleConfig {
  rules: BotBlockerRules;
  customRules: BotBlockerCustomRule[];
  webhookConfig: BotBlockerWebhookConfig;
}

export async function getBotBlockerRuleConfig(uid: string): Promise<BotBlockerRuleConfig> {
  try {
    const snap = await getDoc(doc(db, 'botblocker_rules', uid));
    if (!snap.exists()) {
      return {
        rules: createDefaultBotBlockerRules(),
        customRules: createSeedCustomRules(),
        webhookConfig: createDefaultBotBlockerWebhookConfig(),
      };
    }
    const data = snap.data() as {
      rules?: Partial<BotBlockerRules>;
      customRules?: BotBlockerCustomRule[];
      webhookConfig?: Partial<BotBlockerWebhookConfig>;
    };
    const defaultWh = createDefaultBotBlockerWebhookConfig();
    return {
      rules: {
        ...createDefaultBotBlockerRules(),
        ...(data.rules || {}),
      },
      customRules: Array.isArray(data.customRules)
        ? data.customRules.slice(0, BOTBLOCKER_MAX_CUSTOM_RULES)
        : createSeedCustomRules(),
      webhookConfig: {
        ...defaultWh,
        ...(data.webhookConfig || {}),
        events: Array.isArray(data.webhookConfig?.events)
          ? data.webhookConfig!.events.slice(0, 4)
          : defaultWh.events,
      },
    };
  } catch {
    return {
      rules: createDefaultBotBlockerRules(),
      customRules: createSeedCustomRules(),
      webhookConfig: createDefaultBotBlockerWebhookConfig(),
    };
  }
}

export async function getBotBlockerRules(uid: string): Promise<BotBlockerRules> {
  const config = await getBotBlockerRuleConfig(uid);
  return config.rules;
}

export async function saveBotBlockerRules(params: {
  uid: string;
  email: string;
  rules: BotBlockerRules;
  customRules?: BotBlockerCustomRule[];
  webhookConfig?: BotBlockerWebhookConfig;
  changedLabel: string;
  auditEvent?:
    | 'botblocker_rule_toggled'
    | 'botblocker_custom_rule_saved'
    | 'botblocker_custom_rule_deleted'
    | 'botblocker_webhook_saved';
  auditDetails?: string;
}): Promise<void> {
  const payload: Record<string, unknown> = {
    ownerId: params.uid,
    rules: params.rules,
    updatedAt: serverTimestamp(),
  };
  if (params.customRules) {
    payload.customRules = params.customRules.slice(0, BOTBLOCKER_MAX_CUSTOM_RULES);
  }
  if (params.webhookConfig) {
    const digestVal = params.webhookConfig.digestInterval;
    payload.webhookConfig = {
      enabled: Boolean(params.webhookConfig.enabled),
      provider: params.webhookConfig.provider === 'discord' ? 'discord' : 'slack',
      url: String(params.webhookConfig.url || '').trim().slice(0, 400),
      channelLabel: String(params.webhookConfig.channelLabel || '').trim().slice(0, 60),
      minThreatScore: Math.max(50, Math.min(100, Math.round(params.webhookConfig.minThreatScore || 80))),
      autoDispatch: Boolean(params.webhookConfig.autoDispatch),
      events: (params.webhookConfig.events || []).slice(0, 4),
      mentionTag: params.webhookConfig.mentionTag || 'none',
      maxAlertsPerHour: Math.max(
        1,
        Math.min(120, Math.round(params.webhookConfig.maxAlertsPerHour ?? 12)),
      ),
      digestInterval:
        digestVal === '15m' || digestVal === 'hourly' || digestVal === 'daily'
          ? digestVal
          : 'realtime',
      dedupeWindowMinutes: Math.max(
        0,
        Math.min(60, Math.round(params.webhookConfig.dedupeWindowMinutes ?? 5)),
      ),
      quietHoursEnabled: Boolean(params.webhookConfig.quietHoursEnabled),
      quietHoursStart: String(params.webhookConfig.quietHoursStart || '22:00').slice(0, 5),
      quietHoursEnd: String(params.webhookConfig.quietHoursEnd || '07:00').slice(0, 5),
    };
  }
  await setDoc(doc(db, 'botblocker_rules', params.uid), payload);
  await writeBotBlockerAuditLog({
    ownerId: params.uid,
    actorEmail: params.email,
    eventType: params.auditEvent || 'botblocker_rule_toggled',
    targetResource: params.changedLabel,
    details: params.auditDetails || `Updated behavioral protection rule: ${params.changedLabel}.`,
  });
}

export async function saveBotBlockerApiKeyRecord(params: {
  uid: string;
  email: string;
  label: string;
  domain: string;
  rawKey: string;
}): Promise<BotBlockerApiKeyDoc> {
  const keyHash = await sha256Hex(params.rawKey);
  const keyPrefix = generateBotBlockerKeyPrefix(params.rawKey);
  const ref = doc(collection(db, 'botblocker_api_keys'));
  const cleanLabel = (params.label || 'Production Site Key').trim().slice(0, 80);
  const cleanDomain = (params.domain || 'app.example.com').trim().slice(0, 200);

  await setDoc(ref, {
    ownerId: params.uid,
    label: cleanLabel,
    domain: cleanDomain,
    keyPrefix,
    keyHash,
    status: 'active',
    createdAt: serverTimestamp(),
  });

  await writeBotBlockerAuditLog({
    ownerId: params.uid,
    actorEmail: params.email,
    eventType: 'botblocker_api_key_generated',
    targetResource: cleanDomain,
    details: `Created BotBlocker JS sensor key (${keyPrefix}) for ${cleanDomain}.`,
  });

  return {
    id: ref.id,
    ownerId: params.uid,
    label: cleanLabel,
    domain: cleanDomain,
    keyPrefix,
    keyHash,
    status: 'active',
    createdAt: null,
  };
}

export async function revokeBotBlockerApiKey(params: {
  uid: string;
  email: string;
  keyId: string;
  keyPrefix: string;
}): Promise<void> {
  await updateDoc(doc(db, 'botblocker_api_keys', params.keyId), {
    status: 'revoked',
  });
  await writeBotBlockerAuditLog({
    ownerId: params.uid,
    actorEmail: params.email,
    eventType: 'botblocker_api_key_revoked',
    targetResource: params.keyPrefix,
    details: `Revoked BotBlocker JS sensor key ${params.keyPrefix}.`,
  });
}

export function subscribeUserBotBlockerApiKeys(
  uid: string,
  onData: (items: BotBlockerApiKeyDoc[]) => void,
): Unsubscribe {
  const q = query(
    collection(db, 'botblocker_api_keys'),
    where('ownerId', '==', uid),
    limit(25),
  );
  return onSnapshot(
    q,
    (snap) => {
      onData(
        sortByCreatedAtDesc(
          snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<BotBlockerApiKeyDoc, 'id'>) })),
        ),
      );
    },
    () => onData([]),
  );
}

// ---------- Admin Actions ----------

export async function adminListBotBlockerSubscriptions(maxItems = 200): Promise<BotBlockerSubDoc[]> {
  const q = query(collection(db, 'botblocker_subscriptions'), limit(clampQueryLimit(maxItems)));
  const snap = await getDocs(q);
  return sortByCreatedAtDesc(snap.docs.map((d) => d.data() as BotBlockerSubDoc));
}

export async function adminListBotBlockerPayments(maxItems = 200): Promise<BotBlockerPaymentDoc[]> {
  const q = query(collection(db, 'botblocker_payments'), limit(clampQueryLimit(maxItems)));
  const snap = await getDocs(q);
  return sortByCreatedAtDesc(
    snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<BotBlockerPaymentDoc, 'id'>) })),
  );
}

export async function adminReviewBotBlockerPayment(params: {
  payment: BotBlockerPaymentDoc;
  decision: 'approved' | 'rejected';
  adminNote?: string;
  adminEmail: string;
}): Promise<void> {
  const { payment, decision, adminEmail } = params;
  const note = (params.adminNote || '').trim().slice(0, 400);
  await updateDoc(doc(db, 'botblocker_payments', payment.id), {
    status: decision,
    ...(note ? { adminNote: note } : {}),
    reviewedBy: adminEmail,
    updatedAt: serverTimestamp(),
  });

  if (decision === 'approved') {
    const plan = BOTBLOCKER_PLANS[payment.planId];
    const subRef = doc(db, 'botblocker_subscriptions', payment.ownerId);
    const existing = await getDoc(subRef);
    const periodKey = getCurrentPeriodKey();

    if (existing.exists()) {
      await updateDoc(subRef, {
        planId: payment.planId,
        billingCycle: payment.billingCycle,
        status: 'active',
        monthlyRequestLimit: plan.monthlyRequestLimit,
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
        monthlyRequestLimit: plan.monthlyRequestLimit,
        maxDomains: plan.maxDomains,
        freeTrialClaimed: false,
        periodKey,
        lastPaymentId: payment.id,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  }

  await writeBotBlockerAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType:
      decision === 'approved' ? 'botblocker_payment_approved' : 'botblocker_payment_rejected',
    targetResource: `payment/${payment.id}`,
    details: `${decision === 'approved' ? 'Approved' : 'Rejected'} ${payment.planId} (${payment.billingCycle}) $${payment.amountUsd}.${note ? ` Note: ${note}` : ''}`,
  });
}

export async function adminRefundBotBlockerPayment(params: {
  payment: BotBlockerPaymentDoc;
  adminNote?: string;
  adminEmail: string;
}): Promise<void> {
  const { payment, adminEmail } = params;
  const note = (params.adminNote || 'Refunded by administrator.').trim().slice(0, 400);
  await updateDoc(doc(db, 'botblocker_payments', payment.id), {
    status: 'refunded',
    adminNote: note,
    reviewedBy: adminEmail,
    updatedAt: serverTimestamp(),
  });
  const subRef = doc(db, 'botblocker_subscriptions', payment.ownerId);
  const subSnap = await getDoc(subRef);
  if (subSnap.exists()) {
    await updateDoc(subRef, {
      status: 'refunded',
      updatedAt: serverTimestamp(),
    });
  }
  await writeBotBlockerAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: 'botblocker_payment_refunded',
    targetResource: `payment/${payment.id}`,
    details: `Refunded $${payment.amountUsd} USD. ${note}`,
  });
}

export async function adminUpdateBotBlockerSubscription(params: {
  sub: BotBlockerSubDoc;
  planId: BotBlockerPlanId;
  billingCycle: BotBlockerBillingCycle;
  status: BotBlockerSubscriptionStatus;
  adminEmail: string;
}): Promise<void> {
  const plan = BOTBLOCKER_PLANS[params.planId];
  await updateDoc(doc(db, 'botblocker_subscriptions', params.sub.ownerId), {
    planId: params.planId,
    billingCycle: params.billingCycle,
    status: params.status,
    monthlyRequestLimit: plan.monthlyRequestLimit,
    maxDomains: plan.maxDomains,
    periodKey: getCurrentPeriodKey(),
    updatedAt: serverTimestamp(),
  });
  await writeBotBlockerAuditLog({
    ownerId: params.sub.ownerId,
    actorEmail: params.adminEmail,
    eventType: 'botblocker_subscription_updated',
    targetResource: `sub/${params.sub.ownerId}`,
    details: `Admin set plan=${params.planId}, cycle=${params.billingCycle}, status=${params.status}.`,
  });
}

export async function getBotBlockerAuthHeader(): Promise<Record<string, string>> {
  const current = auth.currentUser;
  if (!current) return {};
  try {
    const token = await current.getIdToken();
    return { Authorization: `Bearer ${token}` };
  } catch {
    return {};
  }
}
