import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  runTransaction,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import {
  AIRTM_RECEIVER_EMAIL,
  AIRTM_TRANSACTION_ID_PATTERN,
  FIELD_LIMITS,
  SAMPLE_THREAT_INDICATORS,
  SUBSCRIPTION_PLANS,
  type AirtmPaymentStatus,
  type ContactInquiryStatus,
  type EngineStatus,
  type IndicatorFinding,
  type IndicatorType,
  type PlanId,
  type RiskLevel,
  type ScanType,
  type ThreatCategory,
  type ThreatSeverity,
  type ThreatSourceType,
  type UserRole,
} from '../../shared/types';
import {
  evaluateSubscriptionQuota,
  getCurrentPeriodKey,
} from '../../shared/scanQuotaPolicy';
import {
  auth,
  db,
  handleFirestoreError,
  isFirestoreOfflineError,
  OperationType,
} from '../lib/firebase';

export { evaluateSubscriptionQuota, getCurrentPeriodKey };

export interface UserProfileDoc {
  uid: string;
  email: string;
  displayName: string;
  organization?: string;
  jobTitle?: string;
  role: UserRole;
  plan: PlanId;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface ScanDoc {
  id: string;
  ownerId: string;
  scanType: ScanType;
  targetLabel: string;
  riskLevel: RiskLevel;
  engineStatus: EngineStatus;
  summary: string;
  isSample: boolean;
  createdAt: Timestamp | null;
}

export interface ReportDoc {
  id: string;
  ownerId: string;
  scanId: string;
  reportType: ScanType;
  title: string;
  riskLevel: RiskLevel;
  executiveSummary: string;
  findings: IndicatorFinding[] | string[];
  recommendations: string[];
  limitations: string;
  createdAt: Timestamp | null;
}

export interface ThreatIndicatorDoc {
  id: string;
  ownerId: string;
  indicatorType: IndicatorType;
  value: string;
  category: ThreatCategory;
  severity: ThreatSeverity;
  sourceType: ThreatSourceType;
  notes: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface SubscriptionDoc {
  ownerId: string;
  planId: PlanId;
  status: 'active' | 'trial_exhausted' | 'pending_provider' | 'past_due' | 'canceled' | 'refunded' | 'expired';
  monthlyScanLimit: number;
  scansUsedThisPeriod: number;
  paymentProviderConnected: boolean;
  freeTrialClaimed?: boolean;
  freeTrialEmailHash?: string;
  lastScanId?: string;
  periodKey?: string;
  currentPeriodEnd?: string | null;
  cancelAtPeriodEnd?: boolean;
  lastPaymentId?: string;
  updatedAt: Timestamp | null;
}

export interface AirtmPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: 'pro' | 'business';
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes: string;
  status: AirtmPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export interface AuditLogDoc {
  id: string;
  ownerId: string;
  actorEmail: string;
  eventType: string;
  targetResource: string;
  details: string;
  createdAt: Timestamp | null;
}

export interface UsageLogDoc {
  id: string;
  ownerId: string;
  action: string;
  scanType: string;
  resourceId: string;
  createdAt: Timestamp | null;
}

export interface ContactInquiryDoc {
  id: string;
  name: string;
  email: string;
  company: string;
  message: string;
  status?: ContactInquiryStatus;
  contentHash?: string;
  dedupKey?: string;
  spamScore?: number;
  adminNotes?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt?: Timestamp | null;
}

export function formatTimestamp(ts: Timestamp | null | undefined): string {
  if (!ts || typeof ts.toDate !== 'function') return 'Just now';
  return ts.toDate().toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export async function ensureUserProfileAndSubscription(params: {
  uid: string;
  email: string;
  displayName: string;
}): Promise<{ profile: UserProfileDoc; subscription: SubscriptionDoc }> {
  const userRef = doc(db, 'users', params.uid);
  const subRef = doc(db, 'subscriptions', params.uid);

  let profile: UserProfileDoc;
  try {
    const snap = await getDoc(userRef);
    if (snap.exists()) {
      profile = snap.data() as UserProfileDoc;
    } else {
      const safeName = (params.displayName || params.email.split('@')[0] || 'Analyst').slice(
        0,
        FIELD_LIMITS.DISPLAY_NAME_MAX,
      );
      await setDoc(userRef, {
        uid: params.uid,
        email: params.email.slice(0, 254),
        displayName: safeName,
        organization: '',
        jobTitle: '',
        role: 'user',
        plan: 'free',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      const created = await getDoc(userRef);
      profile = created.data() as UserProfileDoc;
      await writeAuditLog({
        ownerId: params.uid,
        actorEmail: params.email,
        eventType: 'account_initialized',
        targetResource: `users/${params.uid}`,
        details: 'Initial user profile created on first sign-in.',
      });
    }
  } catch (error) {
    if (isFirestoreOfflineError(error)) {
      throw new Error(
        'Firestore is currently unreachable for this project. Verify that Cloud Firestore API (firestore.googleapis.com) is enabled and the "(default)" database exists in Firebase Console.',
      );
    }
    handleFirestoreError(error, OperationType.WRITE, `users/${params.uid}`);
  }

  let subscription: SubscriptionDoc;
  try {
    const subSnap = await getDoc(subRef);
    if (subSnap.exists()) {
      subscription = subSnap.data() as SubscriptionDoc;
    } else {
      const normalizedEmail = params.email.trim().toLowerCase().slice(0, 254);
      const emailHash = normalizedEmail ? await sha256Hex(normalizedEmail) : '';
      let alreadyClaimed = !normalizedEmail || !emailHash;

      if (!alreadyClaimed) {
        try {
          const [uidClaimSnap, emailClaimSnap] = await Promise.all([
            getDoc(doc(db, 'free_trial_claims', params.uid)),
            getDoc(doc(db, 'free_trial_email_claims', emailHash)),
          ]);
          alreadyClaimed = uidClaimSnap.exists() || emailClaimSnap.exists();
        } catch {
          // Fail closed: if claim check cannot be confirmed, treat trial as already claimed.
          alreadyClaimed = true;
        }
      }

      if (!alreadyClaimed) {
        try {
          const batch = writeBatch(db);
          batch.set(doc(db, 'free_trial_claims', params.uid), {
            ownerId: params.uid,
            email: normalizedEmail,
            emailHash,
            claimedAt: serverTimestamp(),
          });
          batch.set(doc(db, 'free_trial_email_claims', emailHash), {
            ownerId: params.uid,
            email: normalizedEmail,
            emailHash,
            claimedAt: serverTimestamp(),
          });
          batch.set(subRef, {
            ownerId: params.uid,
            planId: 'free',
            status: 'active',
            monthlyScanLimit: SUBSCRIPTION_PLANS.free.monthlyScanLimit,
            scansUsedThisPeriod: 0,
            paymentProviderConnected: false,
            freeTrialClaimed: true,
            freeTrialEmailHash: emailHash,
            periodKey: getCurrentPeriodKey(),
            updatedAt: serverTimestamp(),
          });
          await batch.commit();
          await writeAuditLog({
            ownerId: params.uid,
            actorEmail: normalizedEmail,
            eventType: 'free_trial_claimed',
            targetResource: `subscriptions/${params.uid}`,
            details: 'One-time free trial granted and permanently locked to UID and email hash.',
          });
        } catch {
          // Concurrent claim or rules rejection -> enforce exhausted trial requiring Airtm upgrade.
          await setDoc(subRef, {
            ownerId: params.uid,
            planId: 'free',
            status: 'trial_exhausted',
            monthlyScanLimit: 0,
            scansUsedThisPeriod: 0,
            paymentProviderConnected: false,
            freeTrialClaimed: false,
            updatedAt: serverTimestamp(),
          });
          await writeAuditLog({
            ownerId: params.uid,
            actorEmail: normalizedEmail || params.email,
            eventType: 'free_trial_blocked_repeat',
            targetResource: `subscriptions/${params.uid}`,
            details: 'Repeat free trial blocked by UID/email lock. Paid Airtm plan required.',
          });
        }
      } else {
        await setDoc(subRef, {
          ownerId: params.uid,
          planId: 'free',
          status: 'trial_exhausted',
          monthlyScanLimit: 0,
          scansUsedThisPeriod: 0,
          paymentProviderConnected: false,
          freeTrialClaimed: false,
          updatedAt: serverTimestamp(),
        });
        await writeAuditLog({
          ownerId: params.uid,
          actorEmail: normalizedEmail || params.email,
          eventType: 'free_trial_blocked_repeat',
          targetResource: `subscriptions/${params.uid}`,
          details: 'Repeat free trial blocked (UID or email already claimed trial). Paid Airtm plan required.',
        });
      }

      const createdSub = await getDoc(subRef);
      subscription = createdSub.data() as SubscriptionDoc;
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `subscriptions/${params.uid}`);
  }

  return { profile, subscription };
}

export async function updateUserProfile(
  uid: string,
  updates: { displayName: string; organization: string; jobTitle: string },
  actorEmail: string,
): Promise<void> {
  const ref = doc(db, 'users', uid);
  try {
    await updateDoc(ref, {
      displayName: updates.displayName.trim().slice(0, FIELD_LIMITS.DISPLAY_NAME_MAX),
      organization: updates.organization.trim().slice(0, FIELD_LIMITS.ORG_MAX),
      jobTitle: updates.jobTitle.trim().slice(0, FIELD_LIMITS.TITLE_MAX),
      updatedAt: serverTimestamp(),
    });
    await writeAuditLog({
      ownerId: uid,
      actorEmail,
      eventType: 'profile_updated',
      targetResource: `users/${uid}`,
      details: 'Updated display name or organization metadata.',
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `users/${uid}`);
  }
}

export async function writeUsageLog(params: {
  ownerId: string;
  action: string;
  scanType: string;
  resourceId: string;
}): Promise<void> {
  const logRef = doc(collection(db, 'usage_logs'));
  try {
    await setDoc(logRef, {
      ownerId: params.ownerId,
      action: params.action.slice(0, 80),
      scanType: params.scanType.slice(0, 60),
      resourceId: params.resourceId.slice(0, 128),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, 'usage_logs');
  }
}

export async function writeAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: string;
  targetResource: string;
  details: string;
}): Promise<void> {
  const logRef = doc(collection(db, 'audit_logs'));
  try {
    await setDoc(logRef, {
      ownerId: params.ownerId,
      actorEmail: params.actorEmail.slice(0, 254),
      eventType: params.eventType.slice(0, 80),
      targetResource: params.targetResource.slice(0, 200),
      details: params.details.slice(0, 800),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, 'audit_logs');
  }
}

/**
 * Lightweight preflight check before invoking costly Gemini/upload endpoints.
 * Security enforcement still happens atomically inside createScanRecordAndDetail's
 * Firestore runTransaction() and firestore.rules getAfter/existsAfter locks.
 */
export async function assertScanQuotaAvailable(ownerId: string): Promise<void> {
  const subSnap = await getDoc(doc(db, 'subscriptions', ownerId));
  const sub = subSnap.exists() ? (subSnap.data() as SubscriptionDoc) : null;
  const check = evaluateSubscriptionQuota(sub);
  if (!check.allowed) {
    throw new Error(check.message);
  }
}

export async function createScanRecordAndDetail(params: {
  ownerId: string;
  actorEmail: string;
  scanType: ScanType;
  targetLabel: string;
  riskLevel: RiskLevel;
  engineStatus: EngineStatus;
  summary: string;
  detailCollection: 'deepfake_results' | 'video_analyses' | 'url_scans' | 'phishing_scans' | 'malware_scans';
  detailPayload: Record<string, unknown>;
  reportTitle: string;
  reportFindings: IndicatorFinding[] | string[];
  reportRecommendations: string[];
  reportLimitations: string;
}): Promise<{ scanId: string; reportId: string }> {
  const subRef = doc(db, 'subscriptions', params.ownerId);
  const scanRef = doc(collection(db, 'scans'));
  const scanId = scanRef.id;
  const detailRef = doc(db, params.detailCollection, scanId);
  const reportRef = doc(db, 'reports', scanId);
  const usageLogRef = doc(db, 'usage_logs', scanId);
  const auditLogRef = doc(collection(db, 'audit_logs'));

  try {
    await runTransaction(db, async (tx) => {
      // Phase 1: Atomic transactional read of current quota state
      const subSnap = await tx.get(subRef);
      const subData = subSnap.exists() ? (subSnap.data() as SubscriptionDoc) : null;
      const quotaCheck = evaluateSubscriptionQuota(subData);
      if (!quotaCheck.allowed || !subData) {
        throw new Error(`QUOTA_BLOCKED:${quotaCheck.message}`);
      }

      const nextCount = subData.scansUsedThisPeriod + 1;
      if (!Number.isInteger(nextCount) || nextCount > subData.monthlyScanLimit) {
        throw new Error(
          `QUOTA_BLOCKED:Monthly scan quota reached (${subData.scansUsedThisPeriod}/${subData.monthlyScanLimit}). Upgrade your plan via Airtm to continue scanning.`,
        );
      }

      // Phase 2: Atomic writes — all succeed together or all roll back on conflict/limit
      tx.update(subRef, {
        scansUsedThisPeriod: nextCount,
        lastScanId: scanId,
        updatedAt: serverTimestamp(),
      });

      tx.set(scanRef, {
        ownerId: params.ownerId,
        scanType: params.scanType,
        targetLabel: params.targetLabel.slice(0, FIELD_LIMITS.TARGET_LABEL_MAX),
        riskLevel: params.riskLevel,
        engineStatus: params.engineStatus,
        summary: params.summary.slice(0, FIELD_LIMITS.SUMMARY_MAX),
        isSample: false,
        createdAt: serverTimestamp(),
      });

      tx.set(detailRef, {
        ...params.detailPayload,
        ownerId: params.ownerId,
        scanId,
        createdAt: serverTimestamp(),
      });

      tx.set(reportRef, {
        ownerId: params.ownerId,
        scanId,
        reportType: params.scanType,
        title: params.reportTitle.slice(0, FIELD_LIMITS.REPORT_TITLE_MAX),
        riskLevel: params.riskLevel,
        executiveSummary: params.summary.slice(0, FIELD_LIMITS.REPORT_SUMMARY_MAX),
        findings: params.reportFindings.slice(0, FIELD_LIMITS.MAX_ARRAY_ITEMS),
        recommendations: params.reportRecommendations
          .slice(0, FIELD_LIMITS.MAX_ARRAY_ITEMS)
          .map((r) => String(r).slice(0, 300)),
        limitations: params.reportLimitations.slice(0, FIELD_LIMITS.LIMITATIONS_MAX),
        createdAt: serverTimestamp(),
      });

      tx.set(usageLogRef, {
        ownerId: params.ownerId,
        action: 'scan_executed',
        scanType: params.scanType,
        resourceId: scanId,
        createdAt: serverTimestamp(),
      });

      tx.set(auditLogRef, {
        ownerId: params.ownerId,
        actorEmail: params.actorEmail.slice(0, 254),
        eventType: `scan_${params.scanType}`,
        targetResource: `scans/${scanId}`,
        details: `Executed ${params.scanType} for ${params.targetLabel.slice(0, 120)}`,
        createdAt: serverTimestamp(),
      });
    });
  } catch (error) {
    const raw = error instanceof Error ? error.message : String(error);
    if (raw.startsWith('QUOTA_BLOCKED:')) {
      throw new Error(raw.slice('QUOTA_BLOCKED:'.length));
    }
    if (raw.toLowerCase().includes('permission')) {
      throw new Error(
        'Scan could not be recorded due to subscription quota or permission rules. Refresh your billing status and try again.',
      );
    }
    handleFirestoreError(error, OperationType.WRITE, `scans/${scanId}`);
  }

  return { scanId, reportId: scanId };
}

export function sortByCreatedAtDesc<T extends { createdAt: Timestamp | null }>(rows: T[]): T[] {
  return [...rows].sort((a, b) => {
    const aMs = a.createdAt && typeof a.createdAt.toMillis === 'function' ? a.createdAt.toMillis() : 0;
    const bMs = b.createdAt && typeof b.createdAt.toMillis === 'function' ? b.createdAt.toMillis() : 0;
    return bMs - aMs;
  });
}

export function clampQueryLimit(maxRows: number, hardMax = 200): number {
  if (!Number.isFinite(maxRows)) return 50;
  return Math.min(hardMax, Math.max(1, Math.floor(maxRows)));
}

export function isMissingIndexError(err: unknown): boolean {
  const code = (err as { code?: string })?.code;
  const msg = err instanceof Error ? err.message : String(err);
  return code === 'failed-precondition' || msg.toLowerCase().includes('requires an index');
}

async function queryOwnerDocsNewestFirst<T extends { id: string; createdAt: Timestamp | null }>(
  collectionName: string,
  uid: string,
  maxRows: number,
): Promise<T[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const indexedQuery = query(
      collection(db, collectionName),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(indexedQuery);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<T, 'id'>) }) as T);
  } catch (err) {
    if (!isMissingIndexError(err)) throw err;
    // Fallback while composite indexes in firestore.indexes.json are not yet deployed
    const fallbackQuery = query(
      collection(db, collectionName),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(fallbackQuery);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<T, 'id'>) }) as T),
    );
  }
}

export async function listUserScans(uid: string, maxRows = 50): Promise<ScanDoc[]> {
  try {
    return await queryOwnerDocsNewestFirst<ScanDoc>('scans', uid, maxRows);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'scans');
  }
}

export async function deleteScan(scanId: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'scans', scanId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, `scans/${scanId}`);
  }
}

export async function listUserReports(uid: string, maxRows = 50): Promise<ReportDoc[]> {
  try {
    return await queryOwnerDocsNewestFirst<ReportDoc>('reports', uid, maxRows);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'reports');
  }
}

export async function deleteReport(reportId: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'reports', reportId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, `reports/${reportId}`);
  }
}

export async function listUserIndicators(uid: string, maxRows = 50): Promise<ThreatIndicatorDoc[]> {
  try {
    return await queryOwnerDocsNewestFirst<ThreatIndicatorDoc>('threat_indicators', uid, maxRows);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'threat_indicators');
  }
}

export async function addThreatIndicator(params: {
  ownerId: string;
  actorEmail: string;
  indicatorType: IndicatorType;
  value: string;
  category: ThreatCategory;
  severity: ThreatSeverity;
  sourceType: ThreatSourceType;
  notes: string;
}): Promise<void> {
  const ref = doc(collection(db, 'threat_indicators'));
  try {
    await setDoc(ref, {
      ownerId: params.ownerId,
      indicatorType: params.indicatorType,
      value: params.value.trim().slice(0, FIELD_LIMITS.IOC_VALUE_MAX),
      category: params.category,
      severity: params.severity,
      sourceType: params.sourceType,
      notes: params.notes.trim().slice(0, FIELD_LIMITS.NOTES_MAX),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await writeAuditLog({
      ownerId: params.ownerId,
      actorEmail: params.actorEmail,
      eventType: 'ioc_created',
      targetResource: `threat_indicators/${ref.id}`,
      details: `Added ${params.indicatorType} indicator (${params.sourceType}).`,
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, 'threat_indicators');
  }
}

export async function deleteThreatIndicator(id: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'threat_indicators', id));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, `threat_indicators/${id}`);
  }
}

export async function loadSampleIndicatorsForUser(uid: string, actorEmail: string): Promise<void> {
  try {
    const batch = writeBatch(db);
    for (const item of SAMPLE_THREAT_INDICATORS) {
      const ref = doc(collection(db, 'threat_indicators'));
      batch.set(ref, {
        ownerId: uid,
        indicatorType: item.indicatorType,
        value: item.value.trim().slice(0, FIELD_LIMITS.IOC_VALUE_MAX),
        category: item.category,
        severity: item.severity,
        sourceType: 'sample',
        notes: item.notes.trim().slice(0, FIELD_LIMITS.NOTES_MAX),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
    await batch.commit();
    await writeAuditLog({
      ownerId: uid,
      actorEmail,
      eventType: 'ioc_samples_loaded',
      targetResource: 'threat_indicators',
      details: `Loaded ${SAMPLE_THREAT_INDICATORS.length} RFC-safe sample indicators in one batch.`,
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, 'threat_indicators');
  }
}

export async function listUserAuditLogs(uid: string, maxRows = 50): Promise<AuditLogDoc[]> {
  try {
    return await queryOwnerDocsNewestFirst<AuditLogDoc>('audit_logs', uid, maxRows);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'audit_logs');
  }
}

export async function submitContactInquiry(payload: {
  inquiryId: string;
  name: string;
  email: string;
  company: string;
  message: string;
  contentHash: string;
  dedupKey: string;
  spamScore: number;
}): Promise<void> {
  const inquiryRef = doc(db, 'contact_inquiries', payload.inquiryId);
  const lockRef = doc(db, 'contact_dedup_locks', payload.dedupKey);
  try {
    const batch = writeBatch(db);
    batch.set(lockRef, {
      inquiryId: payload.inquiryId,
      contentHash: payload.contentHash,
      createdAt: serverTimestamp(),
    });
    batch.set(inquiryRef, {
      name: payload.name.trim().slice(0, FIELD_LIMITS.CONTACT_NAME_MAX),
      email: payload.email.trim().toLowerCase().slice(0, 254),
      company: payload.company.trim().slice(0, FIELD_LIMITS.CONTACT_COMPANY_MAX),
      message: payload.message.trim().slice(0, FIELD_LIMITS.CONTACT_MSG_MAX),
      status: 'new' as ContactInquiryStatus,
      contentHash: payload.contentHash,
      dedupKey: payload.dedupKey,
      spamScore: Math.max(0, Math.min(100, Math.round(payload.spamScore))),
      adminNotes: '',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (error) {
    const raw = error instanceof Error ? error.message : String(error);
    if (raw.toLowerCase().includes('already exists') || raw.toLowerCase().includes('permission')) {
      throw new Error(
        'This inquiry appears to have already been submitted today or could not be saved. Please try again later.',
      );
    }
    handleFirestoreError(error, OperationType.CREATE, `contact_inquiries/${payload.inquiryId}`);
  }
}

export async function adminListContactInquiries(maxRows = 100): Promise<ContactInquiryDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'contact_inquiries'), orderBy('createdAt', 'desc'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ContactInquiryDoc, 'id'>) }));
  } catch (err) {
    if (isMissingIndexError(err)) {
      const snap = await getDocs(query(collection(db, 'contact_inquiries'), limit(safeLimit)));
      return sortByCreatedAtDesc(
        snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ContactInquiryDoc, 'id'>) })),
      );
    }
    handleFirestoreError(err, OperationType.LIST, 'contact_inquiries');
  }
}

export async function adminUpdateContactInquiry(params: {
  inquiryId: string;
  status: ContactInquiryStatus;
  adminNotes: string;
  reviewedBy: string;
}): Promise<void> {
  try {
    await updateDoc(doc(db, 'contact_inquiries', params.inquiryId), {
      status: params.status,
      adminNotes: params.adminNotes.trim().slice(0, FIELD_LIMITS.CONTACT_ADMIN_NOTES_MAX),
      reviewedBy: params.reviewedBy.trim().toLowerCase().slice(0, 254),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `contact_inquiries/${params.inquiryId}`);
  }
}

export async function adminDeleteContactInquiry(inquiry: ContactInquiryDoc): Promise<void> {
  try {
    const batch = writeBatch(db);
    batch.delete(doc(db, 'contact_inquiries', inquiry.id));
    if (inquiry.dedupKey && /^[a-f0-9]{64}$/.test(inquiry.dedupKey)) {
      batch.delete(doc(db, 'contact_dedup_locks', inquiry.dedupKey));
    }
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, `contact_inquiries/${inquiry.id}`);
  }
}

// ---------- Admin Queries (Enforced by Verified Server/Rule Role) ----------
export async function adminListUsers(maxRows = 50): Promise<UserProfileDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'users'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as UserProfileDoc);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'users');
  }
}

export async function adminListSubscriptions(maxRows = 50): Promise<SubscriptionDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'subscriptions'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as SubscriptionDoc);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'subscriptions');
  }
}

export async function adminListScans(maxRows = 50): Promise<ScanDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'scans'), orderBy('createdAt', 'desc'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ScanDoc, 'id'>) }));
  } catch (error) {
    if (isMissingIndexError(error)) {
      const snap = await getDocs(query(collection(db, 'scans'), limit(safeLimit)));
      return sortByCreatedAtDesc(
        snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ScanDoc, 'id'>) })),
      );
    }
    handleFirestoreError(error, OperationType.LIST, 'scans');
  }
}

export async function adminListAuditLogs(maxRows = 50): Promise<AuditLogDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'audit_logs'), orderBy('createdAt', 'desc'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AuditLogDoc, 'id'>) }));
  } catch (error) {
    if (isMissingIndexError(error)) {
      const snap = await getDocs(query(collection(db, 'audit_logs'), limit(safeLimit)));
      return sortByCreatedAtDesc(
        snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AuditLogDoc, 'id'>) })),
      );
    }
    handleFirestoreError(error, OperationType.LIST, 'audit_logs');
  }
}

export async function adminListProviderSettings(): Promise<
  Array<{
    id: string;
    providerKey: string;
    displayName: string;
    enabled: boolean;
    endpointConfigured: boolean;
    notes: string;
    updatedAt: Timestamp | null;
  }>
> {
  try {
    const q = query(collection(db, 'provider_settings'), limit(20));
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as {
        providerKey: string;
        displayName: string;
        enabled: boolean;
        endpointConfigured: boolean;
        notes: string;
        updatedAt: Timestamp | null;
      }),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'provider_settings');
  }
}

export async function adminSaveProviderSetting(params: {
  id: string;
  providerKey: string;
  displayName: string;
  enabled: boolean;
  endpointConfigured: boolean;
  notes: string;
}): Promise<void> {
  try {
    await setDoc(doc(db, 'provider_settings', params.id), {
      providerKey: params.providerKey.slice(0, 80),
      displayName: params.displayName.slice(0, 120),
      enabled: params.enabled,
      endpointConfigured: params.endpointConfigured,
      notes: params.notes.slice(0, 500),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `provider_settings/${params.id}`);
  }
}

// ---------- Airtm Payment Submissions & Admin Verification ----------
export async function submitAirtmPayment(params: {
  uid: string;
  email: string;
  planId: 'pro' | 'business';
  transactionId: string;
  notes?: string;
}): Promise<AirtmPaymentDoc> {
  if (!auth.currentUser || auth.currentUser.uid !== params.uid) {
    throw new Error('Your sign-in session is missing or changed. Please sign in again and retry.');
  }
  const normalizedTx = params.transactionId.trim();
  if (!AIRTM_TRANSACTION_ID_PATTERN.test(normalizedTx)) {
    throw new Error(
      'Enter a valid Airtm Transaction ID (6–64 letters, numbers, hyphens, or underscores).',
    );
  }
  if (params.planId !== 'pro' && params.planId !== 'business') {
    throw new Error('Select a valid paid plan (Pro or Business) before submitting.');
  }
  const canonicalEmail = (auth.currentUser.email || params.email || '').trim().toLowerCase().slice(0, 254);
  if (!canonicalEmail || !canonicalEmail.includes('@')) {
    throw new Error('An account email address is required before submitting a payment.');
  }
  const txHash = await sha256Hex(normalizedTx.toLowerCase());
  const plan = SUBSCRIPTION_PLANS[params.planId];
  const paymentRef = doc(collection(db, 'airtm_payments'));
  const claimRef = doc(db, 'airtm_tx_claims', txHash);
  const safeNotes = (params.notes || '').trim().slice(0, 400);

  try {
    const batch = writeBatch(db);
    batch.set(claimRef, {
      ownerId: params.uid,
      paymentId: paymentRef.id,
      transactionId: normalizedTx,
      createdAt: serverTimestamp(),
    });
    batch.set(paymentRef, {
      ownerId: params.uid,
      userEmail: canonicalEmail,
      planId: params.planId,
      amountUsd: plan.monthlyPriceUsd,
      receiverEmail: AIRTM_RECEIVER_EMAIL,
      transactionId: normalizedTx,
      txHash,
      notes: safeNotes,
      status: 'pending_verification',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err
        ? String((err as { code?: unknown }).code || '').toLowerCase()
        : '';
    const msg = err instanceof Error ? err.message : String(err);
    const lowerMsg = msg.toLowerCase();

    if (code === 'already-exists' || lowerMsg.includes('already exists')) {
      throw new Error(
        `Duplicate Transaction ID: "${normalizedTx}" has already been submitted. Each Transaction ID can only be used once.`,
      );
    }

    if (code === 'permission-denied' || lowerMsg.includes('permission')) {
      let ownDuplicate = false;
      try {
        const claimSnap = await getDoc(claimRef);
        ownDuplicate = claimSnap.exists();
      } catch {
        // Claim is unreadable either because it belongs to another user or due to rules/auth denial
      }
      if (ownDuplicate) {
        throw new Error(
          `Duplicate Transaction ID: "${normalizedTx}" was already submitted on your account. Each Transaction ID can only be used once.`,
        );
      }
      handleFirestoreError(err, OperationType.CREATE, `airtm_payments/${paymentRef.id}`);
    }

    if (code === 'unauthenticated') {
      throw new Error('Authentication expired (unauthenticated). Please sign out and sign back in, then retry.');
    }

    if (
      code === 'unavailable' ||
      code === 'deadline-exceeded' ||
      lowerMsg.includes('offline') ||
      lowerMsg.includes('network')
    ) {
      throw new Error(
        `Network error (${code || 'unavailable'}): Could not save to Firestore. Check your internet connection and retry.`,
      );
    }

    if (code === 'resource-exhausted') {
      throw new Error(
        'Database quota exceeded (resource-exhausted). Please try again later.',
      );
    }

    handleFirestoreError(err, OperationType.CREATE, `airtm_payments/${paymentRef.id}`);
  }

  // Non-blocking audit log so a transient failure never reports a committed payment as failed
  try {
    await writeAuditLog({
      ownerId: params.uid,
      actorEmail: canonicalEmail,
      eventType: 'airtm_payment_submitted',
      targetResource: `airtm_payments/${paymentRef.id}`,
      details: `Submitted Airtm TX ${normalizedTx} for ${plan.name} ($${plan.monthlyPriceUsd}) to ${AIRTM_RECEIVER_EMAIL}.`,
    });
  } catch (auditErr) {
    console.warn('Airtm payment saved, but audit log write failed:', auditErr);
  }

  const nowTs = Timestamp.now();
  const optimisticDoc: AirtmPaymentDoc = {
    id: paymentRef.id,
    ownerId: params.uid,
    userEmail: canonicalEmail,
    planId: params.planId,
    amountUsd: plan.monthlyPriceUsd,
    receiverEmail: AIRTM_RECEIVER_EMAIL,
    transactionId: normalizedTx,
    txHash,
    notes: safeNotes,
    status: 'pending_verification',
    createdAt: nowTs,
    updatedAt: nowTs,
  };

  try {
    const saved = await getDoc(paymentRef);
    if (saved.exists()) {
      return { id: saved.id, ...(saved.data() as Omit<AirtmPaymentDoc, 'id'>) };
    }
  } catch (readErr) {
    console.warn('Airtm payment committed, using immediate local record while readback retries:', readErr);
  }

  return optimisticDoc;
}

export async function listUserAirtmPayments(uid: string, maxRows = 25): Promise<AirtmPaymentDoc[]> {
  try {
    return await queryOwnerDocsNewestFirst<AirtmPaymentDoc>('airtm_payments', uid, maxRows);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'airtm_payments');
  }
}

export async function adminListAirtmPayments(maxRows = 50): Promise<AirtmPaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'airtm_payments'), orderBy('createdAt', 'desc'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AirtmPaymentDoc, 'id'>) }));
  } catch (err) {
    if (isMissingIndexError(err)) {
      const snap = await getDocs(query(collection(db, 'airtm_payments'), limit(safeLimit)));
      return sortByCreatedAtDesc(
        snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AirtmPaymentDoc, 'id'>) })),
      );
    }
    handleFirestoreError(err, OperationType.LIST, 'airtm_payments');
  }
}

export async function adminReviewAirtmPayment(params: {
  payment: AirtmPaymentDoc;
  decision: 'approved' | 'rejected';
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const { payment, decision, adminEmail } = params;
  const safeNote = params.adminNote.trim().slice(0, 400);
  const paymentRef = doc(db, 'airtm_payments', payment.id);

  try {
    const batch = writeBatch(db);
    batch.update(paymentRef, {
      status: decision,
      reviewedBy: adminEmail.trim().toLowerCase().slice(0, 254),
      adminNote: safeNote,
      updatedAt: serverTimestamp(),
    });

    if (decision === 'approved') {
      const plan = SUBSCRIPTION_PLANS[payment.planId];
      batch.update(doc(db, 'subscriptions', payment.ownerId), {
        planId: payment.planId,
        status: 'active',
        monthlyScanLimit: plan.monthlyScanLimit,
        scansUsedThisPeriod: 0,
        paymentProviderConnected: true,
        periodKey: getCurrentPeriodKey(),
        updatedAt: serverTimestamp(),
      });
      batch.update(doc(db, 'users', payment.ownerId), {
        plan: payment.planId,
        updatedAt: serverTimestamp(),
      });
    }

    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `airtm_payments/${payment.id}`);
  }

  await writeAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: decision === 'approved' ? 'airtm_payment_approved' : 'airtm_payment_rejected',
    targetResource: `airtm_payments/${payment.id}`,
    details: `${decision.toUpperCase()} Airtm TX ${payment.transactionId} (${payment.planId}, $${payment.amountUsd}). ${safeNote}`.slice(
      0,
      800,
    ),
  });
}

export async function adminRefundAirtmPayment(params: {
  payment: AirtmPaymentDoc;
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const { payment, adminEmail } = params;
  if (payment.status !== 'approved') {
    throw new Error('Only approved payments can be marked as refunded.');
  }
  const safeNote = params.adminNote.trim().slice(0, 400);
  const paymentRef = doc(db, 'airtm_payments', payment.id);
  const billingEventRef = doc(collection(db, 'billing_events'));

  try {
    const batch = writeBatch(db);
    batch.update(paymentRef, {
      status: 'refunded',
      reviewedBy: adminEmail.trim().toLowerCase().slice(0, 254),
      adminNote: safeNote || 'Refund processed by administrator.',
      updatedAt: serverTimestamp(),
    });
    batch.update(doc(db, 'subscriptions', payment.ownerId), {
      status: 'refunded',
      monthlyScanLimit: 0,
      cancelAtPeriodEnd: true,
      lastPaymentId: payment.id,
      updatedAt: serverTimestamp(),
    });
    batch.set(billingEventRef, {
      eventType: 'payment_refunded',
      ownerId: payment.ownerId,
      planId: payment.planId,
      amountUsd: payment.amountUsd,
      paymentId: payment.id,
      summary: `Refunded Airtm TX ${payment.transactionId} ($${payment.amountUsd} USD). ${safeNote}`.slice(0, 500),
      recordedBy: adminEmail.trim().toLowerCase().slice(0, 254),
      createdAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `airtm_payments/${payment.id}`);
  }

  await writeAuditLog({
    ownerId: payment.ownerId,
    actorEmail: adminEmail,
    eventType: 'airtm_payment_refunded',
    targetResource: `airtm_payments/${payment.id}`,
    details: `REFUNDED Airtm TX ${payment.transactionId} (${payment.planId}, $${payment.amountUsd}). Paid quota revoked.`,
  });
}

export async function adminRenewOrResetSubscription(params: {
  uid: string;
  planId: 'pro' | 'business';
  periodKey: string;
  currentPeriodEnd: string;
  adminEmail: string;
}): Promise<void> {
  const plan = SUBSCRIPTION_PLANS[params.planId];
  const billingEventRef = doc(collection(db, 'billing_events'));

  try {
    const batch = writeBatch(db);
    batch.update(doc(db, 'subscriptions', params.uid), {
      planId: params.planId,
      status: 'active',
      monthlyScanLimit: plan.monthlyScanLimit,
      scansUsedThisPeriod: 0,
      periodKey: params.periodKey,
      currentPeriodEnd: params.currentPeriodEnd,
      cancelAtPeriodEnd: false,
      updatedAt: serverTimestamp(),
    });
    batch.set(billingEventRef, {
      eventType: 'subscription_renewed',
      ownerId: params.uid,
      planId: params.planId,
      amountUsd: plan.monthlyPriceUsd,
      summary: `Renewed ${plan.name} quota to 0/${plan.monthlyScanLimit} for period ${params.periodKey}.`,
      recordedBy: params.adminEmail.trim().toLowerCase().slice(0, 254),
      createdAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `subscriptions/${params.uid}`);
  }
}
