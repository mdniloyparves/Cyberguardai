import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  increment,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  type Timestamp,
} from 'firebase/firestore';
import {
  FIELD_LIMITS,
  SAMPLE_THREAT_INDICATORS,
  SUBSCRIPTION_PLANS,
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
import { db, handleFirestoreError, OperationType } from '../lib/firebase';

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
  status: 'active' | 'pending_provider' | 'canceled';
  monthlyScanLimit: number;
  scansUsedThisPeriod: number;
  paymentProviderConnected: boolean;
  updatedAt: Timestamp | null;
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
    handleFirestoreError(error, OperationType.WRITE, `users/${params.uid}`);
  }

  let subscription: SubscriptionDoc;
  try {
    const subSnap = await getDoc(subRef);
    if (subSnap.exists()) {
      subscription = subSnap.data() as SubscriptionDoc;
    } else {
      await setDoc(subRef, {
        ownerId: params.uid,
        planId: 'free',
        status: 'active',
        monthlyScanLimit: SUBSCRIPTION_PLANS.free.monthlyScanLimit,
        scansUsedThisPeriod: 0,
        paymentProviderConnected: false,
        updatedAt: serverTimestamp(),
      });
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

export async function incrementUsageCounter(ownerId: string): Promise<void> {
  const subRef = doc(db, 'subscriptions', ownerId);
  try {
    const snap = await getDoc(subRef);
    if (!snap.exists()) return;
    const data = snap.data() as SubscriptionDoc;
    if (data.scansUsedThisPeriod >= data.monthlyScanLimit) {
      return;
    }
    await updateDoc(subRef, {
      scansUsedThisPeriod: increment(1),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `subscriptions/${ownerId}`);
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
  detailCollection: 'deepfake_results' | 'video_analyses' | 'url_scans' | 'phishing_scans';
  detailPayload: Record<string, unknown>;
  reportTitle: string;
  reportFindings: IndicatorFinding[] | string[];
  reportRecommendations: string[];
  reportLimitations: string;
}): Promise<{ scanId: string; reportId: string }> {
  const scanRef = doc(collection(db, 'scans'));
  const scanId = scanRef.id;
  try {
    await setDoc(scanRef, {
      ownerId: params.ownerId,
      scanType: params.scanType,
      targetLabel: params.targetLabel.slice(0, FIELD_LIMITS.TARGET_LABEL_MAX),
      riskLevel: params.riskLevel,
      engineStatus: params.engineStatus,
      summary: params.summary.slice(0, FIELD_LIMITS.SUMMARY_MAX),
      isSample: false,
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, `scans/${scanId}`);
  }

  const detailRef = doc(collection(db, params.detailCollection));
  try {
    await setDoc(detailRef, {
      ...params.detailPayload,
      ownerId: params.ownerId,
      scanId,
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, `${params.detailCollection}/${detailRef.id}`);
  }

  const reportRef = doc(collection(db, 'reports'));
  try {
    await setDoc(reportRef, {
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
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, `reports/${reportRef.id}`);
  }

  await incrementUsageCounter(params.ownerId);
  await writeUsageLog({
    ownerId: params.ownerId,
    action: 'scan_executed',
    scanType: params.scanType,
    resourceId: scanId,
  });
  await writeAuditLog({
    ownerId: params.ownerId,
    actorEmail: params.actorEmail,
    eventType: `scan_${params.scanType}`,
    targetResource: `scans/${scanId}`,
    details: `Executed ${params.scanType} for ${params.targetLabel.slice(0, 120)}`,
  });

  return { scanId, reportId: reportRef.id };
}

function sortByCreatedAtDesc<T extends { createdAt: Timestamp | null }>(rows: T[]): T[] {
  return rows.sort((a, b) => {
    const aMs = a.createdAt && typeof a.createdAt.toMillis === 'function' ? a.createdAt.toMillis() : 0;
    const bMs = b.createdAt && typeof b.createdAt.toMillis === 'function' ? b.createdAt.toMillis() : 0;
    return bMs - aMs;
  });
}

export async function listUserScans(uid: string, maxRows = 50): Promise<ScanDoc[]> {
  try {
    const q = query(
      collection(db, 'scans'),
      where('ownerId', '==', uid),
      limit(maxRows),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ScanDoc, 'id'>) })),
    );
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
    const q = query(
      collection(db, 'reports'),
      where('ownerId', '==', uid),
      limit(maxRows),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ReportDoc, 'id'>) })),
    );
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
    const q = query(
      collection(db, 'threat_indicators'),
      where('ownerId', '==', uid),
      limit(maxRows),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ThreatIndicatorDoc, 'id'>) })),
    );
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
  for (const item of SAMPLE_THREAT_INDICATORS) {
    await addThreatIndicator({
      ownerId: uid,
      actorEmail,
      indicatorType: item.indicatorType,
      value: item.value,
      category: item.category,
      severity: item.severity,
      sourceType: 'sample',
      notes: item.notes,
    });
  }
}

export async function listUserAuditLogs(uid: string, maxRows = 50): Promise<AuditLogDoc[]> {
  try {
    const q = query(
      collection(db, 'audit_logs'),
      where('ownerId', '==', uid),
      limit(maxRows),
    );
    const snap = await getDocs(q);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AuditLogDoc, 'id'>) })),
    );
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'audit_logs');
  }
}

export async function submitContactInquiry(payload: {
  name: string;
  email: string;
  company: string;
  message: string;
}): Promise<void> {
  const ref = doc(collection(db, 'contact_inquiries'));
  try {
    await setDoc(ref, {
      name: payload.name.trim().slice(0, 120),
      email: payload.email.trim().slice(0, 254),
      company: payload.company.trim().slice(0, 160),
      message: payload.message.trim().slice(0, FIELD_LIMITS.CONTACT_MSG_MAX),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, 'contact_inquiries');
  }
}

// ---------- Admin Queries (Enforced by Verified Server/Rule Role) ----------
export async function adminListUsers(maxRows = 50): Promise<UserProfileDoc[]> {
  try {
    const q = query(collection(db, 'users'), limit(maxRows));
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as UserProfileDoc);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'users');
  }
}

export async function adminListSubscriptions(maxRows = 50): Promise<SubscriptionDoc[]> {
  try {
    const q = query(collection(db, 'subscriptions'), limit(maxRows));
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as SubscriptionDoc);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'subscriptions');
  }
}

export async function adminListScans(maxRows = 50): Promise<ScanDoc[]> {
  try {
    const q = query(collection(db, 'scans'), orderBy('createdAt', 'desc'), limit(maxRows));
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<ScanDoc, 'id'>) }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'scans');
  }
}

export async function adminListAuditLogs(maxRows = 50): Promise<AuditLogDoc[]> {
  try {
    const q = query(collection(db, 'audit_logs'), orderBy('createdAt', 'desc'), limit(maxRows));
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AuditLogDoc, 'id'>) }));
  } catch (error) {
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
