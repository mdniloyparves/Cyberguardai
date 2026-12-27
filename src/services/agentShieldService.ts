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
  updateDoc,
  where,
  writeBatch,
  type Timestamp,
} from 'firebase/firestore';
import {
  AIRTM_RECEIVER_EMAIL,
  AIRTM_TRANSACTION_ID_PATTERN,
} from '../../shared/types';
import { getCurrentPeriodKey } from '../../shared/scanQuotaPolicy';
import {
  AGENT_SHIELD_LIMITS,
  AGENT_SHIELD_PLANS,
  type AgentAlertStatus,
  type AgentEnvironment,
  type AgentFinding,
  type AgentFramework,
  type AgentPaymentStatus,
  type AgentPermissionScope,
  type AgentRiskLevel,
  type AgentScanCategory,
  type AgentScanResponse,
  type AgentShieldPlanId,
  type AgentStatus,
  type AgentSubscriptionStatus,
} from '../../shared/agentShield';
import { db, handleFirestoreError, OperationType } from '../lib/firebase';
import {
  clampQueryLimit,
  isMissingIndexError,
  sha256Hex,
  sortByCreatedAtDesc,
} from './firestoreService';

export interface AgentShieldSubDoc {
  ownerId: string;
  planId: AgentShieldPlanId;
  status: AgentSubscriptionStatus;
  maxAgents: number;
  monthlyScanLimit: number;
  scansUsedThisPeriod: number;
  periodKey: string;
  lastScanId?: string;
  lastPaymentId?: string;
  cancelAtPeriodEnd?: boolean;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface AiAgentDoc {
  id: string;
  ownerId: string;
  name: string;
  ownerTeam: string;
  framework: AgentFramework;
  environment: AgentEnvironment;
  modelName: string;
  endpointHost: string;
  description: string;
  status: AgentStatus;
  permissions: AgentPermissionScope[];
  allowedTools: string[];
  riskScore: number;
  riskLevel: AgentRiskLevel;
  openAlerts: number;
  totalScans: number;
  slotIndex?: number;
  lastScanAt?: Timestamp | null;
  lastAlertId?: string | null;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface AgentShieldScanDoc {
  id: string;
  ownerId: string;
  agentId?: string | null;
  agentName: string;
  category: AgentScanCategory;
  riskScore: number;
  riskLevel: AgentRiskLevel;
  promptInjectionDetected: boolean;
  unauthorizedToolDetected: boolean;
  dataLeakageDetected: boolean;
  findingCount: number;
  summary: string;
  findings: AgentFinding[];
  recommendations: string[];
  createdAt: Timestamp | null;
}

export interface AgentShieldAlertDoc {
  id: string;
  ownerId: string;
  agentId?: string | null;
  scanId?: string | null;
  agentName: string;
  category: AgentScanCategory;
  severity: AgentRiskLevel;
  status: AgentAlertStatus;
  title: string;
  summary: string;
  recommendation: string;
  resolutionNote?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface AgentShieldReportDoc {
  id: string;
  ownerId: string;
  title: string;
  summary: string;
  riskLevel: AgentRiskLevel;
  agentCount: number;
  scanCount: number;
  openAlertCount: number;
  recommendations: string[];
  createdAt: Timestamp | null;
}

export interface AgentShieldPaymentDoc {
  id: string;
  ownerId: string;
  userEmail: string;
  planId: 'pro' | 'business' | 'enterprise';
  amountUsd: number;
  receiverEmail: string;
  transactionId: string;
  txHash: string;
  notes?: string;
  status: AgentPaymentStatus;
  adminNote?: string;
  reviewedBy?: string;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface AgentShieldAuditLogDoc {
  id: string;
  ownerId: string;
  actorEmail: string;
  eventType: string;
  targetResource: string;
  details: string;
  createdAt: Timestamp | null;
}

async function queryOwnerNewestFirst<T extends { id: string; createdAt: Timestamp | null }>(
  collectionName: string,
  uid: string,
  maxRows = 50,
): Promise<T[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, collectionName),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<T, 'id'>) }) as T);
  } catch (err) {
    if (!isMissingIndexError(err)) throw err;
    const qFallback = query(
      collection(db, collectionName),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<T, 'id'>) }) as T),
    );
  }
}

export async function writeAgentShieldAuditLog(params: {
  ownerId: string;
  actorEmail: string;
  eventType: string;
  targetResource: string;
  details: string;
}): Promise<void> {
  try {
    const ref = doc(collection(db, 'agent_shield_audit_logs'));
    await setDoc(ref, {
      ownerId: params.ownerId,
      actorEmail: (params.actorEmail || 'unknown@cyberguard.local').trim().toLowerCase().slice(0, 254),
      eventType: params.eventType.slice(0, 80),
      targetResource: params.targetResource.slice(0, 200),
      details: params.details.slice(0, 800),
      createdAt: serverTimestamp(),
    });
  } catch {
    // Audit write failures should never mask primary security actions
  }
}

export async function ensureAgentShieldSubscription(uid: string): Promise<AgentShieldSubDoc> {
  const subRef = doc(db, 'agent_shield_subscriptions', uid);
  try {
    const snap = await getDoc(subRef);
    if (snap.exists()) {
      return snap.data() as AgentShieldSubDoc;
    }
    const free = AGENT_SHIELD_PLANS.free;
    const periodKey = getCurrentPeriodKey();
    await setDoc(subRef, {
      ownerId: uid,
      planId: 'free',
      status: 'active',
      maxAgents: free.maxAgents,
      monthlyScanLimit: free.monthlyScanLimit,
      scansUsedThisPeriod: 0,
      periodKey,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    const created = await getDoc(subRef);
    return created.data() as AgentShieldSubDoc;
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `agent_shield_subscriptions/${uid}`);
  }
}

export async function downgradeAgentShieldToFree(uid: string, actorEmail: string): Promise<void> {
  const subRef = doc(db, 'agent_shield_subscriptions', uid);
  const free = AGENT_SHIELD_PLANS.free;
  try {
    await updateDoc(subRef, {
      planId: 'free',
      maxAgents: free.maxAgents,
      monthlyScanLimit: free.monthlyScanLimit,
      status: 'active',
      cancelAtPeriodEnd: true,
      updatedAt: serverTimestamp(),
    });
    await writeAgentShieldAuditLog({
      ownerId: uid,
      actorEmail,
      eventType: 'agentshield_plan_downgraded',
      targetResource: `agent_shield_subscriptions/${uid}`,
      details: 'Downgraded AgentShield AI subscription to Free ($0/mo, 2 agents, 100 scans/mo).',
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `agent_shield_subscriptions/${uid}`);
  }
}

export async function listAiAgents(uid: string, maxRows = 100): Promise<AiAgentDoc[]> {
  try {
    return await queryOwnerNewestFirst<AiAgentDoc>('ai_agents', uid, maxRows);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'ai_agents');
  }
}

export async function createAiAgent(params: {
  ownerId: string;
  actorEmail: string;
  name: string;
  ownerTeam: string;
  framework: AgentFramework;
  environment: AgentEnvironment;
  modelName: string;
  endpointHost: string;
  description: string;
  permissions: AgentPermissionScope[];
  allowedTools: string[];
  riskScore: number;
  riskLevel: AgentRiskLevel;
}): Promise<AiAgentDoc> {
  const agentRef = doc(collection(db, 'ai_agents'));
  const subRef = doc(db, 'agent_shield_subscriptions', params.ownerId);
  const slotsCol = collection(db, 'agent_shield_subscriptions', params.ownerId, 'agent_slots');
  try {
    const [subSnap, slotsSnap] = await Promise.all([getDoc(subRef), getDocs(slotsCol)]);
    if (!subSnap.exists()) {
      throw new Error('AgentShield subscription not initialized. Refresh the page and retry.');
    }
    const sub = subSnap.data() as AgentShieldSubDoc;
    if (sub.status !== 'active') {
      throw new Error(`AgentShield subscription is "${sub.status}". New agent creation is paused.`);
    }
    const occupied = new Set<number>();
    for (const s of slotsSnap.docs) {
      const idx = Number.parseInt(s.id, 10);
      if (Number.isInteger(idx) && idx >= 0) occupied.add(idx);
    }
    let freeSlot = -1;
    for (let i = 0; i < sub.maxAgents; i += 1) {
      if (!occupied.has(i)) {
        freeSlot = i;
        break;
      }
    }
    if (freeSlot < 0) {
      throw new Error(
        `Agent limit reached (${sub.maxAgents}/${sub.maxAgents}). Upgrade your plan or remove an existing agent.`,
      );
    }

    const slotRef = doc(db, 'agent_shield_subscriptions', params.ownerId, 'agent_slots', String(freeSlot));
    const batch = writeBatch(db);
    batch.set(slotRef, {
      ownerId: params.ownerId,
      agentId: agentRef.id,
      slotIndex: freeSlot,
      createdAt: serverTimestamp(),
    });
    batch.set(agentRef, {
      ownerId: params.ownerId,
      name: params.name.trim().slice(0, AGENT_SHIELD_LIMITS.NAME_MAX),
      ownerTeam: params.ownerTeam.trim().slice(0, AGENT_SHIELD_LIMITS.OWNER_TEAM_MAX),
      framework: params.framework,
      environment: params.environment,
      modelName: (params.modelName || 'unspecified').trim().slice(0, AGENT_SHIELD_LIMITS.MODEL_NAME_MAX),
      endpointHost: (params.endpointHost || '').trim().slice(0, AGENT_SHIELD_LIMITS.ENDPOINT_MAX),
      description: (params.description || '').trim().slice(0, AGENT_SHIELD_LIMITS.DESCRIPTION_MAX),
      status: 'active',
      permissions: params.permissions.slice(0, AGENT_SHIELD_LIMITS.MAX_PERMISSIONS),
      allowedTools: params.allowedTools.slice(0, AGENT_SHIELD_LIMITS.MAX_TOOLS),
      riskScore: Math.max(0, Math.min(100, Math.round(params.riskScore))),
      riskLevel: params.riskLevel,
      openAlerts: 0,
      totalScans: 0,
      slotIndex: freeSlot,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();

    await writeAgentShieldAuditLog({
      ownerId: params.ownerId,
      actorEmail: params.actorEmail,
      eventType: 'agent_registered',
      targetResource: `ai_agents/${agentRef.id}`,
      details: `Registered AI agent "${params.name}" (${params.framework}, ${params.environment}, slot ${freeSlot}, risk ${params.riskScore}/100).`,
    });
    const saved = await getDoc(agentRef);
    return { id: saved.id, ...(saved.data() as Omit<AiAgentDoc, 'id'>) };
  } catch (err) {
    if (err instanceof Error && (err.message.includes('Agent limit reached') || err.message.includes('subscription'))) {
      throw err;
    }
    handleFirestoreError(err, OperationType.CREATE, `ai_agents/${agentRef.id}`);
  }
}

export async function updateAiAgentStatus(params: {
  agentId: string;
  ownerId: string;
  actorEmail: string;
  agentName: string;
  status: AgentStatus;
}): Promise<void> {
  try {
    await updateDoc(doc(db, 'ai_agents', params.agentId), {
      status: params.status,
      updatedAt: serverTimestamp(),
    });
    await writeAgentShieldAuditLog({
      ownerId: params.ownerId,
      actorEmail: params.actorEmail,
      eventType: `agent_status_${params.status}`,
      targetResource: `ai_agents/${params.agentId}`,
      details: `Updated status of "${params.agentName}" to ${params.status}.`,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `ai_agents/${params.agentId}`);
  }
}

export async function deleteAiAgent(params: {
  agentId: string;
  ownerId: string;
  actorEmail: string;
  agentName: string;
  slotIndex?: number;
}): Promise<void> {
  try {
    const batch = writeBatch(db);
    batch.delete(doc(db, 'ai_agents', params.agentId));
    if (typeof params.slotIndex === 'number' && Number.isInteger(params.slotIndex) && params.slotIndex >= 0) {
      batch.delete(
        doc(db, 'agent_shield_subscriptions', params.ownerId, 'agent_slots', String(params.slotIndex)),
      );
    }
    await batch.commit();
    await writeAgentShieldAuditLog({
      ownerId: params.ownerId,
      actorEmail: params.actorEmail,
      eventType: 'agent_removed',
      targetResource: `ai_agents/${params.agentId}`,
      details: `Removed AI agent "${params.agentName}" from inventory.`,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `ai_agents/${params.agentId}`);
  }
}

/**
 * Atomically records an AgentShield scan + increments monthly quota in one Firestore transaction,
 * optionally creating an open alert when high/critical risk is detected.
 */
export async function recordAgentShieldScanAtomic(params: {
  uid: string;
  actorEmail: string;
  result: AgentScanResponse;
  agent?: AiAgentDoc | null;
}): Promise<{ scanId: string; alertId: string | null }> {
  const { uid, actorEmail, result, agent } = params;
  const subRef = doc(db, 'agent_shield_subscriptions', uid);
  const scanRef = doc(collection(db, 'agent_shield_scans'));
  const alertRef = result.alertRecommended ? doc(collection(db, 'agent_shield_alerts')) : null;
  const currentPeriod = getCurrentPeriodKey();

  try {
    await runTransaction(db, async (tx) => {
      const subSnap = await tx.get(subRef);
      if (!subSnap.exists()) {
        throw new Error('AgentShield subscription not initialized. Refresh the page and retry.');
      }
      const sub = subSnap.data() as AgentShieldSubDoc;
      if (sub.status !== 'active') {
        throw new Error(`AgentShield subscription is "${sub.status}". Scans are currently paused.`);
      }
      const used = sub.periodKey === currentPeriod ? sub.scansUsedThisPeriod : 0;
      if (used >= sub.monthlyScanLimit) {
        throw new Error(
          `Monthly AgentShield scan quota exhausted (${used}/${sub.monthlyScanLimit}). Upgrade your plan to continue.`,
        );
      }

      tx.set(scanRef, {
        ownerId: uid,
        agentId: agent?.id ?? null,
        agentName: result.agentName.slice(0, AGENT_SHIELD_LIMITS.NAME_MAX),
        category: result.category,
        riskScore: Math.max(0, Math.min(100, Math.round(result.riskScore))),
        riskLevel: result.riskLevel,
        promptInjectionDetected: Boolean(result.promptInjectionDetected),
        unauthorizedToolDetected: Boolean(result.unauthorizedToolDetected),
        dataLeakageDetected: Boolean(result.dataLeakageDetected),
        findingCount: Math.min(25, result.findings.length),
        summary: result.summary.slice(0, AGENT_SHIELD_LIMITS.SUMMARY_MAX),
        findings: result.findings.slice(0, 25),
        recommendations: result.recommendations.slice(0, 12),
        createdAt: serverTimestamp(),
      });

      tx.update(subRef, {
        scansUsedThisPeriod: used + 1,
        periodKey: currentPeriod,
        lastScanId: scanRef.id,
        updatedAt: serverTimestamp(),
      });

      if (alertRef) {
        tx.set(alertRef, {
          ownerId: uid,
          agentId: agent?.id ?? null,
          scanId: scanRef.id,
          agentName: result.agentName.slice(0, AGENT_SHIELD_LIMITS.NAME_MAX),
          category: result.category,
          severity: result.riskLevel,
          status: 'open',
          title: (result.alertTitle || `${result.riskLevel.toUpperCase()} agent alert`).slice(0, 200),
          summary: result.summary.slice(0, 1200),
          recommendation: (result.recommendations[0] || 'Review findings and tighten permissions.').slice(0, 1000),
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      }

      if (agent) {
        const agentRef = doc(db, 'ai_agents', agent.id);
        const agentSnap = await tx.get(agentRef);
        if (agentSnap.exists()) {
          const prev = agentSnap.data() as Omit<AiAgentDoc, 'id'>;
          const nextScore = Math.max(prev.riskScore, Math.round(result.riskScore));
          tx.update(agentRef, {
            totalScans: (prev.totalScans || 0) + 1,
            openAlerts: (prev.openAlerts || 0) + (alertRef ? 1 : 0),
            riskScore: Math.min(100, nextScore),
            riskLevel:
              nextScore >= 75 ? 'critical' : nextScore >= 50 ? 'high' : nextScore >= 25 ? 'medium' : 'low',
            lastScanAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        }
      }
    });

    await writeAgentShieldAuditLog({
      ownerId: uid,
      actorEmail,
      eventType: alertRef ? 'agent_scan_alert_raised' : 'agent_scan_completed',
      targetResource: `agent_shield_scans/${scanRef.id}`,
      details: `Scanned "${result.agentName}" (${result.category}): score ${result.riskScore}/100 (${result.riskLevel}), ${result.findings.length} finding(s).`,
    });

    return { scanId: scanRef.id, alertId: alertRef?.id ?? null };
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `agent_shield_scans/${scanRef.id}`);
  }
}

export async function listAgentShieldScans(uid: string, maxRows = 50): Promise<AgentShieldScanDoc[]> {
  try {
    return await queryOwnerNewestFirst<AgentShieldScanDoc>('agent_shield_scans', uid, maxRows);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'agent_shield_scans');
  }
}

export async function listAgentShieldAlerts(uid: string, maxRows = 50): Promise<AgentShieldAlertDoc[]> {
  try {
    return await queryOwnerNewestFirst<AgentShieldAlertDoc>('agent_shield_alerts', uid, maxRows);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'agent_shield_alerts');
  }
}

export async function updateAgentShieldAlertStatus(params: {
  alertId: string;
  ownerId: string;
  actorEmail: string;
  status: AgentAlertStatus;
  resolutionNote?: string;
}): Promise<void> {
  const alertRef = doc(db, 'agent_shield_alerts', params.alertId);
  try {
    await runTransaction(db, async (tx) => {
      const alertSnap = await tx.get(alertRef);
      if (!alertSnap.exists()) {
        throw new Error('Alert record not found.');
      }
      const alert = alertSnap.data() as Omit<AgentShieldAlertDoc, 'id'>;
      const wasActive = alert.status === 'open' || alert.status === 'investigating';
      const willBeActive = params.status === 'open' || params.status === 'investigating';

      let agentRef: ReturnType<typeof doc> | null = null;
      let nextOpenAlerts: number | null = null;
      if (alert.agentId && wasActive !== willBeActive) {
        agentRef = doc(db, 'ai_agents', alert.agentId);
        const agentSnap = await tx.get(agentRef);
        if (agentSnap.exists()) {
          const prevOpen = Math.max(0, Math.floor((agentSnap.data() as AiAgentDoc).openAlerts || 0));
          if (wasActive && !willBeActive && prevOpen > 0) {
            nextOpenAlerts = prevOpen - 1;
          } else if (!wasActive && willBeActive) {
            nextOpenAlerts = prevOpen + 1;
          }
        }
      }

      tx.update(alertRef, {
        status: params.status,
        resolutionNote: (params.resolutionNote || '').trim().slice(0, 500),
        updatedAt: serverTimestamp(),
      });

      if (agentRef && nextOpenAlerts !== null) {
        tx.update(agentRef, {
          openAlerts: nextOpenAlerts,
          lastAlertId: params.alertId,
          updatedAt: serverTimestamp(),
        });
      }
    });

    await writeAgentShieldAuditLog({
      ownerId: params.ownerId,
      actorEmail: params.actorEmail,
      eventType: 'agent_alert_updated',
      targetResource: `agent_shield_alerts/${params.alertId}`,
      details: `Alert status updated to "${params.status}".`,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `agent_shield_alerts/${params.alertId}`);
  }
}

export async function listAgentShieldReports(uid: string, maxRows = 50): Promise<AgentShieldReportDoc[]> {
  try {
    return await queryOwnerNewestFirst<AgentShieldReportDoc>('agent_shield_reports', uid, maxRows);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'agent_shield_reports');
  }
}

export async function createAgentShieldReport(params: {
  ownerId: string;
  actorEmail: string;
  title: string;
  summary: string;
  riskLevel: AgentRiskLevel;
  agentCount: number;
  scanCount: number;
  openAlertCount: number;
  recommendations: string[];
}): Promise<AgentShieldReportDoc> {
  const ref = doc(collection(db, 'agent_shield_reports'));
  try {
    await setDoc(ref, {
      ownerId: params.ownerId,
      title: params.title.trim().slice(0, AGENT_SHIELD_LIMITS.REPORT_TITLE_MAX),
      summary: params.summary.trim().slice(0, 1500),
      riskLevel: params.riskLevel,
      agentCount: Math.max(0, Math.floor(params.agentCount)),
      scanCount: Math.max(0, Math.floor(params.scanCount)),
      openAlertCount: Math.max(0, Math.floor(params.openAlertCount)),
      recommendations: params.recommendations.slice(0, 15),
      createdAt: serverTimestamp(),
    });
    await writeAgentShieldAuditLog({
      ownerId: params.ownerId,
      actorEmail: params.actorEmail,
      eventType: 'agent_report_created',
      targetResource: `agent_shield_reports/${ref.id}`,
      details: `Generated AgentShield report "${params.title.slice(0, 80)}".`,
    });
    const saved = await getDoc(ref);
    return { id: saved.id, ...(saved.data() as Omit<AgentShieldReportDoc, 'id'>) };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `agent_shield_reports/${ref.id}`);
  }
}

export async function deleteAgentShieldReport(reportId: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'agent_shield_reports', reportId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `agent_shield_reports/${reportId}`);
  }
}

export async function listAgentShieldAuditLogs(uid: string, maxRows = 60): Promise<AgentShieldAuditLogDoc[]> {
  try {
    return await queryOwnerNewestFirst<AgentShieldAuditLogDoc>('agent_shield_audit_logs', uid, maxRows);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'agent_shield_audit_logs');
  }
}

// ---------- AgentShield Airtm Billing ----------
export async function submitAgentShieldPayment(params: {
  uid: string;
  email: string;
  planId: 'pro' | 'business' | 'enterprise';
  transactionId: string;
  notes?: string;
}): Promise<AgentShieldPaymentDoc> {
  const normalizedTx = params.transactionId.trim();
  if (!AIRTM_TRANSACTION_ID_PATTERN.test(normalizedTx)) {
    throw new Error('Enter a valid Airtm Transaction ID (6–64 letters, numbers, hyphens, or underscores).');
  }
  const normalizedEmail = params.email.trim().toLowerCase().slice(0, 254);
  const txHash = await sha256Hex(normalizedTx.toLowerCase());
  const plan = AGENT_SHIELD_PLANS[params.planId];
  const paymentRef = doc(collection(db, 'agent_shield_payments'));
  const claimRef = doc(db, 'agent_shield_tx_claims', txHash);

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
      userEmail: normalizedEmail,
      planId: params.planId,
      amountUsd: plan.monthlyPriceUsd,
      receiverEmail: AIRTM_RECEIVER_EMAIL,
      transactionId: normalizedTx,
      txHash,
      notes: (params.notes || '').trim().slice(0, 400),
      status: 'pending_verification',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.toLowerCase().includes('permission') || msg.toLowerCase().includes('already exists')) {
      throw new Error('This Airtm Transaction ID has already been submitted. Each Transaction ID can only be used once.');
    }
    handleFirestoreError(err, OperationType.CREATE, `agent_shield_payments/${paymentRef.id}`);
  }

  await writeAgentShieldAuditLog({
    ownerId: params.uid,
    actorEmail: normalizedEmail,
    eventType: 'agentshield_payment_submitted',
    targetResource: `agent_shield_payments/${paymentRef.id}`,
    details: `Submitted Airtm TX ${normalizedTx} for AgentShield ${plan.name} ($${plan.monthlyPriceUsd}/mo).`,
  });

  const saved = await getDoc(paymentRef);
  return { id: saved.id, ...(saved.data() as Omit<AgentShieldPaymentDoc, 'id'>) };
}

export async function listUserAgentShieldPayments(uid: string, maxRows = 30): Promise<AgentShieldPaymentDoc[]> {
  try {
    return await queryOwnerNewestFirst<AgentShieldPaymentDoc>('agent_shield_payments', uid, maxRows);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'agent_shield_payments');
  }
}

// ---------- Admin Management Functions ----------
export async function adminListAgentShieldSubscriptions(maxRows = 100): Promise<AgentShieldSubDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const snap = await getDocs(query(collection(db, 'agent_shield_subscriptions'), limit(safeLimit)));
    return snap.docs.map((d) => d.data() as AgentShieldSubDoc);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, 'agent_shield_subscriptions');
  }
}

export async function adminListAgentShieldPayments(maxRows = 100): Promise<AgentShieldPaymentDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(collection(db, 'agent_shield_payments'), orderBy('createdAt', 'desc'), limit(safeLimit));
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AgentShieldPaymentDoc, 'id'>) }));
  } catch (err) {
    if (isMissingIndexError(err)) {
      const snap = await getDocs(query(collection(db, 'agent_shield_payments'), limit(safeLimit)));
      return sortByCreatedAtDesc(
        snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<AgentShieldPaymentDoc, 'id'>) })),
      );
    }
    handleFirestoreError(err, OperationType.LIST, 'agent_shield_payments');
  }
}

export async function adminReviewAgentShieldPayment(params: {
  payment: AgentShieldPaymentDoc;
  decision: 'approved' | 'rejected';
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const { payment, decision, adminEmail } = params;
  const safeAdminEmail = adminEmail.trim().toLowerCase().slice(0, 254);
  const safeNote = params.adminNote.trim().slice(0, 400);
  const paymentRef = doc(db, 'agent_shield_payments', payment.id);
  const subRef = doc(db, 'agent_shield_subscriptions', payment.ownerId);
  const eventRef = doc(collection(db, 'billing_events'));

  try {
    await runTransaction(db, async (tx) => {
      const subSnap = decision === 'approved' ? await tx.get(subRef) : null;

      tx.update(paymentRef, {
        status: decision,
        reviewedBy: safeAdminEmail,
        adminNote: safeNote,
        updatedAt: serverTimestamp(),
      });

      if (decision === 'approved') {
        const plan = AGENT_SHIELD_PLANS[payment.planId];
        if (subSnap && subSnap.exists()) {
          tx.update(subRef, {
            planId: payment.planId,
            status: 'active',
            maxAgents: plan.maxAgents,
            monthlyScanLimit: plan.monthlyScanLimit,
            scansUsedThisPeriod: 0,
            periodKey: getCurrentPeriodKey(),
            lastPaymentId: payment.id,
            cancelAtPeriodEnd: false,
            updatedAt: serverTimestamp(),
          });
        } else {
          tx.set(subRef, {
            ownerId: payment.ownerId,
            planId: payment.planId,
            status: 'active',
            maxAgents: plan.maxAgents,
            monthlyScanLimit: plan.monthlyScanLimit,
            scansUsedThisPeriod: 0,
            periodKey: getCurrentPeriodKey(),
            lastPaymentId: payment.id,
            cancelAtPeriodEnd: false,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        }
      }

      tx.set(eventRef, {
        eventType: decision === 'approved' ? 'payment_approved' : 'payment_rejected',
        ownerId: payment.ownerId,
        planId: payment.planId,
        amountUsd: payment.amountUsd,
        paymentId: payment.id,
        summary:
          decision === 'approved'
            ? `AgentShield ${payment.planId.toUpperCase()} TX ${payment.transactionId} approved ($${payment.amountUsd} USD).`
            : `AgentShield ${payment.planId.toUpperCase()} TX ${payment.transactionId} rejected.`,
        recordedBy: safeAdminEmail,
        createdAt: serverTimestamp(),
      });
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `agent_shield_payments/${payment.id}`);
  }
}

export async function adminRefundAgentShieldPayment(params: {
  payment: AgentShieldPaymentDoc;
  adminEmail: string;
  adminNote: string;
}): Promise<void> {
  const { payment, adminEmail } = params;
  if (payment.status !== 'approved') {
    throw new Error('Only approved AgentShield payments can be refunded.');
  }
  const safeAdminEmail = adminEmail.trim().toLowerCase().slice(0, 254);
  const safeNote = params.adminNote.trim().slice(0, 400);
  const paymentRef = doc(db, 'agent_shield_payments', payment.id);
  const subRef = doc(db, 'agent_shield_subscriptions', payment.ownerId);
  const eventRef = doc(collection(db, 'billing_events'));

  try {
    await runTransaction(db, async (tx) => {
      const subSnap = await tx.get(subRef);

      tx.update(paymentRef, {
        status: 'refunded',
        reviewedBy: safeAdminEmail,
        adminNote: safeNote || 'Refund processed by administrator.',
        updatedAt: serverTimestamp(),
      });

      if (subSnap.exists()) {
        tx.update(subRef, {
          status: 'refunded',
          maxAgents: 0,
          monthlyScanLimit: 0,
          cancelAtPeriodEnd: true,
          lastPaymentId: payment.id,
          updatedAt: serverTimestamp(),
        });
      } else {
        tx.set(subRef, {
          ownerId: payment.ownerId,
          planId: payment.planId,
          status: 'refunded',
          maxAgents: 0,
          monthlyScanLimit: 0,
          scansUsedThisPeriod: 0,
          periodKey: getCurrentPeriodKey(),
          cancelAtPeriodEnd: true,
          lastPaymentId: payment.id,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      }

      tx.set(eventRef, {
        eventType: 'payment_refunded',
        ownerId: payment.ownerId,
        planId: payment.planId,
        amountUsd: payment.amountUsd,
        paymentId: payment.id,
        summary: `Refunded AgentShield ${payment.planId.toUpperCase()} TX ${payment.transactionId} ($${payment.amountUsd} USD). ${safeNote}`.trim().slice(0, 500),
        recordedBy: safeAdminEmail,
        createdAt: serverTimestamp(),
      });
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `agent_shield_payments/${payment.id}`);
  }
}

export async function adminResetAgentShieldQuota(params: {
  ownerId: string;
  planId: AgentShieldPlanId;
}): Promise<void> {
  const plan = AGENT_SHIELD_PLANS[params.planId];
  try {
    await updateDoc(doc(db, 'agent_shield_subscriptions', params.ownerId), {
      planId: params.planId,
      status: 'active',
      maxAgents: plan.maxAgents,
      monthlyScanLimit: plan.monthlyScanLimit,
      scansUsedThisPeriod: 0,
      periodKey: getCurrentPeriodKey(),
      cancelAtPeriodEnd: false,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `agent_shield_subscriptions/${params.ownerId}`);
  }
}

// ---------- Hashed AgentShield API Keys (reuses /api_key_records schema) ----------
export interface AgentShieldApiKeyRecord {
  id: string;
  ownerId: string;
  label: string;
  prefix: string;
  keyHash: string;
  scopes: string[];
  status: 'active' | 'revoked';
  createdAt: Timestamp | null;
}

export async function createAgentShieldApiKeyRecord(params: {
  ownerId: string;
  actorEmail: string;
  agentName: string;
  prefix: string;
  keyHash: string;
}): Promise<{ id: string; stored: boolean }> {
  const keyRef = doc(collection(db, 'api_key_records'));
  const cleanLabel = `AgentShield: ${params.agentName.trim() || 'AI Agent'}`.slice(0, 80);
  try {
    await setDoc(keyRef, {
      ownerId: params.ownerId,
      label: cleanLabel,
      prefix: params.prefix,
      keyHash: params.keyHash,
      scopes: ['agentshield:inspect', 'agentshield:approvals'],
      status: 'active',
      createdAt: serverTimestamp(),
    });
    await writeAgentShieldAuditLog({
      ownerId: params.ownerId,
      actorEmail: params.actorEmail,
      eventType: 'agent_api_key_created',
      targetResource: `api_key_records/${keyRef.id}`,
      details: `Issued API key prefix ${params.prefix} for "${params.agentName.slice(0, 80)}". Only SHA-256 hash stored.`,
    });
    return { id: keyRef.id, stored: true };
  } catch {
    return { id: keyRef.id, stored: false };
  }
}

export async function listAgentShieldApiKeyRecords(
  uid: string,
  maxRows = 25,
): Promise<AgentShieldApiKeyRecord[]> {
  try {
    const rows = await queryOwnerNewestFirst<AgentShieldApiKeyRecord>('api_key_records', uid, maxRows);
    return rows.filter((r) => r.label.startsWith('AgentShield:'));
  } catch {
    return [];
  }
}

