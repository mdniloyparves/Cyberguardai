import {
  collection,
  deleteDoc,
  doc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from 'firebase/firestore';
import {
  isValidRepoSlug,
  validateWebhookEndpointUrl,
  type CoditAuditCiProvider,
  type CoditAuditCiTrigger,
  type CoditAuditFailSeverity,
  type CoditAuditWebhookEvent,
} from '../../shared/coditAudit';
import { db, handleFirestoreError, OperationType } from '../lib/firebase';
import { parseJsonResponse } from '../lib/http';
import {
  clampQueryLimit,
  isMissingIndexError,
  sha256Hex,
  sortByCreatedAtDesc,
} from './firestoreService';

export interface CoditAuditWebhookDoc {
  id: string;
  ownerId: string;
  name: string;
  url: string;
  events: CoditAuditWebhookEvent[];
  secretHash: string;
  secretLast4: string;
  enabled: boolean;
  lastTestStatus?: number | null;
  lastTestOk?: boolean;
  lastTestMessage?: string;
  lastTestedAt?: Timestamp | null;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface CoditAuditPipelineDoc {
  id: string;
  ownerId: string;
  name: string;
  provider: CoditAuditCiProvider;
  repository: string;
  branchPattern: string;
  triggers: CoditAuditCiTrigger[];
  failOnSeverity: CoditAuditFailSeverity;
  webhookId?: string;
  enabled: boolean;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export interface WebhookTestResult {
  ok: boolean;
  deliveryId: string;
  statusCode: number | null;
  latencyMs: number;
  message: string;
}

/**
 * Generates a CSPRNG signing secret (`whsec_<48 hex chars>`).
 * Only the SHA-256 hash and last 4 characters are persisted in Firestore.
 */
export async function generateWebhookSigningSecret(): Promise<{
  rawSecret: string;
  secretHash: string;
  secretLast4: string;
}> {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const rawSecret = `whsec_${hex}`;
  const secretHash = await sha256Hex(rawSecret);
  return {
    rawSecret,
    secretHash,
    secretLast4: hex.slice(-4),
  };
}

export async function listCoditAuditWebhooks(
  uid: string,
  maxRows = 50,
): Promise<CoditAuditWebhookDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'codit_audit_webhooks'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as Omit<CoditAuditWebhookDoc, 'id'>),
    }));
  } catch (err) {
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'codit_audit_webhooks');
    }
    const qFallback = query(
      collection(db, 'codit_audit_webhooks'),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<CoditAuditWebhookDoc, 'id'>) })),
    );
  }
}

export async function createCoditAuditWebhook(params: {
  ownerId: string;
  name: string;
  url: string;
  events: CoditAuditWebhookEvent[];
}): Promise<{ webhook: CoditAuditWebhookDoc; rawSecret: string }> {
  const cleanName = params.name.trim().slice(0, 100);
  if (!cleanName) throw new Error('Provide a descriptive webhook name.');
  const urlCheck = validateWebhookEndpointUrl(params.url);
  if (!urlCheck.ok || !urlCheck.normalized) {
    throw new Error(urlCheck.error || 'Enter a valid HTTPS webhook URL.');
  }
  const uniqueEvents = Array.from(new Set(params.events)).slice(0, 7);
  if (uniqueEvents.length === 0) {
    throw new Error('Select at least one webhook trigger event.');
  }

  const { rawSecret, secretHash, secretLast4 } = await generateWebhookSigningSecret();
  const ref = doc(collection(db, 'codit_audit_webhooks'));
  try {
    await setDoc(ref, {
      ownerId: params.ownerId,
      name: cleanName,
      url: urlCheck.normalized,
      events: uniqueEvents,
      secretHash,
      secretLast4,
      enabled: true,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `codit_audit_webhooks/${ref.id}`);
  }

  return {
    rawSecret,
    webhook: {
      id: ref.id,
      ownerId: params.ownerId,
      name: cleanName,
      url: urlCheck.normalized,
      events: uniqueEvents,
      secretHash,
      secretLast4,
      enabled: true,
      createdAt: Timestamp.now(),
      updatedAt: Timestamp.now(),
    },
  };
}

export async function toggleCoditAuditWebhook(id: string, enabled: boolean): Promise<void> {
  try {
    await updateDoc(doc(db, 'codit_audit_webhooks', id), {
      enabled,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `codit_audit_webhooks/${id}`);
  }
}

export async function rotateCoditAuditWebhookSecret(
  id: string,
): Promise<{ rawSecret: string; secretHash: string; secretLast4: string }> {
  const next = await generateWebhookSigningSecret();
  try {
    await updateDoc(doc(db, 'codit_audit_webhooks', id), {
      secretHash: next.secretHash,
      secretLast4: next.secretLast4,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `codit_audit_webhooks/${id}`);
  }
  return next;
}

export async function recordCoditAuditWebhookTestResult(
  id: string,
  result: WebhookTestResult,
): Promise<void> {
  try {
    await updateDoc(doc(db, 'codit_audit_webhooks', id), {
      lastTestStatus: result.statusCode,
      lastTestOk: result.ok,
      lastTestMessage: result.message.slice(0, 300),
      lastTestedAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch {
    // Non-fatal metadata update after delivery attempt
  }
}

export async function deleteCoditAuditWebhook(id: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'codit_audit_webhooks', id));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `codit_audit_webhooks/${id}`);
  }
}

export async function sendTestWebhookDelivery(params: {
  idToken: string;
  webhook: CoditAuditWebhookDoc;
  signingSecret?: string;
}): Promise<WebhookTestResult> {
  const res = await fetch('/api/codit-audit/webhooks/test', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      Authorization: `Bearer ${params.idToken}`,
    },
    body: JSON.stringify({
      url: params.webhook.url,
      webhookName: params.webhook.name,
      events: params.webhook.events,
      ...(params.signingSecret ? { signingSecret: params.signingSecret } : {}),
    }),
  });
  const data = await parseJsonResponse<Partial<WebhookTestResult> & { error?: string }>(
    res,
    'Webhook test endpoint',
  );
  if (typeof data.ok !== 'boolean' || !data.message) {
    throw new Error(data.error || `Webhook test failed (HTTP ${res.status}).`);
  }
  return {
    ok: data.ok,
    deliveryId: data.deliveryId || 'unknown',
    statusCode: data.statusCode ?? null,
    latencyMs: data.latencyMs ?? 0,
    message: data.message,
  };
}

// ---------- CI/CD Pipelines ----------

export async function listCoditAuditPipelines(
  uid: string,
  maxRows = 50,
): Promise<CoditAuditPipelineDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'codit_audit_cicd_pipelines'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as Omit<CoditAuditPipelineDoc, 'id'>),
    }));
  } catch (err) {
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'codit_audit_cicd_pipelines');
    }
    const qFallback = query(
      collection(db, 'codit_audit_cicd_pipelines'),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({ id: d.id, ...(d.data() as Omit<CoditAuditPipelineDoc, 'id'>) })),
    );
  }
}

export async function createCoditAuditPipeline(params: {
  ownerId: string;
  name: string;
  provider: CoditAuditCiProvider;
  repository: string;
  branchPattern: string;
  triggers: CoditAuditCiTrigger[];
  failOnSeverity: CoditAuditFailSeverity;
  webhookId?: string;
}): Promise<CoditAuditPipelineDoc> {
  const cleanName = params.name.trim().slice(0, 100);
  const cleanRepo = params.repository.trim();
  const cleanBranch = params.branchPattern.trim().slice(0, 120) || 'main';
  if (!cleanName) throw new Error('Provide a pipeline display name.');
  if (!isValidRepoSlug(cleanRepo)) {
    throw new Error('Repository must use owner/repo format (e.g. acme/web-app).');
  }
  const uniqueTriggers = Array.from(new Set(params.triggers)).slice(0, 5);
  if (uniqueTriggers.length === 0) {
    throw new Error('Select at least one CI/CD trigger event.');
  }
  const cleanWebhookId = (params.webhookId || '').trim();

  const ref = doc(collection(db, 'codit_audit_cicd_pipelines'));
  try {
    await setDoc(ref, {
      ownerId: params.ownerId,
      name: cleanName,
      provider: params.provider,
      repository: cleanRepo,
      branchPattern: cleanBranch,
      triggers: uniqueTriggers,
      failOnSeverity: params.failOnSeverity,
      ...(cleanWebhookId ? { webhookId: cleanWebhookId } : {}),
      enabled: true,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `codit_audit_cicd_pipelines/${ref.id}`);
  }

  return {
    id: ref.id,
    ownerId: params.ownerId,
    name: cleanName,
    provider: params.provider,
    repository: cleanRepo,
    branchPattern: cleanBranch,
    triggers: uniqueTriggers,
    failOnSeverity: params.failOnSeverity,
    ...(cleanWebhookId ? { webhookId: cleanWebhookId } : {}),
    enabled: true,
    createdAt: Timestamp.now(),
    updatedAt: Timestamp.now(),
  };
}

export async function toggleCoditAuditPipeline(id: string, enabled: boolean): Promise<void> {
  try {
    await updateDoc(doc(db, 'codit_audit_cicd_pipelines', id), {
      enabled,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `codit_audit_cicd_pipelines/${id}`);
  }
}

export async function deleteCoditAuditPipeline(id: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'codit_audit_cicd_pipelines', id));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `codit_audit_cicd_pipelines/${id}`);
  }
}
