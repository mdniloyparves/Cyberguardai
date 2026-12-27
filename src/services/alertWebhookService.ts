import {
  collection,
  deleteDoc,
  doc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  type Timestamp,
} from 'firebase/firestore';
import {
  ALERT_WEBHOOK_LIMITS,
  validateAlertWebhookUrl,
  type AlertWebhookEventId,
  type AlertWebhookProvider,
  type AlertWebhookRecord,
  type AlertWebhookSeverity,
} from '../../shared/alertWebhooks';
import {
  auth,
  db,
  handleFirestoreError,
  isFirestoreOfflineError,
  OperationType,
} from '../lib/firebase';
import { clampQueryLimit, sortByCreatedAtDesc } from './firestoreService';

const COLLECTION = 'alert_webhooks';

export async function listUserAlertWebhooks(uid: string): Promise<AlertWebhookRecord[]> {
  try {
    const q = query(
      collection(db, COLLECTION),
      where('ownerId', '==', uid),
      limit(clampQueryLimit(ALERT_WEBHOOK_LIMITS.maxPerUser)),
    );
    const snap = await getDocs(q);
    const rows = snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as Omit<AlertWebhookRecord, 'id'>),
    }));
    return sortByCreatedAtDesc(
      rows as Array<AlertWebhookRecord & { createdAt: Timestamp | null }>,
    );
  } catch (err) {
    if (isFirestoreOfflineError(err)) return [];
    handleFirestoreError(err, OperationType.LIST, COLLECTION);
  }
}

export async function createAlertWebhook(params: {
  uid: string;
  name: string;
  provider: AlertWebhookProvider;
  url: string;
  channelLabel?: string;
  minSeverity: AlertWebhookSeverity;
  events: AlertWebhookEventId[];
  mentionTag?: 'none' | 'here' | 'channel';
}): Promise<AlertWebhookRecord> {
  const currentUser = auth.currentUser;
  if (!currentUser || currentUser.uid !== params.uid) {
    throw new Error('Please sign in to save alert webhooks.');
  }

  const cleanName = params.name.trim().slice(0, ALERT_WEBHOOK_LIMITS.maxNameLength);
  if (!cleanName) {
    throw new Error('Enter a friendly name for this webhook.');
  }
  const urlCheck = validateAlertWebhookUrl(params.url, params.provider);
  if (!urlCheck.ok) {
    throw new Error(urlCheck.error);
  }
  if (!params.events.length) {
    throw new Error('Select at least one critical alert event to trigger this webhook.');
  }

  const cleanChannel = (params.channelLabel || '')
    .trim()
    .slice(0, ALERT_WEBHOOK_LIMITS.maxChannelLabelLength);
  const mentionTag = params.mentionTag || 'none';
  const ref = doc(collection(db, COLLECTION));

  const payload = {
    ownerId: params.uid,
    name: cleanName,
    provider: params.provider,
    url: urlCheck.normalized,
    ...(cleanChannel ? { channelLabel: cleanChannel } : {}),
    minSeverity: params.minSeverity,
    events: Array.from(new Set(params.events)),
    mentionTag,
    enabled: true,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(ref, payload);
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `${COLLECTION}/${ref.id}`);
  }

  return {
    id: ref.id,
    ownerId: params.uid,
    name: cleanName,
    provider: params.provider,
    url: urlCheck.normalized,
    ...(cleanChannel ? { channelLabel: cleanChannel } : {}),
    minSeverity: params.minSeverity,
    events: Array.from(new Set(params.events)),
    mentionTag,
    enabled: true,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

export async function updateAlertWebhook(
  id: string,
  patch: {
    enabled?: boolean;
    minSeverity?: AlertWebhookSeverity;
    events?: AlertWebhookEventId[];
    mentionTag?: 'none' | 'here' | 'channel';
    lastTestStatus?: 'success' | 'failed';
    lastTestCode?: number | null;
    lastTestedAt?: string;
  },
): Promise<void> {
  const ref = doc(db, COLLECTION, id);
  try {
    await updateDoc(ref, {
      ...patch,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `${COLLECTION}/${id}`);
  }
}

export async function deleteAlertWebhook(id: string): Promise<void> {
  const ref = doc(db, COLLECTION, id);
  try {
    await deleteDoc(ref);
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `${COLLECTION}/${id}`);
  }
}
