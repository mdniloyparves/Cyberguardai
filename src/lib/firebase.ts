import { initializeApp } from 'firebase/app';
import { getAuth, GoogleAuthProvider } from 'firebase/auth';
import {
  disableNetwork,
  doc,
  enableNetwork,
  getDocFromServer,
  getFirestore,
  initializeFirestore,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

const app = initializeApp(firebaseConfig);
const configuredDbId = (firebaseConfig.firestoreDatabaseId || '').trim();
const resolvedDatabaseId =
  configuredDbId && configuredDbId !== '(default)' ? configuredDbId : undefined;

function createFirestoreDb() {
  const settings = { experimentalForceLongPolling: true };
  try {
    return resolvedDatabaseId
      ? initializeFirestore(app, settings, resolvedDatabaseId)
      : initializeFirestore(app, settings);
  } catch {
    return resolvedDatabaseId ? getFirestore(app, resolvedDatabaseId) : getFirestore(app);
  }
}

export const db = createFirestoreDb();
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error:', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function probeFirestoreRestReason(projectId: string, databaseId: string): Promise<string | null> {
  try {
    const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/${encodeURIComponent(databaseId)}/documents/test/connection?key=${encodeURIComponent(firebaseConfig.apiKey)}`;
    const res = await fetch(url, { method: 'GET' });
    const text = await res.text();
    let apiStatus = '';
    let apiMessage = '';
    try {
      const parsed = JSON.parse(text) as { error?: { status?: string; message?: string } };
      apiStatus = parsed.error?.status || '';
      apiMessage = parsed.error?.message || '';
    } catch {
      apiMessage = text.slice(0, 200);
    }
    if (res.ok) return null;
    // Document-level 404 means the database EXISTS and IS reachable (e.g. Test Mode or public read)
    if (res.status === 404 && /document\s+["']?[^"']+["']?\s+not found/i.test(apiMessage)) {
      return null;
    }
    // Security-rules denial means the database EXISTS and IS reachable via HTTPS
    if (res.status === 403 && /missing or insufficient permissions/i.test(apiMessage)) {
      return 'REACHABLE_RULES_DENIED';
    }
    return `HTTP ${res.status}${apiStatus ? ` ${apiStatus}` : ''}: ${apiMessage || res.statusText}`;
  } catch (probeErr) {
    return probeErr instanceof Error ? `Network probe failed: ${probeErr.message}` : null;
  }
}

export function isFirestoreOfflineError(error: unknown): boolean {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code?: unknown }).code || '').toLowerCase()
      : '';
  const message =
    error instanceof Error
      ? error.message
      : typeof error === 'string'
        ? error
        : '';
  return (
    code === 'unavailable' ||
    /client is offline|firestore is currently unreachable|permission denied on the service/i.test(
      message,
    )
  );
}

let firestoreConnectionError: string | null = null;
let firestoreReachable = true;
const connectionErrorListeners = new Set<(message: string | null) => void>();

function setFirestoreConnectionError(message: string | null): void {
  firestoreConnectionError = message;
  for (const listener of connectionErrorListeners) {
    listener(message);
  }
}

export function getFirestoreConnectionError(): string | null {
  return firestoreConnectionError;
}

export function isFirestoreServiceAvailable(): boolean {
  return firestoreReachable;
}

export function subscribeFirestoreConnectionError(
  listener: (message: string | null) => void,
): () => void {
  connectionErrorListeners.add(listener);
  listener(firestoreConnectionError);
  return () => {
    connectionErrorListeners.delete(listener);
  };
}

let activeProbePromise: Promise<boolean> | null = null;

async function runFirestoreConnectivityCheck(forceRetry = false): Promise<boolean> {
  const effectiveDbId = resolvedDatabaseId || '(default)';
  const missingFields = (['projectId', 'apiKey', 'appId', 'authDomain'] as const).filter(
    (key) => !(firebaseConfig[key] || '').trim(),
  );
  if (missingFields.length > 0) {
    const msg = `Firebase configuration is missing required fields: ${missingFields.join(', ')}.`;
    firestoreReachable = false;
    setFirestoreConnectionError(msg);
    await disableNetwork(db).catch(() => {});
    return false;
  }

  // Probe the Firestore REST endpoint first (~150ms) before opening the SDK streaming channel.
  // If Google Cloud returns 403 ACCESS_DENIED / 404, disabling the SDK network prevents
  // indefinite retries and the 10-second "Could not reach Cloud Firestore backend" timeout error.
  const restDetail = await probeFirestoreRestReason(firebaseConfig.projectId, effectiveDbId);
  if (restDetail && restDetail !== 'REACHABLE_RULES_DENIED') {
    firestoreReachable = false;
    const diagnostic = `Cloud Firestore (${firebaseConfig.projectId} / ${effectiveDbId}) returned ${restDetail}. Verify in Firebase Console that the "${effectiveDbId}" Firestore database exists, Cloud Firestore API (firestore.googleapis.com) is enabled, and no org/API restriction is blocking access.`;
    setFirestoreConnectionError(diagnostic);
    await disableNetwork(db).catch(() => {});
    console.warn(diagnostic);
    return false;
  }

  if (forceRetry) {
    await enableNetwork(db).catch(() => {});
  }
  firestoreReachable = true;
  setFirestoreConnectionError(null);

  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    const code =
      typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code?: unknown }).code)
        : '';
    if (code === 'permission-denied') return true;
    const message = error instanceof Error ? error.message : String(error);
    if (restDetail === 'REACHABLE_RULES_DENIED') {
      console.warn(
        `Firestore database "${effectiveDbId}" in "${firebaseConfig.projectId}" is reachable over HTTPS, but the realtime SDK channel was blocked or timed out (${code || 'offline'}).`,
      );
      return true;
    }
    console.warn(
      `Firestore realtime check warning for "${firebaseConfig.projectId}" (${effectiveDbId}): ${message}`,
    );
  }
  return true;
}

export function testFirestoreConnection(): Promise<boolean> {
  if (!activeProbePromise) {
    activeProbePromise = runFirestoreConnectivityCheck(false);
  }
  return activeProbePromise;
}

export function waitForFirestoreReady(): Promise<boolean> {
  return testFirestoreConnection();
}

export function retryFirestoreConnection(): Promise<boolean> {
  activeProbePromise = runFirestoreConnectivityCheck(true);
  return activeProbePromise;
}
