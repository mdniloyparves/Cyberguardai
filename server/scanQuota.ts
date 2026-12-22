import type { NextFunction, Response } from 'express';
import type { AuthenticatedRequest } from './auth.ts';

const MAX_CONCURRENT_GLOBAL_PER_USER = 2;
const MAX_CONCURRENT_PER_ENDPOINT_PER_USER = 1;
const USER_MINUTE_WINDOW_MS = 60 * 1000;
const USER_HOUR_WINDOW_MS = 60 * 60 * 1000;
const MAX_SCANS_PER_MINUTE_PER_USER = 10;
const MAX_SCANS_PER_HOUR_PER_USER = 60;
const MAX_TRACKED_USERS = 10_000;

export type ScanEndpointKey =
  | 'url_scan'
  | 'phishing_scan'
  | 'deepfake_image'
  | 'deepfake_video'
  | 'malware_scan';

const activeGlobalByUser = new Map<string, number>();
const activeByUserEndpoint = new Map<string, number>();
const scanTimestampsByUser = new Map<string, number[]>();

function pruneTimestampMap(now: number): void {
  if (scanTimestampsByUser.size < MAX_TRACKED_USERS) return;
  for (const [uid, list] of scanTimestampsByUser) {
    const kept = list.filter((ts) => now - ts < USER_HOUR_WINDOW_MS);
    if (kept.length === 0) {
      scanTimestampsByUser.delete(uid);
    } else {
      scanTimestampsByUser.set(uid, kept);
    }
  }
}

export function checkAndRecordUserScanRateLimit(
  uid: string,
  now = Date.now(),
): { ok: true } | { ok: false; status: number; error: string } {
  pruneTimestampMap(now);
  const history = (scanTimestampsByUser.get(uid) || []).filter(
    (ts) => now - ts < USER_HOUR_WINDOW_MS,
  );
  const lastMinuteCount = history.filter((ts) => now - ts < USER_MINUTE_WINDOW_MS).length;

  if (lastMinuteCount >= MAX_SCANS_PER_MINUTE_PER_USER) {
    scanTimestampsByUser.set(uid, history);
    return {
      ok: false,
      status: 429,
      error: 'Per-account scan rate limit reached (max 10 per minute). Please wait briefly and try again.',
    };
  }
  if (history.length >= MAX_SCANS_PER_HOUR_PER_USER) {
    scanTimestampsByUser.set(uid, history);
    return {
      ok: false,
      status: 429,
      error: 'Hourly scan request limit reached for your account. Please try again later.',
    };
  }
  history.push(now);
  scanTimestampsByUser.set(uid, history);
  return { ok: true };
}

export function acquireUserScanSlot(
  uid: string,
  endpoint: ScanEndpointKey,
): { ok: true; release: () => void } | { ok: false; status: number; error: string } {
  const globalCount = activeGlobalByUser.get(uid) || 0;
  if (globalCount >= MAX_CONCURRENT_GLOBAL_PER_USER) {
    return {
      ok: false,
      status: 429,
      error: 'Too many simultaneous scans running for your account. Please wait for an active scan to finish.',
    };
  }

  const epKey = `${uid}:${endpoint}`;
  const epCount = activeByUserEndpoint.get(epKey) || 0;
  if (epCount >= MAX_CONCURRENT_PER_ENDPOINT_PER_USER) {
    return {
      ok: false,
      status: 429,
      error: 'A scan of this type is already running for your account. Please wait for it to finish.',
    };
  }

  activeGlobalByUser.set(uid, globalCount + 1);
  activeByUserEndpoint.set(epKey, epCount + 1);

  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    const gNext = (activeGlobalByUser.get(uid) || 1) - 1;
    if (gNext <= 0) activeGlobalByUser.delete(uid);
    else activeGlobalByUser.set(uid, gNext);

    const eNext = (activeByUserEndpoint.get(epKey) || 1) - 1;
    if (eNext <= 0) activeByUserEndpoint.delete(epKey);
    else activeByUserEndpoint.set(epKey, eNext);
  };

  return { ok: true, release };
}

/**
 * Guards authenticated scan endpoints against parallel burst races and
 * IP-rotation rate-limit bypasses keyed by verified Firebase UID.
 */
export async function runWithUserScanGuard(
  req: AuthenticatedRequest,
  res: Response,
  endpoint: ScanEndpointKey,
  handler: () => Promise<void> | void,
): Promise<void> {
  const uid = req.user?.uid;
  if (!uid) {
    res.status(401).json({ error: 'Authentication required. Please sign in to continue.' });
    return;
  }

  const slot = acquireUserScanSlot(uid, endpoint);
  if (!slot.ok) {
    res.status(slot.status).json({ error: slot.error });
    return;
  }

  try {
    const rateCheck = checkAndRecordUserScanRateLimit(uid);
    if (!rateCheck.ok) {
      res.status(rateCheck.status).json({ error: rateCheck.error });
      return;
    }
    await handler();
  } finally {
    slot.release();
  }
}

/**
 * Express middleware that locks concurrent in-flight scan calls and enforces
 * per-UID rate limits before expensive AI/upload processing runs.
 */
export function requireUserScanGuard(endpoint: ScanEndpointKey) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const uid = req.user?.uid;
    if (!uid) {
      res.status(401).json({ error: 'Authentication required. Please sign in to continue.' });
      return;
    }

    const slot = acquireUserScanSlot(uid, endpoint);
    if (!slot.ok) {
      res.status(slot.status).json({ error: slot.error });
      return;
    }

    const rateCheck = checkAndRecordUserScanRateLimit(uid);
    if (!rateCheck.ok) {
      slot.release();
      res.status(rateCheck.status).json({ error: rateCheck.error });
      return;
    }

    res.on('finish', slot.release);
    res.on('close', slot.release);
    next();
  };
}

export function getActiveScanCountsForTest(uid: string, endpoint: ScanEndpointKey) {
  return {
    global: activeGlobalByUser.get(uid) || 0,
    endpoint: activeByUserEndpoint.get(`${uid}:${endpoint}`) || 0,
  };
}

export function sweepScanQuotaState(now = Date.now()): { prunedUsers: number } {
  let prunedUsers = 0;
  for (const [uid, list] of scanTimestampsByUser) {
    const kept = list.filter((ts) => now - ts < USER_HOUR_WINDOW_MS);
    if (kept.length === 0) {
      scanTimestampsByUser.delete(uid);
      prunedUsers += 1;
    } else if (kept.length !== list.length) {
      scanTimestampsByUser.set(uid, kept);
    }
  }
  return { prunedUsers };
}
