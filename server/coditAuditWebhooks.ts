import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {
  isCoditAuditCiCdEligible,
  validateWebhookEndpointUrl,
  type CoditAuditPlanId,
  type CoditAuditWebhookEvent,
} from '../shared/coditAudit.ts';

function isPrivateOrReservedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) {
    const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (version === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
    // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
    if (lower.startsWith('::ffff:')) {
      const mapped = lower.slice(7);
      if (net.isIP(mapped) === 4) return isPrivateOrReservedIp(mapped);
      return true;
    }
    return false;
  }
  return true;
}

export async function assertSafeWebhookTarget(rawUrl: string): Promise<
  | { ok: true; url: string; hostname: string }
  | { ok: false; error: string }
> {
  const staticCheck = validateWebhookEndpointUrl(rawUrl);
  if (!staticCheck.ok || !staticCheck.normalized) {
    return { ok: false, error: staticCheck.error || 'Invalid webhook URL.' };
  }
  const parsed = new URL(staticCheck.normalized);
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');

  // If hostname is a literal IP, verify directly
  if (net.isIP(hostname) !== 0) {
    if (isPrivateOrReservedIp(hostname)) {
      return { ok: false, error: 'Private, loopback, or reserved IP webhook targets are blocked.' };
    }
    return { ok: true, url: staticCheck.normalized, hostname };
  }

  // Resolve DNS records and block if any resolved address is private/loopback/reserved
  try {
    const records = await dns.lookup(hostname, { all: true, verbatim: true });
    if (!records || records.length === 0) {
      return { ok: false, error: `Could not resolve webhook host "${hostname}".` };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return {
          ok: false,
          error: `Webhook host "${hostname}" resolves to a private or reserved IP address and is blocked.`,
        };
      }
    }
  } catch {
    return { ok: false, error: `DNS lookup failed for webhook host "${hostname}".` };
  }

  return { ok: true, url: staticCheck.normalized, hostname };
}

function getFirestoreRestBase(): string | null {
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) return null;
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as {
      projectId?: string;
      firestoreDatabaseId?: string;
    };
    const projectId = (raw.projectId || '').trim();
    const databaseId = (raw.firestoreDatabaseId || '(default)').trim();
    if (!projectId) return null;
    return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/${encodeURIComponent(databaseId)}/documents`;
  } catch {
    return null;
  }
}

export async function verifyCoditAuditPaidTier(params: {
  idToken: string;
  uid: string;
  isAdmin: boolean;
}): Promise<{ ok: true; planId: CoditAuditPlanId } | { ok: false; status: number; error: string }> {
  if (params.isAdmin) {
    return { ok: true, planId: 'enterprise' };
  }
  const baseUrl = getFirestoreRestBase();
  if (!baseUrl) {
    return {
      ok: false,
      status: 503,
      error: 'Firebase project configuration unavailable on the server. Cannot verify subscription tier.',
    };
  }
  try {
    const res = await fetch(
      `${baseUrl}/codit_audit_subscriptions/${encodeURIComponent(params.uid)}`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${params.idToken}` },
        signal: AbortSignal.timeout(5000),
      },
    );
    if (res.status === 404) {
      return {
        ok: false,
        status: 403,
        error: 'Webhook triggers and CI/CD integrations require an active Professional or Enterprise Codit Audit plan.',
      };
    }
    if (!res.ok) {
      return {
        ok: false,
        status: res.status === 403 ? 403 : 503,
        error: 'Unable to verify your Codit Audit subscription status from the database. Ensure Firestore is enabled and reachable.',
      };
    }
    const doc = (await res.json()) as {
      fields?: Record<string, { stringValue?: string }>;
    };
    const planId = (doc.fields?.planId?.stringValue || 'free') as CoditAuditPlanId;
    const status = doc.fields?.status?.stringValue || '';
    if (!isCoditAuditCiCdEligible(planId, status)) {
      return {
        ok: false,
        status: 403,
        error: 'Webhook triggers and CI/CD integrations are available only on active Professional ($49/mo) and Enterprise ($149/mo) plans.',
      };
    }
    return { ok: true, planId };
  } catch {
    return {
      ok: false,
      status: 503,
      error: 'Could not reach Firestore to verify your Codit Audit plan. Please retry shortly.',
    };
  }
}

export async function dispatchCoditAuditTestWebhook(params: {
  url: string;
  webhookName: string;
  events: CoditAuditWebhookEvent[];
  planId: CoditAuditPlanId;
  signingSecret?: string;
  actorEmail: string;
}): Promise<{
  ok: boolean;
  deliveryId: string;
  statusCode: number | null;
  latencyMs: number;
  message: string;
}> {
  const deliveryId = `evt_test_${crypto.randomBytes(8).toString('hex')}`;
  const target = await assertSafeWebhookTarget(params.url);
  if (!target.ok) {
    return {
      ok: false,
      deliveryId,
      statusCode: null,
      latencyMs: 0,
      message: target.error,
    };
  }

  const timestamp = new Date().toISOString();
  const payload = JSON.stringify({
    id: deliveryId,
    event: 'codit_audit.webhook.test',
    product: 'Codit Audit',
    plan: params.planId,
    webhookName: params.webhookName.slice(0, 100),
    subscribedEvents: params.events,
    triggeredBy: params.actorEmail,
    timestamp,
    sampleFinding: {
      severity: 'high',
      category: 'OWASP-A03',
      title: 'Test notification — parameterized query check verified',
      repository: 'example-org/sample-service',
    },
  });

  // Sign with user-provided ephemeral secret if sent, otherwise derive a one-time HMAC tag
  const hmacKey =
    params.signingSecret && params.signingSecret.trim().length >= 8
      ? params.signingSecret.trim()
      : crypto.randomBytes(32).toString('hex');
  const signature = crypto.createHmac('sha256', hmacKey).update(payload).digest('hex');

  const startedAt = Date.now();
  try {
    const res = await fetch(target.url, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': 'CoditAudit-Webhook/1.0',
        'X-CoditAudit-Event': 'codit_audit.webhook.test',
        'X-CoditAudit-Delivery': deliveryId,
        'X-CoditAudit-Timestamp': timestamp,
        'X-CoditAudit-Signature-256': `sha256=${signature}`,
      },
      body: payload,
      signal: AbortSignal.timeout(6000),
    });
    const latencyMs = Date.now() - startedAt;
    if (res.status >= 300 && res.status < 400) {
      return {
        ok: false,
        deliveryId,
        statusCode: res.status,
        latencyMs,
        message: `Endpoint returned a redirect (HTTP ${res.status}). Redirects are not followed for webhook deliveries—use the final HTTPS URL.`,
      };
    }
    const ok = res.status >= 200 && res.status < 300;
    return {
      ok,
      deliveryId,
      statusCode: res.status,
      latencyMs,
      message: ok
        ? `Test webhook delivered successfully (HTTP ${res.status} in ${latencyMs}ms).`
        : `Endpoint responded with HTTP ${res.status} (${res.statusText || 'non-2xx'}) in ${latencyMs}ms.`,
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const msg =
      err instanceof Error && err.name === 'TimeoutError'
        ? 'Webhook delivery timed out after 6 seconds.'
        : 'Unable to connect to the webhook endpoint from the server.';
    return {
      ok: false,
      deliveryId,
      statusCode: null,
      latencyMs,
      message: msg,
    };
  }
}
