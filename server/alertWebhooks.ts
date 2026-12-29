import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import {
  buildDiscordAlertPayload,
  buildSlackAlertPayload,
  validateAlertWebhookUrl,
  type AlertWebhookEventId,
  type AlertWebhookProvider,
  type AlertWebhookSeverity,
} from '../shared/alertWebhooks.ts';
import {
  buildBotBlockerDiscordPayload,
  buildBotBlockerSlackPayload,
  type BotBlockerAlertMessageInput,
} from '../shared/botBlocker.ts';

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
    if (lower.startsWith('::ffff:')) {
      const mapped = lower.slice(7);
      if (net.isIP(mapped) === 4) return isPrivateOrReservedIp(mapped);
      return true;
    }
    return false;
  }
  return true;
}

export async function assertSafeAlertWebhookTarget(
  rawUrl: string,
  provider: AlertWebhookProvider,
): Promise<{ ok: true; url: string; hostname: string } | { ok: false; error: string }> {
  const staticCheck = validateAlertWebhookUrl(rawUrl, provider);
  if (!staticCheck.ok) {
    return { ok: false, error: staticCheck.error };
  }

  const hostname = staticCheck.hostname;
  if (net.isIP(hostname) !== 0) {
    return { ok: false, error: 'Direct IP addresses are not permitted for Slack or Discord webhooks.' };
  }

  try {
    const records = await dns.lookup(hostname, { all: true, verbatim: true });
    if (!records || records.length === 0) {
      return { ok: false, error: `Could not resolve webhook host "${hostname}".` };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return {
          ok: false,
          error: `Webhook host "${hostname}" resolved to a restricted network address and was blocked.`,
        };
      }
    }
  } catch {
    return { ok: false, error: `DNS lookup failed for webhook host "${hostname}".` };
  }

  return { ok: true, url: staticCheck.normalized, hostname };
}

export async function dispatchAlertWebhookTest(params: {
  provider: AlertWebhookProvider;
  url: string;
  webhookName: string;
  minSeverity: AlertWebhookSeverity;
  events: AlertWebhookEventId[];
  mentionTag?: 'none' | 'here' | 'channel';
  actorEmail: string;
}): Promise<{
  ok: boolean;
  deliveryId: string;
  statusCode: number | null;
  latencyMs: number;
  message: string;
}> {
  const deliveryId = `alert_test_${crypto.randomBytes(6).toString('hex')}`;
  const target = await assertSafeAlertWebhookTarget(params.url, params.provider);
  if (!target.ok) {
    return {
      ok: false,
      deliveryId,
      statusCode: null,
      latencyMs: 0,
      message: target.error,
    };
  }

  const timestampIso = new Date().toISOString();
  const sampleEvent: AlertWebhookEventId = params.events[0] || 'critical_url_threat';
  const payloadInput = {
    title: `Test Alert — ${params.webhookName.slice(0, 80)}`,
    severity: params.minSeverity,
    source: 'CyberGuard AI Settings',
    summary:
      'Your automated security alert webhook is connected and verified. Future critical detections matching your selected events will be delivered to this channel.',
    eventId: sampleEvent,
    actorEmail: params.actorEmail,
    mentionTag: params.mentionTag ?? 'none',
    timestampIso,
  };

  const body = JSON.stringify(
    params.provider === 'slack'
      ? buildSlackAlertPayload(payloadInput)
      : buildDiscordAlertPayload(payloadInput),
  );

  const startedAt = Date.now();
  try {
    const res = await fetch(target.url, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'CyberGuardAI-Alerts/1.0',
      },
      body,
      signal: AbortSignal.timeout(6000),
    });
    const latencyMs = Date.now() - startedAt;

    if (res.status >= 300 && res.status < 400) {
      return {
        ok: false,
        deliveryId,
        statusCode: res.status,
        latencyMs,
        message: `Endpoint returned a redirect (HTTP ${res.status}). Redirects are disabled for security—use the direct webhook URL.`,
      };
    }

    const ok = res.status >= 200 && res.status < 300;
    const providerLabel = params.provider === 'slack' ? 'Slack' : 'Discord';
    return {
      ok,
      deliveryId,
      statusCode: res.status,
      latencyMs,
      message: ok
        ? `Test alert sent to ${providerLabel} (HTTP ${res.status} in ${latencyMs}ms).`
        : `${providerLabel} rejected the request (HTTP ${res.status} ${res.statusText || ''}). Double-check the webhook URL.`,
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const message =
      err instanceof Error && err.name === 'TimeoutError'
        ? 'Webhook delivery timed out after 6 seconds.'
        : 'Unable to reach the webhook endpoint from the server.';
    return {
      ok: false,
      deliveryId,
      statusCode: null,
      latencyMs,
      message,
    };
  }
}

export async function dispatchBotBlockerWebhookAlert(params: {
  provider: AlertWebhookProvider;
  url: string;
  alert: BotBlockerAlertMessageInput;
}): Promise<{
  ok: boolean;
  deliveryId: string;
  provider: AlertWebhookProvider;
  statusCode: number | null;
  latencyMs: number;
  message: string;
  timestampIso: string;
}> {
  const timestampIso = params.alert.timestampIso || new Date().toISOString();
  const deliveryId = `bb_wh_${crypto.randomBytes(6).toString('hex')}`;
  const target = await assertSafeAlertWebhookTarget(params.url, params.provider);
  if (!target.ok) {
    return {
      ok: false,
      deliveryId,
      provider: params.provider,
      statusCode: null,
      latencyMs: 0,
      message: target.error,
      timestampIso,
    };
  }

  const enriched: BotBlockerAlertMessageInput = { ...params.alert, timestampIso };
  const body = JSON.stringify(
    params.provider === 'slack'
      ? buildBotBlockerSlackPayload(enriched)
      : buildBotBlockerDiscordPayload(enriched),
  );

  const startedAt = Date.now();
  try {
    const res = await fetch(target.url, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'CyberGuardAI-BotBlocker-Alerts/1.0',
      },
      body,
      signal: AbortSignal.timeout(6000),
    });
    const latencyMs = Date.now() - startedAt;

    if (res.status >= 300 && res.status < 400) {
      return {
        ok: false,
        deliveryId,
        provider: params.provider,
        statusCode: res.status,
        latencyMs,
        message: `Endpoint returned a redirect (HTTP ${res.status}). Redirects are disabled for security.`,
        timestampIso,
      };
    }

    const ok = res.status >= 200 && res.status < 300;
    const providerLabel = params.provider === 'slack' ? 'Slack' : 'Discord';
    return {
      ok,
      deliveryId,
      provider: params.provider,
      statusCode: res.status,
      latencyMs,
      message: ok
        ? `${params.alert.isTest ? 'Test alert' : 'Security alert'} delivered to ${providerLabel} (HTTP ${res.status} in ${latencyMs}ms).`
        : `${providerLabel} rejected the alert (HTTP ${res.status} ${res.statusText || ''}). Verify the webhook URL.`,
      timestampIso,
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const message =
      err instanceof Error && err.name === 'TimeoutError'
        ? 'Webhook delivery timed out after 6 seconds.'
        : 'Unable to reach the webhook endpoint from the server.';
    return {
      ok: false,
      deliveryId,
      provider: params.provider,
      statusCode: null,
      latencyMs,
      message,
      timestampIso,
    };
  }
}

