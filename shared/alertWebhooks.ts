export type AlertWebhookProvider = 'slack' | 'discord';

export type AlertWebhookSeverity = 'critical' | 'high';

export type AlertWebhookEventId =
  | 'critical_url_threat'
  | 'critical_malware_flag'
  | 'critical_cloud_misconfig'
  | 'critical_code_vulnerability'
  | 'critical_agent_injection'
  | 'account_security_event';

export const ALERT_WEBHOOK_EVENTS: ReadonlyArray<{
  id: AlertWebhookEventId;
  label: string;
  description: string;
}> = [
  {
    id: 'critical_url_threat',
    label: 'Critical URL & Phishing Threats',
    description: 'Malicious URLs, credential-harvesting lures, and high-risk phishing detections.',
  },
  {
    id: 'critical_malware_flag',
    label: 'Malware Static Flags',
    description: 'High-risk file hashes and suspicious structural indicators from static analysis.',
  },
  {
    id: 'critical_cloud_misconfig',
    label: 'CloudGuard AI Misconfigurations',
    description: 'Public storage buckets, over-permissive IAM roles, and unencrypted databases.',
  },
  {
    id: 'critical_code_vulnerability',
    label: 'Code & Vibe-Code Vulnerabilities',
    description: 'Exposed secrets, SQL injection, open RLS policies, and remote code execution risks.',
  },
  {
    id: 'critical_agent_injection',
    label: 'AgentShield Prompt Injections',
    description: 'Unauthorized tool access attempts, prompt injections, and secret/PII leakage.',
  },
  {
    id: 'account_security_event',
    label: 'Account Security Events',
    description: 'API key creations, revocations, MFA changes, and administrative overrides.',
  },
] as const;

export const ALERT_WEBHOOK_EVENT_IDS: readonly AlertWebhookEventId[] = ALERT_WEBHOOK_EVENTS.map(
  (e) => e.id,
);

export const ALERT_WEBHOOK_LIMITS = {
  maxPerUser: 10,
  maxNameLength: 80,
  maxUrlLength: 400,
  maxChannelLabelLength: 60,
} as const;

const SLACK_ALLOWED_HOSTS = new Set(['hooks.slack.com', 'hooks.slack-gov.com']);
const DISCORD_ALLOWED_HOSTS = new Set(['discord.com', 'discordapp.com']);

export interface AlertWebhookRecord {
  id: string;
  ownerId: string;
  name: string;
  provider: AlertWebhookProvider;
  url: string;
  channelLabel?: string;
  minSeverity: AlertWebhookSeverity;
  events: AlertWebhookEventId[];
  mentionTag?: 'none' | 'here' | 'channel';
  enabled: boolean;
  lastTestStatus?: 'success' | 'failed';
  lastTestCode?: number | null;
  lastTestedAt?: string;
  createdAt?: unknown;
  updatedAt?: unknown;
}

export function validateAlertWebhookUrl(
  rawUrl: string,
  provider: AlertWebhookProvider,
): { ok: true; normalized: string; hostname: string } | { ok: false; error: string } {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'Webhook URL is required.' };
  }
  if (trimmed.length > ALERT_WEBHOOK_LIMITS.maxUrlLength) {
    return {
      ok: false,
      error: `Webhook URL must be ${ALERT_WEBHOOK_LIMITS.maxUrlLength} characters or fewer.`,
    };
  }
  if (/[\s\r\n]/.test(trimmed)) {
    return { ok: false, error: 'Webhook URL cannot contain spaces or newline characters.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Enter a valid HTTPS webhook URL.' };
  }

  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only HTTPS webhook URLs are allowed.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Webhook URLs must not include embedded credentials.' };
  }
  if (parsed.port && parsed.port !== '443') {
    return { ok: false, error: 'Custom ports are not permitted for Slack or Discord webhooks.' };
  }

  const host = parsed.hostname.toLowerCase();

  if (provider === 'slack') {
    if (!SLACK_ALLOWED_HOSTS.has(host)) {
      return {
        ok: false,
        error: 'Slack webhook URL must use https://hooks.slack.com/services/...',
      };
    }
    if (!/^\/services\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+/.test(parsed.pathname)) {
      return {
        ok: false,
        error: 'Slack webhook path must match /services/T.../B.../...',
      };
    }
  } else {
    if (!DISCORD_ALLOWED_HOSTS.has(host)) {
      return {
        ok: false,
        error: 'Discord webhook URL must use https://discord.com/api/webhooks/...',
      };
    }
    if (!/^\/api(?:\/v\d+)?\/webhooks\/\d{10,25}\/[A-Za-z0-9_-]{16,}/.test(parsed.pathname)) {
      return {
        ok: false,
        error: 'Discord webhook path must match /api/webhooks/<id>/<token>.',
      };
    }
  }

  // Strip fragment and return canonical origin + pathname
  const normalized = `${parsed.origin}${parsed.pathname}${parsed.search}`;
  return { ok: true, normalized, hostname: host };
}

export function maskWebhookUrl(rawUrl: string): string {
  const trimmed = (rawUrl || '').trim();
  try {
    const parsed = new URL(trimmed);
    const tail = parsed.pathname.length > 6 ? parsed.pathname.slice(-6) : parsed.pathname;
    const prefix = parsed.hostname.toLowerCase().includes('slack')
      ? '/services/•••/'
      : '/api/webhooks/•••/';
    return `${parsed.origin}${prefix}${tail}`;
  } catch {
    return '••••••••••••••••';
  }
}

export interface AlertPayloadInput {
  title: string;
  severity: AlertWebhookSeverity;
  source: string;
  summary: string;
  eventId: AlertWebhookEventId;
  actorEmail?: string;
  mentionTag?: 'none' | 'here' | 'channel';
  timestampIso?: string;
}

export function buildSlackAlertPayload(input: AlertPayloadInput): Record<string, unknown> {
  const timestamp = input.timestampIso || new Date().toISOString();
  const mentionPrefix =
    input.mentionTag === 'channel'
      ? '<!channel> '
      : input.mentionTag === 'here'
        ? '<!here> '
        : '';
  const color = input.severity === 'critical' ? '#ef4444' : '#f59e0b';
  const severityLabel = input.severity === 'critical' ? 'CRITICAL' : 'HIGH';

  return {
    text: `${mentionPrefix}[${severityLabel}] ${input.title}`,
    attachments: [
      {
        color,
        fallback: `[${severityLabel}] ${input.title} — ${input.summary}`,
        blocks: [
          {
            type: 'header',
            text: {
              type: 'plain_text',
              text: `${severityLabel}: ${input.title.slice(0, 140)}`,
              emoji: false,
            },
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `${mentionPrefix}${input.summary.slice(0, 600)}`,
            },
          },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `*Source:* ${input.source}  |  *Event:* \`${input.eventId}\`  |  *Time:* ${timestamp}`,
              },
            ],
          },
        ],
      },
    ],
  };
}

export function buildDiscordAlertPayload(input: AlertPayloadInput): Record<string, unknown> {
  const timestamp = input.timestampIso || new Date().toISOString();
  const content =
    input.mentionTag === 'channel'
      ? '@everyone'
      : input.mentionTag === 'here'
        ? '@here'
        : undefined;
  const color = input.severity === 'critical' ? 0xef4444 : 0xf59e0b;
  const severityLabel = input.severity === 'critical' ? 'CRITICAL' : 'HIGH';

  return {
    ...(content ? { content } : {}),
    username: 'CyberGuard AI Alerts',
    allowed_mentions: {
      parse: input.mentionTag === 'none' || !input.mentionTag ? [] : ['everyone'],
    },
    embeds: [
      {
        title: `[${severityLabel}] ${input.title.slice(0, 200)}`,
        description: input.summary.slice(0, 1000),
        color,
        fields: [
          { name: 'Severity', value: severityLabel, inline: true },
          { name: 'Source', value: input.source.slice(0, 100), inline: true },
          { name: 'Event', value: `\`${input.eventId}\``, inline: true },
          ...(input.actorEmail
            ? [{ name: 'Triggered By', value: input.actorEmail.slice(0, 120), inline: true }]
            : []),
        ],
        footer: { text: 'CyberGuard AI Automated Security Alerts' },
        timestamp,
      },
    ],
  };
}
