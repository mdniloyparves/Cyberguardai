import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  ALERT_WEBHOOK_EVENTS,
  ALERT_WEBHOOK_LIMITS,
  buildDiscordAlertPayload,
  buildSlackAlertPayload,
  maskWebhookUrl,
  validateAlertWebhookUrl,
} from '../shared/alertWebhooks.ts';

test('validateAlertWebhookUrl accepts valid Slack and Discord HTTPS endpoints', () => {
  const slack = validateAlertWebhookUrl(
    'https://hooks.slack.com/services/T0123ABC/B0123DEF/secretTokenXYZ123',
    'slack',
  );
  assert.equal(slack.ok, true);
  if (slack.ok) assert.equal(slack.hostname, 'hooks.slack.com');

  const slackGov = validateAlertWebhookUrl(
    'https://hooks.slack-gov.com/services/T0123ABC/B0123DEF/secretTokenXYZ123',
    'slack',
  );
  assert.equal(slackGov.ok, true);

  const discord = validateAlertWebhookUrl(
    'https://discord.com/api/webhooks/123456789012345678/abcdef1234567890_secret',
    'discord',
  );
  assert.equal(discord.ok, true);
  if (discord.ok) assert.equal(discord.hostname, 'discord.com');

  const discordLegacy = validateAlertWebhookUrl(
    'https://discordapp.com/api/webhooks/123456789012345678/abcdef1234567890_secret',
    'discord',
  );
  assert.equal(discordLegacy.ok, true);
});

test('validateAlertWebhookUrl rejects insecure, spoofed, credentialed, or malformed URLs', () => {
  const invalidCases: Array<[string, 'slack' | 'discord']> = [
    ['http://hooks.slack.com/services/T1/B1/tok123456', 'slack'],
    ['https://evil.example.com/services/T1/B1/tok123456', 'slack'],
    ['https://hooks.slack.com/wrong/path/tok123456', 'slack'],
    ['https://user:pass@hooks.slack.com/services/T1/B1/tok123456', 'slack'],
    ['https://hooks.slack.com:8443/services/T1/B1/tok123456', 'slack'],
    ['https://hooks.slack.com/services/T1/B1/tok with space', 'slack'],
    ['http://discord.com/api/webhooks/123456789012345678/abcdef1234567890_secret', 'discord'],
    ['https://discord.com.evil.test/api/webhooks/123456789012345678/abcdef1234567890_secret', 'discord'],
    ['https://discord.com/api/webhooks/notdigits/abcdef1234567890_secret', 'discord'],
    ['https://127.0.0.1/api/webhooks/123456789012345678/abcdef1234567890_secret', 'discord'],
    ['https://hooks.slack.com/services/T1/B1/' + 'a'.repeat(ALERT_WEBHOOK_LIMITS.maxUrlLength), 'slack'],
  ];

  for (const [url, provider] of invalidCases) {
    const result = validateAlertWebhookUrl(url, provider);
    assert.equal(result.ok, false, `Expected invalid URL to be rejected: ${url}`);
  }
});

test('maskWebhookUrl hides secret token segments for Slack and Discord', () => {
  const maskedSlack = maskWebhookUrl(
    'https://hooks.slack.com/services/T0123ABC/B0123DEF/verySecretToken99',
  );
  assert.equal(maskedSlack.includes('verySecretToken'), false);
  assert.equal(maskedSlack.startsWith('https://hooks.slack.com/services/•••/'), true);
  assert.equal(maskedSlack.endsWith('oken99'), true);

  const maskedDiscord = maskWebhookUrl(
    'https://discord.com/api/webhooks/123456789012345678/mySuperSecretToken42',
  );
  assert.equal(maskedDiscord.includes('mySuperSecret'), false);
  assert.equal(maskedDiscord.startsWith('https://discord.com/api/webhooks/•••/'), true);
  assert.equal(maskedDiscord.endsWith('oken42'), true);
});

test('buildSlackAlertPayload and buildDiscordAlertPayload honor severity and mention tags', () => {
  const slack = buildSlackAlertPayload({
    title: 'Public S3 bucket detected',
    severity: 'critical',
    source: 'CloudGuard AI',
    summary: 'Bucket prod-backups is publicly readable.',
    eventId: 'critical_cloud_misconfig',
    mentionTag: 'channel',
    timestampIso: '2026-12-27T06:00:00.000Z',
  });
  assert.equal(String(slack.text).includes('<!channel>'), true);
  assert.equal(String(slack.text).includes('[CRITICAL]'), true);
  const attachments = slack.attachments as Array<{ color: string }>;
  assert.equal(attachments[0].color, '#ef4444');

  const discordNoMention = buildDiscordAlertPayload({
    title: 'Suspicious URL flagged',
    severity: 'high',
    source: 'URL Scanner',
    summary: 'Possible credential lure detected.',
    eventId: 'critical_url_threat',
    mentionTag: 'none',
    timestampIso: '2026-12-27T06:00:00.000Z',
  });
  assert.equal(discordNoMention.content, undefined);
  assert.deepEqual(discordNoMention.allowed_mentions, { parse: [] });
  const embeds = discordNoMention.embeds as Array<{ color: number; title: string }>;
  assert.equal(embeds[0].color, 0xf59e0b);
  assert.equal(embeds[0].title.startsWith('[HIGH]'), true);

  const discordEveryone = buildDiscordAlertPayload({
    title: 'Prompt injection attempt',
    severity: 'critical',
    source: 'AgentShield AI',
    summary: 'Unauthorized tool invocation blocked.',
    eventId: 'critical_agent_injection',
    mentionTag: 'channel',
  });
  assert.equal(discordEveryone.content, '@everyone');
  assert.deepEqual(discordEveryone.allowed_mentions, { parse: ['everyone'] });
  assert.equal(ALERT_WEBHOOK_EVENTS.length, 6);
});

test('firestore.rules, firebase-blueprint.json, and server.ts wire alert webhooks securely', () => {
  const rules = fs.readFileSync(path.resolve('firestore.rules'), 'utf8');
  assert.match(rules, /match \/alert_webhooks\/\{webhookId\}/);
  assert.match(rules, /function isValidAlertWebhook\(data\)/);
  assert.match(rules, /hooks\\\\\.slack\\\\\.com/);
  assert.match(rules, /discord\\\\\.com/);

  const blueprint = JSON.parse(fs.readFileSync(path.resolve('firebase-blueprint.json'), 'utf8'));
  assert.ok(blueprint.entities.AlertWebhook);
  assert.ok(blueprint.firestore['/alert_webhooks/{webhookId}']);

  const serverSource = fs.readFileSync(path.resolve('server.ts'), 'utf8');
  assert.match(serverSource, /app\.post\(\s*'\/api\/settings\/webhooks\/test'/);
  assert.match(serverSource, /alertWebhookTestLimiter,\s*requireAuth/);
});
