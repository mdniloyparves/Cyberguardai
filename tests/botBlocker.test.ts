import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import {
  BOTBLOCKER_ATTACK_PRESETS,
  BOTBLOCKER_AUDIT_EVENTS,
  BOTBLOCKER_META,
  BOTBLOCKER_PLAN_ORDER,
  BOTBLOCKER_PLANS,
  BOTBLOCKER_RULE_CATALOG,
  BOTBLOCKER_SEED_THREATS,
  BOTBLOCKER_WEBHOOK_EVENT_IDS,
  buildBotBlockerApiKeyValue,
  buildBotBlockerCsv,
  buildBotBlockerDiscordPayload,
  buildBotBlockerSlackPayload,
  buildBotBlockerSnippet,
  buildCustomRuleExpression,
  createDefaultBotBlockerRules,
  createDefaultBotBlockerWebhookConfig,
  createInitialTrafficSeries,
  createSeedCustomRules,
  evaluateSimulatedAttack,
  evaluateWebhookDispatchPolicy,
  formatBotBlockerDomainLimit,
  formatBotBlockerRequestLimit,
  generateBotBlockerKeyPrefix,
  getBotBlockerAmountUsd,
  ipMatchesPattern,
  isValidIpOrCidrOrWildcard,
  isWithinQuietHours,
  matchGlobSafe,
  parseCustomRuleExpression,
  testCustomRule,
  validateAndBuildCustomRule,
} from '../shared/botBlocker.ts';
import { buildPublicPath, parseAppPath } from '../src/lib/routing.ts';

test('BotBlocker AI metadata and 4-tier 20%-discounted pricing match spec', () => {
  assert.equal(BOTBLOCKER_META.name, 'BotBlocker AI');
  assert.deepEqual([...BOTBLOCKER_PLAN_ORDER], ['free', 'starter', 'professional', 'enterprise']);

  assert.equal(BOTBLOCKER_PLANS.free.monthlyPriceUsd, 0);
  assert.equal(BOTBLOCKER_PLANS.free.monthlyRequestLimit, 1000);
  assert.equal(BOTBLOCKER_PLANS.free.maxDomains, 1);
  assert.equal(BOTBLOCKER_PLANS.free.isOneTimeTrial, true);

  assert.equal(getBotBlockerAmountUsd('starter', 'monthly'), 29);
  assert.equal(getBotBlockerAmountUsd('starter', 'yearly'), 276);
  assert.equal(BOTBLOCKER_PLANS.starter.yearlyMonthlyPriceUsd, 23);
  assert.equal(BOTBLOCKER_PLANS.starter.monthlyRequestLimit, 250000);
  assert.equal(BOTBLOCKER_PLANS.starter.maxDomains, 3);

  assert.equal(getBotBlockerAmountUsd('professional', 'monthly'), 99);
  assert.equal(getBotBlockerAmountUsd('professional', 'yearly'), 948);
  assert.equal(BOTBLOCKER_PLANS.professional.yearlyMonthlyPriceUsd, 79);
  assert.equal(BOTBLOCKER_PLANS.professional.monthlyRequestLimit, 2000000);
  assert.equal(BOTBLOCKER_PLANS.professional.maxDomains, 15);
  assert.equal(BOTBLOCKER_PLANS.professional.mostPopular, true);

  assert.equal(getBotBlockerAmountUsd('enterprise', 'monthly'), 299);
  assert.equal(getBotBlockerAmountUsd('enterprise', 'yearly'), 2868);
  assert.equal(BOTBLOCKER_PLANS.enterprise.yearlyMonthlyPriceUsd, 239);
  assert.equal(BOTBLOCKER_PLANS.enterprise.monthlyRequestLimit, -1);
  assert.equal(BOTBLOCKER_PLANS.enterprise.maxDomains, -1);

  assert.equal(formatBotBlockerRequestLimit(-1), 'Unlimited requests/mo');
  assert.equal(formatBotBlockerRequestLimit(2000000), '2M requests/mo');
  assert.equal(formatBotBlockerDomainLimit(-1), 'Unlimited domains');
  assert.equal(formatBotBlockerDomainLimit(1), '1 domain');
});

test('BotBlocker AI simulation engine mitigates when rule is enabled and degrades when disabled', () => {
  const credPreset = BOTBLOCKER_ATTACK_PRESETS[0];
  assert.equal(credPreset.requestCount, 5000);
  assert.equal(credPreset.botType, 'Credential Stuffing');

  const rulesOn = createDefaultBotBlockerRules();
  assert.equal(BOTBLOCKER_RULE_CATALOG.length, 4);
  const mitigated = evaluateSimulatedAttack(credPreset, rulesOn);
  assert.equal(mitigated.primaryAction, 'Blocked');
  assert.ok(mitigated.blockedCount >= 4000);
  assert.equal(
    mitigated.blockedCount +
      mitigated.challengedCount +
      mitigated.rateLimitedCount +
      mitigated.passedCount,
    credPreset.requestCount,
  );

  const rulesOff = { ...rulesOn, credentialStuffingShield: false };
  const degraded = evaluateSimulatedAttack(credPreset, rulesOff);
  assert.equal(degraded.blockedCount, 0);
  assert.equal(degraded.primaryAction, 'Challenged');
  assert.ok(degraded.passedCount > mitigated.passedCount);

  assert.ok(BOTBLOCKER_SEED_THREATS.length >= 5);
  assert.ok(createInitialTrafficSeries().length >= 6);
});

test('BotBlocker AI API key prefix and JS snippet generation are safe and formatted', () => {
  const rawKey = buildBotBlockerApiKeyValue();
  assert.match(rawKey, /^bb-live-[a-z0-9]{20}$/);

  const prefix = generateBotBlockerKeyPrefix(rawKey);
  assert.ok(prefix.startsWith('bb-live-'));
  assert.ok(prefix.includes('...'));
  assert.ok(prefix.length <= 24);

  const snippet = buildBotBlockerSnippet(rawKey, 'https://shop.example.com');
  assert.ok(snippet.includes('<script'));
  assert.ok(snippet.includes(`data-site-key="${rawKey}"`));
  assert.ok(snippet.includes('data-domain="shop.example.com"'));
  assert.ok(snippet.includes('data-mode="enforce"'));
});

test('BotBlocker AI routing round-trips cleanly', () => {
  assert.equal(buildPublicPath('botblocker-demo'), '/products/botblocker-ai/demo');
  assert.deepEqual(parseAppPath('/products/botblocker-ai/demo'), {
    kind: 'public',
    route: 'botblocker-demo',
  });
  assert.deepEqual(parseAppPath('/botblocker/demo'), {
    kind: 'public',
    route: 'botblocker-demo',
  });
  assert.deepEqual(parseAppPath('/botblocker-ai'), {
    kind: 'dashboard',
    route: 'botblocker-ai',
  });
  assert.deepEqual(parseAppPath('/dashboard/botblocker'), {
    kind: 'dashboard',
    route: 'botblocker-ai',
  });
});

test('Firestore rules and firebase-blueprint.json register all 8 BotBlocker AI collections consistently', () => {
  const rules = fs.readFileSync('firestore.rules', 'utf8');
  const blueprint = JSON.parse(fs.readFileSync('firebase-blueprint.json', 'utf8')) as {
    firestore: Record<string, unknown>;
  };

  const collections = [
    'botblocker_subscriptions',
    'botblocker_trial_claims',
    'botblocker_email_claims',
    'botblocker_payments',
    'botblocker_tx_claims',
    'botblocker_rules',
    'botblocker_api_keys',
    'botblocker_audit_logs',
  ];

  for (const col of collections) {
    assert.ok(rules.includes(`match /${col}/`), `Missing rules for ${col}`);
    assert.ok(
      Object.keys(blueprint.firestore).some((k) => k.startsWith(`/${col}/`)),
      `Missing blueprint entry for ${col}`,
    );
  }

  for (const event of BOTBLOCKER_AUDIT_EVENTS) {
    assert.ok(rules.includes(`'${event}'`), `Missing audit event ${event} in firestore.rules`);
  }

  assert.ok(rules.includes('incoming().monthlyRequestLimit == 1000'));
  assert.ok(rules.includes('function saasPriceOk(d, sm, pm, em, sy, py, ey)'));
  assert.ok(rules.includes('saasPriceOk(data, 29, 99, 299, 276, 948, 2868)'));
});

test('BotBlocker AI CSV report exports traffic stats, threat log, and neutralizes formulas', () => {
  const traffic = createInitialTrafficSeries();
  const threats = [
    {
      ...BOTBLOCKER_SEED_THREATS[0],
      endpoint: '=CMD("calc")',
    },
    ...BOTBLOCKER_SEED_THREATS.slice(1),
  ];
  const csv = buildBotBlockerCsv({
    planLabel: 'Professional',
    generatedAtIso: '2026-12-29T08:16:32.000Z',
    totalInspected: 150000,
    totalBlocked: 15000,
    avgThreatScore: 91,
    rules: createDefaultBotBlockerRules(),
    traffic,
    threats,
  });

  assert.ok(csv.includes('BotBlocker AI Threat Intelligence & Traffic Report'));
  assert.ok(csv.includes('Total Requests Inspected'));
  assert.ok(csv.includes('Traffic Statistics'));
  assert.ok(csv.includes('Threat Intelligence & IP Blocking Log'));
  assert.ok(csv.includes('185.220.101.47'));
  assert.ok(csv.includes("'=CMD"));
  assert.ok(csv.includes('10.0%'));
});

test('BotBlocker AI custom IP rate-limit and User-Agent rule engine validates, parses, and evaluates safely', () => {
  assert.equal(isValidIpOrCidrOrWildcard('194.26.135.0/24'), true);
  assert.equal(isValidIpOrCidrOrWildcard('185.220.*'), true);
  assert.equal(isValidIpOrCidrOrWildcard('0.0.0.0/0'), true);
  assert.equal(isValidIpOrCidrOrWildcard('999.0.0.1'), false);
  assert.equal(isValidIpOrCidrOrWildcard('10.0.0.1/99'), false);

  assert.equal(ipMatchesPattern('194.26.135.82', '194.26.135.0/24'), true);
  assert.equal(ipMatchesPattern('194.26.136.1', '194.26.135.0/24'), false);
  assert.equal(ipMatchesPattern('185.220.101.47', '185.220.*'), true);
  assert.equal(ipMatchesPattern('45.142.212.61', '185.220.*'), false);

  // Safe wildcard glob matching (no ReDoS)
  assert.equal(matchGlobSafe('Mozilla/5.0 HeadlessChrome/121.0', '*HeadlessChrome*'), true);
  assert.equal(matchGlobSafe('Mozilla/5.0 Firefox/122.0', '*HeadlessChrome*'), false);

  // Expression build + round-trip parse for IP rate-limiting
  const ipExpr = buildCustomRuleExpression({
    type: 'ip_rate_limit',
    action: 'Rate-Limit',
    pathPattern: '/api/v1/auth/login',
    ipPattern: '194.26.135.0/24',
    threshold: 50,
    windowSeconds: 60,
  });
  const parsedIp = parseCustomRuleExpression(ipExpr);
  assert.equal(parsedIp.ok, true);
  if (parsedIp.ok) {
    assert.equal(parsedIp.draft.type, 'ip_rate_limit');
    assert.equal(parsedIp.draft.threshold, 50);
    assert.equal(parsedIp.draft.windowSeconds, 60);
    assert.equal(parsedIp.draft.action, 'Rate-Limit');

    const hit = testCustomRule(parsedIp.draft, {
      ip: '194.26.135.42',
      path: '/api/v1/auth/login',
      userAgent: 'Mozilla/5.0',
      requestsInWindow: 120,
    });
    assert.equal(hit.matched, true);
    assert.equal(hit.action, 'Rate-Limit');

    const miss = testCustomRule(parsedIp.draft, {
      ip: '194.26.135.42',
      path: '/api/v1/auth/login',
      userAgent: 'Mozilla/5.0',
      requestsInWindow: 20,
    });
    assert.equal(miss.matched, false);
    assert.equal(miss.action, 'Allow');
  }

  // Expression build + round-trip parse for User-Agent blocking
  const uaExpr = buildCustomRuleExpression({
    type: 'user_agent_block',
    action: 'Block',
    pathPattern: '/api/*',
    uaOperator: 'wildcard',
    uaPattern: '*python-requests*',
    caseInsensitive: true,
  });
  const parsedUa = parseCustomRuleExpression(uaExpr);
  assert.equal(parsedUa.ok, true);
  if (parsedUa.ok) {
    const blocked = testCustomRule(parsedUa.draft, {
      ip: '203.0.113.5',
      path: '/api/catalog',
      userAgent: 'python-requests/2.31.0',
      requestsInWindow: 5,
    });
    assert.equal(blocked.matched, true);
    assert.equal(blocked.action, 'Block');
  }

  const badExpr = parseCustomRuleExpression('drop table users;');
  assert.equal(badExpr.ok, false);

  const built = validateAndBuildCustomRule({
    name: 'Block SQLMap',
    type: 'user_agent_block',
    enabled: true,
    action: 'Block',
    pathPattern: '*',
    ipPattern: '0.0.0.0/0',
    threshold: 100,
    windowSeconds: 60,
    uaOperator: 'contains',
    uaPattern: 'sqlmap',
    caseInsensitive: true,
  });
  assert.equal(built.ok, true);
  assert.equal(createSeedCustomRules().length, 2);
});

test('BotBlocker AI Slack and Discord webhook payloads format alerts safely', () => {
  const defaults = createDefaultBotBlockerWebhookConfig();
  assert.equal(defaults.provider, 'slack');
  assert.equal(defaults.enabled, false);
  assert.ok(BOTBLOCKER_WEBHOOK_EVENT_IDS.includes('attack_spike_detected'));
  assert.ok(BOTBLOCKER_WEBHOOK_EVENT_IDS.includes('ip_auto_blocked'));

  const slackPayload = buildBotBlockerSlackPayload({
    eventType: 'attack_spike_detected',
    severity: 'critical',
    title: '5,000 Credential Stuffing Requests',
    summary: 'Source IP blocked at edge.',
    ip: '194.26.135.82',
    endpoint: '/api/v1/auth/login',
    botType: 'Credential Stuffing',
    threatScore: 97,
    requestsBlocked: 4975,
    mentionTag: 'here',
  }) as { text: string; attachments: Array<{ color: string }> };
  assert.ok(slackPayload.text.includes('<!here>'));
  assert.ok(slackPayload.text.includes('CRITICAL'));
  assert.equal(slackPayload.attachments[0].color, '#EF4444');

  const discordPayload = buildBotBlockerDiscordPayload({
    eventType: 'ip_auto_blocked',
    severity: 'high',
    title: 'Webhook Test Alert',
    summary: 'Connected and verified.',
    isTest: true,
    mentionTag: 'none',
  }) as {
    allowed_mentions: { parse: string[] };
    embeds: Array<{ title: string; color: number }>;
  };
  assert.deepEqual(discordPayload.allowed_mentions.parse, []);
  assert.ok(discordPayload.embeds[0].title.includes('[TEST]'));
  assert.equal(discordPayload.embeds[0].color, 0x06b6d4);

  // Quiet hours wrap-around and notification policy checks
  assert.equal(isWithinQuietHours('23:30', '22:00', '07:00'), true);
  assert.equal(isWithinQuietHours('06:15', '22:00', '07:00'), true);
  assert.equal(isWithinQuietHours('14:00', '22:00', '07:00'), false);

  const capped = evaluateWebhookDispatchPolicy({
    config: { ...defaults, maxAlertsPerHour: 5, digestInterval: 'realtime' },
    sentLastHourCount: 5,
  });
  assert.equal(capped.decision, 'rate_limited');

  const queued = evaluateWebhookDispatchPolicy({
    config: { ...defaults, maxAlertsPerHour: 20, digestInterval: 'hourly' },
    sentLastHourCount: 2,
  });
  assert.equal(queued.decision, 'queue_digest');

  const quiet = evaluateWebhookDispatchPolicy({
    config: {
      ...defaults,
      quietHoursEnabled: true,
      quietHoursStart: '22:00',
      quietHoursEnd: '07:00',
    },
    sentLastHourCount: 0,
    currentHHMM: '02:00',
  });
  assert.equal(quiet.decision, 'suppressed_quiet_hours');

  const testBypass = evaluateWebhookDispatchPolicy({
    config: { ...defaults, maxAlertsPerHour: 1, digestInterval: 'daily', quietHoursEnabled: true },
    sentLastHourCount: 99,
    currentHHMM: '02:00',
    isTest: true,
  });
  assert.equal(testBypass.decision, 'send_now');
});


