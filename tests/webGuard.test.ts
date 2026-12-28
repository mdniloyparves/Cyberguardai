import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import {
  WEBGUARD_AUDIT_EVENTS,
  WEBGUARD_HTTP_PRESETS,
  WEBGUARD_META,
  WEBGUARD_PLAN_ORDER,
  WEBGUARD_PLANS,
  WEBGUARD_SEED_ATTACK_FEED,
  buildBotTrafficSeries,
  buildWafIntegrationSnippets,
  createDefaultWebGuardRules,
  formatRequestVolume,
  formatWebGuardLimit,
  getWebGuardAmountUsd,
  inspectHttpRequestWithWaf,
  isValidDomainName,
} from '../shared/webGuard.ts';
import { buildPublicPath, parseAppPath } from '../src/lib/routing.ts';

test('WebGuard AI metadata and 4-tier 20%-discounted annual pricing match spec', () => {
  assert.equal(WEBGUARD_META.name, 'WebGuard AI');
  assert.equal(WEBGUARD_META.category, 'Web Application Protection');
  assert.deepEqual([...WEBGUARD_PLAN_ORDER], ['free', 'starter', 'professional', 'enterprise']);

  assert.equal(WEBGUARD_PLANS.free.monthlyPriceUsd, 0);
  assert.equal(WEBGUARD_PLANS.free.maxDomains, 1);
  assert.equal(WEBGUARD_PLANS.free.monthlyRequestLimit, 50000);
  assert.equal(WEBGUARD_PLANS.free.maxSeats, 1);
  assert.equal(WEBGUARD_PLANS.free.isOneTimeTrial, true);

  assert.equal(getWebGuardAmountUsd('starter', 'monthly'), 25);
  assert.equal(getWebGuardAmountUsd('starter', 'yearly'), 240);
  assert.equal(getWebGuardAmountUsd('professional', 'monthly'), 69);
  assert.equal(getWebGuardAmountUsd('professional', 'yearly'), 660);
  assert.equal(WEBGUARD_PLANS.professional.mostPopular, true);
  assert.equal(getWebGuardAmountUsd('enterprise', 'monthly'), 249);
  assert.equal(getWebGuardAmountUsd('enterprise', 'yearly'), 2388);
  assert.equal(WEBGUARD_PLANS.enterprise.monthlyRequestLimit, -1);
  assert.equal(WEBGUARD_PLANS.enterprise.maxDomains, -1);
  assert.equal(formatWebGuardLimit(-1, 'domain', 'domains'), 'Unlimited domains');
  assert.equal(formatRequestVolume(10_000_000), '10M');
  assert.equal(formatRequestVolume(-1), 'Unlimited');
});

test('WAF HTTP inspector blocks SQLi, XSS, and Path Traversal presets and allows clean checkout POST', () => {
  const rules = createDefaultWebGuardRules();

  const sqli = inspectHttpRequestWithWaf(WEBGUARD_HTTP_PRESETS[0].request, rules);
  assert.equal(sqli.verdict, 'BLOCKED BY WAF (403)');
  assert.equal(sqli.statusCode, 403);
  assert.ok(sqli.latencyMs >= 1);
  assert.equal(sqli.attackerIp, '185.220.101.42');

  const xss = inspectHttpRequestWithWaf(WEBGUARD_HTTP_PRESETS[1].request, rules);
  assert.equal(xss.verdict, 'BLOCKED BY WAF (403)');
  assert.equal(xss.statusCode, 403);

  const traversal = inspectHttpRequestWithWaf(WEBGUARD_HTTP_PRESETS[2].request, rules);
  assert.equal(traversal.verdict, 'BLOCKED BY WAF (403)');
  assert.equal(traversal.statusCode, 403);

  const clean = inspectHttpRequestWithWaf(WEBGUARD_HTTP_PRESETS[3].request, rules);
  assert.equal(clean.verdict, 'PASSED (200)');
  assert.equal(clean.statusCode, 200);
  assert.equal(clean.matchedSignature, null);
});

test('Custom IP ban, IP whitelist override, and geo-blocking enforce precedence properly', () => {
  const rules = createDefaultWebGuardRules();
  rules.bannedIps = ['203.0.113.9'];
  const banned = inspectHttpRequestWithWaf(
    { ...WEBGUARD_HTTP_PRESETS[3].request, sourceIp: '203.0.113.9' },
    rules,
  );
  assert.equal(banned.verdict, 'BLOCKED BY WAF (403)');
  assert.equal(banned.attackVector, 'Banned IP Access');

  rules.whitelistedIps = ['185.220.101.42'];
  const trusted = inspectHttpRequestWithWaf(WEBGUARD_HTTP_PRESETS[0].request, rules);
  assert.equal(trusted.verdict, 'PASSED (200)');
  assert.equal(trusted.attackVector, 'Trusted Traffic');

  rules.geoBlocking = true;
  rules.blockedCountries = ['FR'];
  const geoBlocked = inspectHttpRequestWithWaf(
    { ...WEBGUARD_HTTP_PRESETS[3].request, sourceIp: '198.51.100.77', geoCountry: 'FR' },
    rules,
  );
  assert.equal(geoBlocked.verdict, 'BLOCKED BY WAF (403)');
  assert.equal(geoBlocked.attackVector, 'Geo-Blocked Region');
});

test('Bot traffic analysis lowers malicious bots when mitigation rules are enabled', () => {
  const baseline = buildBotTrafficSeries({
    ...createDefaultWebGuardRules(),
    jsChallenge: false,
    rateLimiting: false,
    geoBlocking: false,
  });
  const hardened = buildBotTrafficSeries({
    ...createDefaultWebGuardRules(),
    jsChallenge: true,
    rateLimiting: true,
    geoBlocking: true,
  });

  assert.equal(baseline.mitigationRatePct, 0);
  assert.ok(hardened.mitigationRatePct > 70);
  assert.ok(hardened.totalMaliciousBlocked > 0);
  assert.ok(
    hardened.points[0].maliciousBots < baseline.points[0].maliciousBots,
    'Expected malicious bot volume to drop with mitigation enabled',
  );
  assert.ok(WEBGUARD_SEED_ATTACK_FEED.length >= 4);
});

test('Domain validation and WAF integration snippets generate CNAME, Nginx, and Cloudflare configs', () => {
  assert.equal(isValidDomainName('https://app.example.com/login'), true);
  assert.equal(isValidDomainName('localhost'), false);
  assert.equal(isValidDomainName('127.0.0.1'), false);

  const snippets = buildWafIntegrationSnippets('https://shop.acme.io');
  assert.equal(snippets.domain, 'shop.acme.io');
  assert.ok(snippets.dnsCname.includes('CNAME'));
  assert.ok(snippets.dnsCname.includes('shop.acme.io'));
  assert.ok(snippets.nginxConfig.includes('server_name shop.acme.io;'));
  assert.ok(snippets.cloudflareSnippet.includes('edge.webguard.cyberguard.ai'));
});

test('WebGuard AI routing round-trips cleanly', () => {
  assert.equal(buildPublicPath('webguard-demo'), '/products/webguard-ai/demo');
  assert.deepEqual(parseAppPath('/products/webguard-ai/demo'), {
    kind: 'public',
    route: 'webguard-demo',
  });
  assert.deepEqual(parseAppPath('/webguard/demo'), {
    kind: 'public',
    route: 'webguard-demo',
  });
  assert.deepEqual(parseAppPath('/webguard-ai'), {
    kind: 'dashboard',
    route: 'webguard-ai',
  });
  assert.deepEqual(parseAppPath('/dashboard/webguard'), {
    kind: 'dashboard',
    route: 'webguard-ai',
  });
});

test('Firestore rules and firebase-blueprint.json register all 8 WebGuard AI collections consistently', () => {
  const rules = fs.readFileSync('firestore.rules', 'utf8');
  const blueprint = JSON.parse(fs.readFileSync('firebase-blueprint.json', 'utf8')) as {
    firestore: Record<string, unknown>;
  };

  const collections = [
    'webguard_subscriptions',
    'webguard_trial_claims',
    'webguard_email_claims',
    'webguard_payments',
    'webguard_tx_claims',
    'webguard_domains',
    'webguard_rules',
    'webguard_audit_logs',
  ];

  for (const col of collections) {
    assert.ok(rules.includes(`match /${col}/`), `Missing rules for ${col}`);
    assert.ok(
      Object.keys(blueprint.firestore).some((k) => k.startsWith(`/${col}/`)),
      `Missing blueprint entry for ${col}`,
    );
  }

  for (const event of WEBGUARD_AUDIT_EVENTS) {
    assert.ok(rules.includes(`'${event}'`), `Missing audit event ${event} in firestore.rules`);
  }

  assert.ok(rules.includes('incoming().monthlyRequestLimit == 50000'));
  assert.ok(rules.includes('data.amountUsd == 240'));
  assert.ok(rules.includes('data.amountUsd == 660'));
  assert.ok(rules.includes('data.amountUsd == 2388'));
});
