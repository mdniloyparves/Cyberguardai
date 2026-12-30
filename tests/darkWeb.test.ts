import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  DARKWEB_AUDIT_EVENTS,
  DARKWEB_PLAN_ORDER,
  DARKWEB_PLANS,
  formatDarkWebDomainLimit,
  formatDarkWebEmailLimit,
  getDarkWebAmountUsd,
  maskSecretPreview,
  normalizeDarkWebTarget,
  runDarkWebScan,
} from '../shared/darkWeb.ts';
import { buildDashboardPath, buildPublicPath, parseAppPath } from '../src/lib/routing.ts';

test('DarkWeb Watchdog pricing matches 4-tier spec with 20% yearly discount', () => {
  assert.deepEqual(DARKWEB_PLAN_ORDER, ['free', 'starter', 'professional', 'enterprise']);

  assert.equal(DARKWEB_PLANS.free.monthlyPriceUsd, 0);
  assert.equal(DARKWEB_PLANS.free.isOneTimeTrial, true);
  assert.equal(DARKWEB_PLANS.free.maxDomains, 0);
  assert.equal(DARKWEB_PLANS.free.maxEmails, 1);

  assert.equal(getDarkWebAmountUsd('starter', 'monthly'), 20);
  assert.equal(getDarkWebAmountUsd('starter', 'yearly'), 192);
  assert.equal(DARKWEB_PLANS.starter.yearlyMonthlyPriceUsd, 16);

  assert.equal(getDarkWebAmountUsd('professional', 'monthly'), 79);
  assert.equal(getDarkWebAmountUsd('professional', 'yearly'), 756);
  assert.equal(DARKWEB_PLANS.professional.yearlyMonthlyPriceUsd, 63);
  assert.equal(DARKWEB_PLANS.professional.mostPopular, true);

  assert.equal(getDarkWebAmountUsd('enterprise', 'monthly'), 199);
  assert.equal(getDarkWebAmountUsd('enterprise', 'yearly'), 1908);
  assert.equal(DARKWEB_PLANS.enterprise.yearlyMonthlyPriceUsd, 159);

  assert.equal(formatDarkWebDomainLimit(0), 'Email checks only');
  assert.equal(formatDarkWebDomainLimit(1), '1 domain');
  assert.equal(formatDarkWebDomainLimit(5), '5 domains');
  assert.equal(formatDarkWebDomainLimit(-1), 'Unlimited domains');
  assert.equal(formatDarkWebEmailLimit(1), 'Up to 1 email');
  assert.equal(formatDarkWebEmailLimit(25), 'Up to 25 emails');
  assert.equal(formatDarkWebEmailLimit(-1), 'Unlimited emails');
});

test('maskSecretPreview hides middle characters safely', () => {
  assert.equal(maskSecretPreview('password2024'), 'pa********24');
  assert.equal(maskSecretPreview('sk_live_987654'), 'sk********54');
  assert.equal(maskSecretPreview('ab'), '****');
});

test('normalizeDarkWebTarget validates corporate domains and emails', () => {
  assert.deepEqual(normalizeDarkWebTarget('Acme-Corp.IO'), {
    ok: true,
    target: 'acme-corp.io',
    targetType: 'domain',
  });
  assert.deepEqual(normalizeDarkWebTarget('https://www.company.com/login'), {
    ok: true,
    target: 'www.company.com',
    targetType: 'domain',
  });
  assert.deepEqual(normalizeDarkWebTarget('  Alice@Company.COM  '), {
    ok: true,
    target: 'alice@company.com',
    targetType: 'email',
  });
  assert.equal(normalizeDarkWebTarget('not a target').ok, false);
  assert.equal(normalizeDarkWebTarget('').ok, false);
});

test('runDarkWebScan produces deterministic records for acme-corp.io, custom domains, and emails', () => {
  const demo = runDarkWebScan('acme-corp.io');
  assert.equal(demo.target, 'acme-corp.io');
  assert.equal(demo.targetType, 'domain');
  assert.ok(demo.riskScore >= 0 && demo.riskScore <= 100);
  assert.ok(demo.breaches.length >= 4);
  assert.ok(demo.remediationSteps.length >= 3);
  assert.ok(demo.totalCompromisedAccounts >= demo.breaches.length);

  for (const breach of demo.breaches) {
    assert.ok(breach.maskedSecret.includes('*'));
    assert.ok(breach.employeeEmail.includes('@acme-corp.io'));
  }

  const custom1 = runDarkWebScan('northwind-labs.com');
  const custom2 = runDarkWebScan('northwind-labs.com');
  assert.equal(custom1.riskScore, custom2.riskScore);
  assert.equal(custom1.breaches.length, custom2.breaches.length);

  const emailScan = runDarkWebScan('cfo@northwind-labs.com');
  assert.equal(emailScan.targetType, 'email');
  assert.ok(emailScan.breaches.length >= 1);
  assert.ok(emailScan.breaches.every((b) => b.employeeEmail === 'cfo@northwind-labs.com'));
});

test('DarkWeb Watchdog routing round-trips dashboard and demo paths', () => {
  assert.deepEqual(parseAppPath('/darkweb-watchdog'), {
    kind: 'dashboard',
    route: 'darkweb-watchdog',
  });
  assert.deepEqual(parseAppPath('/darkweb'), {
    kind: 'dashboard',
    route: 'darkweb-watchdog',
  });
  assert.deepEqual(parseAppPath('/products/darkweb-watchdog/demo'), {
    kind: 'public',
    route: 'darkweb-demo',
  });
  assert.equal(buildDashboardPath('darkweb-watchdog'), '/darkweb-watchdog');
  assert.equal(buildPublicPath('darkweb-demo'), '/products/darkweb-watchdog/demo');
});

test('Firestore rules and blueprint cover all 7 DarkWeb Watchdog collections and 9 audit events', () => {
  const root = process.cwd();
  const rules = fs.readFileSync(path.join(root, 'firestore.rules'), 'utf8');
  const blueprint = JSON.parse(
    fs.readFileSync(path.join(root, 'firebase-blueprint.json'), 'utf8'),
  ) as { firestore: Record<string, unknown> };

  const collections = [
    'darkweb_subscriptions',
    'darkweb_trial_claims',
    'darkweb_email_claims',
    'darkweb_payments',
    'darkweb_tx_claims',
    'darkweb_watchlists',
    'darkweb_audit_logs',
  ];

  for (const col of collections) {
    assert.ok(rules.includes(`match /${col}/`), `Missing firestore.rules match for ${col}`);
    assert.ok(
      Object.keys(blueprint.firestore).some((k) => k.startsWith(`/${col}/`)),
      `Missing firebase-blueprint.json path for ${col}`,
    );
  }

  for (const eventName of DARKWEB_AUDIT_EVENTS) {
    assert.ok(rules.includes(`'${eventName}'`), `Missing audit event ${eventName} in firestore.rules`);
  }
});
