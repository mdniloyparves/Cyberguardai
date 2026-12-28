import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import {
  ATTACK_SURFACE_AUDIT_EVENTS,
  ATTACK_SURFACE_DEMO_DOMAIN,
  ATTACK_SURFACE_FAQ,
  ATTACK_SURFACE_META,
  ATTACK_SURFACE_PLAN_ORDER,
  ATTACK_SURFACE_PLANS,
  buildAttackSurfaceCsv,
  formatAttackSurfaceDomainLimit,
  getAttackSurfaceAmountUsd,
  isValidEasDomain,
  runAttackSurfaceScan,
} from '../shared/attackSurface.ts';
import { buildPublicPath, parseAppPath } from '../src/lib/routing.ts';

test('AttackSurface AI metadata and 4-tier pricing match spec', () => {
  assert.equal(ATTACK_SURFACE_META.name, 'AttackSurface AI');
  assert.equal(ATTACK_SURFACE_META.category, 'External Attack Surface Management (EASM)');
  assert.deepEqual([...ATTACK_SURFACE_PLAN_ORDER], ['free', 'starter', 'professional', 'enterprise']);

  assert.equal(ATTACK_SURFACE_PLANS.free.monthlyPriceUsd, 0);
  assert.equal(ATTACK_SURFACE_PLANS.free.maxDomains, 1);
  assert.equal(ATTACK_SURFACE_PLANS.free.isOneTimeTrial, true);

  assert.equal(getAttackSurfaceAmountUsd('starter', 'monthly'), 49);
  assert.equal(getAttackSurfaceAmountUsd('starter', 'yearly'), 468);
  assert.equal(ATTACK_SURFACE_PLANS.starter.maxDomains, 5);

  assert.equal(getAttackSurfaceAmountUsd('professional', 'monthly'), 149);
  assert.equal(getAttackSurfaceAmountUsd('professional', 'yearly'), 1428);
  assert.equal(ATTACK_SURFACE_PLANS.professional.maxDomains, 25);
  assert.equal(ATTACK_SURFACE_PLANS.professional.mostPopular, true);

  assert.equal(ATTACK_SURFACE_PLANS.enterprise.isCustomPricing, true);
  assert.equal(ATTACK_SURFACE_PLANS.enterprise.maxDomains, -1);
  assert.equal(formatAttackSurfaceDomainLimit(-1), 'Unlimited domains');
  assert.ok(ATTACK_SURFACE_FAQ.length >= 4);
});

test('Domain validation accepts valid root domains and blocks SSRF/local targets', () => {
  assert.equal(isValidEasDomain('https://www.example.com/login'), true);
  assert.equal(isValidEasDomain('acme-enterprise.io'), true);
  assert.equal(isValidEasDomain('localhost'), false);
  assert.equal(isValidEasDomain('internal.local'), false);
  assert.equal(isValidEasDomain('127.0.0.1'), false);
});

test('AttackSurface discovery engine maps all 5 categories, exposed services, DNS health, and risk score', () => {
  const scan = runAttackSurfaceScan(ATTACK_SURFACE_DEMO_DOMAIN);
  assert.equal(scan.rootDomain, ATTACK_SURFACE_DEMO_DOMAIN);
  assert.ok(scan.overallRiskScore >= 0 && scan.overallRiskScore <= 100);
  assert.ok(scan.categoryCounts.subdomain >= 1);
  assert.ok(scan.categoryCounts.ip_address >= 1);
  assert.ok(scan.categoryCounts.cloud_bucket >= 1);
  assert.ok(scan.categoryCounts.ssl_certificate >= 1);
  assert.ok(scan.categoryCounts.web_application >= 1);
  assert.ok(scan.services.some((s) => s.port === 22));
  assert.ok(scan.services.some((s) => s.port === 80));
  assert.ok(scan.services.some((s) => s.port === 443));
  assert.ok(scan.services.some((s) => s.port === 3389));
  assert.ok(scan.services.some((s) => s.port === 8080));
  assert.ok(scan.dnsHealth.length >= 4);
  assert.ok(scan.alerts.length >= 4);
  assert.equal(scan.trend.length, 7);

  for (const asset of scan.assets) {
    assert.ok(asset.remediation.plainEnglish.length > 20);
    assert.ok(asset.remediation.steps.length >= 2);
    assert.ok(asset.remediation.commandSnippet.length > 5);
  }
});

test('CSV export includes all assets and neutralizes spreadsheet formula injection', () => {
  const scan = runAttackSurfaceScan('example.com');
  const injected = {
    ...scan,
    assets: [
      {
        ...scan.assets[0],
        summary: '=CMD("calc")',
      },
      ...scan.assets.slice(1),
    ],
  };
  const csv = buildAttackSurfaceCsv(injected);
  assert.ok(csv.includes('Root Domain'));
  assert.ok(csv.includes("'=CMD"));
});

test('AttackSurface AI routing round-trips cleanly', () => {
  assert.equal(buildPublicPath('attacksurface-demo'), '/products/attacksurface-ai/demo');
  assert.deepEqual(parseAppPath('/products/attacksurface-ai/demo'), {
    kind: 'public',
    route: 'attacksurface-demo',
  });
  assert.deepEqual(parseAppPath('/attacksurface/demo'), {
    kind: 'public',
    route: 'attacksurface-demo',
  });
  assert.deepEqual(parseAppPath('/attacksurface-ai'), {
    kind: 'dashboard',
    route: 'attacksurface-ai',
  });
  assert.deepEqual(parseAppPath('/dashboard/attacksurface'), {
    kind: 'dashboard',
    route: 'attacksurface-ai',
  });
});

test('Firestore rules and firebase-blueprint.json register all 7 AttackSurface AI collections consistently', () => {
  const rules = fs.readFileSync('firestore.rules', 'utf8');
  const blueprint = JSON.parse(fs.readFileSync('firebase-blueprint.json', 'utf8')) as {
    firestore: Record<string, unknown>;
  };

  const collections = [
    'attacksurface_subscriptions',
    'attacksurface_trial_claims',
    'attacksurface_email_claims',
    'attacksurface_payments',
    'attacksurface_tx_claims',
    'attacksurface_scans',
    'attacksurface_audit_logs',
  ];

  for (const col of collections) {
    assert.ok(rules.includes(`match /${col}/`), `Missing rules for ${col}`);
    assert.ok(
      Object.keys(blueprint.firestore).some((k) => k.startsWith(`/${col}/`)),
      `Missing blueprint entry for ${col}`,
    );
  }

  for (const event of ATTACK_SURFACE_AUDIT_EVENTS) {
    assert.ok(rules.includes(`'${event}'`), `Missing audit event ${event} in firestore.rules`);
  }

  assert.ok(rules.includes('data.amountUsd == 49'));
  assert.ok(rules.includes('data.amountUsd == 468'));
  assert.ok(rules.includes('data.amountUsd == 149'));
  assert.ok(rules.includes('data.amountUsd == 1428'));
});
