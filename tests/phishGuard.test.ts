import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  PHISHGUARD_AUDIT_EVENTS,
  PHISHGUARD_DEMO_SAMPLES,
  PHISHGUARD_META,
  PHISHGUARD_PLANS,
  PHISHGUARD_PLAN_ORDER,
  analyzePhishGuardEmail,
  analyzePhishGuardMedia,
  analyzePhishGuardUrl,
  buildPhishGuardTakedownNotice,
  generateLookalikeDomains,
  getPhishGuardAmountUsd,
  normalizeBrandDomain,
} from '../shared/phishGuard.ts';
import { buildDashboardPath, buildPublicPath, parseAppPath } from '../src/lib/routing.ts';

describe('PhishGuard AI metadata & 4-tier pricing', () => {
  it('matches product specification and exact 20% annual discount totals', () => {
    assert.equal(PHISHGUARD_META.name, 'PhishGuard AI');
    assert.deepEqual(PHISHGUARD_PLAN_ORDER, ['free', 'starter', 'professional', 'enterprise']);
    assert.equal(PHISHGUARD_PLANS.free.isOneTimeTrial, true);
    assert.equal(PHISHGUARD_PLANS.free.monthlyScanLimit, 15);
    assert.equal(PHISHGUARD_PLANS.starter.monthlyPriceUsd, 15);
    assert.equal(getPhishGuardAmountUsd('starter', 'yearly'), 144);
    assert.equal(PHISHGUARD_PLANS.professional.monthlyPriceUsd, 39);
    assert.equal(PHISHGUARD_PLANS.professional.mostPopular, true);
    assert.equal(getPhishGuardAmountUsd('professional', 'yearly'), 372);
    assert.equal(PHISHGUARD_PLANS.enterprise.monthlyPriceUsd, 149);
    assert.equal(getPhishGuardAmountUsd('enterprise', 'yearly'), 1428);
  });
});

describe('PhishGuard AI URL, Email, Brand & Media analyzers', () => {
  it('flags phishing lookalike URLs as Malicious and safe URLs as Safe', () => {
    const bad = analyzePhishGuardUrl(PHISHGUARD_DEMO_SAMPLES.maliciousUrl);
    assert.equal(bad.verdict, 'Malicious');
    assert.equal(bad.lookalikeTarget, 'microsoft');
    assert.ok(bad.riskScore >= 65);

    const good = analyzePhishGuardUrl(PHISHGUARD_DEMO_SAMPLES.safeUrl);
    assert.equal(good.verdict, 'Safe');
    assert.ok(good.riskScore < 28);
  });

  it('detects SPF/DKIM/DMARC failures, spoofing mismatch, and embedded links', () => {
    const res = analyzePhishGuardEmail({
      rawHeaders: PHISHGUARD_DEMO_SAMPLES.phishingHeaders,
      bodyText: PHISHGUARD_DEMO_SAMPLES.phishingBody,
    });
    assert.equal(res.verdict, 'Malicious');
    assert.equal(res.spoofingDetected, true);
    assert.equal(res.authChecks.find((c) => c.protocol === 'SPF')?.status, 'fail');
    assert.equal(res.authChecks.find((c) => c.protocol === 'DKIM')?.status, 'fail');
    assert.equal(res.authChecks.find((c) => c.protocol === 'DMARC')?.status, 'fail');
    assert.ok(res.extractedLinks.length >= 1);
  });

  it('generates lookalike domains and registrar takedown notices', () => {
    assert.equal(normalizeBrandDomain('https://www.Company.com/login'), 'company.com');
    const lookalikes = generateLookalikeDomains('company.com');
    assert.ok(lookalikes.length >= 5);
    assert.ok(lookalikes.some((l) => l.domain.includes('c0mpany')));
    const notice = buildPhishGuardTakedownNotice({
      primaryDomain: 'company.com',
      lookalikeDomain: 'c0mpany-login.com',
      reporterEmail: 'sec@company.com',
    });
    assert.ok(notice.includes('c0mpany-login.com'));
    assert.ok(notice.includes('company.com'));
  });

  it('flags synthetic media and double-extension scam cues', () => {
    const voice = analyzePhishGuardMedia({
      mediaUrl: PHISHGUARD_DEMO_SAMPLES.mediaUrl,
      contextNote: PHISHGUARD_DEMO_SAMPLES.mediaContext,
    });
    assert.equal(voice.verdict, 'Malicious');
    assert.equal(voice.mediaKind, 'audio');

    const dbl = analyzePhishGuardMedia({
      filename: 'ceo-bonus.mp4.exe',
      mimeType: 'application/octet-stream',
    });
    assert.equal(dbl.verdict, 'Malicious');
  });
});

describe('PhishGuard AI routing & Firestore rules consistency', () => {
  it('round-trips demo and dashboard routes', () => {
    assert.deepEqual(parseAppPath(buildPublicPath('phishguard-demo')), {
      kind: 'public',
      route: 'phishguard-demo',
    });
    assert.deepEqual(parseAppPath(buildDashboardPath('phishguard-ai')), {
      kind: 'dashboard',
      route: 'phishguard-ai',
    });
  });

  it('registers all 7 PhishGuard collections and audit event types in firestore.rules and blueprint', () => {
    const rules = fs.readFileSync(path.resolve('firestore.rules'), 'utf8');
    const blueprint = fs.readFileSync(path.resolve('firebase-blueprint.json'), 'utf8');
    for (const col of [
      'phishguard_subscriptions',
      'phishguard_trial_claims',
      'phishguard_email_claims',
      'phishguard_payments',
      'phishguard_tx_claims',
      'phishguard_brand_watches',
      'phishguard_audit_logs',
    ]) {
      assert.ok(rules.includes(`match /${col}/`), `missing rule for ${col}`);
      assert.ok(blueprint.includes(`"/${col}/`), `missing blueprint entry for ${col}`);
    }
    for (const ev of PHISHGUARD_AUDIT_EVENTS) {
      assert.ok(rules.includes(`'${ev}'`), `missing audit event ${ev} in firestore.rules`);
    }
    assert.ok(rules.includes('data.amountUsd == 144'));
    assert.ok(rules.includes('data.amountUsd == 372'));
    assert.ok(rules.includes('data.amountUsd == 1428'));
  });
});
