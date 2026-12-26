import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  CLOUDGUARD_DEMO_SCENARIOS,
  CLOUDGUARD_META,
  CLOUDGUARD_PLAN_ORDER,
  CLOUDGUARD_PLANS,
  formatCloudGuardLimit,
  getCloudGuardAmountUsd,
} from '../shared/cloudGuard.ts';
import {
  buildAnalyticsCsv,
  buildCloudGuardTrendSeries,
  computeCloudGuardAnalyticsSummary,
} from '../shared/cloudGuardAnalytics.ts';
import {
  buildComplianceCsv,
  buildDefaultComplianceState,
  CLOUDGUARD_COMPLIANCE_CONTROLS,
  computeMultiCloudCompliancePercentage,
  computeProviderCompliance,
  makeComplianceKey,
} from '../shared/cloudGuardCompliance.ts';
import {
  CLOUDGUARD_HIGH_SEVERITY_FINDINGS,
  generateBatchRemediationBundle,
  generateRemediationScript,
  sanitizeResourceIdentifier,
} from '../shared/cloudGuardRemediation.ts';
import { buildDashboardPath, buildPublicPath, parseAppPath } from '../src/lib/routing.ts';

test('CloudGuard AI metadata and 4-tier monthly/yearly pricing match specification', () => {
  assert.equal(CLOUDGUARD_META.name, 'CloudGuard AI');
  assert.equal(
    CLOUDGUARD_META.tagline,
    'AI-Powered Multi-Cloud Security Monitoring & Misconfiguration Detection',
  );
  assert.deepEqual(CLOUDGUARD_PLAN_ORDER, ['free', 'starter', 'professional', 'enterprise']);

  assert.equal(CLOUDGUARD_PLANS.free.monthlyPriceUsd, 0);
  assert.equal(CLOUDGUARD_PLANS.free.isOneTimeTrial, true);
  assert.equal(CLOUDGUARD_PLANS.free.maxCloudAccounts, 1);
  assert.equal(CLOUDGUARD_PLANS.free.maxAssets, 25);
  assert.equal(CLOUDGUARD_PLANS.free.ctaLabel, 'Start Free');

  assert.equal(CLOUDGUARD_PLANS.starter.monthlyPriceUsd, 29);
  assert.equal(CLOUDGUARD_PLANS.starter.yearlyTotalUsd, 276);
  assert.equal(getCloudGuardAmountUsd('starter', 'monthly'), 29);
  assert.equal(getCloudGuardAmountUsd('starter', 'yearly'), 276);

  assert.equal(CLOUDGUARD_PLANS.professional.monthlyPriceUsd, 79);
  assert.equal(CLOUDGUARD_PLANS.professional.yearlyTotalUsd, 756);
  assert.equal(CLOUDGUARD_PLANS.professional.mostPopular, true);
  assert.equal(getCloudGuardAmountUsd('professional', 'monthly'), 79);
  assert.equal(getCloudGuardAmountUsd('professional', 'yearly'), 756);

  assert.ok(!CLOUDGUARD_PLANS.free.mostPopular);
  assert.ok(!CLOUDGUARD_PLANS.starter.mostPopular);
  assert.ok(!CLOUDGUARD_PLANS.enterprise.mostPopular);

  assert.equal(CLOUDGUARD_PLANS.enterprise.monthlyPriceUsd, 249);
  assert.equal(CLOUDGUARD_PLANS.enterprise.yearlyTotalUsd, 2388);
  assert.equal(getCloudGuardAmountUsd('enterprise', 'monthly'), 249);
  assert.equal(getCloudGuardAmountUsd('enterprise', 'yearly'), 2388);
  assert.equal(CLOUDGUARD_PLANS.enterprise.secondaryCtaLabel, 'Contact Sales');

  assert.equal(formatCloudGuardLimit(-1, 'account', 'accounts'), 'Unlimited accounts');
  assert.equal(formatCloudGuardLimit(1, 'account', 'accounts'), '1 account');
  assert.equal(formatCloudGuardLimit(10, 'account', 'accounts'), '10 accounts');
});

test('CloudGuard AI demo scenarios cover AWS, Azure, and GCP with scores and auto-fix scripts', () => {
  assert.equal(CLOUDGUARD_DEMO_SCENARIOS.aws.securityScore, 78);
  assert.equal(CLOUDGUARD_DEMO_SCENARIOS.azure.securityScore, 82);
  assert.equal(CLOUDGUARD_DEMO_SCENARIOS.gcp.securityScore, 74);

  for (const provider of ['aws', 'azure', 'gcp'] as const) {
    const scenario = CLOUDGUARD_DEMO_SCENARIOS[provider];
    assert.ok(scenario.scanStages.length >= 3);
    assert.ok(scenario.findings.length >= 3);
    for (const finding of scenario.findings) {
      assert.ok(finding.remediationTerraform.length > 20, `${finding.id} missing Terraform fix`);
      assert.ok(finding.remediationCli.length > 15, `${finding.id} missing CLI fix`);
    }
  }
});

test('parseAppPath resolves CloudGuard AI demo and dashboard routes cleanly', () => {
  assert.deepEqual(parseAppPath('/products/cloudguard-ai/demo'), {
    kind: 'public',
    route: 'cloudguard-demo',
  });
  assert.deepEqual(parseAppPath('/cloudguard-ai/demo'), {
    kind: 'public',
    route: 'cloudguard-demo',
  });
  assert.equal(buildPublicPath('cloudguard-demo'), '/products/cloudguard-ai/demo');

  for (const p of [
    '/cloudguard-ai',
    '/cloudguard',
    '/dashboard/cloudguard-ai',
    '/dashboard/cloudguard',
  ]) {
    assert.deepEqual(parseAppPath(p), { kind: 'dashboard', route: 'cloudguard-ai' });
  }
  assert.equal(buildDashboardPath('cloudguard-ai'), '/cloudguard-ai');
});

test('CloudGuard AI collections are secured in firestore.rules and firebase-blueprint.json', () => {
  const rules = fs.readFileSync(path.resolve(process.cwd(), 'firestore.rules'), 'utf8');
  const blueprint = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), 'firebase-blueprint.json'), 'utf8'),
  ) as { firestore: Record<string, unknown> };

  const requiredCollections = [
    'cloudguard_subscriptions',
    'cloudguard_trial_claims',
    'cloudguard_email_claims',
    'cloudguard_payments',
    'cloudguard_tx_claims',
    'cloudguard_audit_logs',
  ];

  for (const col of requiredCollections) {
    assert.match(rules, new RegExp(`match /${col}/\\{`), `Missing match block for ${col}`);
    const bpKey = Object.keys(blueprint.firestore).find((k) => k.startsWith(`/${col}/`));
    assert.ok(bpKey, `Missing blueprint entry for ${col}`);
  }
  // Exact yearly prices verified server-side in Firestore rules
  assert.match(rules, /data\.planId == 'starter' && data\.amountUsd == 276/);
  assert.match(rules, /data\.planId == 'professional' && data\.amountUsd == 756/);
  assert.match(rules, /data\.planId == 'enterprise' && data\.amountUsd == 2388/);
});

test('CIS Benchmark & SOC 2 catalog contains balanced controls across AWS, Azure, and GCP', () => {
  const cisControls = CLOUDGUARD_COMPLIANCE_CONTROLS.filter((c) => c.framework === 'cis');
  const soc2Controls = CLOUDGUARD_COMPLIANCE_CONTROLS.filter((c) => c.framework === 'soc2');

  assert.equal(cisControls.length, 10);
  assert.equal(soc2Controls.length, 10);
  assert.equal(CLOUDGUARD_COMPLIANCE_CONTROLS.length, 20);

  const ids = new Set<string>();
  for (const control of CLOUDGUARD_COMPLIANCE_CONTROLS) {
    assert.ok(!ids.has(control.id), `Duplicate control id: ${control.id}`);
    ids.add(control.id);
    for (const provider of ['aws', 'azure', 'gcp'] as const) {
      assert.ok(control.providerChecks[provider].checkName.length > 3);
      assert.ok(['pass', 'fail', 'in_progress', 'na'].includes(control.providerChecks[provider].defaultStatus));
    }
  }
});

test('Compliance percentage calculation updates live and excludes N/A controls', () => {
  const state = buildDefaultComplianceState();
  const initialAws = computeProviderCompliance(CLOUDGUARD_COMPLIANCE_CONTROLS, state, 'aws', 'all');
  assert.equal(initialAws.total, 20);
  assert.equal(initialAws.na, 0);
  assert.equal(initialAws.applicable, 20);
  assert.equal(initialAws.percentage, Math.round((initialAws.passed / 20) * 100));

  // Flipping a failed AWS control to pass should increase passed count and percentage
  const failedAwsControl = CLOUDGUARD_COMPLIANCE_CONTROLS.find(
    (c) => state[makeComplianceKey(c.id, 'aws')] === 'fail',
  );
  assert.ok(failedAwsControl, 'Expected at least one default failed AWS control');
  const updatedState = {
    ...state,
    [makeComplianceKey(failedAwsControl.id, 'aws')]: 'pass' as const,
  };
  const afterPassAws = computeProviderCompliance(
    CLOUDGUARD_COMPLIANCE_CONTROLS,
    updatedState,
    'aws',
    'all',
  );
  assert.equal(afterPassAws.passed, initialAws.passed + 1);
  assert.ok(afterPassAws.percentage > initialAws.percentage);

  // Marking a failed control as N/A removes it from the denominator
  const withNaState = {
    ...state,
    [makeComplianceKey(failedAwsControl.id, 'aws')]: 'na' as const,
  };
  const afterNaAws = computeProviderCompliance(
    CLOUDGUARD_COMPLIANCE_CONTROLS,
    withNaState,
    'aws',
    'all',
  );
  assert.equal(afterNaAws.na, 1);
  assert.equal(afterNaAws.applicable, 19);
  assert.equal(afterNaAws.percentage, Math.round((afterNaAws.passed / 19) * 100));

  // Multi-cloud overall score matches passed / applicable across all 3 providers
  const multiPct = computeMultiCloudCompliancePercentage(
    CLOUDGUARD_COMPLIANCE_CONTROLS,
    withNaState,
    'all',
  );
  const azure = computeProviderCompliance(CLOUDGUARD_COMPLIANCE_CONTROLS, withNaState, 'azure', 'all');
  const gcp = computeProviderCompliance(CLOUDGUARD_COMPLIANCE_CONTROLS, withNaState, 'gcp', 'all');
  const expectedMulti = Math.round(
    ((afterNaAws.passed + azure.passed + gcp.passed) /
      (afterNaAws.applicable + azure.applicable + gcp.applicable)) *
      100,
  );
  assert.equal(multiPct, expectedMulti);
});

test('buildComplianceCsv outputs expected rows and neutralizes spreadsheet formula injection', () => {
  const state = buildDefaultComplianceState();
  const csv = buildComplianceCsv(CLOUDGUARD_COMPLIANCE_CONTROLS, state);
  const lines = csv.split('\n');
  assert.equal(lines.length, CLOUDGUARD_COMPLIANCE_CONTROLS.length + 1);
  assert.equal(
    lines[0],
    'Framework,Control Code,Category,Severity,Title,AWS Status,AWS Check,Azure Status,Azure Check,GCP Status,GCP Check',
  );

  // Verify dangerous formula prefixes are neutralized with a leading apostrophe
  const maliciousControl = {
    ...CLOUDGUARD_COMPLIANCE_CONTROLS[0],
    title: '=SUM(A1:A2)',
    remediationHint: 'safe',
    providerChecks: {
      aws: { checkName: '+cmd|"calc"!A0', defaultStatus: 'pass' as const },
      azure: { checkName: '@evil()', defaultStatus: 'fail' as const },
      gcp: { checkName: '-1+1', defaultStatus: 'in_progress' as const },
    },
  };
  const sanitizedCsv = buildComplianceCsv([maliciousControl], state);
  assert.ok(sanitizedCsv.includes("'=SUM(A1:A2)"));
  assert.ok(sanitizedCsv.includes("'+cmd|"));
  assert.ok(sanitizedCsv.includes("'@evil()"));
  assert.ok(sanitizedCsv.includes("'-1+1"));
});

test('Cloud Risk Analytics builds anchored historical trend series across 7d, 30d, and 90d', () => {
  const state = buildDefaultComplianceState();
  const anchor = new Date('2026-12-26T12:00:00Z');

  const s7 = buildCloudGuardTrendSeries('7d', state, 'all', anchor);
  const s30 = buildCloudGuardTrendSeries('30d', state, 'all', anchor);
  const s90 = buildCloudGuardTrendSeries('90d', state, 'all', anchor);

  assert.equal(s7.length, 7);
  assert.equal(s30.length, 10);
  assert.equal(s90.length, 12);

  // Final point must anchor exactly to current matrix scores and label Today
  const expectedOverall = computeMultiCloudCompliancePercentage(
    CLOUDGUARD_COMPLIANCE_CONTROLS,
    state,
    'all',
  );
  const expectedAws = computeProviderCompliance(
    CLOUDGUARD_COMPLIANCE_CONTROLS,
    state,
    'aws',
    'all',
  ).percentage;

  assert.equal(s30[s30.length - 1].dateLabel, 'Today');
  assert.equal(s30[s30.length - 1].overallScore, expectedOverall);
  assert.equal(s30[s30.length - 1].awsScore, expectedAws);

  // Every point has bounded scores and consistent totalVulns sum
  for (const pt of s30) {
    assert.ok(pt.overallScore >= 0 && pt.overallScore <= 100);
    assert.ok(pt.cisScore >= 0 && pt.cisScore <= 100);
    assert.ok(pt.soc2Score >= 0 && pt.soc2Score <= 100);
    assert.equal(pt.totalVulns, pt.criticalVulns + pt.highVulns + pt.mediumVulns);
  }

  // Provider-filtered series anchors to that single provider
  const awsOnly = buildCloudGuardTrendSeries('30d', state, 'aws', anchor);
  assert.equal(awsOnly[awsOnly.length - 1].overallScore, expectedAws);

  // Summary matches series endpoints
  const summary = computeCloudGuardAnalyticsSummary(s30);
  assert.equal(summary.latestCompliance, s30[s30.length - 1].overallScore);
  assert.equal(summary.complianceDelta, s30[s30.length - 1].overallScore - s30[0].overallScore);
  assert.equal(summary.openVulns, s30[s30.length - 1].totalVulns);
  assert.ok(summary.riskIndex >= 0 && summary.riskIndex <= 100);
  assert.ok(['Low', 'Moderate', 'Elevated', 'High'].includes(summary.riskLabel));
});

test('buildAnalyticsCsv exports expected columns and neutralizes formula injection', () => {
  const state = buildDefaultComplianceState();
  const series = buildCloudGuardTrendSeries('7d', state, 'all', new Date('2026-12-26T00:00:00Z'));
  const csv = buildAnalyticsCsv(series);
  const lines = csv.split('\n');
  assert.equal(lines.length, series.length + 1);
  assert.equal(
    lines[0],
    'Date,Overall Compliance %,CIS Benchmark %,SOC 2 Type II %,AWS %,Azure %,GCP %,Critical Open,High Open,Medium Open,Total Open,Resolved',
  );

  const tampered = [{ ...series[0], isoDate: '=HYPERLINK("http://evil")' }];
  const safeCsv = buildAnalyticsCsv(tampered);
  assert.ok(safeCsv.includes("'=HYPERLINK("));
});

test('sanitizeResourceIdentifier strips shell and HCL injection characters safely', () => {
  assert.equal(
    sanitizeResourceIdentifier('my-bucket; rm -rf /$(whoami)`id`"quoted"\n', 'fallback'),
    'my-bucketrm-rf/whoamiidquoted',
  );
  assert.equal(sanitizeResourceIdentifier('', 'safe-default'), 'safe-default');
  assert.equal(sanitizeResourceIdentifier(';;;', 'safe-default'), 'safe-default');
  assert.ok(sanitizeResourceIdentifier('a'.repeat(200), 'fallback').length <= 128);
});

test('One-click remediation generator covers all 9 high-severity findings across 4 formats', () => {
  assert.equal(CLOUDGUARD_HIGH_SEVERITY_FINDINGS.length, 9);
  const controlIds = new Set(CLOUDGUARD_COMPLIANCE_CONTROLS.map((c) => c.id));

  for (const finding of CLOUDGUARD_HIGH_SEVERITY_FINDINGS) {
    assert.ok(finding.severity === 'critical' || finding.severity === 'high');
    for (const cid of finding.controlIds) {
      assert.ok(controlIds.has(cid), `Finding ${finding.id} references unknown control ${cid}`);
    }
    for (const fmt of ['terraform', 'cli', 'policy', 'rollback'] as const) {
      const artifact = generateRemediationScript(finding, fmt, finding.defaultResourceId);
      assert.ok(artifact.content.length > 40, `Empty ${fmt} content for ${finding.id}`);
      assert.ok(artifact.verificationCommand.length > 10);
      if (fmt === 'cli') {
        assert.match(artifact.content, /DRY_RUN="\$\{DRY_RUN:-true\}"/);
      }
      if (fmt === 'policy') {
        assert.doesNotThrow(() => JSON.parse(artifact.content), `Invalid policy JSON for ${finding.id}`);
      }
    }
  }
});

test('generateBatchRemediationBundle produces valid combined Terraform, CLI, and Policy JSON bundles', () => {
  const subset = CLOUDGUARD_HIGH_SEVERITY_FINDINGS.slice(0, 3);

  const tfBundle = generateBatchRemediationBundle(subset, 'terraform');
  assert.equal(tfBundle.count, 3);
  assert.equal(tfBundle.filename, 'cloudguard-batch-remediation.tf');
  assert.match(tfBundle.content, /\[1\/3\]/);
  assert.match(tfBundle.content, /\[3\/3\]/);

  const cliBundle = generateBatchRemediationBundle(subset, 'cli');
  assert.equal(cliBundle.filename, 'cloudguard-batch-remediation.sh');
  assert.match(cliBundle.content, /DRY_RUN="\$\{DRY_RUN:-true\}"/);

  const policyBundle = generateBatchRemediationBundle(subset, 'policy');
  assert.equal(policyBundle.filename, 'cloudguard-batch-policies.json');
  const parsed = JSON.parse(policyBundle.content) as { findingCount: number; policies: unknown[] };
  assert.equal(parsed.findingCount, 3);
  assert.equal(parsed.policies.length, 3);
});



