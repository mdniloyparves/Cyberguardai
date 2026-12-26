import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  buildCiPipelineSnippet,
  CODIT_AUDIT_AST_PRESETS,
  CODIT_AUDIT_CI_PROVIDERS,
  CODIT_AUDIT_META,
  CODIT_AUDIT_PLAN_ORDER,
  CODIT_AUDIT_PLANS,
  formatCoditLimit,
  getCoditAuditIntegrationLimits,
  isCoditAuditCiCdEligible,
  isCoditAuditEnterpriseEligible,
  isValidRepoSlug,
  testAstRuleAgainstSample,
  validateAstQueryPattern,
  validateWebhookEndpointUrl,
} from '../shared/coditAudit.ts';
import { assertSafeWebhookTarget } from '../server/coditAuditWebhooks.ts';
import { buildDashboardPath, parseAppPath } from '../src/lib/routing.ts';

test('Codit Audit metadata and 4-tier pricing match specification', () => {
  assert.equal(CODIT_AUDIT_META.name, 'Codit Audit');
  assert.equal(CODIT_AUDIT_META.category, 'AI Code Security & Vulnerability Auditing');
  assert.deepEqual(CODIT_AUDIT_PLAN_ORDER, ['free', 'starter', 'professional', 'enterprise']);

  assert.equal(CODIT_AUDIT_PLANS.free.monthlyPriceUsd, 0);
  assert.equal(CODIT_AUDIT_PLANS.free.isOneTimeTrial, true);
  assert.equal(CODIT_AUDIT_PLANS.free.maxRepos, 1);
  assert.equal(CODIT_AUDIT_PLANS.free.maxLocPerMonth, 5000);
  assert.equal(CODIT_AUDIT_PLANS.free.maxAudits, 1);

  assert.equal(CODIT_AUDIT_PLANS.starter.monthlyPriceUsd, 19);
  assert.equal(CODIT_AUDIT_PLANS.starter.maxRepos, 5);
  assert.equal(CODIT_AUDIT_PLANS.starter.maxLocPerMonth, 50000);

  assert.equal(CODIT_AUDIT_PLANS.professional.monthlyPriceUsd, 49);
  assert.equal(CODIT_AUDIT_PLANS.professional.maxRepos, 25);
  assert.equal(CODIT_AUDIT_PLANS.professional.maxLocPerMonth, 250000);
  assert.equal(CODIT_AUDIT_PLANS.professional.mostPopular, true);

  // Only Professional carries mostPopular
  assert.ok(!CODIT_AUDIT_PLANS.free.mostPopular);
  assert.ok(!CODIT_AUDIT_PLANS.starter.mostPopular);
  assert.ok(!CODIT_AUDIT_PLANS.enterprise.mostPopular);

  assert.equal(CODIT_AUDIT_PLANS.enterprise.monthlyPriceUsd, 149);
  assert.equal(CODIT_AUDIT_PLANS.enterprise.maxRepos, -1);
  assert.equal(CODIT_AUDIT_PLANS.enterprise.maxLocPerMonth, -1);
  assert.equal(formatCoditLimit(-1, 'repo', 'repos'), 'Unlimited repos');
  assert.equal(formatCoditLimit(1, 'repo', 'repos'), '1 repo');
  assert.equal(formatCoditLimit(5, 'repo', 'repos'), '5 repos');
});

test('parseAppPath resolves Codit Audit routes and round-trips with buildDashboardPath', () => {
  for (const p of [
    '/codit-audit',
    '/coditaudit',
    '/dashboard/codit-audit',
    '/dashboard/coditaudit',
    '/CODIT-AUDIT/',
  ]) {
    assert.deepEqual(parseAppPath(p), { kind: 'dashboard', route: 'codit-audit' });
  }
  assert.equal(buildDashboardPath('codit-audit'), '/codit-audit');
});

test('Codit Audit collections and one-time locks are secured in firestore.rules and blueprint', () => {
  const rules = fs.readFileSync(path.resolve(process.cwd(), 'firestore.rules'), 'utf8');
  const blueprint = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), 'firebase-blueprint.json'), 'utf8'),
  ) as { firestore: Record<string, unknown> };

  const requiredCollections = [
    'codit_audit_subscriptions',
    'codit_audit_trial_claims',
    'codit_audit_email_claims',
    'codit_audit_payments',
    'codit_audit_tx_claims',
    'codit_audit_audit_logs',
    'codit_audit_webhooks',
    'codit_audit_cicd_pipelines',
  ];

  for (const col of requiredCollections) {
    assert.match(rules, new RegExp(`match /${col}/\\{`), `Missing match block for ${col}`);
    const bpKey = Object.keys(blueprint.firestore).find((k) => k.startsWith(`/${col}/`));
    assert.ok(bpKey, `Missing blueprint entry for ${col}`);
  }
  assert.match(rules, /function hasCoditAuditCiCdPlan\(uid\)/);
});

test('Webhooks & CI/CD eligibility and limits restrict access to active Professional & Enterprise plans', () => {
  assert.equal(isCoditAuditCiCdEligible('free', 'active'), false);
  assert.equal(isCoditAuditCiCdEligible('starter', 'active'), false);
  assert.equal(isCoditAuditCiCdEligible('professional', 'past_due'), false);
  assert.equal(isCoditAuditCiCdEligible('enterprise', 'canceled'), false);
  assert.equal(isCoditAuditCiCdEligible(null, 'active'), false);
  assert.equal(isCoditAuditCiCdEligible('professional', 'active'), true);
  assert.equal(isCoditAuditCiCdEligible('enterprise', 'active'), true);

  assert.deepEqual(getCoditAuditIntegrationLimits('free'), { maxWebhooks: 0, maxPipelines: 0 });
  assert.deepEqual(getCoditAuditIntegrationLimits('starter'), { maxWebhooks: 0, maxPipelines: 0 });
  assert.deepEqual(getCoditAuditIntegrationLimits('professional'), {
    maxWebhooks: 5,
    maxPipelines: 10,
  });
  assert.deepEqual(getCoditAuditIntegrationLimits('enterprise'), {
    maxWebhooks: 25,
    maxPipelines: 50,
  });
});

test('Webhook URL validation and server target guard block insecure or internal endpoints', async () => {
  assert.equal(validateWebhookEndpointUrl('https://hooks.example.com/codit').ok, true);

  const blocked = [
    'http://hooks.example.com/codit',
    'https://localhost/hook',
    'https://127.0.0.1/hook',
    'https://169.254.169.254/latest/meta-data',
    'https://10.0.0.5/hook',
    'https://192.168.1.10/hook',
    'https://[::1]/hook',
    'https://user:pass@hooks.example.com/hook',
    'https://metadata.google.internal/computeMetadata/v1/',
  ];
  for (const url of blocked) {
    assert.equal(validateWebhookEndpointUrl(url).ok, false, `Expected blocked URL: ${url}`);
  }

  // Verify server guard blocks private/IPv4-mapped IPv6 literals directly
  const mappedRes = await assertSafeWebhookTarget('https://[::ffff:127.0.0.1]/hook');
  assert.equal(mappedRes.ok, false);
});

test('CI/CD repo slug validation and snippet generation work for all providers without hardcoded secrets', () => {
  assert.equal(isValidRepoSlug('acme/web-app'), true);
  assert.equal(isValidRepoSlug('my-org.io/service_1'), true);
  assert.equal(isValidRepoSlug('invalid-slug'), false);
  assert.equal(isValidRepoSlug('a/b/c'), false);
  assert.equal(isValidRepoSlug('org/repo;rm -rf'), false);

  for (const provider of CODIT_AUDIT_CI_PROVIDERS) {
    const snippet = buildCiPipelineSnippet({
      provider: provider.id,
      repository: 'acme/web-app',
      branchPattern: 'main',
      triggers: ['push', 'pull_request'],
      failOnSeverity: 'high',
      webhookUrl: 'https://hooks.example.com/codit',
    });
    assert.ok(snippet.includes('acme/web-app'), `Missing repo in ${provider.id} snippet`);
    assert.ok(
      snippet.includes('CODIT_AUDIT_WEBHOOK_SECRET') || snippet.includes('CODIT_WEBHOOK_SECRET'),
      `Missing secret placeholder in ${provider.id} snippet`,
    );
    assert.ok(!snippet.includes('whsec_'), `Unexpected literal secret in ${provider.id} snippet`);
  }
});

test('Interactive CI/CD guide modal supports GitHub Actions & GitLab CI without hardcoded secrets', () => {
  const modalSrc = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/CoditAuditCiGuideModal.tsx'),
    'utf8',
  );
  const panelSrc = fs.readFileSync(
    path.resolve(process.cwd(), 'src/components/CoditAuditIntegrationsPanel.tsx'),
    'utf8',
  );

  assert.match(modalSrc, /role="dialog"/);
  assert.match(modalSrc, /aria-modal="true"/);
  assert.match(modalSrc, /github_actions/);
  assert.match(modalSrc, /gitlab_ci/);
  assert.match(modalSrc, /\.github\/workflows\/codit-audit\.yml/);
  assert.match(modalSrc, /\.gitlab-ci\.yml/);
  assert.match(modalSrc, /CODIT_AUDIT_WEBHOOK_SECRET/);
  assert.match(modalSrc, /crypto\.timingSafeEqual/);
  assert.ok(!/whsec_[a-f0-9]{16,}/i.test(modalSrc), 'Guide modal must not contain hardcoded secrets');

  assert.match(panelSrc, /CoditAuditCiGuideModal/);
  assert.match(panelSrc, /GitHub &amp; GitLab Guide/);
  assert.match(panelSrc, /Preview GitHub &amp; GitLab Setup Guide/);
});

test('Enterprise AST compliance rules builder enforces eligibility, safe pattern validation, and deterministic testing', () => {
  assert.equal(isCoditAuditEnterpriseEligible('free', 'active'), false);
  assert.equal(isCoditAuditEnterpriseEligible('starter', 'active'), false);
  assert.equal(isCoditAuditEnterpriseEligible('professional', 'active'), false);
  assert.equal(isCoditAuditEnterpriseEligible('enterprise', 'past_due'), false);
  assert.equal(isCoditAuditEnterpriseEligible('enterprise', 'active'), true);

  assert.equal(validateAstQueryPattern('CallExpression', 'CallExpression(callee="eval")').ok, true);
  assert.equal(validateAstQueryPattern('CallExpression', '').ok, false);
  assert.equal(validateAstQueryPattern('CallExpression', 'CallExpression(callee="eval"').ok, false);
  assert.equal(validateAstQueryPattern('CallExpression', 'CallExpression(pattern="(.*)+")').ok, false);

  assert.ok(CODIT_AUDIT_AST_PRESETS.length >= 4);
  for (const preset of CODIT_AUDIT_AST_PRESETS) {
    assert.equal(
      validateAstQueryPattern(preset.astNodeType, preset.astQuery).ok,
      true,
      `Preset ${preset.ruleCode} should have a valid AST query`,
    );
    const matches = testAstRuleAgainstSample(
      { astNodeType: preset.astNodeType, astQuery: preset.astQuery },
      preset.sampleCode,
    );
    assert.ok(matches.length >= 1, `Preset ${preset.ruleCode} should match its sample snippet`);
    assert.ok(matches[0].line >= 1);
  }

  const rules = fs.readFileSync(path.resolve(process.cwd(), 'firestore.rules'), 'utf8');
  const blueprint = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), 'firebase-blueprint.json'), 'utf8'),
  ) as { firestore: Record<string, unknown> };
  assert.match(rules, /function hasCoditAuditEnterprisePlan\(uid\)/);
  assert.match(rules, /match \/codit_audit_compliance_rules\/\{/);
  assert.ok(
    Object.keys(blueprint.firestore).some((k) => k.startsWith('/codit_audit_compliance_rules/')),
  );
});

