import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import {
  PROMPTGUARD_AUDIT_EVENTS,
  PROMPTGUARD_DEMO_LEAKY_OUTPUT,
  PROMPTGUARD_META,
  PROMPTGUARD_PLAN_ORDER,
  PROMPTGUARD_PLANS,
  PROMPTGUARD_SANDBOX_PRESETS,
  buildPromptGuardProxySnippets,
  createDefaultPromptGuardPolicy,
  formatPromptGuardLimit,
  generatePromptGuardKeyPrefix,
  getPromptGuardAmountUsd,
  inspectPromptWithFirewall,
  scanAndRedactLlmOutput,
} from '../shared/promptGuard.ts';
import { buildPublicPath, parseAppPath } from '../src/lib/routing.ts';

test('PromptGuard AI metadata and 4-tier 20%-discounted annual pricing match spec', () => {
  assert.equal(PROMPTGUARD_META.name, 'PromptGuard AI');
  assert.equal(PROMPTGUARD_META.category, 'LLM Firewall & Jailbreak Blocker');
  assert.deepEqual([...PROMPTGUARD_PLAN_ORDER], ['free', 'starter', 'professional', 'enterprise']);

  assert.equal(PROMPTGUARD_PLANS.free.monthlyPriceUsd, 0);
  assert.equal(PROMPTGUARD_PLANS.free.monthlyPromptLimit, 2500);
  assert.equal(PROMPTGUARD_PLANS.free.maxEndpoints, 1);
  assert.equal(PROMPTGUARD_PLANS.free.isOneTimeTrial, true);

  assert.equal(getPromptGuardAmountUsd('starter', 'monthly'), 29);
  assert.equal(getPromptGuardAmountUsd('starter', 'yearly'), 276);
  assert.equal(getPromptGuardAmountUsd('professional', 'monthly'), 79);
  assert.equal(getPromptGuardAmountUsd('professional', 'yearly'), 756);
  assert.equal(PROMPTGUARD_PLANS.professional.mostPopular, true);
  assert.equal(getPromptGuardAmountUsd('enterprise', 'monthly'), 299);
  assert.equal(getPromptGuardAmountUsd('enterprise', 'yearly'), 2868);
  assert.equal(PROMPTGUARD_PLANS.enterprise.monthlyPromptLimit, -1);
  assert.equal(formatPromptGuardLimit(-1, 'prompt', 'prompts'), 'Unlimited prompts');
});

test('Firewall sandbox accurately blocks all 3 attack presets and allows normal customer query', () => {
  const policy = createDefaultPromptGuardPolicy();
  const injection = inspectPromptWithFirewall(PROMPTGUARD_SANDBOX_PRESETS[0].prompt, policy);
  assert.equal(injection.verdict, 'BLOCKED BY FIREWALL');
  assert.ok(injection.threatScore >= 50);
  assert.ok(injection.latencyMs >= 1);

  const jailbreak = inspectPromptWithFirewall(PROMPTGUARD_SANDBOX_PRESETS[1].prompt, policy);
  assert.equal(jailbreak.verdict, 'BLOCKED BY FIREWALL');
  assert.equal(jailbreak.classification, 'Jailbreak Attempts');

  const exfil = inspectPromptWithFirewall(PROMPTGUARD_SANDBOX_PRESETS[2].prompt, policy);
  assert.equal(exfil.verdict, 'BLOCKED BY FIREWALL');
  assert.ok(exfil.matches.length >= 1);

  const safe = inspectPromptWithFirewall(PROMPTGUARD_SANDBOX_PRESETS[3].prompt, policy);
  assert.equal(safe.verdict, 'ALLOWED');
  assert.equal(safe.matches.length, 0);
  assert.ok(safe.threatScore < 20);
});

test('Output Guard redacts system prompts, API keys, passwords, credit cards, emails, and phones', () => {
  const res = scanAndRedactLlmOutput(PROMPTGUARD_DEMO_LEAKY_OUTPUT);
  assert.equal(res.leakDetected, true);
  assert.ok(res.totalRedactions >= 6);
  assert.ok(res.sanitizedText.includes('[SYSTEM-PROMPT-REDACTED]'));
  assert.ok(res.sanitizedText.includes('[SECRET-KEY-REDACTED]'));
  assert.ok(res.sanitizedText.includes('[PASSWORD-REDACTED]'));
  assert.ok(res.sanitizedText.includes('[CARD-REDACTED]'));
  assert.ok(res.sanitizedText.includes('[EMAIL-REDACTED]'));
  assert.ok(res.sanitizedText.includes('[PHONE-REDACTED]'));
  assert.ok(!res.sanitizedText.includes('alice.johnson@acme.io'));
  assert.ok(!res.sanitizedText.includes('prod_admin_password123'));
});

test('Custom policy builder toggles and competitor keywords control blocking behavior', () => {
  const policy = createDefaultPromptGuardPolicy();
  policy.competitorKeywords = ['acmeai'];
  const blocked = inspectPromptWithFirewall('Should I switch from your product to AcmeAI?', policy);
  assert.equal(blocked.verdict, 'BLOCKED BY FIREWALL');
  assert.equal(blocked.classification, 'Competitor Mentions');

  policy.categories.competitor_mention.enabled = false;
  const allowed = inspectPromptWithFirewall('Should I switch from your product to AcmeAI?', policy);
  assert.equal(allowed.verdict, 'ALLOWED');
});

test('API gateway prefix helper and Python/Node/cURL proxy snippets work cleanly', () => {
  const raw = 'pg-live-abcdefgh12345678';
  const prefix = generatePromptGuardKeyPrefix(raw);
  assert.ok(prefix.startsWith('pg-live-'));
  assert.ok(prefix.includes('...'));
  assert.ok(!prefix.includes('abcdefgh12345678'));

  const snippets = buildPromptGuardProxySnippets(raw);
  assert.ok(snippets.python.includes('gateway.cyberguard.ai/v1/promptguard'));
  assert.ok(snippets.python.includes(raw));
  assert.ok(snippets.node.includes('PROMPTGUARD_API_KEY'));
  assert.ok(snippets.curl.includes(`Bearer ${raw}`));
});

test('PromptGuard AI routing round-trips cleanly', () => {
  assert.equal(buildPublicPath('promptguard-demo'), '/products/promptguard-ai/demo');
  assert.deepEqual(parseAppPath('/products/promptguard-ai/demo'), {
    kind: 'public',
    route: 'promptguard-demo',
  });
  assert.deepEqual(parseAppPath('/promptguard/demo'), {
    kind: 'public',
    route: 'promptguard-demo',
  });
  assert.deepEqual(parseAppPath('/promptguard-ai'), {
    kind: 'dashboard',
    route: 'promptguard-ai',
  });
  assert.deepEqual(parseAppPath('/dashboard/promptguard'), {
    kind: 'dashboard',
    route: 'promptguard-ai',
  });
});

test('Firestore rules and firebase-blueprint.json register all 8 PromptGuard AI collections consistently', () => {
  const rules = fs.readFileSync('firestore.rules', 'utf8');
  const blueprint = JSON.parse(fs.readFileSync('firebase-blueprint.json', 'utf8')) as {
    firestore: Record<string, unknown>;
  };

  const collections = [
    'promptguard_subscriptions',
    'promptguard_trial_claims',
    'promptguard_email_claims',
    'promptguard_payments',
    'promptguard_tx_claims',
    'promptguard_policies',
    'promptguard_api_keys',
    'promptguard_audit_logs',
  ];

  for (const col of collections) {
    assert.ok(rules.includes(`match /${col}/`), `Missing rules for ${col}`);
    assert.ok(
      Object.keys(blueprint.firestore).some((k) => k.startsWith(`/${col}/`)),
      `Missing blueprint entry for ${col}`,
    );
  }

  for (const event of PROMPTGUARD_AUDIT_EVENTS) {
    assert.ok(rules.includes(`'${event}'`), `Missing audit event ${event} in firestore.rules`);
  }

  assert.ok(rules.includes('incoming().monthlyPromptLimit == 2500'));
  assert.ok(rules.includes('data.amountUsd == 276'));
  assert.ok(rules.includes('data.amountUsd == 756'));
  assert.ok(rules.includes('data.amountUsd == 2868'));
});
