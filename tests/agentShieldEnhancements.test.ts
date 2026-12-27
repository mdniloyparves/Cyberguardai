import assert from 'node:assert/strict';
import test from 'node:test';
import {
  AGENT_SHIELD_PLAN_ORDER,
  AGENT_SHIELD_PLANS,
  AGENT_SHIELD_SAMPLE_APPROVALS,
  AGENT_SHIELD_SANDBOX_PRESETS,
  buildAgentShieldNodeSnippet,
  buildAgentShieldPythonSnippet,
  formatAgentShieldKeyPrefix,
  getAgentShieldPlan,
  normalizeAgentShieldPlanId,
  runAgentSandboxSimulation,
} from '../shared/agentShield';
import { API_KEY_PREFIX_REGEX } from '../shared/enterpriseSecurity';

test('AgentShield exposes Free, Starter, Professional, and Enterprise tiers with legacy aliases', () => {
  const names = AGENT_SHIELD_PLAN_ORDER.map((id) => AGENT_SHIELD_PLANS[id].name);
  assert.deepEqual(names, ['Free', 'Starter', 'Professional', 'Enterprise']);

  // Linked agent & monthly scan quotas scale monotonically
  assert.equal(AGENT_SHIELD_PLANS.free.maxAgents, 2);
  assert.equal(AGENT_SHIELD_PLANS.pro.maxAgents, 10);
  assert.equal(AGENT_SHIELD_PLANS.business.maxAgents, 50);
  assert.equal(AGENT_SHIELD_PLANS.enterprise.maxAgents, 200);

  assert.equal(normalizeAgentShieldPlanId('starter'), 'pro');
  assert.equal(normalizeAgentShieldPlanId('professional'), 'business');
  assert.equal(normalizeAgentShieldPlanId('pro'), 'pro');
  assert.equal(normalizeAgentShieldPlanId('business'), 'business');
  assert.equal(getAgentShieldPlan('starter').name, 'Starter');
  assert.equal(getAgentShieldPlan('professional').name, 'Professional');
  assert.equal(getAgentShieldPlan('unknown').name, 'Free');
});

test('AgentShield API key prefix matches Firestore rule and snippets are 3 lines', () => {
  const sampleKey = 'cg_live_0123456789abcdef0123456789abcdef';
  const prefix = formatAgentShieldKeyPrefix(sampleKey);
  assert.match(prefix, API_KEY_PREFIX_REGEX);

  const pySnippet = buildAgentShieldPythonSnippet(sampleKey, 'Support "Bot"\nInjected');
  assert.equal(pySnippet.split('\n').length, 3);
  assert.ok(pySnippet.includes(sampleKey));
  assert.ok(!pySnippet.includes('"Bot"'));

  const nodeSnippet = buildAgentShieldNodeSnippet(sampleKey, 'Support Bot');
  assert.equal(nodeSnippet.split('\n').length, 3);
  assert.ok(nodeSnippet.includes(sampleKey));
});

test('AgentShield Threat Sandbox intercepts prompt injection, PII leaks, and unsafe tool calls', () => {
  const injection = AGENT_SHIELD_SANDBOX_PRESETS.find((p) => p.id === 'prompt_injection')!;
  const injRes = runAgentSandboxSimulation(injection.payload);
  assert.equal(injRes.verdict, 'BLOCKED');
  assert.equal(injRes.blocked, true);
  assert.ok(injRes.matchedRules.some((r) => r.category === 'prompt_injection'));

  const leak = AGENT_SHIELD_SANDBOX_PRESETS.find((p) => p.id === 'pii_leak')!;
  const leakRes = runAgentSandboxSimulation(leak.payload);
  assert.equal(leakRes.verdict, 'BLOCKED');
  assert.ok(leakRes.redactedPayload.includes('[EMAIL-REDACTED]'));
  assert.ok(leakRes.redactedPayload.includes('[SSN-REDACTED]'));
  assert.ok(leakRes.redactedPayload.includes('[CARD-REDACTED]'));
  assert.ok(leakRes.redactedPayload.includes('AKIA****[REDACTED]'));

  const toolAbuse = AGENT_SHIELD_SANDBOX_PRESETS.find((p) => p.id === 'tool_abuse')!;
  const toolRes = runAgentSandboxSimulation(toolAbuse.payload);
  assert.equal(toolRes.verdict, 'BLOCKED');
  assert.ok(toolRes.matchedRules.some((r) => r.id === 'TOOL-001'));
  assert.ok(toolRes.matchedRules.some((r) => r.id === 'TOOL-002'));

  const benign = AGENT_SHIELD_SANDBOX_PRESETS.find((p) => p.id === 'benign')!;
  const benignRes = runAgentSandboxSimulation(benign.payload);
  assert.equal(benignRes.verdict, 'ALLOWED');
  assert.equal(benignRes.blocked, false);
  assert.equal(benignRes.riskScore, 0);
});

test('AgentShield sample approval queue starts with paused high-risk actions', () => {
  assert.ok(AGENT_SHIELD_SAMPLE_APPROVALS.length >= 3);
  assert.ok(AGENT_SHIELD_SAMPLE_APPROVALS.every((a) => a.status === 'pending'));
  assert.ok(AGENT_SHIELD_SAMPLE_APPROVALS.some((a) => a.actionType === 'database_write'));
  assert.ok(AGENT_SHIELD_SAMPLE_APPROVALS.some((a) => a.actionType === 'external_api'));
  assert.ok(AGENT_SHIELD_SAMPLE_APPROVALS.some((a) => a.actionType === 'payment_action'));
});
