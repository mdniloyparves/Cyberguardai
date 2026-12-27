import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  VIBE_CODE_AUDIT_EVENT_META,
  VIBE_CODE_AUDIT_EVENT_TYPES,
  VIBE_CODE_META,
  VIBE_CODE_PLAN_ORDER,
  VIBE_CODE_PLANS,
  VIBE_CODE_SAMPLE_DEPENDENCIES,
  VIBE_CODE_SAMPLE_SNIPPETS,
  applyVibeCodePatch,
  buildVibeCodeAuditCsv,
  buildVibeCodeScanHistoryCsv,
  buildVibeCodeVulnerabilityCsv,
  evaluateVibeCodeCompliance,
  formatVibeCodeLimit,
  getCompliancePassRate,
  getVibeCodeAmountUsd,
  isValidGitHubRepoUrl,
  redactSecretSnippet,
  scanVibeCodeSnippet,
  toSanitizedScanHistoryEntry,
} from '../shared/vibeCode';
import { buildDashboardPath, buildPublicPath, parseAppPath } from '../src/lib/routing';

test('Vibe-Code Maintenance & Security metadata and 4-tier pricing match spec', () => {
  assert.equal(VIBE_CODE_META.name, 'Vibe-Code Maintenance & Security');
  assert.deepEqual([...VIBE_CODE_PLAN_ORDER], ['free', 'starter', 'professional', 'enterprise']);

  assert.equal(VIBE_CODE_PLANS.free.monthlyPriceUsd, 0);
  assert.equal(VIBE_CODE_PLANS.free.isOneTimeTrial, true);
  assert.equal(VIBE_CODE_PLANS.free.maxProjects, 1);
  assert.equal(VIBE_CODE_PLANS.free.monthlyScanLimit, 3);
  assert.equal(VIBE_CODE_PLANS.free.maxLinesPerScan, 5000);

  assert.equal(VIBE_CODE_PLANS.starter.monthlyPriceUsd, 19);
  assert.equal(getVibeCodeAmountUsd('starter', 'monthly'), 19);
  assert.equal(getVibeCodeAmountUsd('starter', 'yearly'), 180);
  assert.equal(VIBE_CODE_PLANS.starter.yearlyMonthlyPriceUsd, 15);

  assert.equal(VIBE_CODE_PLANS.professional.monthlyPriceUsd, 49);
  assert.equal(VIBE_CODE_PLANS.professional.mostPopular, true);
  assert.equal(getVibeCodeAmountUsd('professional', 'monthly'), 49);
  assert.equal(getVibeCodeAmountUsd('professional', 'yearly'), 468);
  assert.equal(VIBE_CODE_PLANS.professional.yearlyMonthlyPriceUsd, 39);
  assert.equal(VIBE_CODE_PLANS.professional.monthlyScanLimit, -1);

  assert.equal(VIBE_CODE_PLANS.enterprise.monthlyPriceUsd, 199);
  assert.equal(getVibeCodeAmountUsd('enterprise', 'monthly'), 199);
  assert.equal(getVibeCodeAmountUsd('enterprise', 'yearly'), 1908);
  assert.equal(VIBE_CODE_PLANS.enterprise.yearlyMonthlyPriceUsd, 159);
  assert.equal(VIBE_CODE_PLANS.enterprise.maxProjects, -1);

  assert.equal(formatVibeCodeLimit(-1, 'project', 'projects'), 'Unlimited projects');
  assert.equal(formatVibeCodeLimit(1, 'project', 'projects'), '1 project');
  assert.equal(formatVibeCodeLimit(3, 'project', 'projects'), '3 projects');
});

test('isValidGitHubRepoUrl enforces HTTPS github.com owner/repo format and blocks SSRF targets', () => {
  assert.equal(isValidGitHubRepoUrl('https://github.com/acme/web-app'), true);
  assert.equal(isValidGitHubRepoUrl('https://github.com/acme/web-app.git'), true);
  assert.equal(isValidGitHubRepoUrl('http://github.com/acme/web-app'), false);
  assert.equal(isValidGitHubRepoUrl('http://127.0.0.1:8080/acme/repo'), false);
  assert.equal(isValidGitHubRepoUrl('https://169.254.169.254/latest/meta-data'), false);
  assert.equal(isValidGitHubRepoUrl('https://evil.example.com/acme/repo'), false);
  assert.equal(isValidGitHubRepoUrl('https://github.com/only-owner'), false);
});

test('scanVibeCodeSnippet catches critical/high/medium/low AI-generated vulnerabilities', () => {
  const cursorSample = VIBE_CODE_SAMPLE_SNIPPETS[0].code;
  const cursorScan = scanVibeCodeSnippet(cursorSample, 'Cursor');
  const ruleIds = new Set(cursorScan.findings.map((f) => f.ruleId));

  assert.ok(ruleIds.has('VC-SEC-001'), 'expected hardcoded secret finding');
  assert.ok(ruleIds.has('VC-SQL-002'), 'expected SQL injection finding');
  assert.ok(ruleIds.has('VC-RCE-005'), 'expected eval() finding');
  assert.ok(ruleIds.has('VC-AUTH-006'), 'expected client role bypass finding');
  assert.ok(ruleIds.has('VC-CORS-007'), 'expected wildcard CORS finding');
  assert.ok(ruleIds.has('VC-ERR-008'), 'expected empty catch finding');
  assert.ok(cursorScan.score < 40);

  const lovableScan = scanVibeCodeSnippet(VIBE_CODE_SAMPLE_SNIPPETS[1].code, 'Lovable');
  const lovableIds = new Set(lovableScan.findings.map((f) => f.ruleId));
  assert.ok(lovableIds.has('VC-RLS-003'), 'expected open RLS policy finding');
  assert.ok(lovableIds.has('VC-XSS-004'), 'expected dangerouslySetInnerHTML finding');

  assert.ok(VIBE_CODE_SAMPLE_DEPENDENCIES.some((d) => d.issueType === 'Hallucinated Package'));
});

test('applyVibeCodePatch fixes findings and raises security score', () => {
  let code = VIBE_CODE_SAMPLE_SNIPPETS[1].code;
  const before = scanVibeCodeSnippet(code, 'Lovable');
  assert.equal(before.findings.length, 2);

  code = applyVibeCodePatch(code, before.findings[0]);
  const mid = scanVibeCodeSnippet(code, 'Lovable');
  assert.ok(mid.score > before.score);
  assert.equal(mid.findings.length, 1);

  code = applyVibeCodePatch(code, mid.findings[0]);
  const after = scanVibeCodeSnippet(code, 'Lovable');
  assert.equal(after.findings.length, 0);
  assert.equal(after.score, 100);
});

test('Vibe-Code routing round-trips demo and dashboard paths', () => {
  assert.deepEqual(parseAppPath('/products/vibe-code/demo'), {
    kind: 'public',
    route: 'vibe-code-demo',
  });
  assert.deepEqual(parseAppPath('/vibe-code/demo'), {
    kind: 'public',
    route: 'vibe-code-demo',
  });
  assert.equal(buildPublicPath('vibe-code-demo'), '/products/vibe-code/demo');

  assert.deepEqual(parseAppPath('/vibe-code'), {
    kind: 'dashboard',
    route: 'vibe-code',
  });
  assert.deepEqual(parseAppPath('/dashboard/vibecode'), {
    kind: 'dashboard',
    route: 'vibe-code',
  });
  assert.equal(buildDashboardPath('vibe-code'), '/vibe-code');
});

test('firestore.rules and firebase-blueprint.json enforce all 6 vibecode collections and exact pricing', () => {
  const rules = fs.readFileSync(path.resolve('firestore.rules'), 'utf8');
  const blueprint = JSON.parse(fs.readFileSync(path.resolve('firebase-blueprint.json'), 'utf8'));

  const expectedCollections = [
    'vibecode_subscriptions',
    'vibecode_trial_claims',
    'vibecode_email_claims',
    'vibecode_payments',
    'vibecode_tx_claims',
    'vibecode_audit_logs',
  ];

  for (const col of expectedCollections) {
    assert.ok(rules.includes(`match /${col}/`), `Missing rule match block for ${col}`);
    assert.ok(blueprint.firestore[`/${col}/${col.endsWith('logs') ? '{logId}' : col.endsWith('payments') ? '{paymentId}' : col.endsWith('email_claims') ? '{emailHash}' : col.endsWith('tx_claims') ? '{txHash}' : '{userId}'}`], `Missing blueprint entry for ${col}`);
  }

  for (const priceToken of ['== 19', '== 49', '== 199', '== 180', '== 468', '== 1908']) {
    assert.ok(rules.includes(priceToken), `Missing exact price guard ${priceToken} in firestore.rules`);
  }
  assert.ok(rules.includes('incoming().freeTrialClaimed == true'));
  assert.ok(rules.includes('incoming().maxProjects == 1'));
  assert.ok(rules.includes('incoming().monthlyScanLimit == 3'));
  assert.ok(rules.includes('incoming().maxLinesPerScan == 5000'));
});

test('Vibe-Code audit log event types stay synced with firestore.rules and CSV export neutralizes formulas', () => {
  const rules = fs.readFileSync(path.resolve('firestore.rules'), 'utf8');
  for (const eventType of VIBE_CODE_AUDIT_EVENT_TYPES) {
    assert.ok(VIBE_CODE_AUDIT_EVENT_META[eventType], `Missing metadata for ${eventType}`);
    assert.ok(
      rules.includes(`'${eventType}'`),
      `Missing audit event type ${eventType} in firestore.rules`,
    );
  }

  const csv = buildVibeCodeAuditCsv([
    {
      id: 'evt-1',
      ownerId: 'user-1',
      actorEmail: 'analyst@acme.test',
      eventType: 'vibecode_patch_applied',
      targetResource: '=CMD|"/C calc"!A0',
      details: 'Applied VC-SQL-002 patch. Score: 40 → 70/100.',
      createdAtIso: '2026-12-27T06:45:00.000Z',
      source: 'firestore',
    },
  ]);

  assert.ok(csv.includes('Timestamp (UTC)'));
  assert.ok(csv.includes('Patch Applied'));
  assert.ok(csv.includes(`"'=CMD|""/C calc""!A0"`), 'Expected leading formula character to be neutralized');
});

test('Vibe-Code compliance mapping, secret redaction, and vulnerability/history CSV exports work safely', () => {
  const redacted = redactSecretSnippet(
    `const apiKey = "sk-1234567890abcdef12345"; // ghp_abcdefghijklmnopqrstuvwxyz1234`,
  );
  assert.equal(redacted.includes('1234567890abcdef'), false);
  assert.equal(redacted.includes('ghp_abcdefghijklmnopqrstuvwxyz'), false);
  assert.ok(redacted.includes('***REDACTED***'));

  const scan = scanVibeCodeSnippet(VIBE_CODE_SAMPLE_SNIPPETS[0].code, '=CursorSample');
  const entry = toSanitizedScanHistoryEntry(scan, {
    id: 'scan-test-1',
    scanKind: 'preset',
    initialScore: scan.score,
    patchesApplied: 0,
  });

  assert.equal(entry.complianceControls.length, 8);
  assert.ok(entry.complianceControls.some((c) => c.frameworkId === 'soc2' && c.status === 'fail'));
  assert.ok(entry.complianceControls.some((c) => c.frameworkId === 'iso27001' && c.status === 'fail'));
  assert.ok(entry.complianceControls.some((c) => c.frameworkId === 'pci_dss' && c.status === 'fail'));
  assert.ok(getCompliancePassRate(entry.complianceControls) < 100);

  const cleanCompliance = evaluateVibeCodeCompliance([]);
  assert.equal(getCompliancePassRate(cleanCompliance), 100);

  const vulnCsv = buildVibeCodeVulnerabilityCsv(entry);
  assert.ok(vulnCsv.includes('Vulnerability'));
  assert.ok(vulnCsv.includes('Compliance'));
  assert.ok(vulnCsv.includes(`"'=CursorSample"`));
  assert.equal(vulnCsv.includes('sk-proj-'), false);

  const historyCsv = buildVibeCodeScanHistoryCsv([entry]);
  assert.ok(historyCsv.includes('Compliance Pass Rate'));
  assert.ok(historyCsv.includes(`"'=CursorSample"`));
  assert.ok(historyCsv.includes('SOC 2 Type II CC6.1'));
});


