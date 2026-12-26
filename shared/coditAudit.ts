export type CoditAuditPlanId = 'free' | 'starter' | 'professional' | 'enterprise';

export type CoditAuditSubscriptionStatus =
  | 'active'
  | 'trial_exhausted'
  | 'past_due'
  | 'canceled'
  | 'refunded';

export type CoditAuditPaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export const CODIT_AUDIT_META = {
  id: 'codit-audit',
  name: 'Codit Audit',
  category: 'AI Code Security & Vulnerability Auditing',
  tagline:
    'Automated AI-powered source code auditing, vulnerability detection, and instant fix recommendations.',
  keyFeatures: [
    'Static Application Security Testing (SAST)',
    'OWASP Top 10 detection',
    'Secret / API key leak scanner',
    'AI-generated secure code patches',
  ],
  disclaimer:
    'Codit Audit uses deterministic static analysis rules and AI-assisted patch recommendations. Automated scanning cannot guarantee detection of every vulnerability; combine with peer code review, dependency audits, and runtime testing.',
} as const;

export interface CoditAuditPlanDefinition {
  id: CoditAuditPlanId;
  name: string;
  audience: string;
  monthlyPriceUsd: number;
  monthlyPriceDisplay: string;
  priceSuffix: string;
  maxRepos: number; // -1 represents unlimited
  maxLocPerMonth: number; // -1 represents unlimited
  maxAudits: number; // -1 represents unlimited
  isOneTimeTrial: boolean;
  mostPopular?: boolean;
  features: string[];
  ctaLabel: string;
}

export const CODIT_AUDIT_PLAN_ORDER: readonly CoditAuditPlanId[] = [
  'free',
  'starter',
  'professional',
  'enterprise',
];

export const CODIT_AUDIT_PLANS: Record<CoditAuditPlanId, CoditAuditPlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    audience: 'One-time starter access per user & email',
    monthlyPriceUsd: 0,
    monthlyPriceDisplay: '$0',
    priceSuffix: '/month',
    maxRepos: 1,
    maxLocPerMonth: 5000,
    maxAudits: 1,
    isOneTimeTrial: true,
    features: [
      'One-time free trial / starter access (1 audit per user/email)',
      'Up to 1 repository or 5,000 lines of code',
      'Basic vulnerability scan & summary report',
      'Community support',
    ],
    ctaLabel: 'Claim Free Trial',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    audience: 'For solo developers & small apps',
    monthlyPriceUsd: 19,
    monthlyPriceDisplay: '$19',
    priceSuffix: '/month',
    maxRepos: 5,
    maxLocPerMonth: 50000,
    maxAudits: 50,
    isOneTimeTrial: false,
    features: [
      'Up to 5 repositories / 50,000 lines of code per month',
      'Full OWASP Top 10 & hardcoded secret detection',
      'Downloadable PDF & JSON audit reports',
      'Email support',
    ],
    ctaLabel: 'Subscribe',
  },
  professional: {
    id: 'professional',
    name: 'Professional',
    audience: 'For engineering teams shipping daily',
    monthlyPriceUsd: 49,
    monthlyPriceDisplay: '$49',
    priceSuffix: '/month',
    maxRepos: 25,
    maxLocPerMonth: 250000,
    maxAudits: 250,
    isOneTimeTrial: false,
    mostPopular: true,
    features: [
      'Up to 25 repositories / 250,000 lines of code per month',
      'AI-powered automated code fix suggestions',
      'GitHub / GitLab repository integration & CI/CD webhook alerts',
      'Priority support',
    ],
    ctaLabel: 'Subscribe',
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    audience: 'Custom compliance & unlimited scale',
    monthlyPriceUsd: 149,
    monthlyPriceDisplay: '$149',
    priceSuffix: '/month or Custom',
    maxRepos: -1,
    maxLocPerMonth: -1,
    maxAudits: -1,
    isOneTimeTrial: false,
    features: [
      'Unlimited repositories & lines of code',
      'Custom security compliance rules (SOC2, ISO 27001, HIPAA)',
      'Dedicated API access & team role management',
      '24/7 dedicated security engineer support',
    ],
    ctaLabel: 'Subscribe',
  },
};

export function formatCoditLimit(value: number, singular: string, plural: string): string {
  if (value < 0) return `Unlimited ${plural}`;
  return `${value.toLocaleString()} ${value === 1 ? singular : plural}`;
}

// ---------- Webhook Triggers & CI/CD Pipeline Integrations (Professional & Enterprise) ----------

export type CoditAuditWebhookEvent =
  | 'audit.started'
  | 'audit.completed'
  | 'vulnerability.critical'
  | 'vulnerability.high'
  | 'secret.detected'
  | 'patch.suggested'
  | 'compliance.violation';

export type CoditAuditCiProvider =
  | 'github_actions'
  | 'gitlab_ci'
  | 'jenkins'
  | 'bitbucket'
  | 'generic';

export type CoditAuditCiTrigger = 'push' | 'pull_request' | 'tag' | 'scheduled' | 'manual';

export type CoditAuditFailSeverity = 'critical' | 'high' | 'medium' | 'none';

export const CODIT_AUDIT_WEBHOOK_EVENT_IDS: readonly CoditAuditWebhookEvent[] = [
  'audit.started',
  'audit.completed',
  'vulnerability.critical',
  'vulnerability.high',
  'secret.detected',
  'patch.suggested',
  'compliance.violation',
];

export const CODIT_AUDIT_WEBHOOK_EVENTS: ReadonlyArray<{
  id: CoditAuditWebhookEvent;
  label: string;
  description: string;
  enterpriseOnly?: boolean;
}> = [
  {
    id: 'audit.started',
    label: 'Audit Started',
    description: 'Fired when a repository or pull-request audit begins.',
  },
  {
    id: 'audit.completed',
    label: 'Audit Completed',
    description: 'Fired when an audit finishes with summary counts and report link.',
  },
  {
    id: 'vulnerability.critical',
    label: 'Critical Vulnerability',
    description: 'Immediate alert when any critical-severity issue is found.',
  },
  {
    id: 'vulnerability.high',
    label: 'High Vulnerability',
    description: 'Alert when any high-severity OWASP or SAST issue is detected.',
  },
  {
    id: 'secret.detected',
    label: 'Secret / API Key Leak',
    description: 'Alert when hardcoded credentials, tokens, or private keys appear in diffs.',
  },
  {
    id: 'patch.suggested',
    label: 'AI Patch Suggested',
    description: 'Fired when an automated secure code remediation patch is ready.',
  },
  {
    id: 'compliance.violation',
    label: 'Compliance Violation',
    description: 'SOC2, ISO 27001, or HIPAA policy rule violation (Enterprise).',
    enterpriseOnly: true,
  },
];

export const CODIT_AUDIT_CI_PROVIDERS: ReadonlyArray<{
  id: CoditAuditCiProvider;
  label: string;
  configFile: string;
  description: string;
}> = [
  {
    id: 'github_actions',
    label: 'GitHub Actions',
    configFile: '.github/workflows/codit-audit.yml',
    description: 'Run automated audits on push or pull requests and post webhook alerts.',
  },
  {
    id: 'gitlab_ci',
    label: 'GitLab CI/CD',
    configFile: '.gitlab-ci.yml',
    description: 'Gate merge requests and branches inside GitLab pipelines.',
  },
  {
    id: 'jenkins',
    label: 'Jenkins Pipeline',
    configFile: 'Jenkinsfile',
    description: 'Trigger signed webhook notifications from declarative Jenkins stages.',
  },
  {
    id: 'bitbucket',
    label: 'Bitbucket Pipelines',
    configFile: 'bitbucket-pipelines.yml',
    description: 'Add Codit Audit security checks to Bitbucket deployment steps.',
  },
  {
    id: 'generic',
    label: 'Generic Webhook / cURL',
    configFile: 'codit-audit-trigger.sh',
    description: 'Use any CI runner or scheduler with HMAC-SHA256 webhook verification.',
  },
];

export const CODIT_AUDIT_CI_TRIGGERS: ReadonlyArray<{ id: CoditAuditCiTrigger; label: string }> = [
  { id: 'push', label: 'Push' },
  { id: 'pull_request', label: 'Pull Request' },
  { id: 'tag', label: 'Tag / Release' },
  { id: 'scheduled', label: 'Scheduled' },
  { id: 'manual', label: 'Manual' },
];

export const CODIT_AUDIT_FAIL_SEVERITIES: ReadonlyArray<{
  id: CoditAuditFailSeverity;
  label: string;
}> = [
  { id: 'critical', label: 'Fail on Critical' },
  { id: 'high', label: 'Fail on High or Critical' },
  { id: 'medium', label: 'Fail on Medium+' },
  { id: 'none', label: 'Report Only (Never Fail)' },
];

export function isCoditAuditCiCdEligible(
  planId: CoditAuditPlanId | null | undefined,
  status: CoditAuditSubscriptionStatus | string | null | undefined,
): boolean {
  if (status !== 'active') return false;
  return planId === 'professional' || planId === 'enterprise';
}

export function getCoditAuditIntegrationLimits(planId: CoditAuditPlanId | null | undefined): {
  maxWebhooks: number;
  maxPipelines: number;
} {
  if (planId === 'enterprise') return { maxWebhooks: 25, maxPipelines: 50 };
  if (planId === 'professional') return { maxWebhooks: 5, maxPipelines: 10 };
  return { maxWebhooks: 0, maxPipelines: 0 };
}

export function isValidRepoSlug(value: string): boolean {
  return /^[a-zA-Z0-9._-]{1,80}\/[a-zA-Z0-9._-]{1,100}$/.test(value.trim());
}

function isDisallowedWebhookHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost')
  ) {
    return true;
  }
  // Check IPv4 literal private/loopback/link-local ranges
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
  }
  // Block common private/loopback IPv6 literals
  if (
    host === '::' ||
    host === '::1' ||
    host.startsWith('fe80:') ||
    host.startsWith('fc') ||
    host.startsWith('fd')
  ) {
    return true;
  }
  return false;
}

export function validateWebhookEndpointUrl(rawUrl: string): {
  ok: boolean;
  normalized?: string;
  error?: string;
} {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: 'Webhook endpoint URL is required.' };
  }
  if (trimmed.length > 500) {
    return { ok: false, error: 'Webhook URL must be 500 characters or fewer.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Enter a valid absolute HTTPS URL (e.g. https://hooks.example.com/codit).' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Webhook endpoints must use HTTPS for encrypted payload delivery.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Webhook URLs must not include embedded usernames or passwords.' };
  }
  if (isDisallowedWebhookHost(parsed.hostname)) {
    return {
      ok: false,
      error: 'Webhook URLs must point to a public internet host (localhost and private/internal addresses are blocked).',
    };
  }
  return { ok: true, normalized: parsed.toString() };
}

export function buildCiPipelineSnippet(opts: {
  provider: CoditAuditCiProvider;
  repository: string;
  branchPattern: string;
  triggers: CoditAuditCiTrigger[];
  failOnSeverity: CoditAuditFailSeverity;
  webhookUrl?: string;
}): string {
  const repo = opts.repository.trim() || 'your-org/your-repo';
  const branch = (opts.branchPattern.split(',')[0] || 'main').trim() || 'main';
  const targetUrl = opts.webhookUrl || 'https://your-webhook-endpoint.example.com/codit-audit';
  const failFlag = opts.failOnSeverity === 'none' ? 'false' : 'true';
  const hasPr = opts.triggers.includes('pull_request');

  if (opts.provider === 'github_actions') {
    return [
      'name: Codit Audit Security Gate',
      'on:',
      `  push:`,
      `    branches: [ "${branch}" ]`,
      ...(hasPr ? ['  pull_request:', `    branches: [ "${branch}" ]`] : []),
      'jobs:',
      '  codit-audit:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - name: Notify Codit Audit Webhook',
      '        env:',
      '          CODIT_WEBHOOK_SECRET: ${{ secrets.CODIT_AUDIT_WEBHOOK_SECRET }}',
      '        run: |',
      `          PAYLOAD='{"event":"audit.started","repository":"${repo}","ref":"'\"$GITHUB_REF\"'","sha":"'\"$GITHUB_SHA\"'","failOnSeverity":"${opts.failOnSeverity}","failBuild":${failFlag}}'`,
      '          SIG=$(printf "%s" "$PAYLOAD" | openssl dgst -sha256 -hmac "$CODIT_WEBHOOK_SECRET" | sed "s/^.* //")',
      `          curl -sfS -X POST "${targetUrl}" \\`,
      '            -H "Content-Type: application/json" \\',
      '            -H "X-CoditAudit-Signature-256: sha256=$SIG" \\',
      '            -d "$PAYLOAD"',
    ].join('\n');
  }

  if (opts.provider === 'gitlab_ci') {
    return [
      'codit_audit_scan:',
      '  stage: test',
      '  image: alpine:3.20',
      '  rules:',
      `    - if: '$CI_COMMIT_BRANCH == "${branch}"'`,
      ...(hasPr ? ["    - if: '$CI_PIPELINE_SOURCE == \"merge_request_event\"'"] : []),
      '  before_script:',
      '    - apk add --no-cache curl openssl',
      '  script:',
      `    - PAYLOAD='{"event":"audit.started","repository":"${repo}","ref":"'$CI_COMMIT_REF_NAME'","sha":"'$CI_COMMIT_SHA'","failOnSeverity":"${opts.failOnSeverity}"}'`,
      '    - SIG=$(printf "%s" "$PAYLOAD" | openssl dgst -sha256 -hmac "$CODIT_AUDIT_WEBHOOK_SECRET" | sed "s/^.* //")',
      `    - curl -sfS -X POST "${targetUrl}" -H "Content-Type: application/json" -H "X-CoditAudit-Signature-256: sha256=$SIG" -d "$PAYLOAD"`,
    ].join('\n');
  }

  if (opts.provider === 'jenkins') {
    return [
      'pipeline {',
      '  agent any',
      '  stages {',
      "    stage('Codit Audit') {",
      '      steps {',
      "        withCredentials([string(credentialsId: 'codit-audit-webhook-secret', variable: 'CODIT_WEBHOOK_SECRET')]) {",
      "          sh '''",
      `            PAYLOAD='{"event":"audit.started","repository":"${repo}","branch":"'\${GIT_BRANCH}'","failOnSeverity":"${opts.failOnSeverity}"}'`,
      '            SIG=$(printf "%s" "$PAYLOAD" | openssl dgst -sha256 -hmac "$CODIT_WEBHOOK_SECRET" | sed "s/^.* //")',
      `            curl -sfS -X POST "${targetUrl}" -H "Content-Type: application/json" -H "X-CoditAudit-Signature-256: sha256=$SIG" -d "$PAYLOAD"`,
      "          '''",
      '        }',
      '      }',
      '    }',
      '  }',
      '}',
    ].join('\n');
  }

  if (opts.provider === 'bitbucket') {
    return [
      'pipelines:',
      '  branches:',
      `    ${branch}:`,
      '      - step:',
      '          name: Codit Audit Check',
      '          script:',
      `            - PAYLOAD='{"event":"audit.started","repository":"${repo}","branch":"$BITBUCKET_BRANCH","sha":"$BITBUCKET_COMMIT","failOnSeverity":"${opts.failOnSeverity}"}'`,
      '            - SIG=$(printf "%s" "$PAYLOAD" | openssl dgst -sha256 -hmac "$CODIT_AUDIT_WEBHOOK_SECRET" | sed "s/^.* //")',
      `            - curl -sfS -X POST "${targetUrl}" -H "Content-Type: application/json" -H "X-CoditAudit-Signature-256: sha256=$SIG" -d "$PAYLOAD"`,
    ].join('\n');
  }

  return [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '# Store CODIT_AUDIT_WEBHOOK_SECRET in your CI secret manager (never hardcode it)',
    `PAYLOAD='{"event":"audit.started","repository":"${repo}","branch":"${branch}","failOnSeverity":"${opts.failOnSeverity}"}'`,
    'SIG=$(printf "%s" "$PAYLOAD" | openssl dgst -sha256 -hmac "${CODIT_AUDIT_WEBHOOK_SECRET}" | sed "s/^.* //")',
    `curl -sfS -X POST "${targetUrl}" \\`,
    '  -H "Content-Type: application/json" \\',
    '  -H "X-CoditAudit-Signature-256: sha256=${SIG}" \\',
    '  -d "$PAYLOAD"',
  ].join('\n');
}

// ---------- Enterprise Custom Security Compliance Rules (AST Query Patterns) ----------

export type CoditAuditComplianceFramework =
  | 'SOC2'
  | 'ISO_27001'
  | 'HIPAA'
  | 'PCI_DSS'
  | 'CUSTOM';

export type CoditAuditRuleLanguage =
  | 'typescript'
  | 'javascript'
  | 'python'
  | 'go'
  | 'java'
  | 'yaml'
  | 'any';

export type CoditAuditRuleSeverity = 'critical' | 'high' | 'medium' | 'low';

export type CoditAuditAstNodeType =
  | 'CallExpression'
  | 'NewExpression'
  | 'ImportDeclaration'
  | 'PropertyAssignment'
  | 'BinaryExpression'
  | 'Literal'
  | 'FunctionDeclaration'
  | 'JSXAttribute'
  | 'MemberExpression'
  | 'VariableDeclarator';

export const CODIT_AUDIT_MAX_CUSTOM_RULES = 100;

export const CODIT_AUDIT_COMPLIANCE_FRAMEWORKS: ReadonlyArray<{
  id: CoditAuditComplianceFramework;
  label: string;
}> = [
  { id: 'SOC2', label: 'SOC 2 Type II' },
  { id: 'ISO_27001', label: 'ISO 27001' },
  { id: 'HIPAA', label: 'HIPAA' },
  { id: 'PCI_DSS', label: 'PCI-DSS v4.0' },
  { id: 'CUSTOM', label: 'Custom Policy' },
];

export const CODIT_AUDIT_RULE_LANGUAGES: ReadonlyArray<{
  id: CoditAuditRuleLanguage;
  label: string;
}> = [
  { id: 'typescript', label: 'TypeScript' },
  { id: 'javascript', label: 'JavaScript' },
  { id: 'python', label: 'Python' },
  { id: 'go', label: 'Go' },
  { id: 'java', label: 'Java' },
  { id: 'yaml', label: 'YAML / IaC' },
  { id: 'any', label: 'All Languages' },
];

export const CODIT_AUDIT_RULE_SEVERITIES: ReadonlyArray<{
  id: CoditAuditRuleSeverity;
  label: string;
}> = [
  { id: 'critical', label: 'Critical' },
  { id: 'high', label: 'High' },
  { id: 'medium', label: 'Medium' },
  { id: 'low', label: 'Low' },
];

export const CODIT_AUDIT_AST_NODE_TYPES: ReadonlyArray<{
  id: CoditAuditAstNodeType;
  label: string;
  example: string;
}> = [
  { id: 'CallExpression', label: 'CallExpression', example: 'CallExpression(callee="eval")' },
  { id: 'NewExpression', label: 'NewExpression', example: 'NewExpression(callee="Function")' },
  { id: 'PropertyAssignment', label: 'PropertyAssignment', example: 'PropertyAssignment(key="rejectUnauthorized", value="false")' },
  { id: 'JSXAttribute', label: 'JSXAttribute', example: 'JSXAttribute(name="dangerouslySetInnerHTML")' },
  { id: 'ImportDeclaration', label: 'ImportDeclaration', example: 'ImportDeclaration(source="child_process")' },
  { id: 'MemberExpression', label: 'MemberExpression', example: 'MemberExpression(object="process.env")' },
  { id: 'VariableDeclarator', label: 'VariableDeclarator', example: 'VariableDeclarator(id="apiSecret")' },
  { id: 'FunctionDeclaration', label: 'FunctionDeclaration', example: 'FunctionDeclaration(id="verifyToken")' },
  { id: 'BinaryExpression', label: 'BinaryExpression', example: 'BinaryExpression(operator="==", left="password")' },
  { id: 'Literal', label: 'Literal', example: 'Literal(contains="BEGIN RSA PRIVATE KEY")' },
];

export interface CoditAuditAstPreset {
  id: string;
  ruleCode: string;
  name: string;
  framework: CoditAuditComplianceFramework;
  controlId: string;
  language: CoditAuditRuleLanguage;
  severity: CoditAuditRuleSeverity;
  astNodeType: CoditAuditAstNodeType;
  astQuery: string;
  remediation: string;
  sampleCode: string;
}

export const CODIT_AUDIT_AST_PRESETS: ReadonlyArray<CoditAuditAstPreset> = [
  {
    id: 'no-eval-call',
    ruleCode: 'SOC2-AST-001',
    name: 'Disallow Dynamic Code Evaluation',
    framework: 'SOC2',
    controlId: 'CC6.1',
    language: 'typescript',
    severity: 'critical',
    astNodeType: 'CallExpression',
    astQuery: 'CallExpression(callee="eval")',
    remediation: 'Remove dynamic eval() execution; replace with strict JSON parsing or allowlisted dispatch maps.',
    sampleCode: 'export function runFormula(expr: string) {\n  return eval(expr);\n}\n',
  },
  {
    id: 'tls-verify-disabled',
    ruleCode: 'ISO-AST-014',
    name: 'Block Disabled TLS Certificate Verification',
    framework: 'ISO_27001',
    controlId: 'A.13.2.1',
    language: 'typescript',
    severity: 'high',
    astNodeType: 'PropertyAssignment',
    astQuery: 'PropertyAssignment(key="rejectUnauthorized", value="false")',
    remediation: 'Enforce full TLS certificate verification in production HTTP agents and trust custom CA bundles instead.',
    sampleCode: 'const agent = new https.Agent({\n  rejectUnauthorized: false,\n});\n',
  },
  {
    id: 'hipaa-phi-logging',
    ruleCode: 'HIPAA-AST-009',
    name: 'Flag Direct PHI Console Logging',
    framework: 'HIPAA',
    controlId: '164.312(b)',
    language: 'any',
    severity: 'high',
    astNodeType: 'CallExpression',
    astQuery: 'CallExpression(callee="console.log", argContains="ssn")',
    remediation: 'Redact Protected Health Information (PHI) before emitting structured audit telemetry.',
    sampleCode: 'function processPatient(record: { ssn: string }) {\n  console.log("Loaded patient", record.ssn);\n}\n',
  },
  {
    id: 'pci-private-key-literal',
    ruleCode: 'PCI-AST-004',
    name: 'Detect Embedded Private Key Material',
    framework: 'PCI_DSS',
    controlId: 'Req-3.5',
    language: 'any',
    severity: 'critical',
    astNodeType: 'Literal',
    astQuery: 'Literal(contains="BEGIN PRIVATE KEY")',
    remediation: 'Remove embedded private keys from source code and load them via KMS or secret manager at runtime.',
    sampleCode: 'const signingKey = "-----BEGIN PRIVATE KEY-----MIIEv...";\n',
  },
  {
    id: 'xss-dangerous-html',
    ruleCode: 'CUSTOM-AST-021',
    name: 'Restrict Unsanitized dangerouslySetInnerHTML',
    framework: 'CUSTOM',
    controlId: 'SEC-UI-02',
    language: 'typescript',
    severity: 'high',
    astNodeType: 'JSXAttribute',
    astQuery: 'JSXAttribute(name="dangerouslySetInnerHTML")',
    remediation: 'Render safe framework bindings directly or sanitize strictly with an allowlist HTML sanitizer.',
    sampleCode: 'export function Preview({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n',
  },
  {
    id: 'child-process-import',
    ruleCode: 'SOC2-AST-017',
    name: 'Audit Direct child_process Imports',
    framework: 'SOC2',
    controlId: 'CC7.1',
    language: 'javascript',
    severity: 'medium',
    astNodeType: 'ImportDeclaration',
    astQuery: 'ImportDeclaration(source="child_process")',
    remediation: 'Use execFile with fixed argument arrays and avoid passing untrusted input to shell commands.',
    sampleCode: "import { exec } from 'child_process';\nexec('ls -la');\n",
  },
];

export function isCoditAuditEnterpriseEligible(
  planId: CoditAuditPlanId | null | undefined,
  status: CoditAuditSubscriptionStatus | string | null | undefined,
): boolean {
  return status === 'active' && planId === 'enterprise';
}

export function validateAstQueryPattern(
  astNodeType: CoditAuditAstNodeType,
  rawQuery: string,
): { ok: boolean; normalized?: string; error?: string } {
  const trimmed = rawQuery.trim();
  if (!trimmed) {
    return { ok: false, error: 'AST query pattern is required.' };
  }
  if (trimmed.length > 400) {
    return { ok: false, error: 'AST query pattern must be 400 characters or fewer.' };
  }
  // Enforce balanced parentheses and prevent pathological wildcard chains
  let depth = 0;
  for (const ch of trimmed) {
    if (ch === '(') depth += 1;
    if (ch === ')') depth -= 1;
    if (depth < 0) {
      return { ok: false, error: 'AST query pattern has an unmatched closing parenthesis.' };
    }
  }
  if (depth !== 0) {
    return { ok: false, error: 'AST query pattern has unclosed parentheses.' };
  }
  if (!trimmed.startsWith(`${astNodeType}(`) && !/^[A-Za-z_][A-Za-z0-9_]*\(/.test(trimmed)) {
    return {
      ok: false,
      error: `Query should begin with an AST node selector, e.g. ${astNodeType}(callee="eval").`,
    };
  }
  if (trimmed.includes('(.*)+') || trimmed.includes('(.+)+') || /(\.\*){3,}/.test(trimmed)) {
    return { ok: false, error: 'Nested or excessive wildcards are disallowed to keep scans linear-time.' };
  }
  return { ok: true, normalized: trimmed };
}

export interface AstQueryMatch {
  line: number;
  column: number;
  snippet: string;
  matchedText: string;
}

function parseAstSelectorArgs(query: string): Record<string, string> {
  const openIdx = query.indexOf('(');
  const closeIdx = query.lastIndexOf(')');
  if (openIdx === -1 || closeIdx <= openIdx) return {};
  const inner = query.slice(openIdx + 1, closeIdx);
  const attrs: Record<string, string> = {};
  const pairRegex = /([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^,\s)]+))/g;
  let match: RegExpExecArray | null;
  while ((match = pairRegex.exec(inner)) !== null) {
    attrs[match[1].toLowerCase()] = (match[2] ?? match[3] ?? match[4] ?? '').trim();
  }
  return attrs;
}

/**
 * Deterministic, safe AST query matcher operating line-by-line with zero dynamic eval or
 * backtracking regex execution so Enterprise users can dry-run custom rules instantly.
 */
export function testAstRuleAgainstSample(
  rule: { astNodeType: CoditAuditAstNodeType; astQuery: string },
  sampleCode: string,
): AstQueryMatch[] {
  const trimmedCode = sampleCode.slice(0, 20000);
  if (!trimmedCode.trim()) return [];
  const attrs = parseAstSelectorArgs(rule.astQuery);
  const lines = trimmedCode.split(/\r?\n/);
  const matches: AstQueryMatch[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmedLine = line.trim();
    if (!trimmedLine || trimmedLine.startsWith('//') || trimmedLine.startsWith('#')) continue;

    let hitText: string | null = null;
    let col = 0;

    if (rule.astNodeType === 'CallExpression' && attrs.callee) {
      const needle = `${attrs.callee}(`;
      const idx = line.indexOf(needle);
      if (idx !== -1 && (!attrs.argcontains || line.toLowerCase().includes(attrs.argcontains.toLowerCase()))) {
        hitText = attrs.callee;
        col = idx;
      }
    } else if (rule.astNodeType === 'NewExpression' && attrs.callee) {
      const needle = `new ${attrs.callee}`;
      const idx = line.indexOf(needle);
      if (idx !== -1) {
        hitText = needle;
        col = idx;
      }
    } else if (rule.astNodeType === 'PropertyAssignment' && attrs.key) {
      const keyIdx = line.indexOf(attrs.key);
      if (keyIdx !== -1 && line.includes(':')) {
        if (!attrs.value || line.toLowerCase().includes(attrs.value.toLowerCase())) {
          hitText = attrs.value ? `${attrs.key}: ${attrs.value}` : attrs.key;
          col = keyIdx;
        }
      }
    } else if (rule.astNodeType === 'JSXAttribute' && attrs.name) {
      const idx = line.indexOf(attrs.name);
      if (idx !== -1 && line.includes('=')) {
        hitText = attrs.name;
        col = idx;
      }
    } else if (rule.astNodeType === 'ImportDeclaration' && attrs.source) {
      const isImportLine = /\b(import|require)\b/.test(line);
      const idx = line.indexOf(attrs.source);
      if (isImportLine && idx !== -1) {
        hitText = attrs.source;
        col = idx;
      }
    } else if (rule.astNodeType === 'MemberExpression' && attrs.object) {
      const idx = line.indexOf(attrs.object);
      if (idx !== -1) {
        hitText = attrs.object;
        col = idx;
      }
    } else if (rule.astNodeType === 'VariableDeclarator' && attrs.id) {
      const idx = line.indexOf(attrs.id);
      if (idx !== -1 && /\b(const|let|var)\b/.test(line)) {
        hitText = attrs.id;
        col = idx;
      }
    } else if (rule.astNodeType === 'FunctionDeclaration' && attrs.id) {
      const idx = line.indexOf(attrs.id);
      if (idx !== -1 && /\b(function|def|func)\b/.test(line)) {
        hitText = attrs.id;
        col = idx;
      }
    } else if (rule.astNodeType === 'BinaryExpression') {
      const op = attrs.operator || '==';
      const opIdx = line.indexOf(op);
      if (opIdx !== -1 && (!attrs.left || line.toLowerCase().includes(attrs.left.toLowerCase()))) {
        hitText = attrs.left ? `${attrs.left} ${op}` : op;
        col = opIdx;
      }
    } else if (rule.astNodeType === 'Literal' && (attrs.contains || attrs.value)) {
      const needle = attrs.contains || attrs.value;
      const idx = line.toLowerCase().indexOf(needle.toLowerCase());
      if (idx !== -1) {
        hitText = line.slice(idx, idx + needle.length);
        col = idx;
      }
    } else {
      // Fallback: match any provided attribute value literally (safe linear search)
      const fallbackToken = Object.values(attrs).find((v) => v.length >= 2);
      if (fallbackToken) {
        const idx = line.toLowerCase().indexOf(fallbackToken.toLowerCase());
        if (idx !== -1) {
          hitText = line.slice(idx, idx + fallbackToken.length);
          col = idx;
        }
      }
    }

    if (hitText) {
      matches.push({
        line: i + 1,
        column: col + 1,
        snippet: trimmedLine.slice(0, 180),
        matchedText: hitText,
      });
      if (matches.length >= 25) break;
    }
  }

  return matches;
}

