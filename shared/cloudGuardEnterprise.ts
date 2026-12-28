import type { CloudGuardProvider, CloudGuardSeverity } from './cloudGuard.ts';
import {
  CLOUDGUARD_COMPLIANCE_CONTROLS,
  CLOUDGUARD_PROVIDERS,
  getControlStatus,
  type CloudGuardComplianceStateMap,
} from './cloudGuardCompliance.ts';
import { sanitizeResourceIdentifier } from './cloudGuardRemediation.ts';

export const CLOUDGUARD_IAC_MAX_BYTES = 512 * 1024; // 512 KB safe client-side scan cap

export const AWS_ROLE_ARN_REGEX =
  /^arn:aws(?:-[a-z]+)?:iam::\d{12}:role\/[\w+=,.@/-]{1,64}$/;
export const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const GCP_PROJECT_ID_REGEX = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
export const GCP_SA_EMAIL_REGEX =
  /^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$/i;

export interface CloudGuardConnectedAccount {
  id: string;
  provider: CloudGuardProvider;
  label: string;
  identifier: string; // Role ARN (AWS), Tenant/Subscription (Azure), Project ID (GCP) — no secrets
  roleSummary: string;
  externalId?: string;
  status: 'pending_verification' | 'connected_readonly';
  connectedAt: string;
  source: 'iam_role' | 'credentials_metadata' | 'iac_upload';
}

export function validateAwsReadOnlyRoleArn(
  rawArn: string,
): { valid: boolean; arn: string; accountId?: string; roleName?: string; error?: string } {
  const arn = rawArn.trim();
  if (!arn) {
    return { valid: false, arn: '', error: 'Enter an AWS Read-Only IAM Role ARN.' };
  }
  if (!AWS_ROLE_ARN_REGEX.test(arn)) {
    return {
      valid: false,
      arn,
      error:
        'Use a valid IAM Role ARN format: arn:aws:iam::123456789012:role/CloudGuardReadOnlyRole',
    };
  }
  const match = arn.match(/^arn:aws(?:-[a-z]+)?:iam::(\d{12}):role\/(.+)$/);
  return {
    valid: true,
    arn,
    accountId: match?.[1],
    roleName: match?.[2],
  };
}

export function validateAzureOnboardingInput(input: {
  tenantId: string;
  subscriptionId: string;
  clientId: string;
}): { valid: boolean; error?: string } {
  if (!UUID_REGEX.test(input.tenantId.trim())) {
    return { valid: false, error: 'Enter a valid Azure Tenant ID (UUID format).' };
  }
  if (!UUID_REGEX.test(input.subscriptionId.trim())) {
    return { valid: false, error: 'Enter a valid Azure Subscription ID (UUID format).' };
  }
  if (!UUID_REGEX.test(input.clientId.trim())) {
    return { valid: false, error: 'Enter a valid Entra ID Application (Client) ID (UUID format).' };
  }
  return { valid: true };
}

export function validateGcpOnboardingInput(input: {
  projectId: string;
  serviceAccountEmail: string;
}): { valid: boolean; error?: string } {
  if (!GCP_PROJECT_ID_REGEX.test(input.projectId.trim())) {
    return {
      valid: false,
      error: 'Enter a valid GCP Project ID (6–30 lowercase letters, numbers, or hyphens).',
    };
  }
  if (!GCP_SA_EMAIL_REGEX.test(input.serviceAccountEmail.trim())) {
    return {
      valid: false,
      error: 'Use a service account email ending in .iam.gserviceaccount.com.',
    };
  }
  return { valid: true };
}

// ---------- Safe Static IaC (.tf / .json) Scanner ----------
export interface IaCScanFinding {
  id: string;
  provider: CloudGuardProvider;
  severity: CloudGuardSeverity;
  title: string;
  line: number;
  service: string;
  summary: string;
  controlCodes: string[];
  insecureSnippet: string;
  hardenedTerraform: string;
}

export interface IaCScanResult {
  filename: string;
  fileType: 'terraform' | 'json';
  provider: CloudGuardProvider;
  scannedLines: number;
  securityScore: number;
  findings: IaCScanFinding[];
  secretsRedacted: number;
  scannedAt: string;
}

export const SAMPLE_VULNERABLE_TERRAFORM = `provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket_public_access_block" "exports" {
  bucket                  = "acme-invoices-prod"
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_security_group_rule" "admin_ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_db_instance" "orders" {
  identifier        = "orders-prod-db"
  engine            = "postgres"
  storage_encrypted = false
}

resource "aws_iam_role_policy" "ci_worker" {
  name = "legacy-admin"
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
`;

function redactIaCSecrets(text: string): { redacted: string; count: number } {
  let count = 0;
  const redacted = text
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, () => {
      count += 1;
      return 'AKIA****[REDACTED]';
    })
    .replace(/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC )?PRIVATE KEY-----/g, () => {
      count += 1;
      return '[PRIVATE-KEY-REDACTED]';
    })
    .replace(/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, () => {
      count += 1;
      return 'sk-****[REDACTED]';
    });
  return { redacted, count };
}

function findLineNumber(content: string, pattern: RegExp): number {
  const match = pattern.exec(content);
  if (!match || match.index === undefined) return 1;
  return content.slice(0, match.index).split('\n').length;
}

function detectIaCProvider(content: string): CloudGuardProvider {
  const lower = content.toLowerCase();
  if (lower.includes('azurerm_') || lower.includes('microsoft.storage') || lower.includes('microsoft.network')) {
    return 'azure';
  }
  if (lower.includes('google_') || lower.includes('gserviceaccount.com') || lower.includes('public_access_prevention')) {
    return 'gcp';
  }
  return 'aws';
}

export function scanIaCConfigText(filename: string, rawContent: string): IaCScanResult {
  const safeName = filename.trim().replace(/[^\w.\- ]/g, '_').slice(0, 120) || 'config.tf';
  const isJson = safeName.toLowerCase().endsWith('.json') || rawContent.trim().startsWith('{');
  const capped = rawContent.slice(0, CLOUDGUARD_IAC_MAX_BYTES);
  const { redacted, count: secretsRedacted } = redactIaCSecrets(capped);
  const lines = redacted.split('\n');
  const provider = detectIaCProvider(redacted);
  const findings: IaCScanFinding[] = [];

  if (
    /block_public_acls\s*=\s*false/i.test(redacted) ||
    /acl\s*=\s*["']public-read(?:-write)?["']/i.test(redacted) ||
    /allow_nested_items_to_be_public\s*=\s*true/i.test(redacted) ||
    /"allUsers"/i.test(redacted)
  ) {
    const line = findLineNumber(
      redacted,
      /block_public_acls\s*=\s*false|acl\s*=\s*["']public-read|allow_nested_items_to_be_public\s*=\s*true|"allUsers"/i,
    );
    findings.push({
      id: 'iac-public-storage',
      provider,
      severity: 'critical',
      title: 'Public Object Storage Exposure Detected',
      line,
      service: provider === 'azure' ? 'Azure Storage' : provider === 'gcp' ? 'Cloud Storage' : 'Amazon S3',
      summary: 'Configuration disables public access protections or grants anonymous read access.',
      controlCodes: ['CIS-2.1.5', 'CC6.1', 'ISO A.13.1', 'GDPR Art. 32'],
      insecureSnippet:
        provider === 'azure'
          ? 'resource "azurerm_storage_account" "exports" {\n  allow_nested_items_to_be_public = true\n}'
          : provider === 'gcp'
            ? 'resource "google_storage_bucket_iam_member" "public" {\n  role   = "roles/storage.objectViewer"\n  member = "allUsers"\n}'
            : 'resource "aws_s3_bucket_public_access_block" "exports" {\n  block_public_acls       = false\n  block_public_policy     = false\n  ignore_public_acls      = false\n  restrict_public_buckets = false\n}',
      hardenedTerraform:
        provider === 'azure'
          ? 'resource "azurerm_storage_account" "exports" {\n  allow_nested_items_to_be_public = false\n  min_tls_version                 = "TLS1_2"\n  https_traffic_only_enabled      = true\n}'
          : provider === 'gcp'
            ? 'resource "google_storage_bucket" "exports" {\n  uniform_bucket_level_access = true\n  public_access_prevention    = "enforced"\n}'
            : 'resource "aws_s3_bucket_public_access_block" "exports" {\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}',
    });
  }

  if (
    /["']?Action["']?\s*[:=]\s*["']\*["']/i.test(redacted) &&
    /["']?Resource["']?\s*[:=]\s*["']\*["']/i.test(redacted)
  ) {
    findings.push({
      id: 'iac-iam-wildcard',
      provider,
      severity: 'high',
      title: 'Over-Permissive IAM Wildcard Policy (*:*)',
      line: findLineNumber(redacted, /["']?Action["']?\s*[:=]\s*["']\*["']/i),
      service: 'IAM Policy',
      summary: 'Policy grants unrestricted actions across all resources without least-privilege scoping.',
      controlCodes: ['CIS-1.16', 'CC6.3', 'ISO A.9.2'],
      insecureSnippet:
        'Statement = [{\n  Effect   = "Allow"\n  Action   = "*"\n  Resource = "*"\n}]',
      hardenedTerraform:
        'Statement = [{\n  Effect   = "Allow"\n  Action   = ["ecs:UpdateService", "ecs:DescribeServices"]\n  Resource = "arn:aws:ecs:us-east-1:123456789012:service/prod/*"\n  Condition = {\n    Bool = { "aws:SecureTransport" = "true" }\n  }\n}]',
    });
  }

  if (
    /0\.0\.0\.0\/0/.test(redacted) &&
    /(from_port\s*=\s*(?:22|3389)|destination_port_range\s*=\s*["'](?:22|3389)["']|ports\s*=\s*\[\s*["'](?:22|3389)["'])/i.test(redacted)
  ) {
    findings.push({
      id: 'iac-open-admin-port',
      provider,
      severity: 'high',
      title: 'Unrestricted Admin Port Ingress (0.0.0.0/0)',
      line: findLineNumber(redacted, /0\.0\.0\.0\/0/),
      service: 'Network Firewall / SG',
      summary: 'SSH (22) or RDP (3389) is exposed to the entire public internet.',
      controlCodes: ['CIS-5.2', 'CC6.6', 'ISO A.13.1.1'],
      insecureSnippet:
        'resource "aws_security_group_rule" "admin_ssh" {\n  from_port   = 22\n  to_port     = 22\n  protocol    = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}',
      hardenedTerraform:
        'resource "aws_security_group_rule" "admin_ssh" {\n  from_port   = 22\n  to_port     = 22\n  protocol    = "tcp"\n  cidr_blocks = ["10.20.0.0/24"] # Corporate VPN / Bastion CIDR\n}',
    });
  }

  if (/storage_encrypted\s*=\s*false/i.test(redacted) || /"StorageEncrypted"\s*:\s*false/i.test(redacted)) {
    findings.push({
      id: 'iac-unencrypted-db',
      provider,
      severity: 'high',
      title: 'Unencrypted Database Storage at Rest',
      line: findLineNumber(redacted, /storage_encrypted\s*=\s*false|"StorageEncrypted"\s*:\s*false/i),
      service: 'Database',
      summary: 'Database storage encryption is explicitly disabled, exposing backups and volumes at rest.',
      controlCodes: ['CIS-2.3.1', 'ISO A.10.1', 'GDPR Art. 32'],
      insecureSnippet:
        'resource "aws_db_instance" "orders" {\n  identifier        = "orders-prod-db"\n  storage_encrypted = false\n}',
      hardenedTerraform:
        'resource "aws_db_instance" "orders" {\n  identifier        = "orders-prod-db"\n  storage_encrypted = true\n  kms_key_id        = aws_kms_key.rds_cmk.arn\n}',
    });
  }

  if (/purge_protection_enabled\s*=\s*false/i.test(redacted)) {
    findings.push({
      id: 'iac-kv-purge',
      provider: 'azure',
      severity: 'medium',
      title: 'Key Vault Purge Protection Disabled',
      line: findLineNumber(redacted, /purge_protection_enabled\s*=\s*false/i),
      service: 'Azure Key Vault',
      summary: 'Cryptographic vault lacks purge protection against irreversible deletion.',
      controlCodes: ['CIS-3.6', 'ISO A.10.1', 'GDPR Art. 32'],
      insecureSnippet:
        'resource "azurerm_key_vault" "keys" {\n  purge_protection_enabled = false\n}',
      hardenedTerraform:
        'resource "azurerm_key_vault" "keys" {\n  soft_delete_retention_days = 90\n  purge_protection_enabled   = true\n}',
    });
  }

  if (secretsRedacted > 0) {
    findings.push({
      id: 'iac-hardcoded-secret',
      provider,
      severity: 'critical',
      title: `Hardcoded Cloud Credential Detected (${secretsRedacted} redacted)`,
      line: 1,
      service: 'Secrets Hygiene',
      summary: 'Static cloud access key or private key material appeared directly in the configuration file.',
      controlCodes: ['CIS-1.14', 'CC6.1', 'ISO A.9.4'],
      insecureSnippet: 'access_key = "AKIA****[REDACTED]"',
      hardenedTerraform: '# Use short-lived IAM role assumption or secret manager reference\nprovider "aws" {\n  assume_role {\n    role_arn = var.readonly_role_arn\n  }\n}',
    });
  }

  const penalty = findings.reduce(
    (sum, f) => sum + (f.severity === 'critical' ? 24 : f.severity === 'high' ? 16 : 9),
    0,
  );
  const securityScore = Math.max(15, Math.min(100, 100 - penalty));

  return {
    filename: safeName,
    fileType: isJson ? 'json' : 'terraform',
    provider,
    scannedLines: lines.length,
    securityScore,
    findings,
    secretsRedacted,
    scannedAt: new Date().toISOString(),
  };
}

// ---------- Enterprise 4-Framework Compliance Readiness (CIS, SOC2, ISO 27001, GDPR) ----------
export type EnterpriseFrameworkId = 'cis' | 'soc2' | 'iso27001' | 'gdpr';

export interface EnterpriseFrameworkMeter {
  id: EnterpriseFrameworkId;
  label: string;
  shortLabel: string;
  description: string;
  percentage: number;
  passed: number;
  failed: number;
  inProgress: number;
  applicable: number;
  statusLabel: 'Audit Ready' | 'On Track' | 'Needs Attention';
}

const ISO_27001_CONTROL_IDS = [
  'cis-iam-mfa',
  'cis-iam-least-priv',
  'cis-storage-public',
  'cis-enc-at-rest',
  'cis-kms-purge',
  'cis-net-admin-ports',
  'cis-log-audit-trail',
  'soc2-cc6-7-transit',
  'soc2-cc7-3-incident',
  'soc2-a1-2-backup',
] as const;

const GDPR_CONTROL_IDS = [
  'cis-storage-public',
  'cis-storage-versioning',
  'cis-enc-at-rest',
  'cis-kms-purge',
  'cis-log-audit-trail',
  'soc2-cc6-1-logical',
  'soc2-cc6-7-transit',
  'soc2-cc7-2-anomaly',
  'soc2-cc7-3-incident',
  'soc2-a1-2-backup',
] as const;

function computeMeterForControlIds(
  id: EnterpriseFrameworkId,
  label: string,
  shortLabel: string,
  description: string,
  controlIds: Set<string>,
  state: CloudGuardComplianceStateMap,
): EnterpriseFrameworkMeter {
  const subset = CLOUDGUARD_COMPLIANCE_CONTROLS.filter((c) => controlIds.has(c.id));
  let passed = 0;
  let failed = 0;
  let inProgress = 0;

  for (const control of subset) {
    for (const provider of CLOUDGUARD_PROVIDERS) {
      const status = getControlStatus(state, control, provider);
      if (status === 'pass') passed += 1;
      else if (status === 'fail') failed += 1;
      else if (status === 'in_progress') inProgress += 1;
    }
  }

  const applicable = passed + failed + inProgress;
  const percentage = applicable === 0 ? 100 : Math.round((passed / applicable) * 100);
  const statusLabel: EnterpriseFrameworkMeter['statusLabel'] =
    percentage >= 85 ? 'Audit Ready' : percentage >= 70 ? 'On Track' : 'Needs Attention';

  return {
    id,
    label,
    shortLabel,
    description,
    percentage,
    passed,
    failed,
    inProgress,
    applicable,
    statusLabel,
  };
}

export function computeEnterpriseComplianceReadiness(
  state: CloudGuardComplianceStateMap,
): EnterpriseFrameworkMeter[] {
  const cisIds = new Set(
    CLOUDGUARD_COMPLIANCE_CONTROLS.filter((c) => c.framework === 'cis').map((c) => c.id),
  );
  const soc2Ids = new Set(
    CLOUDGUARD_COMPLIANCE_CONTROLS.filter((c) => c.framework === 'soc2').map((c) => c.id),
  );

  return [
    computeMeterForControlIds(
      'cis',
      'CIS Benchmark',
      'CIS',
      'Multi-cloud hardening baseline (IAM, storage, network, KMS).',
      cisIds,
      state,
    ),
    computeMeterForControlIds(
      'soc2',
      'SOC 2 Type II',
      'SOC2',
      'Trust Services Criteria for security, availability & change control.',
      soc2Ids,
      state,
    ),
    computeMeterForControlIds(
      'iso27001',
      'ISO 27001',
      'ISO 27001',
      'Annex A controls across access, cryptography & incident response.',
      new Set(ISO_27001_CONTROL_IDS),
      state,
    ),
    computeMeterForControlIds(
      'gdpr',
      'GDPR',
      'GDPR',
      'Art. 32 technical safeguards for encryption, access & recovery.',
      new Set(GDPR_CONTROL_IDS),
      state,
    ),
  ];
}

// ---------- Insecure Config vs Hardened Terraform Diff ----------
export function getInsecureConfigSnippet(findingId: string, customResourceId?: string): string {
  const safeRes = sanitizeResourceIdentifier(customResourceId || '', 'target-resource');
  const bucketName = safeRes.startsWith('arn:aws:s3:::')
    ? safeRes.slice('arn:aws:s3:::'.length)
    : safeRes.startsWith('gs://')
      ? safeRes.slice('gs://'.length)
      : safeRes.split(/[/:]/).filter(Boolean).pop() || 'target-resource';

  switch (findingId) {
    case 'aws-s3-public':
      return [
        `# INSECURE: Public access blocks disabled (${bucketName})`,
        'resource "aws_s3_bucket_public_access_block" "billing_exports" {',
        `  bucket                  = "${bucketName}"`,
        '  block_public_acls       = false',
        '  block_public_policy     = false',
        '  ignore_public_acls      = false',
        '  restrict_public_buckets = false',
        '}',
      ].join('\n');
    case 'aws-iam-admin':
      return [
        `# INSECURE: Wildcard admin permissions (${bucketName})`,
        'resource "aws_iam_role_policy" "legacy_admin" {',
        '  name = "LegacyFullAdminAccess"',
        `  role = "${bucketName}"`,
        '  policy = jsonencode({',
        '    Version = "2012-10-17"',
        '    Statement = [{',
        '      Effect   = "Allow"',
        '      Action   = "*"',
        '      Resource = "*"',
        '    }]',
        '  })',
        '}',
      ].join('\n');
    case 'aws-rds-unencrypted':
      return [
        `# INSECURE: Storage encryption disabled (${bucketName})`,
        'resource "aws_db_instance" "orders_replica" {',
        `  identifier        = "${bucketName}"`,
        '  storage_encrypted = false',
        '  kms_key_id        = null',
        '  apply_immediately = true',
        '}',
      ].join('\n');
    case 'azure-blob-public':
      return [
        `# INSECURE: Anonymous public blob access enabled (${bucketName})`,
        'resource "azurerm_storage_account" "billing" {',
        `  name                            = "${bucketName}"`,
        '  allow_nested_items_to_be_public = true',
        '  min_tls_version                 = "TLS1_0"',
        '  https_traffic_only_enabled      = false',
        '}',
      ].join('\n');
    case 'azure-nsg-rdp':
      return [
        `# INSECURE: RDP port 3389 open to 0.0.0.0/0 (${bucketName})`,
        'resource "azurerm_network_security_rule" "allow_rdp" {',
        '  name                        = "Allow-RDP"',
        '  priority                    = 110',
        '  direction                   = "Inbound"',
        '  access                      = "Allow"',
        '  protocol                    = "Tcp"',
        '  destination_port_range      = "3389"',
        '  source_address_prefix       = "0.0.0.0/0"',
        `  network_security_group_name = "${bucketName}"`,
        '}',
      ].join('\n');
    case 'azure-rbac-owner':
      return [
        `# INSECURE: Permanent Owner role on subscription (${safeRes})`,
        'resource "azurerm_role_assignment" "legacy_owner" {',
        `  scope                = "${safeRes}"`,
        '  role_definition_name = "Owner"',
        '  principal_id         = "<SERVICE_PRINCIPAL_OBJECT_ID>"',
        '}',
      ].join('\n');
    case 'azure-kv-purge':
      return [
        `# INSECURE: Purge protection disabled (${bucketName})`,
        'resource "azurerm_key_vault" "keys" {',
        `  name                       = "${bucketName}"`,
        '  soft_delete_retention_days = 7',
        '  purge_protection_enabled   = false',
        '}',
      ].join('\n');
    case 'gcp-gcs-public':
      return [
        `# INSECURE: allUsers public viewer binding (${bucketName})`,
        'resource "google_storage_bucket" "analytics" {',
        `  name                        = "${bucketName}"`,
        '  uniform_bucket_level_access = false',
        '  public_access_prevention    = "inherited"',
        '}',
      ].join('\n');
    case 'gcp-iam-editor':
      return [
        '# INSECURE: Default compute SA holds roles/editor',
        'resource "google_project_iam_member" "default_editor" {',
        '  project = "demo-platform-gcp"',
        '  role    = "roles/editor"',
        '  member  = "serviceAccount:88321-compute@developer.gserviceaccount.com"',
        '}',
      ].join('\n');
    case 'gcp-fw-ssh':
      return [
        `# INSECURE: SSH port 22 exposed globally (${bucketName})`,
        'resource "google_compute_firewall" "default_allow_ssh" {',
        `  name          = "${bucketName}"`,
        '  network       = "default"',
        '  source_ranges = ["0.0.0.0/0"]',
        '  allow {',
        '    protocol = "tcp"',
        '    ports    = ["22"]',
        '  }',
        '}',
      ].join('\n');
    default:
      return `# Insecure configuration detected on ${safeRes}\n# Review resource settings and apply hardened block on the right.`;
  }
}

export interface DiffRow {
  lineNo: number;
  before: string;
  after: string;
  status: 'same' | 'changed';
}

export function computeSideBySideLines(beforeText: string, afterText: string): DiffRow[] {
  const beforeLines = beforeText.split('\n');
  const afterLines = afterText.split('\n');
  const maxLen = Math.max(beforeLines.length, afterLines.length);
  const rows: DiffRow[] = [];

  for (let i = 0; i < maxLen; i += 1) {
    const before = beforeLines[i] ?? '';
    const after = afterLines[i] ?? '';
    rows.push({
      lineNo: i + 1,
      before,
      after,
      status: before.trim() === after.trim() ? 'same' : 'changed',
    });
  }
  return rows;
}
