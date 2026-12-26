import type { CloudGuardProvider, CloudGuardSeverity } from './cloudGuard';

export type CloudGuardComplianceFramework = 'cis' | 'soc2';

export type CloudGuardComplianceStatus = 'pass' | 'fail' | 'in_progress' | 'na';

export type CloudGuardComplianceCategory =
  | 'Identity & Access'
  | 'Storage & Data'
  | 'Network & Perimeter'
  | 'Encryption & Keys'
  | 'Logging & Monitoring'
  | 'Governance';

export interface CloudGuardProviderCheck {
  checkName: string;
  defaultStatus: CloudGuardComplianceStatus;
}

export interface CloudGuardComplianceControl {
  id: string;
  framework: CloudGuardComplianceFramework;
  controlCode: string;
  category: CloudGuardComplianceCategory;
  title: string;
  description: string;
  severity: CloudGuardSeverity;
  remediationHint: string;
  providerChecks: Record<CloudGuardProvider, CloudGuardProviderCheck>;
}

export const CLOUDGUARD_PROVIDERS: readonly CloudGuardProvider[] = ['aws', 'azure', 'gcp'];

export const CLOUDGUARD_PROVIDER_LABELS: Record<CloudGuardProvider, string> = {
  aws: 'AWS',
  azure: 'Azure',
  gcp: 'GCP',
};

export const CLOUDGUARD_FRAMEWORK_LABELS: Record<CloudGuardComplianceFramework, string> = {
  cis: 'CIS Benchmark',
  soc2: 'SOC 2 Type II',
};

export const CLOUDGUARD_COMPLIANCE_CATEGORIES: readonly CloudGuardComplianceCategory[] = [
  'Identity & Access',
  'Storage & Data',
  'Network & Perimeter',
  'Encryption & Keys',
  'Logging & Monitoring',
  'Governance',
];

export const CLOUDGUARD_COMPLIANCE_STATUS_ORDER: readonly CloudGuardComplianceStatus[] = [
  'pass',
  'fail',
  'in_progress',
  'na',
];

export const CLOUDGUARD_COMPLIANCE_CONTROLS: readonly CloudGuardComplianceControl[] = [
  // ---------- CIS Benchmark Controls (10 controls) ----------
  {
    id: 'cis-iam-mfa',
    framework: 'cis',
    controlCode: 'CIS-1.4',
    category: 'Identity & Access',
    title: 'Hardware / Strong MFA for Privileged Accounts',
    description: 'Ensure multi-factor authentication is enforced for root, global admin, and privileged IAM accounts.',
    severity: 'critical',
    remediationHint: 'Require phishing-resistant MFA (FIDO2/WebAuthn) via conditional access and disable root access keys.',
    providerChecks: {
      aws: { checkName: 'Root & IAM MFA Enabled', defaultStatus: 'pass' },
      azure: { checkName: 'Entra ID Conditional Access MFA', defaultStatus: 'pass' },
      gcp: { checkName: 'Cloud Identity 2SV Enforced', defaultStatus: 'pass' },
    },
  },
  {
    id: 'cis-iam-least-priv',
    framework: 'cis',
    controlCode: 'CIS-1.16',
    category: 'Identity & Access',
    title: 'No Over-Permissive Wildcard or Default Roles',
    description: 'Prevent IAM policies granting *:* administrator privileges or broad default roles to workloads.',
    severity: 'high',
    remediationHint: 'Replace wildcard inline policies and default editor bindings with scoped least-privilege roles.',
    providerChecks: {
      aws: { checkName: 'No IAM *:* Inline Policies', defaultStatus: 'fail' },
      azure: { checkName: 'No Excess RBAC Owner Assignments', defaultStatus: 'in_progress' },
      gcp: { checkName: 'Default Compute SA Not Editor', defaultStatus: 'fail' },
    },
  },
  {
    id: 'cis-iam-key-rotation',
    framework: 'cis',
    controlCode: 'CIS-1.14',
    category: 'Identity & Access',
    title: 'Access Keys & Service Credentials Rotated (<=90d)',
    description: 'Rotate long-lived API/access keys every 90 days or replace them with short-lived workload federation.',
    severity: 'medium',
    remediationHint: 'Enable OIDC workload identity federation for CI/CD and revoke static credentials older than 90 days.',
    providerChecks: {
      aws: { checkName: 'IAM Access Keys <= 90 Days', defaultStatus: 'pass' },
      azure: { checkName: 'App Registration Secrets Rotated', defaultStatus: 'pass' },
      gcp: { checkName: 'SA User-Managed Keys Disabled', defaultStatus: 'in_progress' },
    },
  },
  {
    id: 'cis-storage-public',
    framework: 'cis',
    controlCode: 'CIS-2.1.5',
    category: 'Storage & Data',
    title: 'Block Public Access on Object Storage Buckets',
    description: 'Disable anonymous read/list exposure across all object storage buckets and containers.',
    severity: 'critical',
    remediationHint: 'Enable S3 Public Access Block, disable Azure anonymous blob access, and enforce GCS public_access_prevention.',
    providerChecks: {
      aws: { checkName: 'S3 Public Access Block Enforced', defaultStatus: 'fail' },
      azure: { checkName: 'Blob Anonymous Access Disabled', defaultStatus: 'fail' },
      gcp: { checkName: 'GCS Public Access Prevention', defaultStatus: 'fail' },
    },
  },
  {
    id: 'cis-storage-versioning',
    framework: 'cis',
    controlCode: 'CIS-2.1.3',
    category: 'Storage & Data',
    title: 'Object Versioning & Soft-Delete Retention',
    description: 'Protect production buckets against accidental deletion or ransomware via versioning and retention.',
    severity: 'medium',
    remediationHint: 'Enable object versioning with lifecycle expiry policies on production data buckets.',
    providerChecks: {
      aws: { checkName: 'S3 Bucket Versioning Active', defaultStatus: 'pass' },
      azure: { checkName: 'Blob Soft Delete Enabled', defaultStatus: 'pass' },
      gcp: { checkName: 'GCS Object Versioning Active', defaultStatus: 'pass' },
    },
  },
  {
    id: 'cis-enc-at-rest',
    framework: 'cis',
    controlCode: 'CIS-2.3.1',
    category: 'Encryption & Keys',
    title: 'Encryption at Rest on Databases & Volumes',
    description: 'Ensure relational databases, replicas, and attached block volumes encrypt stored data using KMS.',
    severity: 'high',
    remediationHint: 'Enable storage encryption backed by customer-managed KMS keys across all database instances.',
    providerChecks: {
      aws: { checkName: 'RDS Storage Encryption Enabled', defaultStatus: 'fail' },
      azure: { checkName: 'Azure SQL TDE Enabled', defaultStatus: 'pass' },
      gcp: { checkName: 'Cloud SQL CMEK Enabled', defaultStatus: 'pass' },
    },
  },
  {
    id: 'cis-kms-purge',
    framework: 'cis',
    controlCode: 'CIS-3.6',
    category: 'Encryption & Keys',
    title: 'KMS / Vault Key Rotation & Purge Protection',
    description: 'Protect cryptographic keys against irreversible deletion and rotate key material annually.',
    severity: 'medium',
    remediationHint: 'Enable automatic key rotation and enforce purge protection with a 90-day soft-delete window.',
    providerChecks: {
      aws: { checkName: 'KMS CMK Automatic Rotation', defaultStatus: 'pass' },
      azure: { checkName: 'Key Vault Purge Protection', defaultStatus: 'fail' },
      gcp: { checkName: 'Cloud KMS Rotation Schedule', defaultStatus: 'pass' },
    },
  },
  {
    id: 'cis-net-admin-ports',
    framework: 'cis',
    controlCode: 'CIS-5.2',
    category: 'Network & Perimeter',
    title: 'Restrict SSH (22) & RDP (3389) from 0.0.0.0/0',
    description: 'Disallow unrestricted internet ingress to administrative remote management ports.',
    severity: 'high',
    remediationHint: 'Route admin access through VPN, SSM Session Manager, Azure Bastion, or GCP IAP only.',
    providerChecks: {
      aws: { checkName: 'SG Denies 0.0.0.0/0 SSH/RDP', defaultStatus: 'pass' },
      azure: { checkName: 'NSG Blocks Global RDP 3389', defaultStatus: 'fail' },
      gcp: { checkName: 'VPC Firewall Restricts SSH 22', defaultStatus: 'fail' },
    },
  },
  {
    id: 'cis-net-flow-logs',
    framework: 'cis',
    controlCode: 'CIS-3.9',
    category: 'Network & Perimeter',
    title: 'VPC / Virtual Network Flow Logging Enabled',
    description: 'Capture network traffic metadata for anomaly detection and incident investigation.',
    severity: 'medium',
    remediationHint: 'Enable flow logs on all production subnets and forward to immutable central log storage.',
    providerChecks: {
      aws: { checkName: 'VPC Flow Logs Active', defaultStatus: 'pass' },
      azure: { checkName: 'NSG Flow Logs Active', defaultStatus: 'pass' },
      gcp: { checkName: 'VPC Subnet Flow Logs Active', defaultStatus: 'in_progress' },
    },
  },
  {
    id: 'cis-log-audit-trail',
    framework: 'cis',
    controlCode: 'CIS-3.1',
    category: 'Logging & Monitoring',
    title: 'Multi-Region Audit Logging & Integrity Validation',
    description: 'Record control-plane and data-access API calls continuously with tamper-evident log validation.',
    severity: 'high',
    remediationHint: 'Enable multi-region CloudTrail log validation, Azure Activity Log export, and GCP Admin/Data Audit Logs.',
    providerChecks: {
      aws: { checkName: 'Multi-Region CloudTrail Validated', defaultStatus: 'pass' },
      azure: { checkName: 'Activity Log Exported to SIEM', defaultStatus: 'pass' },
      gcp: { checkName: 'Cloud Audit Log Sink Active', defaultStatus: 'pass' },
    },
  },

  // ---------- SOC 2 Type II Trust Services Criteria (10 controls) ----------
  {
    id: 'soc2-cc6-1-logical',
    framework: 'soc2',
    controlCode: 'CC6.1',
    category: 'Identity & Access',
    title: 'Logical Access Controls & Authentication',
    description: 'Restrict logical access to cloud infrastructure and customer data to authenticated, authorized identities.',
    severity: 'critical',
    remediationHint: 'Enforce SSO/OIDC federation, short-lived sessions, and deny anonymous public resource access.',
    providerChecks: {
      aws: { checkName: 'IAM SSO & Public Access Guards', defaultStatus: 'fail' },
      azure: { checkName: 'Entra ID SSO & Blob Lockdown', defaultStatus: 'fail' },
      gcp: { checkName: 'Cloud Identity SSO & GCS Guards', defaultStatus: 'fail' },
    },
  },
  {
    id: 'soc2-cc6-2-provisioning',
    framework: 'soc2',
    controlCode: 'CC6.2',
    category: 'Identity & Access',
    title: 'User & Service Account Provisioning Workflow',
    description: 'Require documented approval before granting new cloud roles or elevated group memberships.',
    severity: 'medium',
    remediationHint: 'Manage role bindings as code via Terraform pull requests with mandatory peer review.',
    providerChecks: {
      aws: { checkName: 'IAM Role Grants via IaC', defaultStatus: 'pass' },
      azure: { checkName: 'Entra PIM Approval Enabled', defaultStatus: 'pass' },
      gcp: { checkName: 'IAM Policy Changes Reviewed', defaultStatus: 'pass' },
    },
  },
  {
    id: 'soc2-cc6-3-access-review',
    framework: 'soc2',
    controlCode: 'CC6.3',
    category: 'Governance',
    title: 'Quarterly Privilege & Access Recertification',
    description: 'Periodically review and revoke stale IAM users, dormant keys, and over-privileged service roles.',
    severity: 'high',
    remediationHint: 'Automate quarterly entitlement reviews using IAM Access Analyzer / Entra Access Reviews.',
    providerChecks: {
      aws: { checkName: 'IAM Access Analyzer Findings Closed', defaultStatus: 'in_progress' },
      azure: { checkName: 'Quarterly Entra Access Review', defaultStatus: 'pass' },
      gcp: { checkName: 'IAM Recommender Review Current', defaultStatus: 'in_progress' },
    },
  },
  {
    id: 'soc2-cc6-6-boundary',
    framework: 'soc2',
    controlCode: 'CC6.6',
    category: 'Network & Perimeter',
    title: 'Boundary Protection Against External Threats',
    description: 'Protect public endpoints and internal subnets using WAF, private networking, and zero-trust ingress.',
    severity: 'high',
    remediationHint: 'Deploy WAF rules in front of public ingress and isolate databases inside private subnets.',
    providerChecks: {
      aws: { checkName: 'AWS WAF & Private Subnets', defaultStatus: 'pass' },
      azure: { checkName: 'App Gateway WAF & NSG Hardened', defaultStatus: 'fail' },
      gcp: { checkName: 'Cloud Armor & IAP Configured', defaultStatus: 'pass' },
    },
  },
  {
    id: 'soc2-cc6-7-transit',
    framework: 'soc2',
    controlCode: 'CC6.7',
    category: 'Encryption & Keys',
    title: 'Data Transmission Encryption (TLS 1.2+)',
    description: 'Enforce modern TLS encryption for all API, storage, database, and internal service-to-service traffic.',
    severity: 'high',
    remediationHint: 'Enforce TLS 1.2+ minimum version policies and redirect plain HTTP requests to HTTPS.',
    providerChecks: {
      aws: { checkName: 'ALB & S3 Enforce TLS 1.2+', defaultStatus: 'pass' },
      azure: { checkName: 'Storage Min TLS 1.2 Set', defaultStatus: 'pass' },
      gcp: { checkName: 'LB SSL Policy Modern/TLS1.2+', defaultStatus: 'pass' },
    },
  },
  {
    id: 'soc2-cc7-1-vuln',
    framework: 'soc2',
    controlCode: 'CC7.1',
    category: 'Logging & Monitoring',
    title: 'Vulnerability & Configuration Drift Detection',
    description: 'Continuously scan cloud assets and workloads for misconfigurations and unpatched CVEs.',
    severity: 'high',
    remediationHint: 'Run scheduled CSPM scans and block pull requests introducing critical IaC misconfigurations.',
    providerChecks: {
      aws: { checkName: 'Continuous Config & CVE Scan', defaultStatus: 'pass' },
      azure: { checkName: 'Defender for Cloud Posture', defaultStatus: 'pass' },
      gcp: { checkName: 'Security Command Center Active', defaultStatus: 'pass' },
    },
  },
  {
    id: 'soc2-cc7-2-anomaly',
    framework: 'soc2',
    controlCode: 'CC7.2',
    category: 'Logging & Monitoring',
    title: 'Real-Time Security Anomaly & Threat Alerting',
    description: 'Alert security responders immediately on suspicious API calls, credential leaks, or policy tampering.',
    severity: 'high',
    remediationHint: 'Route high-severity GuardDuty / Defender / SCC alerts into Slack/PagerDuty with on-call SLAs.',
    providerChecks: {
      aws: { checkName: 'GuardDuty Alert Routing Active', defaultStatus: 'pass' },
      azure: { checkName: 'Sentinel / Defender Alerts Live', defaultStatus: 'in_progress' },
      gcp: { checkName: 'SCC Event Threat Detection', defaultStatus: 'pass' },
    },
  },
  {
    id: 'soc2-cc7-3-incident',
    framework: 'soc2',
    controlCode: 'CC7.3',
    category: 'Governance',
    title: 'Incident Response Playbooks & Evidence Capture',
    description: 'Maintain tested runbooks for containment, forensic snapshot capture, and post-incident review.',
    severity: 'medium',
    remediationHint: 'Verify automated quarantine playbooks and immutable log retention >= 365 days annually.',
    providerChecks: {
      aws: { checkName: 'IR Runbook & Snapshot Automation', defaultStatus: 'pass' },
      azure: { checkName: 'IR Playbook Verified', defaultStatus: 'pass' },
      gcp: { checkName: 'IR Logging Bucket Locked', defaultStatus: 'pass' },
    },
  },
  {
    id: 'soc2-cc8-1-change',
    framework: 'soc2',
    controlCode: 'CC8.1',
    category: 'Governance',
    title: 'Infrastructure Change Management (IaC & CI/CD)',
    description: 'Authorize, test, and audit production cloud changes through version-controlled pipelines.',
    severity: 'medium',
    remediationHint: 'Disable direct console edits in production accounts and require protected branch approvals.',
    providerChecks: {
      aws: { checkName: 'Production Console Edits Blocked', defaultStatus: 'pass' },
      azure: { checkName: 'Bicep/TF Deployment Gates', defaultStatus: 'pass' },
      gcp: { checkName: 'Cloud Build / TF Plan Gated', defaultStatus: 'pass' },
    },
  },
  {
    id: 'soc2-a1-2-backup',
    framework: 'soc2',
    controlCode: 'A1.2',
    category: 'Storage & Data',
    title: 'Automated Backups & Recovery Testing',
    description: 'Maintain encrypted automated backups with cross-region durability and verified restore drills.',
    severity: 'medium',
    remediationHint: 'Enable automated daily backups and document quarterly point-in-time recovery tests.',
    providerChecks: {
      aws: { checkName: 'RDS Automated Backups & Cross-Region', defaultStatus: 'pass' },
      azure: { checkName: 'Azure Backup Vault Geo-Redundant', defaultStatus: 'pass' },
      gcp: { checkName: 'Cloud SQL PITR & Automated Backups', defaultStatus: 'pass' },
    },
  },
];

export type CloudGuardComplianceStateMap = Record<string, CloudGuardComplianceStatus>;

export function makeComplianceKey(controlId: string, provider: CloudGuardProvider): string {
  return `${controlId}:${provider}`;
}

export function buildDefaultComplianceState(): CloudGuardComplianceStateMap {
  const map: CloudGuardComplianceStateMap = {};
  for (const control of CLOUDGUARD_COMPLIANCE_CONTROLS) {
    for (const provider of CLOUDGUARD_PROVIDERS) {
      map[makeComplianceKey(control.id, provider)] = control.providerChecks[provider].defaultStatus;
    }
  }
  return map;
}

export function getControlStatus(
  state: CloudGuardComplianceStateMap,
  control: CloudGuardComplianceControl,
  provider: CloudGuardProvider,
): CloudGuardComplianceStatus {
  const stored = state[makeComplianceKey(control.id, provider)];
  if (
    stored === 'pass' ||
    stored === 'fail' ||
    stored === 'in_progress' ||
    stored === 'na'
  ) {
    return stored;
  }
  return control.providerChecks[provider].defaultStatus;
}

export interface ProviderComplianceStats {
  provider: CloudGuardProvider;
  total: number;
  applicable: number;
  passed: number;
  failed: number;
  inProgress: number;
  na: number;
  percentage: number;
}

export function computeProviderCompliance(
  controls: readonly CloudGuardComplianceControl[],
  state: CloudGuardComplianceStateMap,
  provider: CloudGuardProvider,
  framework: 'all' | CloudGuardComplianceFramework = 'all',
): ProviderComplianceStats {
  const filtered =
    framework === 'all' ? controls : controls.filter((c) => c.framework === framework);
  let passed = 0;
  let failed = 0;
  let inProgress = 0;
  let na = 0;

  for (const control of filtered) {
    const status = getControlStatus(state, control, provider);
    if (status === 'pass') passed += 1;
    else if (status === 'fail') failed += 1;
    else if (status === 'in_progress') inProgress += 1;
    else na += 1;
  }

  const applicable = passed + failed + inProgress;
  const percentage = applicable === 0 ? 100 : Math.round((passed / applicable) * 100);

  return {
    provider,
    total: filtered.length,
    applicable,
    passed,
    failed,
    inProgress,
    na,
    percentage,
  };
}

export function computeMultiCloudCompliancePercentage(
  controls: readonly CloudGuardComplianceControl[],
  state: CloudGuardComplianceStateMap,
  framework: 'all' | CloudGuardComplianceFramework = 'all',
): number {
  let totalApplicable = 0;
  let totalPassed = 0;
  for (const provider of CLOUDGUARD_PROVIDERS) {
    const stats = computeProviderCompliance(controls, state, provider, framework);
    totalApplicable += stats.applicable;
    totalPassed += stats.passed;
  }
  return totalApplicable === 0 ? 100 : Math.round((totalPassed / totalApplicable) * 100);
}

function escapeCsvCell(value: string): string {
  const neutralized = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  if (/[",\r\n]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function buildComplianceCsv(
  controls: readonly CloudGuardComplianceControl[],
  state: CloudGuardComplianceStateMap,
): string {
  const header = [
    'Framework',
    'Control Code',
    'Category',
    'Severity',
    'Title',
    'AWS Status',
    'AWS Check',
    'Azure Status',
    'Azure Check',
    'GCP Status',
    'GCP Check',
  ];
  const rows = controls.map((c) => [
    CLOUDGUARD_FRAMEWORK_LABELS[c.framework],
    c.controlCode,
    c.category,
    c.severity.toUpperCase(),
    c.title,
    getControlStatus(state, c, 'aws'),
    c.providerChecks.aws.checkName,
    getControlStatus(state, c, 'azure'),
    c.providerChecks.azure.checkName,
    getControlStatus(state, c, 'gcp'),
    c.providerChecks.gcp.checkName,
  ]);
  return [header, ...rows].map((row) => row.map(escapeCsvCell).join(',')).join('\n');
}
