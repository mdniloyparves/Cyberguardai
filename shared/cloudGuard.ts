export type CloudGuardPlanId = 'free' | 'starter' | 'professional' | 'enterprise';

export type CloudGuardBillingCycle = 'monthly' | 'yearly';

export type CloudGuardProvider = 'aws' | 'azure' | 'gcp';

export type CloudGuardSubscriptionStatus =
  | 'active'
  | 'trial_exhausted'
  | 'past_due'
  | 'canceled'
  | 'refunded';

export type CloudGuardPaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export type CloudGuardSeverity = 'critical' | 'high' | 'medium';

export const CLOUDGUARD_YEARLY_DISCOUNT_RATIO = 0.2;

export const CLOUDGUARD_META = {
  id: 'cloudguard-ai',
  name: 'CloudGuard AI',
  category: 'Multi-Cloud Security Monitoring',
  tagline: 'AI-Powered Multi-Cloud Security Monitoring & Misconfiguration Detection',
  description:
    'Continuously scan AWS, Azure, and GCP environments to detect security misconfigurations, exposed buckets, IAM vulnerabilities, and compliance gaps in real time with automated AI remediation.',
  disclaimer:
    'The interactive CloudGuard AI Demo Sandbox uses deterministic sample cloud posture telemetry for evaluation only. Live AWS/Azure/GCP connector scanning requires connecting read-only cloud IAM roles inside a provisioned workspace.',
} as const;

export interface CloudGuardPlanDefinition {
  id: CloudGuardPlanId;
  name: string;
  target: string;
  monthlyPriceUsd: number;
  yearlyMonthlyPriceUsd: number; // Discounted per-month price when billed annually
  yearlyTotalUsd: number;
  maxCloudAccounts: number; // -1 represents unlimited
  maxAssets: number; // -1 represents unlimited
  scanCadence: string;
  isOneTimeTrial: boolean;
  mostPopular?: boolean;
  features: string[];
  ctaLabel: string;
  secondaryCtaLabel?: string;
}

export const CLOUDGUARD_PLAN_ORDER: readonly CloudGuardPlanId[] = [
  'free',
  'starter',
  'professional',
  'enterprise',
];

export const CLOUDGUARD_PLANS: Record<CloudGuardPlanId, CloudGuardPlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    target: 'Individual developers & testing',
    monthlyPriceUsd: 0,
    yearlyMonthlyPriceUsd: 0,
    yearlyTotalUsd: 0,
    maxCloudAccounts: 1,
    maxAssets: 25,
    scanCadence: 'Weekly',
    isOneTimeTrial: true,
    features: [
      '1 Cloud Account (AWS / Azure / GCP)',
      'Up to 25 cloud assets',
      'Weekly automated scans',
      'Basic misconfiguration alerts',
      'Community support',
    ],
    ctaLabel: 'Start Free',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    target: 'Startups & small DevOps teams',
    monthlyPriceUsd: 29,
    yearlyMonthlyPriceUsd: 23,
    yearlyTotalUsd: 276,
    maxCloudAccounts: 3,
    maxAssets: 250,
    scanCadence: 'Daily',
    isOneTimeTrial: false,
    features: [
      'Up to 3 Cloud Accounts',
      'Up to 250 cloud assets',
      'Daily automated scans',
      'Real-time Slack & Email alerts',
      'AI remediation recommendations',
      'Standard email support',
    ],
    ctaLabel: 'Subscribe Starter',
  },
  professional: {
    id: 'professional',
    name: 'Professional',
    target: 'Growing SaaS & mid-sized companies',
    monthlyPriceUsd: 79,
    yearlyMonthlyPriceUsd: 63,
    yearlyTotalUsd: 756,
    maxCloudAccounts: 10,
    maxAssets: -1,
    scanCadence: 'Continuous',
    isOneTimeTrial: false,
    mostPopular: true,
    features: [
      'Up to 10 Cloud Accounts',
      'Unlimited cloud assets',
      'Continuous real-time scanning',
      'Compliance reporting (SOC2, ISO 27001, GDPR)',
      '1-Click AI Terraform / CLI fix scripts',
      'Priority 24/7 support',
    ],
    ctaLabel: 'Subscribe Professional',
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    target: 'Large organizations & regulated enterprises',
    monthlyPriceUsd: 249,
    yearlyMonthlyPriceUsd: 199,
    yearlyTotalUsd: 2388,
    maxCloudAccounts: -1,
    maxAssets: -1,
    scanCadence: 'Continuous + Custom SLA',
    isOneTimeTrial: false,
    features: [
      'Unlimited Cloud Accounts & Organizations',
      'Custom compliance policies & RBAC',
      'Dedicated AI security analyst agent',
      'SIEM & Webhook integrations',
      'Custom SLA & Dedicated Account Manager',
    ],
    ctaLabel: 'Subscribe Enterprise',
    secondaryCtaLabel: 'Contact Sales',
  },
};

export function getCloudGuardAmountUsd(
  planId: Exclude<CloudGuardPlanId, 'free'>,
  billingCycle: CloudGuardBillingCycle,
): number {
  const plan = CLOUDGUARD_PLANS[planId];
  return billingCycle === 'yearly' ? plan.yearlyTotalUsd : plan.monthlyPriceUsd;
}

export function formatCloudGuardLimit(value: number, singular: string, plural: string): string {
  if (value < 0) return `Unlimited ${plural}`;
  return `${value.toLocaleString()} ${value === 1 ? singular : plural}`;
}

// ---------- Interactive Demo Sandbox Sample Posture Telemetry ----------

export interface CloudGuardDemoFinding {
  id: string;
  title: string;
  resourceId: string;
  service: string;
  severity: CloudGuardSeverity;
  compliance: string[];
  summary: string;
  remediationTerraform: string;
  remediationCli: string;
}

export interface CloudGuardDemoScenario {
  provider: CloudGuardProvider;
  label: string;
  accountHint: string;
  regionLabel: string;
  scannedAssets: number;
  securityScore: number;
  complianceSummary: string;
  scanStages: string[];
  findings: CloudGuardDemoFinding[];
}

export const CLOUDGUARD_DEMO_SCENARIOS: Record<CloudGuardProvider, CloudGuardDemoScenario> = {
  aws: {
    provider: 'aws',
    label: 'Amazon Web Services (AWS)',
    accountHint: 'demo-prod-aws (1234-5678-9012)',
    regionLabel: 'us-east-1, eu-west-1',
    scannedAssets: 142,
    securityScore: 78,
    complianceSummary: 'SOC 2: 81% · ISO 27001: 76% · GDPR: 79%',
    scanStages: [
      'Enumerating S3 buckets, IAM roles & RDS clusters...',
      'Checking bucket ACLs, public access blocks & KMS keys...',
      'Evaluating IAM wildcard permissions & trust policies...',
      'Generating AI Terraform & AWS CLI auto-fix scripts...',
    ],
    findings: [
      {
        id: 'aws-s3-public',
        title: 'Public S3 Bucket Exposed',
        resourceId: 'arn:aws:s3:::acme-billing-exports-prod',
        service: 'Amazon S3',
        severity: 'critical',
        compliance: ['SOC2 CC6.1', 'ISO 27001 A.13.1', 'GDPR Art. 32'],
        summary:
          'Bucket allows public s3:GetObject and s3:ListBucket access because Public Access Block settings are disabled.',
        remediationTerraform: [
          'resource "aws_s3_bucket_public_access_block" "billing_exports" {',
          '  bucket                  = "acme-billing-exports-prod"',
          '  block_public_acls       = true',
          '  block_public_policy     = true',
          '  ignore_public_acls      = true',
          '  restrict_public_buckets = true',
          '}',
        ].join('\n'),
        remediationCli:
          'aws s3api put-public-access-block --bucket acme-billing-exports-prod --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"',
      },
      {
        id: 'aws-iam-admin',
        title: 'Over-permissive IAM Role',
        resourceId: 'arn:aws:iam::123456789012:role/ci-deploy-worker',
        service: 'AWS IAM',
        severity: 'high',
        compliance: ['SOC2 CC6.3', 'ISO 27001 A.9.2'],
        summary:
          'Attached inline policy grants Action: "*" on Resource: "*" with no MFA condition or permission boundary.',
        remediationTerraform: [
          'resource "aws_iam_role_policy" "ci_deploy_least_priv" {',
          '  name = "ci-deploy-scoped"',
          '  role = aws_iam_role.ci_deploy_worker.id',
          '  policy = jsonencode({',
          '    Version = "2012-10-17"',
          '    Statement = [{',
          '      Effect   = "Allow"',
          '      Action   = ["ecs:UpdateService", "ecr:GetAuthorizationToken"]',
          '      Resource = "arn:aws:ecs:us-east-1:123456789012:service/prod/*"',
          '    }]',
          '  })',
          '}',
        ].join('\n'),
        remediationCli:
          'aws iam delete-role-policy --role-name ci-deploy-worker --policy-name LegacyFullAdminAccess',
      },
      {
        id: 'aws-rds-unencrypted',
        title: 'Unencrypted RDS Instance',
        resourceId: 'arn:aws:rds:us-east-1:123456789012:db:orders-replica',
        service: 'Amazon RDS',
        severity: 'medium',
        compliance: ['SOC2 CC6.7', 'GDPR Art. 32'],
        summary:
          'Storage encryption at rest is disabled on the orders-replica PostgreSQL database instance.',
        remediationTerraform: [
          'resource "aws_db_instance" "orders_replica" {',
          '  identifier        = "orders-replica"',
          '  storage_encrypted = true',
          '  kms_key_id        = aws_kms_key.rds_cmk.arn',
          '  apply_immediately = false',
          '}',
        ].join('\n'),
        remediationCli:
          'aws rds create-db-snapshot --db-instance-identifier orders-replica --db-snapshot-identifier orders-replica-pre-encrypt',
      },
    ],
  },
  azure: {
    provider: 'azure',
    label: 'Microsoft Azure',
    accountHint: 'demo-corp-subscription (b49c-88e2)',
    regionLabel: 'eastus2, westeurope',
    scannedAssets: 98,
    securityScore: 82,
    complianceSummary: 'SOC 2: 85% · ISO 27001: 80% · GDPR: 83%',
    scanStages: [
      'Inspecting Storage Accounts, NSGs & Azure Key Vault...',
      'Checking anonymous blob container access levels...',
      'Auditing Entra ID RBAC Owner role assignments...',
      'Building AI Terraform & Azure CLI remediation scripts...',
    ],
    findings: [
      {
        id: 'azure-blob-public',
        title: 'Anonymous Blob Container Enabled',
        resourceId: '/subscriptions/b49c/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/acmebilling',
        service: 'Azure Storage',
        severity: 'critical',
        compliance: ['SOC2 CC6.1', 'ISO 27001 A.13.1'],
        summary:
          'Storage account permits anonymous public blob reads across invoice export containers.',
        remediationTerraform: [
          'resource "azurerm_storage_account" "billing" {',
          '  name                            = "acmebilling"',
          '  allow_nested_items_to_be_public = false',
          '  min_tls_version                 = "TLS1_2"',
          '}',
        ].join('\n'),
        remediationCli:
          'az storage account update --name acmebilling --resource-group rg-prod --allow-blob-public-access false --min-tls-version TLS1_2',
      },
      {
        id: 'azure-nsg-rdp',
        title: 'NSG Exposes RDP Port 3389 Globally',
        resourceId: '/subscriptions/b49c/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-win-prod',
        service: 'Network Security Group',
        severity: 'high',
        compliance: ['SOC2 CC6.6', 'ISO 27001 A.13.1.1'],
        summary:
          'Inbound rule Allow-RDP accepts traffic from source 0.0.0.0/0 on TCP/3389.',
        remediationTerraform: [
          'resource "azurerm_network_security_rule" "rdp_bastion_only" {',
          '  name                        = "Allow-RDP-Bastion"',
          '  priority                    = 110',
          '  direction                   = "Inbound"',
          '  access                      = "Allow"',
          '  protocol                    = "Tcp"',
          '  destination_port_range      = "3389"',
          '  source_address_prefix       = "10.20.0.0/24"',
          '  destination_address_prefix  = "*"',
          '  resource_group_name         = "rg-net"',
          '  network_security_group_name = "nsg-win-prod"',
          '}',
        ].join('\n'),
        remediationCli:
          'az network nsg rule update --resource-group rg-net --nsg-name nsg-win-prod --name Allow-RDP --source-address-prefixes 10.20.0.0/24',
      },
      {
        id: 'azure-kv-purge',
        title: 'Key Vault Purge Protection Disabled',
        resourceId: '/subscriptions/b49c/resourceGroups/rg-sec/providers/Microsoft.KeyVault/vaults/kv-acme-keys',
        service: 'Azure Key Vault',
        severity: 'medium',
        compliance: ['ISO 27001 A.10.1', 'GDPR Art. 32'],
        summary:
          'Key Vault lacks purge protection, exposing cryptographic keys to irreversible deletion.',
        remediationTerraform: [
          'resource "azurerm_key_vault" "keys" {',
          '  name                     = "kv-acme-keys"',
          '  soft_delete_retention_days = 90',
          '  purge_protection_enabled = true',
          '}',
        ].join('\n'),
        remediationCli:
          'az keyvault update --name kv-acme-keys --resource-group rg-sec --enable-purge-protection true',
      },
    ],
  },
  gcp: {
    provider: 'gcp',
    label: 'Google Cloud (GCP)',
    accountHint: 'demo-platform-gcp (proj-88321)',
    regionLabel: 'us-central1, asia-east1',
    scannedAssets: 116,
    securityScore: 74,
    complianceSummary: 'SOC 2: 76% · ISO 27001: 72% · GDPR: 75%',
    scanStages: [
      'Scanning GCS buckets, VPC firewalls & IAM bindings...',
      'Checking allUsers / allAuthenticatedUsers bucket policies...',
      'Auditing Compute Engine default service account scopes...',
      'Synthesizing AI Terraform & gcloud fix scripts...',
    ],
    findings: [
      {
        id: 'gcp-gcs-public',
        title: 'Public Cloud Storage Bucket Exposed',
        resourceId: 'gs://acme-analytics-dumps',
        service: 'Cloud Storage',
        severity: 'critical',
        compliance: ['SOC2 CC6.1', 'GDPR Art. 32'],
        summary:
          'IAM binding grants roles/storage.objectViewer to allUsers on analytics export objects.',
        remediationTerraform: [
          'resource "google_storage_bucket" "analytics" {',
          '  name                        = "acme-analytics-dumps"',
          '  uniform_bucket_level_access = true',
          '  public_access_prevention    = "enforced"',
          '}',
        ].join('\n'),
        remediationCli:
          'gcloud storage buckets update gs://acme-analytics-dumps --public-access-prevention --uniform-bucket-level-access',
      },
      {
        id: 'gcp-iam-editor',
        title: 'Default Service Account Has Editor Role',
        resourceId: 'projects/demo-platform-gcp/serviceAccounts/88321-compute@developer.gserviceaccount.com',
        service: 'Cloud IAM',
        severity: 'high',
        compliance: ['SOC2 CC6.3', 'ISO 27001 A.9.2'],
        summary:
          'Compute Engine default service account holds broad roles/editor across the entire project.',
        remediationTerraform: [
          'resource "google_project_iam_member" "scoped_runner" {',
          '  project = "demo-platform-gcp"',
          '  role    = "roles/logging.logWriter"',
          '  member  = "serviceAccount:runner-sa@demo-platform-gcp.iam.gserviceaccount.com"',
          '}',
        ].join('\n'),
        remediationCli:
          'gcloud projects remove-iam-policy-binding demo-platform-gcp --member="serviceAccount:88321-compute@developer.gserviceaccount.com" --role="roles/editor"',
      },
      {
        id: 'gcp-fw-ssh',
        title: 'VPC Firewall Allows Open SSH (0.0.0.0/0)',
        resourceId: 'projects/demo-platform-gcp/global/firewalls/default-allow-ssh',
        service: 'VPC Firewall',
        severity: 'medium',
        compliance: ['SOC2 CC6.6', 'ISO 27001 A.13.1.1'],
        summary:
          'Firewall rule permits unrestricted TCP/22 ingress instead of restricting access to IAP.',
        remediationTerraform: [
          'resource "google_compute_firewall" "allow_ssh_iap" {',
          '  name          = "allow-ssh-via-iap"',
          '  network       = "default"',
          '  source_ranges = ["35.235.240.0/20"]',
          '  allow {',
          '    protocol = "tcp"',
          '    ports    = ["22"]',
          '  }',
          '}',
        ].join('\n'),
        remediationCli:
          'gcloud compute firewall-rules update default-allow-ssh --source-ranges=35.235.240.0/20',
      },
    ],
  },
};
