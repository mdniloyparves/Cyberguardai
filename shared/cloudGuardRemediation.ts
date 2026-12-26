import type { CloudGuardProvider } from './cloudGuard';

export type CloudGuardRemediationFormat = 'terraform' | 'cli' | 'policy' | 'rollback';

export type HighSeverityLevel = 'critical' | 'high';

export interface CloudGuardRemediationFinding {
  id: string;
  provider: CloudGuardProvider;
  severity: HighSeverityLevel;
  title: string;
  service: string;
  summary: string;
  defaultResourceId: string;
  resourcePlaceholder: string;
  resourceHint: string;
  controlIds: string[];
  controlCodes: string[];
  estimatedTime: string;
  riskNote: string;
  verificationCommand: (resourceId: string) => string;
  templates: Record<CloudGuardRemediationFormat, (resourceId: string) => string>;
}

export interface GeneratedRemediationArtifact {
  findingId: string;
  format: CloudGuardRemediationFormat;
  filename: string;
  language: 'hcl' | 'bash' | 'json';
  content: string;
  verificationCommand: string;
  dryRunSafe: boolean;
  riskNote: string;
  estimatedTime: string;
}

/**
 * Strips potentially dangerous shell, HCL, JSON, and control characters from a
 * user-supplied cloud resource identifier before interpolating it into templates.
 */
export function sanitizeResourceIdentifier(raw: string, fallback: string): string {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9._:/@-]/g, '').slice(0, 128);
  return cleaned.length >= 2 ? cleaned : fallback;
}

function extractBucketName(resourceId: string, fallback: string): string {
  const cleaned = sanitizeResourceIdentifier(resourceId, fallback);
  if (cleaned.startsWith('arn:aws:s3:::')) {
    return cleaned.slice('arn:aws:s3:::'.length).split('/')[0] || fallback;
  }
  if (cleaned.startsWith('gs://')) {
    return cleaned.slice('gs://'.length).split('/')[0] || fallback;
  }
  return cleaned.split('/').pop() || fallback;
}

function extractLastSegment(resourceId: string, fallback: string): string {
  const cleaned = sanitizeResourceIdentifier(resourceId, fallback);
  const seg = cleaned.split(/[/:]/).filter(Boolean).pop();
  return seg || fallback;
}

function extractAzureResourceGroup(resourceId: string, fallback: string): string {
  const match = resourceId.match(/\/resourceGroups\/([a-zA-Z0-9._-]+)/i);
  return match?.[1] || fallback;
}

function extractGcpProject(resourceId: string, fallback: string): string {
  const match = resourceId.match(/projects\/([a-zA-Z0-9-]+)/);
  return match?.[1] || fallback;
}

function wrapCliDryRun(title: string, commands: string[], verifyCmd: string): string {
  return [
    '#!/usr/bin/env bash',
    `# CloudGuard AI One-Click Remediation: ${title}`,
    '# Safety: DRY_RUN defaults to true. Set DRY_RUN=false only after staging review.',
    'set -euo pipefail',
    'DRY_RUN="${DRY_RUN:-true}"',
    '',
    'run_cmd() {',
    '  if [[ "$DRY_RUN" == "true" ]]; then',
    '    echo "[DRY-RUN] $*"',
    '  else',
    '    echo "[APPLY] $*"',
    '    eval "$@"',
    '  fi',
    '}',
    '',
    ...commands.map((cmd) => `run_cmd '${cmd.replace(/'/g, "'\\''")}'`),
    '',
    'echo "Verification command:"',
    `echo "  ${verifyCmd.replace(/"/g, '\\"')}"`,
  ].join('\n');
}

export const CLOUDGUARD_HIGH_SEVERITY_FINDINGS: readonly CloudGuardRemediationFinding[] = [
  // ---------- AWS ----------
  {
    id: 'aws-s3-public',
    provider: 'aws',
    severity: 'critical',
    title: 'Public S3 Bucket Exposed',
    service: 'Amazon S3',
    summary:
      'S3 bucket permits public read or listing because Public Access Block settings are disabled.',
    defaultResourceId: 'arn:aws:s3:::acme-billing-exports-prod',
    resourcePlaceholder: 'arn:aws:s3:::your-bucket-name',
    resourceHint: 'S3 bucket ARN or bucket name',
    controlIds: ['cis-storage-public', 'soc2-cc6-1-logical'],
    controlCodes: ['CIS-2.1.5', 'CC6.1'],
    estimatedTime: '~2 min',
    riskNote: 'Verify no public static website or CloudFront OAC relies on direct public bucket ACLs.',
    verificationCommand: (res) => {
      const bucket = extractBucketName(res, 'acme-billing-exports-prod');
      return `aws s3api get-public-access-block --bucket ${bucket}`;
    },
    templates: {
      terraform: (res) => {
        const bucket = extractBucketName(res, 'acme-billing-exports-prod');
        return [
          `# Remediates Public S3 Bucket Exposure (${bucket})`,
          'resource "aws_s3_bucket_public_access_block" "remediated_bucket" {',
          `  bucket                  = "${bucket}"`,
          '  block_public_acls       = true',
          '  block_public_policy     = true',
          '  ignore_public_acls      = true',
          '  restrict_public_buckets = true',
          '}',
          '',
          'resource "aws_s3_bucket_ownership_controls" "remediated_ownership" {',
          `  bucket = "${bucket}"`,
          '  rule {',
          '    object_ownership = "BucketOwnerEnforced"',
          '  }',
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const bucket = extractBucketName(res, 'acme-billing-exports-prod');
        return wrapCliDryRun(
          'Block Public S3 Bucket Access',
          [
            `aws s3api put-public-access-block --bucket ${bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`,
            `aws s3api put-bucket-ownership-controls --bucket ${bucket} --ownership-controls Rules=[{ObjectOwnership=BucketOwnerEnforced}]`,
          ],
          `aws s3api get-public-access-block --bucket ${bucket}`,
        );
      },
      policy: (res) => {
        const bucket = extractBucketName(res, 'acme-billing-exports-prod');
        return JSON.stringify(
          {
            Version: '2012-10-17',
            Statement: [
              {
                Sid: 'DenyPublicS3AccessBlockDisable',
                Effect: 'Deny',
                Action: [
                  's3:PutBucketPublicAccessBlock',
                  's3:DeletePublicAccessBlock',
                  's3:PutAccountPublicAccessBlock',
                ],
                Resource: [`arn:aws:s3:::${bucket}`, `arn:aws:s3:::${bucket}/*`],
              },
              {
                Sid: 'DenyInsecureTransport',
                Effect: 'Deny',
                Principal: '*',
                Action: 's3:*',
                Resource: [`arn:aws:s3:::${bucket}`, `arn:aws:s3:::${bucket}/*`],
                Condition: { Bool: { 'aws:SecureTransport': 'false' } },
              },
            ],
          },
          null,
          2,
        );
      },
      rollback: (res) => {
        const bucket = extractBucketName(res, 'acme-billing-exports-prod');
        return [
          '#!/usr/bin/env bash',
          `# Rollback guide for S3 Public Access Block (${bucket})`,
          '# Prefer CloudFront OAC over re-enabling public access.',
          `echo "Review current bucket policy before modifying: aws s3api get-bucket-policy --bucket ${bucket}"`,
          `echo "To relax only ACL checks if approved by security: aws s3api put-public-access-block --bucket ${bucket} --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=true,RestrictPublicBuckets=true"`,
        ].join('\n');
      },
    },
  },
  {
    id: 'aws-iam-admin',
    provider: 'aws',
    severity: 'high',
    title: 'Over-Permissive Wildcard IAM Role',
    service: 'AWS IAM',
    summary:
      'Inline IAM policy grants Action: "*" on Resource: "*", enabling lateral escalation if compromised.',
    defaultResourceId: 'arn:aws:iam::123456789012:role/ci-deploy-worker',
    resourcePlaceholder: 'arn:aws:iam::123456789012:role/your-role-name',
    resourceHint: 'IAM role ARN or role name',
    controlIds: ['cis-iam-least-priv', 'soc2-cc6-3-access-review'],
    controlCodes: ['CIS-1.16', 'CC6.3'],
    estimatedTime: '~4 min',
    riskNote: 'Run IAM Access Analyzer first to confirm required workload actions before removing wildcard policies.',
    verificationCommand: (res) => {
      const role = extractLastSegment(res, 'ci-deploy-worker');
      return `aws iam list-role-policies --role-name ${role}`;
    },
    templates: {
      terraform: (res) => {
        const role = extractLastSegment(res, 'ci-deploy-worker');
        return [
          `# Least-privilege replacement policy for IAM role (${role})`,
          'resource "aws_iam_role_policy" "scoped_workload_policy" {',
          `  name = "${role}-least-priv"`,
          `  role = "${role}"`,
          '  policy = jsonencode({',
          '    Version = "2012-10-17"',
          '    Statement = [{',
          '      Sid      = "ScopedDeploymentActions"',
          '      Effect   = "Allow"',
          '      Action   = ["ecs:UpdateService", "ecs:DescribeServices", "ecr:GetAuthorizationToken"]',
          '      Resource = "*"',
          '      Condition = {',
          '        Bool = { "aws:SecureTransport" = "true" }',
          '      }',
          '    }]',
          '  })',
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const role = extractLastSegment(res, 'ci-deploy-worker');
        return wrapCliDryRun(
          'Replace Wildcard IAM Policy',
          [
            `aws iam list-role-policies --role-name ${role}`,
            `aws iam put-role-policy --role-name ${role} --policy-name ${role}-scoped --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ecs:DescribeServices","ecr:GetAuthorizationToken"],"Resource":"*"}]}'`,
            `aws iam delete-role-policy --role-name ${role} --policy-name LegacyFullAdminAccess`,
          ],
          `aws iam list-role-policies --role-name ${role}`,
        );
      },
      policy: (res) => {
        const role = extractLastSegment(res, 'ci-deploy-worker');
        return JSON.stringify(
          {
            Version: '2012-10-17',
            Statement: [
              {
                Sid: 'DenyWildcardAdminPolicyAttachment',
                Effect: 'Deny',
                Action: ['iam:PutRolePolicy', 'iam:AttachRolePolicy'],
                Resource: `arn:aws:iam::*:role/${role}`,
                Condition: {
                  ArnEquals: {
                    'iam:PolicyARN': 'arn:aws:iam::aws:policy/AdministratorAccess',
                  },
                },
              },
            ],
          },
          null,
          2,
        );
      },
      rollback: (res) => {
        const role = extractLastSegment(res, 'ci-deploy-worker');
        return [
          '#!/usr/bin/env bash',
          `# Rollback note for IAM role (${role})`,
          '# Export existing inline policy JSON before deleting so you can restore scoped statements if needed.',
          `echo "Check CloudTrail for AccessDenied events on role ${role} and add only explicit missing actions."`,
        ].join('\n');
      },
    },
  },
  {
    id: 'aws-rds-unencrypted',
    provider: 'aws',
    severity: 'high',
    title: 'Unencrypted RDS Database Instance',
    service: 'Amazon RDS',
    summary:
      'Relational database storage is unencrypted at rest, failing CIS encryption and data-protection mandates.',
    defaultResourceId: 'arn:aws:rds:us-east-1:123456789012:db:orders-replica',
    resourcePlaceholder: 'arn:aws:rds:region:account:db:db-identifier',
    resourceHint: 'RDS DB instance ARN or identifier',
    controlIds: ['cis-enc-at-rest'],
    controlCodes: ['CIS-2.3.1'],
    estimatedTime: '~15 min',
    riskNote: 'Existing unencrypted RDS instances require snapshot copy + KMS encryption + restore during a maintenance window.',
    verificationCommand: (res) => {
      const dbId = extractLastSegment(res, 'orders-replica');
      return `aws rds describe-db-instances --db-instance-identifier ${dbId} --query "DBInstances[0].StorageEncrypted"`;
    },
    templates: {
      terraform: (res) => {
        const dbId = extractLastSegment(res, 'orders-replica');
        return [
          `# KMS-encrypted RDS configuration (${dbId})`,
          'resource "aws_kms_key" "rds_cmk" {',
          `  description         = "KMS key for ${dbId}"`,
          '  enable_key_rotation = true',
          '}',
          '',
          'resource "aws_db_instance" "encrypted_db" {',
          `  identifier        = "${dbId}-encrypted"`,
          '  storage_encrypted = true',
          '  kms_key_id        = aws_kms_key.rds_cmk.arn',
          '  snapshot_identifier = "${dbId}-encrypted-snap"',
          '  apply_immediately = false',
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const dbId = extractLastSegment(res, 'orders-replica');
        return wrapCliDryRun(
          'Snapshot and Encrypt RDS Instance',
          [
            `aws rds create-db-snapshot --db-instance-identifier ${dbId} --db-snapshot-identifier ${dbId}-pre-encrypt`,
            `aws rds copy-db-snapshot --source-db-snapshot-identifier ${dbId}-pre-encrypt --target-db-snapshot-identifier ${dbId}-encrypted-snap --kms-key-id alias/aws/rds`,
          ],
          `aws rds describe-db-instances --db-instance-identifier ${dbId} --query "DBInstances[0].StorageEncrypted"`,
        );
      },
      policy: (res) => {
        const dbId = extractLastSegment(res, 'orders-replica');
        return JSON.stringify(
          {
            Version: '2012-10-17',
            Statement: [
              {
                Sid: 'DenyUnencryptedRDSCreate',
                Effect: 'Deny',
                Action: 'rds:CreateDBInstance',
                Resource: `arn:aws:rds:*:*:db:${dbId}*`,
                Condition: { Bool: { 'rds:StorageEncrypted': 'false' } },
              },
            ],
          },
          null,
          2,
        );
      },
      rollback: (res) => {
        const dbId = extractLastSegment(res, 'orders-replica');
        return [
          '#!/usr/bin/env bash',
          `# Rollback note for RDS encryption migration (${dbId})`,
          `echo "Original unencrypted instance ${dbId} remains untouched during snapshot copy."`,
          `echo "Revert application connection string to ${dbId} if post-cutover verification fails."`,
        ].join('\n');
      },
    },
  },

  // ---------- Azure ----------
  {
    id: 'azure-blob-public',
    provider: 'azure',
    severity: 'critical',
    title: 'Anonymous Blob Container Enabled',
    service: 'Azure Storage',
    summary:
      'Storage account allows unauthenticated anonymous reads across public blob containers.',
    defaultResourceId:
      '/subscriptions/b49c/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/acmebilling',
    resourcePlaceholder: '/subscriptions/.../storageAccounts/youraccount',
    resourceHint: 'Azure Storage Account resource ID or name',
    controlIds: ['cis-storage-public', 'soc2-cc6-1-logical'],
    controlCodes: ['CIS-2.1.5', 'CC6.1'],
    estimatedTime: '~2 min',
    riskNote: 'Confirm external clients authenticate via SAS tokens or Entra ID before disabling anonymous access.',
    verificationCommand: (res) => {
      const account = extractLastSegment(res, 'acmebilling');
      const rg = extractAzureResourceGroup(res, 'rg-prod');
      return `az storage account show --name ${account} --resource-group ${rg} --query allowBlobPublicAccess`;
    },
    templates: {
      terraform: (res) => {
        const account = extractLastSegment(res, 'acmebilling');
        const rg = extractAzureResourceGroup(res, 'rg-prod');
        return [
          `# Lock down Azure Storage Account (${account})`,
          'resource "azurerm_storage_account" "remediated_storage" {',
          `  name                            = "${account}"`,
          `  resource_group_name             = "${rg}"`,
          '  allow_nested_items_to_be_public = false',
          '  min_tls_version                 = "TLS1_2"',
          '  https_traffic_only_enabled      = true',
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const account = extractLastSegment(res, 'acmebilling');
        const rg = extractAzureResourceGroup(res, 'rg-prod');
        return wrapCliDryRun(
          'Disable Azure Anonymous Blob Access',
          [
            `az storage account update --name ${account} --resource-group ${rg} --allow-blob-public-access false --min-tls-version TLS1_2 --https-only true`,
          ],
          `az storage account show --name ${account} --resource-group ${rg} --query allowBlobPublicAccess`,
        );
      },
      policy: (res) => {
        const account = extractLastSegment(res, 'acmebilling');
        return JSON.stringify(
          {
            properties: {
              displayName: `Deny Public Blob Access (${account})`,
              mode: 'Indexed',
              policyRule: {
                if: {
                  allOf: [
                    { field: 'type', equals: 'Microsoft.Storage/storageAccounts' },
                    { field: 'Microsoft.Storage/storageAccounts/allowBlobPublicAccess', equals: true },
                  ],
                },
                then: { effect: 'deny' },
              },
            },
          },
          null,
          2,
        );
      },
      rollback: (res) => {
        const account = extractLastSegment(res, 'acmebilling');
        const rg = extractAzureResourceGroup(res, 'rg-prod');
        return [
          '#!/usr/bin/env bash',
          `# Rollback note for Azure Storage (${account})`,
          '# Prefer time-bound SAS tokens or Azure Front Door private link instead of public containers.',
          `echo "Emergency rollback command (approval required): az storage account update --name ${account} --resource-group ${rg} --allow-blob-public-access true"`,
        ].join('\n');
      },
    },
  },
  {
    id: 'azure-nsg-rdp',
    provider: 'azure',
    severity: 'high',
    title: 'NSG Exposes RDP Port 3389 Globally',
    service: 'Network Security Group',
    summary:
      'Inbound NSG rule permits TCP/3389 from 0.0.0.0/0, exposing administrative endpoints to brute-force scans.',
    defaultResourceId:
      '/subscriptions/b49c/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-win-prod',
    resourcePlaceholder: '/subscriptions/.../networkSecurityGroups/your-nsg',
    resourceHint: 'Azure NSG resource ID or name',
    controlIds: ['cis-net-admin-ports', 'soc2-cc6-6-boundary'],
    controlCodes: ['CIS-5.2', 'CC6.6'],
    estimatedTime: '~3 min',
    riskNote: 'Ensure Azure Bastion or corporate VPN subnet (e.g., 10.20.0.0/24) is active before locking down ingress.',
    verificationCommand: (res) => {
      const nsg = extractLastSegment(res, 'nsg-win-prod');
      const rg = extractAzureResourceGroup(res, 'rg-net');
      return `az network nsg rule list --resource-group ${rg} --nsg-name ${nsg} --output table`;
    },
    templates: {
      terraform: (res) => {
        const nsg = extractLastSegment(res, 'nsg-win-prod');
        const rg = extractAzureResourceGroup(res, 'rg-net');
        return [
          `# Restrict RDP 3389 to internal Bastion subnet (${nsg})`,
          'resource "azurerm_network_security_rule" "allow_rdp_bastion" {',
          '  name                        = "Allow-RDP-Bastion"',
          '  priority                    = 110',
          '  direction                   = "Inbound"',
          '  access                      = "Allow"',
          '  protocol                    = "Tcp"',
          '  destination_port_range      = "3389"',
          '  source_address_prefix       = "10.20.0.0/24"',
          '  destination_address_prefix  = "*"',
          `  resource_group_name         = "${rg}"`,
          `  network_security_group_name = "${nsg}"`,
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const nsg = extractLastSegment(res, 'nsg-win-prod');
        const rg = extractAzureResourceGroup(res, 'rg-net');
        return wrapCliDryRun(
          'Restrict Azure NSG RDP Port 3389',
          [
            `az network nsg rule update --resource-group ${rg} --nsg-name ${nsg} --name Allow-RDP --source-address-prefixes 10.20.0.0/24`,
          ],
          `az network nsg rule list --resource-group ${rg} --nsg-name ${nsg} --output table`,
        );
      },
      policy: (res) => {
        const nsg = extractLastSegment(res, 'nsg-win-prod');
        return JSON.stringify(
          {
            properties: {
              displayName: `Audit Global RDP Ingress (${nsg})`,
              mode: 'All',
              policyRule: {
                if: {
                  allOf: [
                    { field: 'type', equals: 'Microsoft.Network/networkSecurityGroups/securityRules' },
                    { field: 'Microsoft.Network/networkSecurityGroups/securityRules/destinationPortRange', equals: '3389' },
                    { field: 'Microsoft.Network/networkSecurityGroups/securityRules/sourceAddressPrefix', in: ['*', 'Internet', '0.0.0.0/0'] },
                  ],
                },
                then: { effect: 'deny' },
              },
            },
          },
          null,
          2,
        );
      },
      rollback: (res) => {
        const nsg = extractLastSegment(res, 'nsg-win-prod');
        const rg = extractAzureResourceGroup(res, 'rg-net');
        return [
          '#!/usr/bin/env bash',
          `# Rollback note for NSG (${nsg})`,
          '# Use Azure Serial Console or temporary JIT access rather than 0.0.0.0/0.',
          `echo "Add approved admin CIDR if locked out: az network nsg rule update --resource-group ${rg} --nsg-name ${nsg} --name Allow-RDP --source-address-prefixes 10.20.0.0/24 <YOUR_VPN_CIDR>"`,
        ].join('\n');
      },
    },
  },
  {
    id: 'azure-rbac-owner',
    provider: 'azure',
    severity: 'high',
    title: 'Excessive RBAC Owner Assignment',
    service: 'Entra ID / RBAC',
    summary:
      'Workload service principal holds permanent Owner role across subscription instead of scoped Contributor/Reader.',
    defaultResourceId: '/subscriptions/b49c-88e2-prod',
    resourcePlaceholder: '/subscriptions/your-subscription-id',
    resourceHint: 'Azure subscription scope',
    controlIds: ['cis-iam-least-priv', 'soc2-cc6-3-access-review'],
    controlCodes: ['CIS-1.16', 'CC6.3'],
    estimatedTime: '~5 min',
    riskNote: 'Verify pipeline deployments do not require roleAssignments/write before removing permanent Owner.',
    verificationCommand: (res) => {
      const sub = sanitizeResourceIdentifier(res, '/subscriptions/b49c-88e2-prod');
      return `az role assignment list --scope ${sub} --role Owner --output table`;
    },
    templates: {
      terraform: (res) => {
        const sub = sanitizeResourceIdentifier(res, '/subscriptions/b49c-88e2-prod');
        return [
          `# Replace permanent Owner assignment on ${sub}`,
          'resource "azurerm_role_assignment" "scoped_reader" {',
          `  scope                = "${sub}"`,
          '  role_definition_name = "Security Reader"',
          '  principal_id         = "<SERVICE_PRINCIPAL_OBJECT_ID>"',
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const sub = sanitizeResourceIdentifier(res, '/subscriptions/b49c-88e2-prod');
        return wrapCliDryRun(
          'Review and Downgrade Azure RBAC Owner',
          [
            `az role assignment list --scope ${sub} --role Owner --output table`,
            `az role assignment create --scope ${sub} --role "Reader" --assignee "<SERVICE_PRINCIPAL_OBJECT_ID>"`,
          ],
          `az role assignment list --scope ${sub} --role Owner --output table`,
        );
      },
      policy: (res) =>
        JSON.stringify(
          {
            properties: {
              displayName: `Limit Subscription Owner Assignments (${extractLastSegment(res, 'prod')})`,
              mode: 'All',
              policyRule: {
                if: {
                  allOf: [
                    { field: 'type', equals: 'Microsoft.Authorization/roleAssignments' },
                    { field: 'Microsoft.Authorization/roleAssignments/roleDefinitionId', contains: '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' },
                  ],
                },
                then: { effect: 'audit' },
              },
            },
          },
          null,
          2,
        ),
      rollback: (res) => {
        const sub = sanitizeResourceIdentifier(res, '/subscriptions/b49c-88e2-prod');
        return [
          '#!/usr/bin/env bash',
          `# Rollback note for Azure RBAC (${sub})`,
          'echo "Prefer Entra ID Privileged Identity Management (PIM) time-boxed elevation over permanent Owner."',
        ].join('\n');
      },
    },
  },

  // ---------- GCP ----------
  {
    id: 'gcp-gcs-public',
    provider: 'gcp',
    severity: 'critical',
    title: 'Public Cloud Storage Bucket Exposed',
    service: 'Cloud Storage',
    summary:
      'GCS bucket IAM binding grants object viewer access to allUsers without Public Access Prevention.',
    defaultResourceId: 'gs://acme-analytics-dumps',
    resourcePlaceholder: 'gs://your-bucket-name',
    resourceHint: 'GCS bucket URI or name',
    controlIds: ['cis-storage-public', 'soc2-cc6-1-logical'],
    controlCodes: ['CIS-2.1.5', 'CC6.1'],
    estimatedTime: '~2 min',
    riskNote: 'Confirm public assets are served via Cloud CDN signed URLs before enforcing public_access_prevention.',
    verificationCommand: (res) => {
      const bucket = extractBucketName(res, 'acme-analytics-dumps');
      return `gcloud storage buckets describe gs://${bucket} --format="value(publicAccessPrevention,iamConfiguration.uniformBucketLevelAccess.enabled)"`;
    },
    templates: {
      terraform: (res) => {
        const bucket = extractBucketName(res, 'acme-analytics-dumps');
        return [
          `# Enforce Public Access Prevention on GCS bucket (${bucket})`,
          'resource "google_storage_bucket" "remediated_gcs" {',
          `  name                        = "${bucket}"`,
          '  location                    = "US"',
          '  uniform_bucket_level_access = true',
          '  public_access_prevention    = "enforced"',
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const bucket = extractBucketName(res, 'acme-analytics-dumps');
        return wrapCliDryRun(
          'Lock Down Public GCS Bucket',
          [
            `gcloud storage buckets update gs://${bucket} --public-access-prevention --uniform-bucket-level-access`,
            `gcloud storage buckets remove-iam-policy-binding gs://${bucket} --member=allUsers --role=roles/storage.objectViewer`,
          ],
          `gcloud storage buckets describe gs://${bucket} --format="value(publicAccessPrevention)"`,
        );
      },
      policy: (res) => {
        const bucket = extractBucketName(res, 'acme-analytics-dumps');
        return JSON.stringify(
          {
            constraint: 'constraints/storage.publicAccessPrevention',
            spec: {
              inheritFromParent: false,
              rules: [{ enforce: true }],
              note: `Enforced across ${bucket}`,
            },
          },
          null,
          2,
        );
      },
      rollback: (res) => {
        const bucket = extractBucketName(res, 'acme-analytics-dumps');
        return [
          '#!/usr/bin/env bash',
          `# Rollback note for GCS bucket (${bucket})`,
          '# Use signed URLs instead of restoring allUsers access.',
          `echo "Check current IAM policy: gcloud storage buckets get-iam-policy gs://${bucket}"`,
        ].join('\n');
      },
    },
  },
  {
    id: 'gcp-iam-editor',
    provider: 'gcp',
    severity: 'high',
    title: 'Default Service Account Has Editor Role',
    service: 'Cloud IAM',
    summary:
      'Compute Engine default service account retains broad roles/editor permissions across the project.',
    defaultResourceId:
      'projects/demo-platform-gcp/serviceAccounts/88321-compute@developer.gserviceaccount.com',
    resourcePlaceholder: 'projects/your-project/serviceAccounts/sa@...',
    resourceHint: 'GCP service account email or resource path',
    controlIds: ['cis-iam-least-priv'],
    controlCodes: ['CIS-1.16'],
    estimatedTime: '~5 min',
    riskNote: 'Verify VM workloads run with dedicated least-privilege service accounts before revoking roles/editor.',
    verificationCommand: (res) => {
      const project = extractGcpProject(res, 'demo-platform-gcp');
      return `gcloud projects get-iam-policy ${project} --flatten="bindings[].members" --filter="bindings.role:roles/editor" --format="table(bindings.members)"`;
    },
    templates: {
      terraform: (res) => {
        const project = extractGcpProject(res, 'demo-platform-gcp');
        return [
          `# Dedicated least-privilege service account for ${project}`,
          'resource "google_service_account" "scoped_runner" {',
          '  account_id   = "cloudguard-scoped-runner"',
          `  project      = "${project}"`,
          '  display_name = "Scoped Compute Runner"',
          '}',
          '',
          'resource "google_project_iam_member" "log_writer" {',
          `  project = "${project}"`,
          '  role    = "roles/logging.logWriter"',
          '  member  = "serviceAccount:${google_service_account.scoped_runner.email}"',
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const project = extractGcpProject(res, 'demo-platform-gcp');
        const sa = extractLastSegment(res, '88321-compute@developer.gserviceaccount.com');
        return wrapCliDryRun(
          'Revoke Broad Editor Binding on Default SA',
          [
            `gcloud projects remove-iam-policy-binding ${project} --member="serviceAccount:${sa}" --role="roles/editor"`,
            `gcloud projects add-iam-policy-binding ${project} --member="serviceAccount:${sa}" --role="roles/logging.logWriter"`,
          ],
          `gcloud projects get-iam-policy ${project} --flatten="bindings[].members" --filter="bindings.role:roles/editor"`,
        );
      },
      policy: (res) => {
        const project = extractGcpProject(res, 'demo-platform-gcp');
        return JSON.stringify(
          {
            constraint: 'constraints/iam.automaticIamGrantsForDefaultServiceAccounts',
            spec: {
              rules: [{ enforce: true }],
              note: `Blocks automatic Editor grant in ${project}`,
            },
          },
          null,
          2,
        );
      },
      rollback: (res) => {
        const project = extractGcpProject(res, 'demo-platform-gcp');
        const sa = extractLastSegment(res, '88321-compute@developer.gserviceaccount.com');
        return [
          '#!/usr/bin/env bash',
          `# Rollback note for GCP default SA (${sa})`,
          `echo "Prefer adding only missing granular roles instead of restoring roles/editor on ${project}."`,
        ].join('\n');
      },
    },
  },
  {
    id: 'gcp-fw-ssh',
    provider: 'gcp',
    severity: 'high',
    title: 'VPC Firewall Allows Open SSH (0.0.0.0/0)',
    service: 'VPC Firewall',
    summary:
      'Firewall rule allows unrestricted TCP/22 ingress from the entire internet instead of Identity-Aware Proxy (IAP).',
    defaultResourceId: 'projects/demo-platform-gcp/global/firewalls/default-allow-ssh',
    resourcePlaceholder: 'projects/your-project/global/firewalls/rule-name',
    resourceHint: 'GCP firewall rule resource path or name',
    controlIds: ['cis-net-admin-ports'],
    controlCodes: ['CIS-5.2'],
    estimatedTime: '~2 min',
    riskNote: 'Confirm IAP TCP forwarding (35.235.240.0/20) is permitted and authorized users have roles/iap.tunnelResourceAccessor.',
    verificationCommand: (res) => {
      const rule = extractLastSegment(res, 'default-allow-ssh');
      const project = extractGcpProject(res, 'demo-platform-gcp');
      return `gcloud compute firewall-rules describe ${rule} --project ${project} --format="value(sourceRanges)"`;
    },
    templates: {
      terraform: (res) => {
        const rule = extractLastSegment(res, 'default-allow-ssh');
        return [
          `# Restrict SSH rule (${rule}) to Google IAP range only`,
          'resource "google_compute_firewall" "ssh_iap_only" {',
          `  name          = "${rule}"`,
          '  network       = "default"',
          '  source_ranges = ["35.235.240.0/20"]',
          '  allow {',
          '    protocol = "tcp"',
          '    ports    = ["22"]',
          '  }',
          '}',
        ].join('\n');
      },
      cli: (res) => {
        const rule = extractLastSegment(res, 'default-allow-ssh');
        const project = extractGcpProject(res, 'demo-platform-gcp');
        return wrapCliDryRun(
          'Restrict GCP SSH Firewall to IAP Range',
          [
            `gcloud compute firewall-rules update ${rule} --project ${project} --source-ranges=35.235.240.0/20`,
          ],
          `gcloud compute firewall-rules describe ${rule} --project ${project} --format="value(sourceRanges)"`,
        );
      },
      policy: (res) => {
        const rule = extractLastSegment(res, 'default-allow-ssh');
        return JSON.stringify(
          {
            constraint: 'constraints/compute.restrictVpcPeering',
            recommendation: `Enforce IAP-only ingress (35.235.240.0/20) for firewall rule ${rule}`,
          },
          null,
          2,
        );
      },
      rollback: (res) => {
        const rule = extractLastSegment(res, 'default-allow-ssh');
        const project = extractGcpProject(res, 'demo-platform-gcp');
        return [
          '#!/usr/bin/env bash',
          `# Rollback note for GCP firewall (${rule})`,
          `echo "Use temporary VPN CIDR instead of 0.0.0.0/0 on rule ${rule} in project ${project}."`,
        ].join('\n');
      },
    },
  },
];

export function getRemediationFormatMeta(format: CloudGuardRemediationFormat): {
  label: string;
  extension: string;
  language: 'hcl' | 'bash' | 'json';
  mimeType: string;
} {
  if (format === 'terraform') {
    return { label: 'Terraform (.tf)', extension: 'tf', language: 'hcl', mimeType: 'text/plain;charset=utf-8' };
  }
  if (format === 'cli') {
    return { label: 'Dry-Run CLI (.sh)', extension: 'sh', language: 'bash', mimeType: 'text/x-shellscript;charset=utf-8' };
  }
  if (format === 'policy') {
    return { label: 'Guardrail Policy (.json)', extension: 'json', language: 'json', mimeType: 'application/json;charset=utf-8' };
  }
  return { label: 'Rollback (.sh)', extension: 'sh', language: 'bash', mimeType: 'text/x-shellscript;charset=utf-8' };
}

export function generateRemediationScript(
  finding: CloudGuardRemediationFinding,
  format: CloudGuardRemediationFormat,
  customResourceId?: string,
): GeneratedRemediationArtifact {
  const target = sanitizeResourceIdentifier(customResourceId || '', finding.defaultResourceId);
  const meta = getRemediationFormatMeta(format);
  return {
    findingId: finding.id,
    format,
    filename: `remediate-${finding.id}.${meta.extension}`,
    language: meta.language,
    content: finding.templates[format](target),
    verificationCommand: finding.verificationCommand(target),
    dryRunSafe: format !== 'rollback',
    riskNote: finding.riskNote,
    estimatedTime: finding.estimatedTime,
  };
}

export function generateBatchRemediationBundle(
  findings: readonly CloudGuardRemediationFinding[],
  format: CloudGuardRemediationFormat,
  resourceOverrides: Record<string, string> = {},
): { filename: string; content: string; count: number; mimeType: string } {
  const meta = getRemediationFormatMeta(format);

  if (format === 'policy') {
    const bundle = {
      generator: 'CloudGuard AI Remediation Playbook',
      generatedAt: new Date().toISOString(),
      findingCount: findings.length,
      policies: findings.map((f) => {
        const target = sanitizeResourceIdentifier(resourceOverrides[f.id] || '', f.defaultResourceId);
        return {
          findingId: f.id,
          provider: f.provider,
          severity: f.severity,
          title: f.title,
          controlCodes: f.controlCodes,
          policy: JSON.parse(f.templates.policy(target)) as unknown,
        };
      }),
    };
    return {
      filename: `cloudguard-batch-policies.json`,
      content: JSON.stringify(bundle, null, 2),
      count: findings.length,
      mimeType: meta.mimeType,
    };
  }

  if (format === 'cli') {
    const header = [
      '#!/usr/bin/env bash',
      '# CloudGuard AI Batch Remediation Playbook',
      `# Findings included: ${findings.length}`,
      '# Safety: DRY_RUN defaults to true. Review every command before setting DRY_RUN=false.',
      'set -euo pipefail',
      'DRY_RUN="${DRY_RUN:-true}"',
      '',
    ].join('\n');

    const body = findings
      .map((f, idx) => {
        const target = sanitizeResourceIdentifier(resourceOverrides[f.id] || '', f.defaultResourceId);
        const script = f.templates.cli(target).replace(/^#!\/usr\/bin\/env bash\n/, '');
        return `# ===== [${idx + 1}/${findings.length}] ${f.severity.toUpperCase()} · ${f.provider.toUpperCase()} · ${f.title} =====\n${script}`;
      })
      .join('\n\n');

    return {
      filename: 'cloudguard-batch-remediation.sh',
      content: `${header}\n${body}\n`,
      count: findings.length,
      mimeType: meta.mimeType,
    };
  }

  if (format === 'terraform') {
    const header = [
      '# CloudGuard AI Batch Remediation Terraform Bundle',
      `# Findings included: ${findings.length}`,
      '# Run `terraform plan` in staging before applying to production.',
      '',
    ].join('\n');

    const body = findings
      .map((f, idx) => {
        const target = sanitizeResourceIdentifier(resourceOverrides[f.id] || '', f.defaultResourceId);
        return `# ===== [${idx + 1}/${findings.length}] ${f.severity.toUpperCase()} · ${f.provider.toUpperCase()} · ${f.title} =====\n${f.templates.terraform(target)}`;
      })
      .join('\n\n');

    return {
      filename: 'cloudguard-batch-remediation.tf',
      content: `${header}\n${body}\n`,
      count: findings.length,
      mimeType: meta.mimeType,
    };
  }

  const header = [
    '#!/usr/bin/env bash',
    '# CloudGuard AI Batch Rollback Guide',
    `# Findings included: ${findings.length}`,
    '',
  ].join('\n');
  const body = findings
    .map((f, idx) => {
      const target = sanitizeResourceIdentifier(resourceOverrides[f.id] || '', f.defaultResourceId);
      const script = f.templates.rollback(target).replace(/^#!\/usr\/bin\/env bash\n/, '');
      return `# ===== [${idx + 1}/${findings.length}] ${f.provider.toUpperCase()} · ${f.title} =====\n${script}`;
    })
    .join('\n\n');

  return {
    filename: 'cloudguard-batch-rollback.sh',
    content: `${header}\n${body}\n`,
    count: findings.length,
    mimeType: meta.mimeType,
  };
}
