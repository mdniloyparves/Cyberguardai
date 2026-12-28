import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  SAMPLE_VULNERABLE_TERRAFORM,
  computeEnterpriseComplianceReadiness,
  computeSideBySideLines,
  getInsecureConfigSnippet,
  scanIaCConfigText,
  validateAwsReadOnlyRoleArn,
  validateAzureOnboardingInput,
  validateGcpOnboardingInput,
} from '../shared/cloudGuardEnterprise.ts';
import {
  buildDefaultComplianceState,
  makeComplianceKey,
} from '../shared/cloudGuardCompliance.ts';
import { CLOUDGUARD_HIGH_SEVERITY_FINDINGS } from '../shared/cloudGuardRemediation.ts';

describe('CloudGuard enterprise onboarding validators', () => {
  it('accepts valid AWS Read-Only IAM Role ARN and rejects malformed ARNs', () => {
    const valid = validateAwsReadOnlyRoleArn('arn:aws:iam::123456789012:role/CloudGuardReadOnly');
    assert.equal(valid.valid, true);
    assert.equal(valid.accountId, '123456789012');
    assert.equal(valid.roleName, 'CloudGuardReadOnly');

    assert.equal(validateAwsReadOnlyRoleArn('').valid, false);
    assert.equal(validateAwsReadOnlyRoleArn('arn:aws:iam::12345:role/Bad').valid, false);
    assert.equal(validateAwsReadOnlyRoleArn('arn:aws:s3:::my-bucket').valid, false);
  });

  it('validates Azure tenant/subscription/client UUID metadata', () => {
    const ok = validateAzureOnboardingInput({
      tenantId: '11111111-1111-4111-8111-111111111111',
      subscriptionId: '22222222-2222-4222-8222-222222222222',
      clientId: '33333333-3333-4333-8333-333333333333',
    });
    assert.equal(ok.valid, true);

    const bad = validateAzureOnboardingInput({
      tenantId: 'not-a-uuid',
      subscriptionId: '22222222-2222-4222-8222-222222222222',
      clientId: '33333333-3333-4333-8333-333333333333',
    });
    assert.equal(bad.valid, false);
  });

  it('validates GCP Project ID and service account email without private keys', () => {
    const ok = validateGcpOnboardingInput({
      projectId: 'acme-prod-sec-01',
      serviceAccountEmail: 'cloudguard-reader@acme-prod-sec-01.iam.gserviceaccount.com',
    });
    assert.equal(ok.valid, true);

    assert.equal(
      validateGcpOnboardingInput({
        projectId: 'BAD',
        serviceAccountEmail: 'cloudguard-reader@acme-prod-sec-01.iam.gserviceaccount.com',
      }).valid,
      false,
    );
    assert.equal(
      validateGcpOnboardingInput({
        projectId: 'acme-prod-sec-01',
        serviceAccountEmail: 'admin@gmail.com',
      }).valid,
      false,
    );
  });
});

describe('CloudGuard static IaC scanner', () => {
  it('detects public S3, IAM wildcard, open SSH, and unencrypted RDS in sample Terraform', () => {
    const result = scanIaCConfigText('main.tf', SAMPLE_VULNERABLE_TERRAFORM);
    assert.equal(result.provider, 'aws');
    assert.equal(result.fileType, 'terraform');
    const ids = result.findings.map((f) => f.id);
    assert.ok(ids.includes('iac-public-storage'));
    assert.ok(ids.includes('iac-iam-wildcard'));
    assert.ok(ids.includes('iac-open-admin-port'));
    assert.ok(ids.includes('iac-unencrypted-db'));
    assert.ok(result.securityScore < 50);
  });

  it('redacts hardcoded credentials and never echoes plaintext keys', () => {
    const fakeKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const tf = `provider "aws" {\n  access_key = "${fakeKey}"\n}\n`;
    const result = scanIaCConfigText('secrets.tf', tf);
    assert.equal(result.secretsRedacted, 1);
    const finding = result.findings.find((f) => f.id === 'iac-hardcoded-secret');
    assert.ok(finding);
    assert.ok(!finding.insecureSnippet.includes(fakeKey));
    assert.ok(!finding.hardenedTerraform.includes(fakeKey));
    assert.ok(finding.insecureSnippet.includes('[REDACTED]'));
  });
});

describe('CloudGuard 4-framework compliance readiness', () => {
  it('computes CIS, SOC2, ISO 27001, and GDPR meters and updates when a control flips to pass', () => {
    const state = buildDefaultComplianceState();
    const initial = computeEnterpriseComplianceReadiness(state);
    assert.deepEqual(
      initial.map((m) => m.id),
      ['cis', 'soc2', 'iso27001', 'gdpr'],
    );
    for (const meter of initial) {
      assert.ok(meter.percentage >= 0 && meter.percentage <= 100);
      assert.ok(meter.applicable > 0);
    }

    const updated = {
      ...state,
      [makeComplianceKey('cis-storage-public', 'aws')]: 'fail' as const,
    };
    const withFail = computeEnterpriseComplianceReadiness(updated);
    const withPass = computeEnterpriseComplianceReadiness({
      ...updated,
      [makeComplianceKey('cis-storage-public', 'aws')]: 'pass' as const,
    });

    const failCis = withFail.find((m) => m.id === 'cis')!;
    const passCis = withPass.find((m) => m.id === 'cis')!;
    assert.ok(passCis.passed > failCis.passed);
    assert.ok(passCis.percentage >= failCis.percentage);
  });
});

describe('CloudGuard side-by-side remediation diff helpers', () => {
  it('provides insecure config snippets and paired diff rows for all high-severity findings', () => {
    for (const finding of CLOUDGUARD_HIGH_SEVERITY_FINDINGS) {
      const before = getInsecureConfigSnippet(finding.id, finding.defaultResourceId);
      assert.ok(before.length > 20, `expected snippet for ${finding.id}`);
      assert.ok(!before.includes('# Insecure configuration detected'), `expected explicit snippet for ${finding.id}`);
      const after = finding.templates.terraform(finding.defaultResourceId);
      const rows = computeSideBySideLines(before, after);
      assert.ok(rows.length > 0);
      assert.ok(rows.some((r) => r.status === 'changed'));
    }
  });
});
