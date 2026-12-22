import assert from 'node:assert/strict';
import type { Request } from 'express';
import {
  getBackgroundJobStatuses,
  registerBackgroundJob,
  runJobNowForTest,
  stopAllBackgroundJobs,
} from '../server/backgroundJobs.ts';
import { sweepBillingState } from '../server/billing.ts';
import { sweepContactSecurityState } from '../server/contactSecurity.ts';
import { sweepEnterpriseSecurityState } from '../server/enterpriseSecurity.ts';
import {
  captureServerError,
  getObservabilityMetrics,
  getSafeClientIp,
  recordHttpMetric,
  redactSensitiveString,
  resetObservabilityForTest,
} from '../server/observability.ts';
import { sweepScanQuotaState } from '../server/scanQuota.ts';
import { sweepThreatIntelCache } from '../server/threatIntel.ts';

function testSecretRedaction() {
  const sample = `Bearer eyJhbGciOiJSUzI1NiJ9.secret cg_live_${'b'.repeat(32)} adm.tok.sig https://x.com?api_key=abc123`;
  const redacted = redactSensitiveString(sample);
  assert.equal(redacted.includes('eyJhbGciOiJSUzI1NiJ9'), false);
  assert.equal(redacted.includes(`cg_live_${'b'.repeat(32)}`), false);
  assert.equal(redacted.includes('adm.tok.sig'), false);
  assert.equal(redacted.includes('abc123'), false);
}

function testCloudflareClientIpResolution() {
  const prev = process.env.CLOUDFLARE_PROXY_ENABLED;
  const fakeReq = (cfHeader?: string) =>
    ({
      headers: cfHeader ? { 'cf-connecting-ip': cfHeader } : {},
      ip: '10.0.0.2',
      socket: { remoteAddress: '10.0.0.2' },
    }) as unknown as Request;

  // Disabled: ignores spoofable CF-Connecting-IP
  delete process.env.CLOUDFLARE_PROXY_ENABLED;
  assert.equal(getSafeClientIp(fakeReq('203.0.113.9')), '10.0.0.2');

  // Enabled: accepts valid IPv4/IPv6 and rejects invalid junk
  process.env.CLOUDFLARE_PROXY_ENABLED = 'true';
  assert.equal(getSafeClientIp(fakeReq('203.0.113.9')), '203.0.113.9');
  assert.equal(getSafeClientIp(fakeReq('not-an-ip; drop')), '10.0.0.2');

  if (prev === undefined) delete process.env.CLOUDFLARE_PROXY_ENABLED;
  else process.env.CLOUDFLARE_PROXY_ENABLED = prev;
}

function testMetricsAndErrorDeduplication() {
  resetObservabilityForTest();
  for (const ms of [10, 20, 30, 40, 50, 100]) {
    recordHttpMetric({ method: 'GET', path: '/api/health/live', statusCode: 200, durationMs: ms });
  }
  recordHttpMetric({ method: 'POST', path: '/api/scan/url', statusCode: 429, durationMs: 5 });
  recordHttpMetric({ method: 'GET', path: '/api/orgs/org_abc123', statusCode: 500, durationMs: 80 });

  captureServerError({
    requestId: 'req_1',
    method: 'GET',
    path: '/api/orgs/org_abc123',
    statusCode: 500,
    message: 'Database timeout Bearer secretvalue',
  });
  captureServerError({
    requestId: 'req_2',
    method: 'GET',
    path: '/api/orgs/org_xyz999',
    statusCode: 500,
    message: 'Database timeout Bearer secretvalue',
  });

  const snap = getObservabilityMetrics();
  assert.equal(snap.requests.total, 8);
  assert.equal(snap.requests.status2xx, 6);
  assert.equal(snap.requests.status4xx, 1);
  assert.equal(snap.requests.status5xx, 1);
  assert.equal(snap.requests.rateLimited429, 1);
  assert.ok(snap.latencyMs.p50 > 0);
  assert.ok(snap.latencyMs.p95 >= snap.latencyMs.p50);
  assert.equal(snap.recentErrors.length, 1); // deduplicated via route normalization
  assert.equal(snap.recentErrors[0].count, 2);
  assert.equal(snap.recentErrors[0].message.includes('secretvalue'), false);
}

async function testBackgroundJobsAndSweepers() {
  let executed = 0;
  registerBackgroundJob({
    name: 'test_hygiene',
    intervalMs: 60_000,
    handler: () => {
      executed += 1;
      sweepScanQuotaState();
      sweepThreatIntelCache();
      sweepBillingState();
      sweepContactSecurityState();
      sweepEnterpriseSecurityState();
    },
  });
  await runJobNowForTest('test_hygiene');
  assert.equal(executed, 1);
  const statuses = getBackgroundJobStatuses();
  assert.equal(statuses.length, 1);
  assert.equal(statuses[0].runs, 1);
  stopAllBackgroundJobs();
  assert.equal(getBackgroundJobStatuses().length, 0);
}

async function run() {
  testSecretRedaction();
  testCloudflareClientIpResolution();
  testMetricsAndErrorDeduplication();
  await testBackgroundJobsAndSweepers();
  console.log('PASS tests/observabilityAndJobs.test.ts (4/4 test groups)');
}

void run();
