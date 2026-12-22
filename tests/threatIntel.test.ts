import assert from 'node:assert/strict';
import {
  classifyThreatIndicator,
  clearThreatIntelCacheForTest,
  isPrivateOrReservedIp,
  isSafePublicHttpsUrl,
  lookupThreatIndicator,
} from '../server/threatIntel.ts';

function testSsrfAndPrivateIpBlocking() {
  // Private / reserved IPs blocked
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('10.0.0.5'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.10'), true);
  assert.equal(isPrivateOrReservedIp('172.16.0.1'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('198.51.100.42'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);

  // Public IPs allowed
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);

  // Provider endpoint URL SSRF guard
  assert.equal(isSafePublicHttpsUrl('http://api.example.com/v1'), false);
  assert.equal(isSafePublicHttpsUrl('https://127.0.0.1/api'), false);
  assert.equal(isSafePublicHttpsUrl('https://169.254.169.254/latest/meta-data'), false);
  assert.equal(isSafePublicHttpsUrl('https://localhost/api'), false);
  assert.equal(isSafePublicHttpsUrl('https://intel.example.com/lookup'), true);
}

function testIndicatorClassification() {
  assert.equal(classifyThreatIndicator('https://openai.com').indicatorType, 'url');
  assert.equal(classifyThreatIndicator('example.com').indicatorType, 'domain');
  assert.equal(classifyThreatIndicator('8.8.8.8').indicatorType, 'ip');
  assert.equal(
    classifyThreatIndicator('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855').indicatorType,
    'hash',
  );
  assert.equal(classifyThreatIndicator('analyst@example.com').indicatorType, 'email');

  // Blocked internal / RFC reserved indicators
  assert.equal(classifyThreatIndicator('127.0.0.1').indicatorType, 'invalid');
  assert.equal(classifyThreatIndicator('192.168.0.1').indicatorType, 'invalid');
  assert.equal(classifyThreatIndicator('https://internal.local/admin').indicatorType, 'invalid');
  assert.equal(classifyThreatIndicator('phish.example.invalid').indicatorType, 'invalid');
  assert.equal(classifyThreatIndicator('api.service.internal').indicatorType, 'invalid');
}

async function testUnconfiguredLookupIsHonest() {
  clearThreatIntelCacheForTest();
  const keys = [
    'VIRUSTOTAL_API_KEY',
    'GOOGLE_SAFE_BROWSING_API_KEY',
    'ABUSEIPDB_API_KEY',
    'URLHAUS_AUTH_KEY',
    'MALWAREBAZAAR_AUTH_KEY',
    'THREAT_INTEL_PROVIDER_URL',
    'THREAT_INTEL_API_KEY',
  ];
  const saved: Record<string, string | undefined> = {};
  for (const k of keys) {
    saved[k] = process.env[k];
    delete process.env[k];
  }

  try {
    const result = await lookupThreatIndicator('example.com');
    assert.equal(result.indicatorType, 'domain');
    assert.equal(result.liveLookupPerformed, false);
    assert.equal(result.overallVerdict, 'unverified');
    assert.equal(result.providersConfigured, 0);
    assert.equal(result.providerResults.length, 0);
  } finally {
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

async function run() {
  testSsrfAndPrivateIpBlocking();
  testIndicatorClassification();
  await testUnconfiguredLookupIsHonest();
  console.log('PASS tests/threatIntel.test.ts (3/3 test groups)');
}

void run();
