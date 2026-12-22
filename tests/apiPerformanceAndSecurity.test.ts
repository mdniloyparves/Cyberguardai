import assert from 'node:assert/strict';

const BASE = process.env.TEST_BASE_URL || 'http://127.0.0.1:3000';

async function testHealthAndSecurityHeaders() {
  for (const endpoint of ['/api/health', '/api/health/live', '/api/health/ready']) {
    const res = await fetch(`${BASE}${endpoint}`);
    assert.equal(res.status, 200, `Expected 200 from ${endpoint}`);
    assert.ok(res.headers.get('x-request-id'), `Missing X-Request-Id on ${endpoint}`);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-powered-by'), null);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.ok(res.headers.get('referrer-policy'));
    const body = await res.json();
    assert.equal(body.ok, true);
  }
}

async function testApiErrorHandlingAnd404() {
  // Unknown API route returns JSON 404 (not SPA index.html 200)
  const res404 = await fetch(`${BASE}/api/nonexistent-endpoint-check`);
  assert.equal(res404.status, 404);
  const json404 = await res404.json();
  assert.ok(json404.error);
  assert.ok(json404.requestId);

  // Malformed JSON returns 400 (not 500)
  const resBadJson = await fetch(`${BASE}/api/threat-intel/lookup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{broken-json',
  });
  assert.equal(resBadJson.status, 400);
  const jsonBad = await resBadJson.json();
  assert.match(String(jsonBad.error), /json/i);
}

async function testAuthAndCorsBoundaries() {
  const protectedGets = [
    '/api/admin/metrics',
    '/api/admin/overview',
    '/api/security/overview',
    '/api/orgs',
    '/api/billing/lifecycle',
  ];
  for (const p of protectedGets) {
    const res = await fetch(`${BASE}${p}`);
    assert.equal(res.status, 401, `Expected 401 unauthenticated for GET ${p}`);
  }

  const protectedPosts = [
    '/api/scan/malware',
    '/api/threat-intel/lookup',
    '/api/scan/url',
    '/api/billing/airtm/notify',
  ];
  for (const p of protectedPosts) {
    const res = await fetch(`${BASE}${p}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(res.status, 401, `Expected 401 unauthenticated for POST ${p}`);
  }

  // Unsigned billing webhook fails closed (503 unconfigured or 401 invalid signature)
  const whRes = await fetch(`${BASE}/api/billing/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id: 'evt_test' }),
  });
  assert.ok(whRes.status === 503 || whRes.status === 401, `Unexpected webhook status: ${whRes.status}`);

  // Disallowed cross-origin preflight is rejected with 403
  const corsRes = await fetch(`${BASE}/api/health`, {
    method: 'OPTIONS',
    headers: { Origin: 'https://evil-untrusted.example.com' },
  });
  assert.equal(corsRes.status, 403);
}

async function testConcurrentPerformanceBaseline() {
  const total = 20;
  const startAll = Date.now();
  const timings = await Promise.all(
    Array.from({ length: total }, async () => {
      const t0 = performance.now();
      const res = await fetch(`${BASE}/api/health/live`);
      assert.equal(res.status, 200);
      await res.text();
      return performance.now() - t0;
    }),
  );
  const totalMs = Date.now() - startAll;
  timings.sort((a, b) => a - b);
  const p50 = timings[Math.floor(timings.length * 0.5)];
  const p95 = timings[Math.floor(timings.length * 0.95)];
  assert.ok(p50 < 200, `Unexpectedly high median latency: ${p50.toFixed(1)}ms`);
  console.log(
    `PERF: ${total} concurrent GET /api/health/live -> 100% 200 OK in ${totalMs}ms (p50=${p50.toFixed(1)}ms, p95=${p95.toFixed(1)}ms)`,
  );
}

async function run() {
  await testHealthAndSecurityHeaders();
  await testApiErrorHandlingAnd404();
  await testAuthAndCorsBoundaries();
  await testConcurrentPerformanceBaseline();
  console.log('PASS tests/apiPerformanceAndSecurity.test.ts (4/4 test groups)');
}

void run();
