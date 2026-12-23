import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeUrlStatically } from '../server/urlScanner.ts';
import { parseJsonResponse } from '../src/lib/http.ts';

test('analyzeUrlStatically handles valid full URLs and scheme-less domains', () => {
  const httpsRes = analyzeUrlStatically('  HTTPS://EXAMPLE.COM/path?a=1#top  ');
  assert.equal(httpsRes.syntaxValid, true);
  assert.equal(httpsRes.protocol, 'https:');
  assert.equal(httpsRes.hostname, 'example.com');
  assert.equal(httpsRes.verifiedSafe, false);
  assert.ok(httpsRes.indicators.some((i) => i.label === 'No static lexical anomalies found'));

  const schemeless = analyzeUrlStatically('example.com');
  assert.equal(schemeless.syntaxValid, true);
  assert.equal(schemeless.protocol, 'https:');
  assert.equal(schemeless.hostname, 'example.com');
  assert.ok(schemeless.indicators.some((i) => i.label === 'Scheme omitted (analyzed as HTTPS)'));
  assert.ok(schemeless.indicators.some((i) => i.label === 'No static lexical anomalies found'));

  const schemelessPort = analyzeUrlStatically('sub.example.com:8443/login?next=home');
  assert.equal(schemelessPort.syntaxValid, true);
  assert.equal(schemelessPort.hostname, 'sub.example.com');
  assert.ok(schemelessPort.indicators.some((i) => i.label.includes('Non-standard port')));
});

test('analyzeUrlStatically flags dangerous, obfuscated, private, and phishing patterns', () => {
  const jsScheme = analyzeUrlStatically('java\tscript:alert(1)');
  assert.equal(jsScheme.syntaxValid, false);
  assert.equal(jsScheme.riskLevel, 'critical');
  assert.equal(jsScheme.protocol, 'javascript:');

  const dataScheme = analyzeUrlStatically('data:text/html,<h1>hi</h1>');
  assert.equal(dataScheme.syntaxValid, false);
  assert.equal(dataScheme.riskLevel, 'critical');

  const ipv6Loopback = analyzeUrlStatically('http://[::1]:8080/admin');
  assert.equal(ipv6Loopback.syntaxValid, true);
  assert.ok(ipv6Loopback.indicators.some((i) => i.label === 'Internal or loopback address target'));

  const lure = analyzeUrlStatically('http://account-verify.login.example.invalid:8080/update@portal');
  assert.equal(lure.syntaxValid, true);
  assert.equal(lure.riskLevel, 'critical');
  assert.ok(lure.indicators.some((i) => i.label === 'Embedded userinfo (@ symbol)'));

  const punycode = analyzeUrlStatically('https://xn--pple-43d.example.invalid/signin');
  assert.equal(punycode.syntaxValid, true);
  assert.ok(punycode.indicators.some((i) => i.label === 'Punycode / internationalized domain'));
});

test('analyzeUrlStatically handles empty, non-string, and malformed inputs safely', () => {
  const empty = analyzeUrlStatically('   ');
  assert.equal(empty.syntaxValid, false);
  assert.equal(empty.riskLevel, 'inconclusive');

  const nonString = analyzeUrlStatically(null as unknown as string);
  assert.equal(nonString.syntaxValid, false);
  assert.equal(nonString.riskLevel, 'inconclusive');

  const malformed = analyzeUrlStatically('not a valid url');
  assert.equal(malformed.syntaxValid, false);
  assert.equal(malformed.riskLevel, 'inconclusive');
  assert.ok(malformed.indicators.some((i) => i.label === 'Malformed URL syntax'));
});

test('parseJsonResponse parses valid JSON and rejects empty or non-JSON responses cleanly', async () => {
  const okRes = new Response(JSON.stringify({ ok: true, hostname: 'example.com' }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
  const okData = await parseJsonResponse<{ ok: boolean; hostname: string }>(okRes);
  assert.equal(okData.ok, true);
  assert.equal(okData.hostname, 'example.com');

  const emptyOk = new Response('', { status: 200 });
  await assert.rejects(
    () => parseJsonResponse(emptyOk, 'URL triage failed.'),
    /empty or invalid response/i,
  );

  const html502 = new Response('<html><body>Bad Gateway</body></html>', {
    status: 502,
    headers: { 'Content-Type': 'text/html' },
  });
  await assert.rejects(
    () => parseJsonResponse(html502, 'URL triage failed.'),
    /temporarily unavailable/i,
  );

  const empty500 = new Response('', { status: 500 });
  await assert.rejects(
    () => parseJsonResponse(empty500, 'URL triage failed.'),
    /URL triage failed\. \(HTTP 500\)/,
  );

  const json401 = new Response(JSON.stringify({ error: 'Token expired.' }), {
    status: 401,
    headers: { 'Content-Type': 'application/json' },
  });
  await assert.rejects(() => parseJsonResponse(json401), /Token expired\./);
});
