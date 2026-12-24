import assert from 'node:assert/strict';
import test from 'node:test';
import { AIRTM_TRANSACTION_ID_PATTERN } from '../shared/types.ts';
import {
  FORMSPREE_PAYMENT_ENDPOINT,
  formatReadableError,
  sendPaymentToFormspree,
  validateAirtmWithServer,
} from '../src/lib/http.ts';

test('AIRTM_TRANSACTION_ID_PATTERN accepts valid 6-64 char IDs and rejects invalid ones', () => {
  for (const id of [
    '123456',
    'AIRTM-8F3K92X1',
    'tx_2026_abc-XYZ-99',
    'A'.repeat(64),
  ]) {
    assert.equal(AIRTM_TRANSACTION_ID_PATTERN.test(id), true, `Expected valid: ${id}`);
  }
  for (const id of [
    '',
    '12345',
    'A'.repeat(65),
    'AIRTM 12345',
    'AIRTM!12345',
    'tx/123456',
  ]) {
    assert.equal(AIRTM_TRANSACTION_ID_PATTERN.test(id), false, `Expected invalid: ${id}`);
  }
});

test('formatReadableError unwraps FirestoreErrorInfo JSON and SyntaxError clearly', () => {
  const firestoreJson = JSON.stringify({
    error: 'Missing or insufficient permissions.',
    operationType: 'create',
    path: 'airtm_payments/abc123',
    authInfo: { userId: 'u1' },
  });
  const formatted = formatReadableError(new Error(firestoreJson));
  assert.match(formatted, /Permission denied/i);
  assert.match(formatted, /create airtm_payments\/abc123/);
  assert.match(formatted, /Missing or insufficient permissions\./);

  const duplicate = formatReadableError(
    new Error('Duplicate Transaction ID: "AIRTM-123456" has already been submitted.'),
  );
  assert.match(duplicate, /Duplicate Transaction ID/);

  const syntax = formatReadableError(new SyntaxError('Unexpected end of JSON input'));
  assert.match(syntax, /unexpected or malformed response/i);
});

test('validateAirtmWithServer returns exact server/HTTP errors and falls back only on 401 or network errors', async () => {
  const origFetch = globalThis.fetch;
  try {
    // 200 OK
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({ valid: true, transactionId: 'AIRTM-8F3K92X1', notes: 'test note' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    const ok = await validateAirtmWithServer({
      planId: 'pro',
      transactionId: 'AIRTM-8F3K92X1',
      notes: 'test note',
      token: 'tok',
    });
    assert.equal(ok.transactionId, 'AIRTM-8F3K92X1');
    assert.equal(ok.notes, 'test note');

    // 400 validation error
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({ error: 'transactionId: Airtm Transaction ID must be at least 6 characters.' }),
        { status: 400, headers: { 'Content-Type': 'application/json' } },
      );
    await assert.rejects(
      () =>
        validateAirtmWithServer({
          planId: 'pro',
          transactionId: 'abc',
          notes: '',
          token: 'tok',
        }),
      /at least 6 characters/i,
    );

    // 429 rate limit includes HTTP status and message
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({ error: 'Too many Airtm validation attempts. Please wait a minute and try again.' }),
        { status: 429, headers: { 'Content-Type': 'application/json' } },
      );
    await assert.rejects(
      () =>
        validateAirtmWithServer({
          planId: 'pro',
          transactionId: 'AIRTM-8F3K92X1',
          notes: '',
          token: 'tok',
        }),
      /Too many Airtm validation attempts.*HTTP 429/,
    );

    // 502 HTML error page surfaces status & HTML notice (never generic "Could not validate Airtm submission.")
    globalThis.fetch = async () =>
      new Response('<html><body>Bad Gateway</body></html>', {
        status: 502,
        headers: { 'Content-Type': 'text/html' },
      });
    await assert.rejects(
      () =>
        validateAirtmWithServer({
          planId: 'business',
          transactionId: 'AIRTM-8F3K92X1',
          notes: '',
          token: 'tok',
        }),
      /HTML error page.*HTTP 502/,
    );

    // Empty 500 response surfaces HTTP 500 explicitly
    globalThis.fetch = async () => new Response('', { status: 500 });
    await assert.rejects(
      () =>
        validateAirtmWithServer({
          planId: 'pro',
          transactionId: 'AIRTM-8F3K92X1',
          notes: '',
          token: 'tok',
        }),
      /empty server response \(HTTP 500\)/i,
    );

    // 401 falls back cleanly to Firestore rules enforcement
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ error: 'Token expired.' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    const fallback401 = await validateAirtmWithServer({
      planId: 'pro',
      transactionId: 'AIRTM-8F3K92X1',
      notes: 'hi',
      token: 'tok',
    });
    assert.equal(fallback401.transactionId, 'AIRTM-8F3K92X1');
    assert.ok(fallback401.warning);

    // Network failure falls back cleanly to Firestore rules enforcement
    globalThis.fetch = async () => {
      throw new TypeError('Failed to fetch');
    };
    const fallbackNet = await validateAirtmWithServer({
      planId: 'pro',
      transactionId: 'AIRTM-8F3K92X1',
      notes: 'hi',
      token: 'tok',
    });
    assert.equal(fallbackNet.transactionId, 'AIRTM-8F3K92X1');
    assert.ok(fallbackNet.warning);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('sendPaymentToFormspree sends background JSON POST with all required fields and never throws', async () => {
  const origFetch = globalThis.fetch;
  let capturedUrl = '';
  let capturedMethod = '';
  let capturedHeaders: Record<string, string> = {};
  let capturedBody: Record<string, unknown> = {};

  try {
    globalThis.fetch = async (url, init) => {
      capturedUrl = String(url);
      capturedMethod = String(init?.method || '');
      capturedHeaders = (init?.headers || {}) as Record<string, string>;
      capturedBody = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    await sendPaymentToFormspree({
      clientName: 'Alex Rivera',
      clientEmail: 'alex@example.com',
      planName: 'Business',
      amountUsd: 249,
      paymentMethod: 'Airtm',
      transactionId: 'AIRTM-9K2M4P',
      notes: 'Paid from alex@airtm.example',
      product: 'CyberGuard AI',
      submittedAt: new Date('2026-12-24T13:45:00.000Z'),
    });

    assert.equal(capturedUrl, FORMSPREE_PAYMENT_ENDPOINT);
    assert.equal(capturedUrl, 'https://formspree.io/f/xzeregdj');
    assert.equal(capturedMethod, 'POST');
    assert.equal(capturedHeaders['Accept'], 'application/json');
    assert.equal(capturedHeaders['Content-Type'], 'application/json');
    assert.equal(capturedBody.clientName, 'Alex Rivera');
    assert.equal(capturedBody.clientEmail, 'alex@example.com');
    assert.equal(capturedBody.selectedPlan, 'Business');
    assert.equal(capturedBody.paymentMethod, 'Airtm');
    assert.equal(capturedBody.amount, '$249 USD');
    assert.equal(capturedBody.transactionId, 'AIRTM-9K2M4P');
    assert.equal(capturedBody.trxId, 'AIRTM-9K2M4P');
    assert.match(String(capturedBody.submissionTime), /2026-12-24T13:45:00\.000Z/);

    // Non-OK response and network rejection never throw or interrupt client confirmation
    globalThis.fetch = async () => new Response('Unavailable', { status: 503 });
    await assert.doesNotReject(() =>
      sendPaymentToFormspree({
        clientName: 'Alex',
        clientEmail: 'alex@example.com',
        planName: 'Pro',
        amountUsd: 49,
        transactionId: 'AIRTM-112233',
      }),
    );

    globalThis.fetch = async () => {
      throw new TypeError('Network offline');
    };
    await assert.doesNotReject(() =>
      sendPaymentToFormspree({
        clientName: 'Alex',
        clientEmail: 'alex@example.com',
        planName: 'Pro',
        amountUsd: 49,
        transactionId: 'AIRTM-112233',
      }),
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});
