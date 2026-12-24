function formatHttpStatusError(status: number, fallbackError: string): string {
  if (status === 401) {
    return 'Your session has expired or is unauthorized. Please sign in again and retry.';
  }
  if (status === 403) {
    return 'You do not have permission to perform this request.';
  }
  if (status === 413) {
    return 'The request payload is too large. Please shorten your input and try again.';
  }
  if (status === 429) {
    return 'Too many requests right now. Please wait a moment and try again.';
  }
  if (status === 502 || status === 503 || status === 504) {
    return 'The security analysis service is temporarily unavailable. Please try again shortly.';
  }
  return `${fallbackError} (HTTP ${status})`;
}

/**
 * Safely parses a Fetch Response by reading raw text before JSON.parse().
 * Prevents uncaught "Unexpected end of JSON input" errors on empty or HTML responses.
 */
export async function parseJsonResponse<T>(
  res: Response,
  fallbackError = 'Request failed.',
): Promise<T> {
  let rawText = '';
  try {
    rawText = await res.text();
  } catch {
    throw new Error('Unable to read the server response. Please check your connection and retry.');
  }

  const trimmed = rawText.trim();
  let parsed: unknown = null;
  let parseFailed = false;

  if (trimmed.length > 0) {
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      parseFailed = true;
    }
  }

  if (!res.ok) {
    if (
      parsed &&
      typeof parsed === 'object' &&
      'error' in parsed &&
      typeof (parsed as { error?: unknown }).error === 'string' &&
      (parsed as { error: string }).error.trim().length > 0
    ) {
      throw new Error((parsed as { error: string }).error.trim());
    }
    throw new Error(formatHttpStatusError(res.status, fallbackError));
  }

  if (trimmed.length === 0 || parseFailed || parsed === null) {
    throw new Error(
      'The server returned an empty or invalid response. Please try again in a moment.',
    );
  }

  return parsed as T;
}

/**
 * Unwraps structured FirestoreErrorInfo JSON errors and raw SyntaxErrors
 * into clear, specific user-facing messages.
 */
export function formatReadableError(err: unknown, fallback = 'An unexpected error occurred.'): string {
  if (err instanceof SyntaxError) {
    return 'Received an unexpected or malformed response from the server. Please try again.';
  }
  const raw = err instanceof Error ? err.message : typeof err === 'string' ? err : '';
  const trimmed = raw.trim();
  if (!trimmed) return fallback;

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        error?: unknown;
        operationType?: unknown;
        path?: unknown;
      };
      if (typeof parsed.error === 'string' && parsed.error.trim().length > 0) {
        const op = typeof parsed.operationType === 'string' ? parsed.operationType : '';
        const target = typeof parsed.path === 'string' ? parsed.path : '';
        const context = [op, target].filter(Boolean).join(' ');
        const lowerErr = parsed.error.toLowerCase();
        if (lowerErr.includes('permission')) {
          return `Permission denied${context ? ` (${context})` : ''}: ${parsed.error} Ensure your account session is valid and that this Transaction ID has not already been used by another account.`;
        }
        return context ? `${parsed.error} (${context})` : parsed.error;
      }
    } catch {
      // Not valid JSON; fall through to raw message
    }
  }

  return trimmed;
}

export interface AirtmValidateResult {
  transactionId: string;
  notes: string;
  warning?: string;
}

/**
 * Calls POST /api/billing/airtm/validate and reads raw response text before parsing JSON.
 * Never swallows real server/proxy failures behind a generic error message.
 * Falls back to Firestore-side enforcement only on 401 token blips or network unreachability.
 */
export async function validateAirtmWithServer(params: {
  planId: 'pro' | 'business';
  transactionId: string;
  notes: string;
  token: string | null;
}): Promise<AirtmValidateResult> {
  let res: Response;
  try {
    res = await fetch('/api/billing/airtm/validate', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.token ? { Authorization: `Bearer ${params.token}` } : {}),
      },
      body: JSON.stringify({
        planId: params.planId,
        transactionId: params.transactionId,
        notes: params.notes,
      }),
    });
  } catch (networkErr) {
    console.warn('Backend Airtm validation unreachable; proceeding to Firestore rules check:', networkErr);
    return {
      transactionId: params.transactionId,
      notes: params.notes,
      warning: 'Backend validation was unreachable; verifying directly with Firestore.',
    };
  }

  let rawText = '';
  try {
    rawText = await res.text();
  } catch {
    throw new Error(`Could not read Airtm validation response (HTTP ${res.status}).`);
  }

  const trimmed = rawText.trim();
  let parsed: { error?: unknown; transactionId?: unknown; notes?: unknown } | null = null;
  if (trimmed.length > 0) {
    try {
      const json: unknown = JSON.parse(trimmed);
      if (json && typeof json === 'object' && !Array.isArray(json)) {
        parsed = json as { error?: unknown; transactionId?: unknown; notes?: unknown };
      }
    } catch {
      parsed = null;
    }
  }

  if (res.ok) {
    return {
      transactionId:
        parsed && typeof parsed.transactionId === 'string' && parsed.transactionId.trim()
          ? parsed.transactionId.trim()
          : params.transactionId,
      notes:
        parsed && typeof parsed.notes === 'string'
          ? parsed.notes
          : params.notes,
    };
  }

  const serverError =
    parsed && typeof parsed.error === 'string' && parsed.error.trim().length > 0
      ? parsed.error.trim()
      : '';

  if (res.status === 401) {
    console.warn('Backend token validation returned 401; continuing with refreshed Firebase session:', serverError);
    return {
      transactionId: params.transactionId,
      notes: params.notes,
      warning: serverError || 'Backend session check returned 401; verifying directly with Firestore.',
    };
  }

  if (serverError) {
    throw new Error(res.status === 400 ? serverError : `${serverError} (HTTP ${res.status})`);
  }

  if (trimmed.length === 0) {
    throw new Error(
      `Airtm validation failed with an empty server response (HTTP ${res.status}).`,
    );
  }

  const isHtml = /^\s*<!doctype|^\s*<html/i.test(trimmed);
  if (isHtml) {
    throw new Error(
      `Airtm validation endpoint returned an HTML error page instead of JSON (HTTP ${res.status}). Please retry shortly.`,
    );
  }

  throw new Error(
    `Airtm validation failed (HTTP ${res.status}): ${trimmed.slice(0, 160)}`,
  );
}

export const FORMSPREE_PAYMENT_ENDPOINT = 'https://formspree.io/f/xzeregdj';

export interface FormspreePaymentPayload {
  clientName: string;
  clientEmail: string;
  planName: string;
  amountUsd: number;
  transactionId: string;
  notes?: string;
  product?: string;
  paymentMethod?: string;
  submittedAt?: Date | string;
}

/**
 * Fires a background POST request (Accept: application/json) to Formspree
 * alongside database storage without redirecting the client or blocking confirmation.
 */
export function sendPaymentToFormspree(payload: FormspreePaymentPayload): Promise<void> {
  const dateObj =
    payload.submittedAt instanceof Date
      ? payload.submittedAt
      : typeof payload.submittedAt === 'string' && payload.submittedAt
        ? new Date(payload.submittedAt)
        : new Date();
  const submissionTime = Number.isNaN(dateObj.getTime())
    ? new Date().toISOString()
    : `${dateObj.toUTCString()} (${dateObj.toISOString()})`;
  const paymentMethod = payload.paymentMethod || 'Airtm';
  const productLabel = payload.product || 'CyberGuard AI';
  const trimmedNotes = (payload.notes || '').trim();

  const body = {
    _subject: `New ${productLabel} Payment — ${payload.planName} ($${payload.amountUsd} USD)`,
    clientName: payload.clientName.trim() || 'Not provided',
    clientEmail: payload.clientEmail.trim(),
    selectedPlan: payload.planName,
    paymentMethod,
    amount: `$${payload.amountUsd} USD`,
    transactionId: payload.transactionId,
    trxId: payload.transactionId,
    submissionTime,
    product: productLabel,
    ...(trimmedNotes ? { notes: trimmedNotes } : {}),
  };

  return fetch(FORMSPREE_PAYMENT_ENDPOINT, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(body),
  })
    .then(async (res) => {
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        console.warn(
          'Formspree payment notification returned non-OK status:',
          res.status,
          text.slice(0, 160),
        );
      }
    })
    .catch((err) => {
      console.warn('Formspree background payment notification failed:', err);
    });
}


