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
