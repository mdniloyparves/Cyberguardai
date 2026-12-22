import crypto from 'node:crypto';
import net from 'node:net';
import type { NextFunction, Request, Response } from 'express';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LOG_LEVEL_RANK: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

function getConfiguredLogLevel(): LogLevel {
  const raw = (process.env.LOG_LEVEL || 'info').trim().toLowerCase();
  if (raw === 'debug' || raw === 'info' || raw === 'warn' || raw === 'error') {
    return raw;
  }
  return 'info';
}

const SECRET_PATTERNS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  { pattern: /AIza[0-9A-Za-z_-]{20,}/g, replacement: '[REDACTED_GOOGLE_KEY]' },
  { pattern: /cg_live_[a-f0-9]{16,}/gi, replacement: '[REDACTED_API_KEY]' },
  { pattern: /Bearer\s+[A-Za-z0-9._-]+/gi, replacement: 'Bearer [REDACTED]' },
  { pattern: /adm\.[A-Za-z0-9._-]+/g, replacement: 'adm.[REDACTED]' },
  { pattern: /([?&](?:api_?key|key|token|secret|password|sig)=)[^&\s]+/gi, replacement: '$1[REDACTED]' },
];

export function redactSensitiveString(input: string): string {
  let out = input.slice(0, 1200);
  for (const rule of SECRET_PATTERNS) {
    out = out.replace(rule.pattern, rule.replacement);
  }
  return out;
}

function sanitizeMetaValue(value: unknown, depth = 0): unknown {
  if (depth > 3) return '[truncated]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactSensitiveString(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) {
    return value.slice(0, 12).map((item) => sanitizeMetaValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>).slice(0, 20)) {
      if (/(password|secret|authorization|cookie|token|api[-_]?key|private[-_]?key)/i.test(key)) {
        clean[key] = '[REDACTED]';
      } else {
        clean[key] = sanitizeMetaValue(val, depth + 1);
      }
    }
    return clean;
  }
  return String(value);
}

export interface StructuredLogEntry {
  timestamp: string;
  level: LogLevel;
  service: string;
  message: string;
  meta?: Record<string, unknown>;
}

function emitLog(level: LogLevel, message: string, meta?: Record<string, unknown>): void {
  if (LOG_LEVEL_RANK[level] < LOG_LEVEL_RANK[getConfiguredLogLevel()]) return;
  const entry: StructuredLogEntry = {
    timestamp: new Date().toISOString(),
    level,
    service: 'cyberguard-ai',
    message: redactSensitiveString(message),
    ...(meta ? { meta: sanitizeMetaValue(meta) as Record<string, unknown> } : {}),
  };
  const line = JSON.stringify(entry);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
}

export const logger = {
  debug: (message: string, meta?: Record<string, unknown>) => emitLog('debug', message, meta),
  info: (message: string, meta?: Record<string, unknown>) => emitLog('info', message, meta),
  warn: (message: string, meta?: Record<string, unknown>) => emitLog('warn', message, meta),
  error: (message: string, meta?: Record<string, unknown>) => emitLog('error', message, meta),
};

// ── Client IP Resolution (Cloudflare-aware, validated) ────────────────────────
export function getSafeClientIp(req: Request): string {
  const cfEnabled = (process.env.CLOUDFLARE_PROXY_ENABLED || '').trim().toLowerCase() === 'true';
  if (cfEnabled) {
    const cfIp = req.headers['cf-connecting-ip'];
    if (typeof cfIp === 'string') {
      const candidate = cfIp.trim();
      if (net.isIP(candidate)) return candidate;
    }
  }
  const fallback = (req.ip || req.socket?.remoteAddress || 'unknown').trim();
  return fallback || 'unknown';
}

// ── Bounded Metrics & Error Tracking Ring Buffer ──────────────────────────────
const MAX_LATENCY_SAMPLES = 500;
const MAX_TRACKED_ERRORS = 100;
const MAX_ROUTE_BUCKETS = 100;

interface RouteMetricBucket {
  count: number;
  status2xx: number;
  status4xx: number;
  status5xx: number;
  totalDurationMs: number;
  maxDurationMs: number;
}

export interface TrackedErrorRecord {
  id: string;
  requestId: string;
  method: string;
  route: string;
  statusCode: number;
  message: string;
  firstSeenAt: string;
  lastSeenAt: string;
  count: number;
}

const serverStartedAt = Date.now();
const latencySamples: number[] = [];
const routeMetrics = new Map<string, RouteMetricBucket>();
const trackedErrors: TrackedErrorRecord[] = [];
let totalRequests = 0;
let total2xx = 0;
let total4xx = 0;
let total5xx = 0;
let totalRateLimited429 = 0;

function normalizeRouteLabel(rawPath: string): string {
  // Collapse IDs/hashes/UUIDs to prevent high-cardinality memory growth
  return rawPath
    .split('?')[0]
    .replace(/\/[a-f0-9]{24,}/gi, '/:hash')
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '/:uuid')
    .replace(/\/(org|key|pay|inq|evt)_[a-zA-Z0-9_-]+/g, '/:id')
    .slice(0, 80);
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

export function recordHttpMetric(params: {
  method: string;
  path: string;
  statusCode: number;
  durationMs: number;
}): void {
  totalRequests += 1;
  if (params.statusCode >= 500) total5xx += 1;
  else if (params.statusCode >= 400) total4xx += 1;
  else if (params.statusCode >= 200 && params.statusCode < 400) total2xx += 1;
  if (params.statusCode === 429) totalRateLimited429 += 1;

  latencySamples.push(params.durationMs);
  if (latencySamples.length > MAX_LATENCY_SAMPLES) {
    latencySamples.shift();
  }

  const key = `${params.method.toUpperCase()} ${normalizeRouteLabel(params.path)}`;
  let bucket = routeMetrics.get(key);
  if (!bucket) {
    if (routeMetrics.size >= MAX_ROUTE_BUCKETS) {
      const oldestKey = routeMetrics.keys().next().value;
      if (oldestKey) routeMetrics.delete(oldestKey);
    }
    bucket = {
      count: 0,
      status2xx: 0,
      status4xx: 0,
      status5xx: 0,
      totalDurationMs: 0,
      maxDurationMs: 0,
    };
    routeMetrics.set(key, bucket);
  }
  bucket.count += 1;
  if (params.statusCode >= 500) bucket.status5xx += 1;
  else if (params.statusCode >= 400) bucket.status4xx += 1;
  else bucket.status2xx += 1;
  bucket.totalDurationMs += params.durationMs;
  if (params.durationMs > bucket.maxDurationMs) {
    bucket.maxDurationMs = params.durationMs;
  }
}

export function captureServerError(params: {
  requestId: string;
  method: string;
  path: string;
  statusCode: number;
  message: string;
}): TrackedErrorRecord {
  const safeRoute = normalizeRouteLabel(params.path);
  const safeMessage = redactSensitiveString(params.message);
  const nowIso = new Date().toISOString();
  const existing = trackedErrors.find(
    (e) => e.route === safeRoute && e.statusCode === params.statusCode && e.message === safeMessage,
  );
  if (existing) {
    existing.count += 1;
    existing.lastSeenAt = nowIso;
    existing.requestId = params.requestId;
    return existing;
  }
  const record: TrackedErrorRecord = {
    id: `err_${crypto.randomBytes(6).toString('hex')}`,
    requestId: params.requestId,
    method: params.method.toUpperCase(),
    route: safeRoute,
    statusCode: params.statusCode,
    message: safeMessage,
    firstSeenAt: nowIso,
    lastSeenAt: nowIso,
    count: 1,
  };
  trackedErrors.unshift(record);
  if (trackedErrors.length > MAX_TRACKED_ERRORS) {
    trackedErrors.length = MAX_TRACKED_ERRORS;
  }
  return record;
}

export function getObservabilityMetrics() {
  const sortedLatencies = [...latencySamples].sort((a, b) => a - b);
  const mem = process.memoryUsage();
  const topRoutes = Array.from(routeMetrics.entries())
    .map(([route, b]) => ({
      route,
      count: b.count,
      status2xx: b.status2xx,
      status4xx: b.status4xx,
      status5xx: b.status5xx,
      avgDurationMs: b.count > 0 ? Number((b.totalDurationMs / b.count).toFixed(2)) : 0,
      maxDurationMs: Number(b.maxDurationMs.toFixed(2)),
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 25);

  return {
    uptimeSeconds: Math.floor((Date.now() - serverStartedAt) / 1000),
    requests: {
      total: totalRequests,
      status2xx: total2xx,
      status4xx: total4xx,
      status5xx: total5xx,
      rateLimited429: totalRateLimited429,
      errorRatePercent:
        totalRequests > 0 ? Number(((total5xx / totalRequests) * 100).toFixed(2)) : 0,
    },
    latencyMs: {
      sampleCount: sortedLatencies.length,
      p50: percentile(sortedLatencies, 50),
      p95: percentile(sortedLatencies, 95),
      p99: percentile(sortedLatencies, 99),
    },
    memoryMb: {
      rss: Number((mem.rss / (1024 * 1024)).toFixed(1)),
      heapUsed: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
      heapTotal: Number((mem.heapTotal / (1024 * 1024)).toFixed(1)),
    },
    topRoutes,
    recentErrors: trackedErrors.slice(0, 25),
  };
}

export function resetObservabilityForTest(): void {
  latencySamples.length = 0;
  routeMetrics.clear();
  trackedErrors.length = 0;
  totalRequests = 0;
  total2xx = 0;
  total4xx = 0;
  total5xx = 0;
  totalRateLimited429 = 0;
}

export interface RequestWithContext extends Request {
  requestId?: string;
}

const VALID_REQ_ID = /^[a-zA-Z0-9._-]{4,64}$/;

export function createRequestContextAndLogger() {
  return (req: RequestWithContext, res: Response, next: NextFunction): void => {
    const incomingId =
      typeof req.headers['x-request-id'] === 'string'
        ? req.headers['x-request-id'].trim()
        : typeof req.headers['cf-ray'] === 'string'
          ? req.headers['cf-ray'].trim()
          : '';
    const requestId = VALID_REQ_ID.test(incomingId)
      ? incomingId
      : crypto.randomBytes(8).toString('hex');
    req.requestId = requestId;
    res.setHeader('X-Request-Id', requestId);

    if (!req.originalUrl.startsWith('/api')) {
      next();
      return;
    }

    const startNs = process.hrtime.bigint();
    res.on('finish', () => {
      const durationMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
      const routePath = req.originalUrl.split('?')[0];
      recordHttpMetric({
        method: req.method,
        path: routePath,
        statusCode: res.statusCode,
        durationMs,
      });

      const level: LogLevel =
        res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info';
      emitLog(level, 'http_request', {
        requestId,
        method: req.method,
        route: normalizeRouteLabel(routePath),
        statusCode: res.statusCode,
        durationMs: Number(durationMs.toFixed(2)),
        clientIp: getSafeClientIp(req),
      });
    });

    next();
  };
}
