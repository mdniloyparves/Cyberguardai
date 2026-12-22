import { logger } from './observability.ts';

export interface BackgroundJobStatus {
  name: string;
  intervalMs: number;
  running: boolean;
  runs: number;
  failures: number;
  lastRunAt: string | null;
  lastDurationMs: number | null;
  lastError: string | null;
}

interface InternalJob {
  name: string;
  intervalMs: number;
  handler: () => void | Promise<void>;
  timer: NodeJS.Timeout | null;
  running: boolean;
  runs: number;
  failures: number;
  lastRunAt: string | null;
  lastDurationMs: number | null;
  lastError: string | null;
}

const jobs = new Map<string, InternalJob>();

export function registerBackgroundJob(params: {
  name: string;
  intervalMs: number;
  handler: () => void | Promise<void>;
  runImmediately?: boolean;
}): void {
  stopBackgroundJob(params.name);
  const job: InternalJob = {
    name: params.name,
    intervalMs: Math.max(1000, params.intervalMs),
    handler: params.handler,
    timer: null,
    running: false,
    runs: 0,
    failures: 0,
    lastRunAt: null,
    lastDurationMs: null,
    lastError: null,
  };

  const execute = async () => {
    if (job.running) return;
    job.running = true;
    const start = Date.now();
    try {
      await job.handler();
      job.runs += 1;
      job.lastError = null;
    } catch (err) {
      job.failures += 1;
      job.lastError = err instanceof Error ? err.message.slice(0, 240) : String(err).slice(0, 240);
      logger.warn('background_job_failed', { job: job.name, error: job.lastError });
    } finally {
      job.running = false;
      job.lastRunAt = new Date().toISOString();
      job.lastDurationMs = Date.now() - start;
    }
  };

  job.timer = setInterval(() => {
    void execute();
  }, job.intervalMs);
  // Prevent background maintenance timers from blocking graceful exit or test runners
  if (typeof job.timer.unref === 'function') {
    job.timer.unref();
  }
  jobs.set(params.name, job);

  if (params.runImmediately) {
    void execute();
  }
}

export function stopBackgroundJob(name: string): void {
  const existing = jobs.get(name);
  if (existing?.timer) {
    clearInterval(existing.timer);
    existing.timer = null;
  }
  jobs.delete(name);
}

export function stopAllBackgroundJobs(): void {
  for (const name of Array.from(jobs.keys())) {
    stopBackgroundJob(name);
  }
}

export function getBackgroundJobStatuses(): BackgroundJobStatus[] {
  return Array.from(jobs.values()).map((j) => ({
    name: j.name,
    intervalMs: j.intervalMs,
    running: j.running,
    runs: j.runs,
    failures: j.failures,
    lastRunAt: j.lastRunAt,
    lastDurationMs: j.lastDurationMs,
    lastError: j.lastError,
  }));
}

export function runJobNowForTest(name: string): Promise<void> {
  const existing = jobs.get(name);
  if (!existing) return Promise.resolve();
  return Promise.resolve(existing.handler()).then(() => {
    existing.runs += 1;
    existing.lastRunAt = new Date().toISOString();
    existing.lastDurationMs = 0;
  });
}
