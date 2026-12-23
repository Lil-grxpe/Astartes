import crypto from 'node:crypto';

export type JobStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export interface McpJobSnapshot {
  id: string;
  tool: string;
  label: string;
  status: JobStatus;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  durationMs?: number;
  error?: string;
  result?: unknown;
}

interface InternalJob {
  id: string;
  tool: string;
  label: string;
  status: JobStatus;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  startedMs?: number;
  durationMs?: number;
  error?: string;
  result?: unknown;
  controller: AbortController;
  runner: (signal: AbortSignal) => Promise<unknown>;
  timeoutMs: number;
  timer?: NodeJS.Timeout;
}

export class McpJobManager {
  private readonly maxConcurrent: number;
  private readonly maxHistory: number;
  private readonly jobs = new Map<string, InternalJob>();
  private readonly order: string[] = [];
  private readonly queue: string[] = [];
  private activeCount = 0;

  constructor(opts: { maxConcurrent?: number; maxHistory?: number } = {}) {
    this.maxConcurrent = Math.max(1, Math.min(opts.maxConcurrent ?? 2, 4));
    this.maxHistory = Math.max(10, Math.min(opts.maxHistory ?? 50, 200));
  }

  start(params: {
    tool: string;
    label: string;
    timeoutMs?: number;
    runner: (signal: AbortSignal) => Promise<unknown>;
  }): McpJobSnapshot {
    const id = `job-${crypto.randomBytes(6).toString('hex')}`;
    const timeoutMs = Math.max(5_000, Math.min(params.timeoutMs ?? 120_000, 600_000));
    const job: InternalJob = {
      id,
      tool: params.tool,
      label: params.label.slice(0, 160),
      status: 'queued',
      createdAt: new Date().toISOString(),
      controller: new AbortController(),
      runner: params.runner,
      timeoutMs,
    };
    this.jobs.set(id, job);
    this.order.push(id);
    this.queue.push(id);
    this.pruneHistory();
    this.pump();
    return this.snapshot(job);
  }

  get(jobId: string): McpJobSnapshot | null {
    const job = this.jobs.get(jobId.trim());
    return job ? this.snapshot(job) : null;
  }

  list(limit = 20): McpJobSnapshot[] {
    const ids = this.order.slice(-Math.max(1, Math.min(limit, 50))).reverse();
    return ids
      .map((id) => this.jobs.get(id))
      .filter((j): j is InternalJob => Boolean(j))
      .map((j) => this.snapshot(j, false));
  }

  cancel(jobId: string): { cancelled: boolean; job: McpJobSnapshot | null } {
    const job = this.jobs.get(jobId.trim());
    if (!job) return { cancelled: false, job: null };
    if (job.status === 'completed' || job.status === 'failed' || job.status === 'cancelled') {
      return { cancelled: false, job: this.snapshot(job, false) };
    }
    job.status = 'cancelled';
    job.finishedAt = new Date().toISOString();
    job.error = 'Tâche annulée par le client.';
    if (job.startedMs) job.durationMs = Date.now() - job.startedMs;
    if (job.timer) clearTimeout(job.timer);
    job.controller.abort();
    const qIdx = this.queue.indexOf(job.id);
    if (qIdx >= 0) this.queue.splice(qIdx, 1);
    return { cancelled: true, job: this.snapshot(job, false) };
  }

  cancelAll(): void {
    for (const job of this.jobs.values()) {
      if (job.status === 'queued' || job.status === 'running') {
        this.cancel(job.id);
      }
    }
  }

  private pump(): void {
    while (this.activeCount < this.maxConcurrent && this.queue.length > 0) {
      const nextId = this.queue.shift();
      if (!nextId) break;
      const job = this.jobs.get(nextId);
      if (!job || job.status !== 'queued') continue;
      this.activeCount += 1;
      job.status = 'running';
      job.startedAt = new Date().toISOString();
      job.startedMs = Date.now();
      job.timer = setTimeout(() => {
        if (job.status === 'running') {
          job.status = 'failed';
          job.error = `Délai dépassé (${job.timeoutMs} ms).`;
          job.finishedAt = new Date().toISOString();
          job.durationMs = Date.now() - (job.startedMs ?? Date.now());
          job.controller.abort();
        }
      }, job.timeoutMs);
      job.timer.unref?.();

      void job
        .runner(job.controller.signal)
        .then((res) => {
          if (job.status === 'running') {
            job.status = 'completed';
            job.result = res;
            job.finishedAt = new Date().toISOString();
            job.durationMs = Date.now() - (job.startedMs ?? Date.now());
          }
        })
        .catch((err: unknown) => {
          if (job.status === 'running') {
            job.status = 'failed';
            job.error = err instanceof Error ? err.message.slice(0, 1000) : String(err).slice(0, 1000);
            job.finishedAt = new Date().toISOString();
            job.durationMs = Date.now() - (job.startedMs ?? Date.now());
          }
        })
        .finally(() => {
          if (job.timer) clearTimeout(job.timer);
          this.activeCount = Math.max(0, this.activeCount - 1);
          this.pump();
        });
    }
  }

  private pruneHistory(): void {
    while (this.order.length > this.maxHistory) {
      const idx = this.order.findIndex((id) => {
        const j = this.jobs.get(id);
        return !j || j.status === 'completed' || j.status === 'failed' || j.status === 'cancelled';
      });
      if (idx < 0) break;
      const [removedId] = this.order.splice(idx, 1);
      if (removedId) this.jobs.delete(removedId);
    }
  }

  private snapshot(job: InternalJob, includeResult = true): McpJobSnapshot {
    return {
      id: job.id,
      tool: job.tool,
      label: job.label,
      status: job.status,
      createdAt: job.createdAt,
      ...(job.startedAt ? { startedAt: job.startedAt } : {}),
      ...(job.finishedAt ? { finishedAt: job.finishedAt } : {}),
      ...(job.durationMs !== undefined ? { durationMs: job.durationMs } : {}),
      ...(job.error ? { error: job.error } : {}),
      ...(includeResult && job.result !== undefined ? { result: job.result } : {}),
    };
  }
}
