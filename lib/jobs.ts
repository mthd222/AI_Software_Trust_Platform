import { scanGithub, scanSample } from "./engine";
import { saveScan } from "./store";
import { scanId } from "./engine/fetch";

export type JobStatus = "queued" | "running" | "done" | "error";

export interface Job {
  id: string;
  status: JobStatus;
  /** Human-readable phase shown in the scan progress UI. */
  phase: string;
  resultId?: string;
  error?: string;
  createdAt: number;
}

// In-memory job registry. Jobs are transient; results are persisted to disk.
// globalThis keeps it stable across Next.js dev-mode module reloads.
const globalJobs = globalThis as unknown as { __preflightJobs?: Map<string, Job>; __preflightActive?: number };
const jobs: Map<string, Job> = (globalJobs.__preflightJobs ??= new Map());

const MAX_CONCURRENT = 2;
const JOB_TTL_MS = 30 * 60 * 1000;

function activeCount(): number {
  let n = 0;
  for (const j of jobs.values()) if (j.status === "queued" || j.status === "running") n++;
  return n;
}

function gc(): void {
  const now = Date.now();
  for (const [id, j] of jobs) {
    if (now - j.createdAt > JOB_TTL_MS) jobs.delete(id);
  }
}

export function getJob(id: string): Job | null {
  gc();
  return jobs.get(id) ?? null;
}

export function startScanJob(target: { kind: "github"; url: string } | { kind: "sample" }): Job {
  gc();
  if (activeCount() >= MAX_CONCURRENT) {
    throw new Error("The scanner is at capacity right now — try again in a minute.");
  }
  const job: Job = {
    id: scanId(),
    status: "queued",
    phase: "Queued",
    createdAt: Date.now(),
  };
  jobs.set(job.id, job);

  void (async () => {
    try {
      job.status = "running";
      job.phase = target.kind === "github" ? "Fetching repository" : "Loading sample project";
      const result = target.kind === "github" ? await scanGithub(target.url) : await scanSample();
      job.phase = "Saving report";
      await saveScan(result);
      job.resultId = result.id;
      job.status = "done";
      job.phase = "Complete";
    } catch (err) {
      job.status = "error";
      job.phase = "Failed";
      job.error = err instanceof Error ? err.message : "Scan failed unexpectedly.";
    }
  })();

  return job;
}
