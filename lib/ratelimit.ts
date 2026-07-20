/**
 * In-memory sliding-window rate limiter, keyed by client IP.
 * Single-node MVP scope; put a shared limiter (Redis/edge) in front for multi-node.
 */
interface Bucket {
  timestamps: number[];
}

const globalRl = globalThis as unknown as { __preflightRl?: Map<string, Bucket> };
const buckets: Map<string, Bucket> = (globalRl.__preflightRl ??= new Map());

export function rateLimit(key: string, limit: number, windowMs: number): { ok: boolean; retryAfterSec: number } {
  const now = Date.now();
  const bucket = buckets.get(key) ?? { timestamps: [] };
  bucket.timestamps = bucket.timestamps.filter((t) => now - t < windowMs);
  if (bucket.timestamps.length >= limit) {
    const retryAfterSec = Math.ceil((bucket.timestamps[0] + windowMs - now) / 1000);
    buckets.set(key, bucket);
    return { ok: false, retryAfterSec };
  }
  bucket.timestamps.push(now);
  buckets.set(key, bucket);
  // opportunistic cleanup
  if (buckets.size > 5000) {
    for (const [k, b] of buckets) {
      if (b.timestamps.every((t) => now - t > windowMs)) buckets.delete(k);
    }
  }
  return { ok: true, retryAfterSec: 0 };
}

export function clientIp(req: Request): string {
  const fwd = req.headers.get("x-forwarded-for");
  if (fwd) return fwd.split(",")[0].trim();
  return "local";
}
