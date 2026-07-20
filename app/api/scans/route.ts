import { NextResponse } from "next/server";
import { z } from "zod";
import { startScanJob } from "@/lib/jobs";
import { clientIp, rateLimit } from "@/lib/ratelimit";
import { listScans } from "@/lib/store";

export const runtime = "nodejs";

const bodySchema = z.union([
  z.object({
    kind: z.literal("github"),
    url: z
      .string()
      .max(300)
      .regex(/^https:\/\/github\.com\/[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})?\/[A-Za-z0-9._-]{1,100}\/?$/, {
        message: "Enter a public GitHub repository URL like https://github.com/owner/repo",
      }),
  }),
  z.object({ kind: z.literal("sample") }),
]);

export async function POST(req: Request): Promise<NextResponse> {
  const rl = rateLimit(`scan:${clientIp(req)}`, 6, 60_000);
  if (!rl.ok) {
    return NextResponse.json(
      { error: `Too many scans. Try again in ${rl.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  let parsed;
  try {
    parsed = bodySchema.safeParse(await req.json());
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid request." }, { status: 400 });
  }

  try {
    const job = startScanJob(
      parsed.data.kind === "github" ? { kind: "github", url: parsed.data.url } : { kind: "sample" }
    );
    return NextResponse.json({ jobId: job.id }, { status: 202 });
  } catch (err) {
    return NextResponse.json({ error: err instanceof Error ? err.message : "Could not start scan." }, { status: 503 });
  }
}

export async function GET(): Promise<NextResponse> {
  const scans = await listScans();
  return NextResponse.json({ scans });
}
