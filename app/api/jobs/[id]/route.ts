import { NextResponse } from "next/server";
import { getJob } from "@/lib/jobs";

export const runtime = "nodejs";

export async function GET(_req: Request, ctx: { params: Promise<{ id: string }> }): Promise<NextResponse> {
  const { id } = await ctx.params;
  if (!/^[a-f0-9]{12}$/.test(id)) return NextResponse.json({ error: "Not found." }, { status: 404 });
  const job = getJob(id);
  if (!job) return NextResponse.json({ error: "Not found." }, { status: 404 });
  return NextResponse.json({
    id: job.id,
    status: job.status,
    phase: job.phase,
    resultId: job.resultId ?? null,
    error: job.error ?? null,
  });
}
