import Anthropic from "@anthropic-ai/sdk";
import { NextResponse } from "next/server";
import { z } from "zod";
import { clientIp, rateLimit } from "@/lib/ratelimit";
import { getScan } from "@/lib/store";

export const runtime = "nodejs";

/**
 * AI-powered remediation: given a finding from a stored scan, ask Claude for a
 * tailored fix plan. Optional feature — requires ANTHROPIC_API_KEY at runtime.
 * Only data already in the stored (redacted) scan report is sent to the model.
 */
const bodySchema = z.object({
  scanId: z.string().regex(/^[a-f0-9]{12}$/),
  findingId: z.string().regex(/^F-\d{3}$/),
});

export async function POST(req: Request): Promise<NextResponse> {
  const rl = rateLimit(`remediate:${clientIp(req)}`, 10, 60_000);
  if (!rl.ok) {
    return NextResponse.json(
      { error: `Too many requests. Try again in ${rl.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  if (!process.env.ANTHROPIC_API_KEY) {
    return NextResponse.json(
      { error: "AI remediation is not configured. Set ANTHROPIC_API_KEY to enable it." },
      { status: 503 }
    );
  }

  let parsed;
  try {
    parsed = bodySchema.safeParse(await req.json());
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }
  if (!parsed.success) return NextResponse.json({ error: "Invalid request." }, { status: 400 });

  const scan = await getScan(parsed.data.scanId);
  const finding = scan?.findings.find((f) => f.id === parsed.data.findingId);
  if (!scan || !finding) return NextResponse.json({ error: "Not found." }, { status: 404 });

  const client = new Anthropic();
  try {
    const response = await client.messages.create({
      model: "claude-opus-4-8",
      max_tokens: 4096,
      thinking: { type: "adaptive" },
      system:
        "You are a senior application security engineer helping a founder fix a specific finding from a pre-deployment security scan. Be concrete and pragmatic: give a short explanation of the risk, then a step-by-step fix with code the developer can adapt. The finding's evidence line is redacted/truncated — do not ask for more context; give the best general fix for this pattern in the detected file type. Keep it under 400 words.",
      messages: [
        {
          role: "user",
          content: [
            `Finding: ${finding.title} (${finding.severity})`,
            `Rule: ${finding.ruleId} — category ${finding.category}`,
            `File: ${finding.file}:${finding.line}`,
            `Evidence (redacted): ${finding.evidence}`,
            `Why it matters: ${finding.explanation}`,
            `Baseline guidance: ${finding.fix}`,
            "",
            "Write the tailored remediation plan.",
          ].join("\n"),
        },
      ],
    });

    const text = response.content
      .filter((b): b is Anthropic.TextBlock => b.type === "text")
      .map((b) => b.text)
      .join("\n");
    if (response.stop_reason === "refusal" || !text) {
      return NextResponse.json({ error: "The model declined this request." }, { status: 502 });
    }
    return NextResponse.json({ remediation: text });
  } catch (error) {
    if (error instanceof Anthropic.AuthenticationError) {
      return NextResponse.json({ error: "AI remediation is misconfigured (invalid API key)." }, { status: 503 });
    }
    if (error instanceof Anthropic.RateLimitError) {
      return NextResponse.json({ error: "AI remediation is rate-limited upstream — try again shortly." }, { status: 503 });
    }
    if (error instanceof Anthropic.APIError) {
      return NextResponse.json({ error: "AI remediation failed upstream." }, { status: 502 });
    }
    return NextResponse.json({ error: "AI remediation failed." }, { status: 500 });
  }
}
