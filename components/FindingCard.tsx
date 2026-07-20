"use client";

import { useState } from "react";
import type { Finding } from "@/lib/engine/types";

function fmtMinutes(min: number): string {
  if (min < 60) return `~${min} min`;
  const h = Math.floor(min / 60);
  const m = min % 60;
  return m ? `~${h}h ${m}m` : `~${h}h`;
}

export function FindingCard({ finding, scanId }: { finding: Finding; scanId: string }) {
  const [aiFix, setAiFix] = useState<string | null>(null);
  const [aiState, setAiState] = useState<"idle" | "loading" | "error">("idle");
  const [aiError, setAiError] = useState("");

  async function requestAiFix() {
    setAiState("loading");
    try {
      const res = await fetch("/api/remediate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scanId, findingId: finding.id }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setAiError(data.error ?? "AI remediation failed.");
        setAiState("error");
        return;
      }
      setAiFix(data.remediation);
      setAiState("idle");
    } catch {
      setAiError("AI remediation failed.");
      setAiState("error");
    }
  }

  return (
    <details className="finding">
      <summary className="finding-summary">
        <span className={`sev sev-${finding.severity}`}>{finding.severity}</span>
        <span className="finding-title">{finding.title}</span>
        <span className="finding-file">{finding.file}{finding.line > 1 ? `:${finding.line}` : ""}</span>
      </summary>
      <div className="finding-body">
        <h4>Why this matters</h4>
        <p>{finding.explanation}</p>

        <h4>Evidence (redacted)</h4>
        <div className="evidence">{finding.file}:{finding.line}{"\n"}{finding.evidence}</div>

        <h4>How to fix · <span className="fix-time">{fmtMinutes(finding.fixMinutes)}</span></h4>
        <p>{finding.fix}</p>

        {!aiFix && (
          <button
            className="btn btn-ghost ai-fix-btn no-print"
            onClick={() => void requestAiFix()}
            disabled={aiState === "loading"}
          >
            {aiState === "loading" ? "Generating tailored fix…" : "✨ Generate AI fix plan"}
          </button>
        )}
        {aiState === "error" && <p className="form-error">{aiError}</p>}
        {aiFix && (
          <div className="ai-fix-out">
            <strong style={{ color: "var(--accent)" }}>AI remediation plan</strong>
            {"\n\n"}
            {aiFix}
          </div>
        )}
      </div>
    </details>
  );
}
