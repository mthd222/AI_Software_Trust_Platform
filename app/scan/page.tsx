"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";

const PHASES = [
  "Fetching repository",
  "Indexing source files",
  "Scanning for secrets",
  "Detecting AI anti-patterns",
  "Reviewing auth & API surface",
  "Checking dependencies (OSV.dev)",
  "Reviewing Docker & config",
  "Computing Trust Score",
];

type State = { kind: "idle" } | { kind: "running"; jobId: string } | { kind: "error"; message: string };

export default function ScanPage() {
  const router = useRouter();
  const [url, setUrl] = useState("");
  const [state, setState] = useState<State>({ kind: "idle" });
  const [phaseIdx, setPhaseIdx] = useState(0);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const phaseRef = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
      if (phaseRef.current) clearInterval(phaseRef.current);
    };
  }, []);

  async function start(body: { kind: "github"; url: string } | { kind: "sample" }) {
    setState({ kind: "idle" });
    let res: Response;
    try {
      res = await fetch("/api/scans", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    } catch {
      setState({ kind: "error", message: "Could not reach the scanner." });
      return;
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setState({ kind: "error", message: data.error ?? "Scan could not be started." });
      return;
    }

    setState({ kind: "running", jobId: data.jobId });
    setPhaseIdx(0);
    // advance the phase checklist on a timer for feel; snap to done when the job completes
    phaseRef.current = setInterval(() => {
      setPhaseIdx((i) => Math.min(i + 1, PHASES.length - 2));
    }, 1400);

    pollRef.current = setInterval(async () => {
      try {
        const jr = await fetch(`/api/jobs/${data.jobId}`);
        if (!jr.ok) return;
        const job = await jr.json();
        if (job.status === "done" && job.resultId) {
          if (pollRef.current) clearInterval(pollRef.current);
          if (phaseRef.current) clearInterval(phaseRef.current);
          setPhaseIdx(PHASES.length - 1);
          router.push(`/reports/${job.resultId}`);
        } else if (job.status === "error") {
          if (pollRef.current) clearInterval(pollRef.current);
          if (phaseRef.current) clearInterval(phaseRef.current);
          setState({ kind: "error", message: job.error ?? "Scan failed." });
        }
      } catch {
        /* transient poll failure — keep polling */
      }
    }, 1200);
  }

  const running = state.kind === "running";

  return (
    <main className="container">
      <div className="console panel panel-glow">
        <span className="kicker">Launch console</span>
        <h1>Preflight check</h1>
        <p className="sub">
          Paste a public GitHub repository URL. The code is analyzed read-only in an isolated
          sandbox and discarded — nothing is executed, nothing is stored except the report.
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!running && url.trim()) void start({ kind: "github", url: url.trim() });
          }}
        >
          <div className="field-row">
            <input
              className="input"
              type="url"
              placeholder="https://github.com/owner/repo"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              disabled={running}
              maxLength={300}
              required
            />
            <button className="btn btn-primary" type="submit" disabled={running || !url.trim()}>
              {running ? "Scanning…" : "Scan"}
            </button>
          </div>
        </form>

        {!running && (
          <p className="hint">
            No repo handy?{" "}
            <button
              className="btn btn-ghost"
              style={{ padding: "6px 12px", fontSize: 13 }}
              onClick={() => void start({ kind: "sample" })}
            >
              Scan the built-in vulnerable demo app
            </button>
          </p>
        )}

        {state.kind === "error" && <p className="form-error">✗ {state.message}</p>}

        {running && (
          <div className="phases" aria-live="polite">
            {PHASES.map((p, i) => (
              <div key={p} className={`phase ${i < phaseIdx ? "done" : i === phaseIdx ? "active" : ""}`}>
                <span className="dot" />
                <span>{i < phaseIdx ? "✓ " : ""}{p}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </main>
  );
}
