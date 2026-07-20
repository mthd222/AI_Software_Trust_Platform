import Link from "next/link";
import type { Verdict } from "@/lib/engine/types";
import { listScans } from "@/lib/store";

export const dynamic = "force-dynamic";

const VERDICT_COLOR: Record<Verdict, string> = {
  cleared: "var(--status-good)",
  hold: "var(--status-warning)",
  no_go: "var(--status-critical)",
};

const VERDICT_LABEL: Record<Verdict, string> = {
  cleared: "CLEARED",
  hold: "HOLD",
  no_go: "NO-GO",
};

export default async function ReportsPage() {
  const scans = await listScans();

  return (
    <main className="container">
      <div className="report-head">
        <div>
          <span className="kicker">Mission log</span>
          <h1 style={{ fontSize: 28, margin: "8px 0 0" }}>Scan reports</h1>
        </div>
        <Link href="/scan" className="btn btn-primary">New scan</Link>
      </div>

      {scans.length === 0 ? (
        <div className="panel empty-state">
          <p style={{ fontSize: 36, margin: 0 }}>∅</p>
          <p>
            No reports yet. <Link href="/scan">Run your first preflight check</Link> — try the built-in demo app.
          </p>
        </div>
      ) : (
        scans.map((s) => (
          <Link key={s.id} href={`/reports/${s.id}`} className="scan-row">
            <span
              className="mono"
              style={{ color: VERDICT_COLOR[s.verdict], fontWeight: 700, fontSize: 12, letterSpacing: "0.08em", minWidth: 72 }}
            >
              {VERDICT_LABEL[s.verdict]}
            </span>
            <span className="target">{s.target}</span>
            <span className="when">
              {s.critical > 0 && <span style={{ color: "var(--status-critical)" }}>{s.critical} crit · </span>}
              {s.findings} finding{s.findings === 1 ? "" : "s"} · {new Date(s.createdAt).toLocaleString()}
            </span>
            <span className="scan-score" style={{ color: VERDICT_COLOR[s.verdict] }}>{s.trustScore}</span>
          </Link>
        ))
      )}
    </main>
  );
}
