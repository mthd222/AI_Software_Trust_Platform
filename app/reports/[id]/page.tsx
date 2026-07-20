import Link from "next/link";
import { notFound } from "next/navigation";
import { FindingCard } from "@/components/FindingCard";
import { PrintButton } from "@/components/PrintButton";
import { ScoreGauge } from "@/components/ScoreGauge";
import type { Severity, Verdict } from "@/lib/engine/types";
import { getScan } from "@/lib/store";

export const dynamic = "force-dynamic";

const VERDICT_COPY: Record<Verdict, { word: string; icon: string; blurb: string }> = {
  cleared: {
    word: "CLEARED FOR LAUNCH",
    icon: "✓",
    blurb: "No critical or high-risk findings. Address the remaining items when convenient — you're safe to deploy.",
  },
  hold: {
    word: "HOLD",
    icon: "▲",
    blurb: "High-risk findings present. You can deploy to a limited audience, but clear these before a public launch.",
  },
  no_go: {
    word: "NO-GO",
    icon: "✗",
    blurb: "Critical findings present. Deploying now exposes you to credential theft, data loss, or account takeover. Fix the criticals first.",
  },
};

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

function fmtMinutes(min: number): string {
  if (min === 0) return "0 min";
  if (min < 60) return `~${min} min`;
  const h = Math.floor(min / 60);
  const m = min % 60;
  return m ? `~${h}h ${m}m` : `~${h}h`;
}

export default async function ReportPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const scan = await getScan(id);
  if (!scan) notFound();

  const v = VERDICT_COPY[scan.verdict];
  const created = new Date(scan.createdAt);

  return (
    <main className="container">
      <div className="report-head">
        <div>
          <span className="kicker">Trust report</span>
          <h1 style={{ fontSize: 28, margin: "8px 0 4px" }}>{scan.target}</h1>
          <div className="report-meta">
            {created.toUTCString()} · {scan.stats.files} files · {scan.stats.linesScanned.toLocaleString()} lines ·{" "}
            {(scan.stats.durationMs / 1000).toFixed(1)}s · report {scan.id}
          </div>
        </div>
        <div style={{ display: "flex", gap: 10 }}>
          <PrintButton />
          <Link href="/scan" className="btn btn-primary no-print">New scan</Link>
        </div>
      </div>

      <div className={`verdict-banner verdict-${scan.verdict}`}>
        <span className="verdict-word">{v.icon} {v.word}</span>
        <div>
          <p>{v.blurb}</p>
          {scan.fixMinutesToClear > 0 && (
            <p style={{ color: "var(--ink-muted)" }}>
              Estimated time to clear critical &amp; high findings: <b>{fmtMinutes(scan.fixMinutesToClear)}</b>
            </p>
          )}
        </div>
      </div>

      <div className="report-grid">
        <div className="panel gauge-panel">
          <ScoreGauge score={scan.trustScore} verdict={scan.verdict} />
          <div className="stat-strip">
            <div className="stat-tile">
              <div className="v" style={{ color: "var(--status-critical)" }}>{scan.severityCounts.critical}</div>
              <div className="l">Critical</div>
            </div>
            <div className="stat-tile">
              <div className="v" style={{ color: "var(--status-serious)" }}>{scan.severityCounts.high}</div>
              <div className="l">High</div>
            </div>
            <div className="stat-tile">
              <div className="v">{scan.severityCounts.medium + scan.severityCounts.low}</div>
              <div className="l">Med / Low</div>
            </div>
          </div>
        </div>

        <div className="panel cats-panel">
          <h3>Category scores</h3>
          {scan.categories.map((cat) => (
            <div className="catbar" key={cat.id}>
              <div className="catbar-top">
                <span className="cat-name">
                  {cat.label}{" "}
                  <span style={{ color: "var(--ink-muted)", fontSize: 12 }}>
                    {cat.findings > 0 ? `· ${cat.findings} finding${cat.findings > 1 ? "s" : ""}` : "· clean"}
                  </span>
                </span>
                <span className="cat-score">{cat.score}/100</span>
              </div>
              <div className="track">
                <div className="fill" style={{ width: `${cat.score}%` }} />
              </div>
            </div>
          ))}
          <p style={{ color: "var(--ink-muted)", fontSize: 12.5, marginTop: 16, fontFamily: "var(--mono)" }}>
            Weighted: secrets 24% · AI patterns 22% · auth/API 20% · supply chain 14% · config 12% · prompt security 8%.
            Hard caps: any critical ⇒ score ≤ 49 · any high ⇒ score ≤ 74.
          </p>
        </div>
      </div>

      {scan.findings.length === 0 ? (
        <div className="panel empty-state">
          <p style={{ fontSize: 40, margin: 0 }}>✓</p>
          <p>No findings. All six analyzers came back clean.</p>
        </div>
      ) : (
        SEV_ORDER.filter((sev) => scan.findings.some((f) => f.severity === sev)).map((sev) => (
          <div className="panel findings-panel" key={sev}>
            <h3>
              <span className={`sev sev-${sev}`}>{sev}</span>{" "}
              <span style={{ marginLeft: 8 }}>
                {scan.findings.filter((f) => f.severity === sev).length} finding
                {scan.findings.filter((f) => f.severity === sev).length > 1 ? "s" : ""}
              </span>
            </h3>
            {scan.findings
              .filter((f) => f.severity === sev)
              .map((f) => (
                <FindingCard key={f.id} finding={f} scanId={scan.id} />
              ))}
          </div>
        ))
      )}
    </main>
  );
}
