import Link from "next/link";

const FEATURES = [
  {
    icon: "◉",
    title: "AI Trust Score",
    body: "One number, 0–100, computed from weighted category scores with hard caps: a single critical finding can never hide behind a good average.",
  },
  {
    icon: "⌁",
    title: "AI anti-pattern detection",
    body: "Rules tuned for the mistakes AI assistants actually make — string-built SQL, wildcard CORS, debug mode, eval on model output, disabled TLS checks.",
  },
  {
    icon: "🔑",
    title: "Secret scanning",
    body: "AWS, Stripe, OpenAI, Anthropic, GitHub, Slack keys, private keys, live database URLs and committed .env files — with values redacted in reports.",
  },
  {
    icon: "🛡",
    title: "Auth & API review",
    body: "Structural checks across your routes: missing auth layers, unprotected write endpoints, mass assignment, missing rate limits on login.",
  },
  {
    icon: "⛓",
    title: "Supply-chain checks",
    body: "Dependencies are checked against the OSV.dev vulnerability database, plus lockfile and version-pinning hygiene.",
  },
  {
    icon: "⌬",
    title: "Prompt security",
    body: "LLM-specific review: prompt injection via string concatenation, model output rendered as HTML or executed, secrets stashed in system prompts.",
  },
];

export default function Home() {
  return (
    <main>
      <section className="hero container">
        <span className="kicker">Pre-deployment trust layer</span>
        <h1>
          Can you safely <span className="glow">launch</span>?
        </h1>
        <p className="lead">
          Millions of apps are built with AI assistants and shipped without a security review.
          Preflight scans your repository and answers the only question that matters before you
          deploy — in plain English, with fixes and time estimates.
        </p>
        <div className="hero-ctas">
          <Link href="/scan" className="btn btn-primary">▶ Run preflight check</Link>
          <Link href="/reports" className="btn btn-ghost">View past reports</Link>
        </div>

        <div className="ticker panel-glow">
          <div className="row"><span className="dim">$</span><span>preflight scan github.com/acme/ai-saas</span></div>
          <div className="row"><span className="ok">✓</span><span>412 files · 58,113 lines analyzed in 6.2s</span></div>
          <div className="row"><span className="bad">✗</span><span>CRITICAL — Stripe live key hardcoded in <span className="dim">lib/billing.ts:14</span></span></div>
          <div className="row"><span className="bad">✗</span><span>CRITICAL — POST /api/orders has no authentication</span></div>
          <div className="row"><span className="warn">▲</span><span>HIGH — CORS allows any origin in <span className="dim">server.js:22</span></span></div>
          <div className="row"><span className="dim">→</span><span>Trust Score <b>34/100</b> · verdict <span className="bad">NO-GO</span> · est. 1h 45m to clear</span></div>
        </div>
      </section>

      <section className="section container">
        <span className="kicker">Coverage</span>
        <h2 className="section-title">Built for AI-generated code, not generic CVE noise</h2>
        <div className="grid-3">
          {FEATURES.map((f) => (
            <div className="feature panel" key={f.title}>
              <div className="icon">{f.icon}</div>
              <h3>{f.title}</h3>
              <p>{f.body}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="section container">
        <span className="kicker">How it works</span>
        <h2 className="section-title">From repo URL to launch verdict in under a minute</h2>
        <div className="panel steps">
          <div className="step">
            <div className="step-num">1</div>
            <div>
              <h3>Point Preflight at a public GitHub repo — or run the built-in demo</h3>
              <p>The repository is fetched read-only into an isolated, size-capped sandbox and deleted after the scan. Nothing is executed.</p>
            </div>
          </div>
          <div className="step">
            <div className="step-num">2</div>
            <div>
              <h3>Six analyzers run in parallel</h3>
              <p>Secrets, AI code patterns, auth &amp; API structure, prompt security, dependency intel (OSV.dev) and Docker/cloud configuration.</p>
            </div>
          </div>
          <div className="step">
            <div className="step-num">3</div>
            <div>
              <h3>Get a verdict: CLEARED, HOLD, or NO-GO</h3>
              <p>Every finding explained in plain English with a concrete fix, an estimated fix time, and a one-click AI remediation plan. Export the whole report as a PDF for stakeholders.</p>
            </div>
          </div>
        </div>
      </section>
    </main>
  );
}
