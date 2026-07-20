# Preflight — AI Software Trust Platform

> **Can you safely launch?** Preflight is the pre-deployment trust layer for AI-built software.
> Point it at a repository and get a 0–100 **Trust Score**, a launch verdict
> (**CLEARED / HOLD / NO-GO**), and every finding explained in plain English with a concrete
> fix and time estimate.

Built for indie hackers, founders, freelancers, agencies and hackathon teams shipping
AI-generated code.

![verdicts](https://img.shields.io/badge/verdicts-CLEARED%20·%20HOLD%20·%20NO--GO-2de39f)

## What it scans

| Analyzer | What it catches |
|---|---|
| **Secrets** | AWS / Stripe / OpenAI / Anthropic / GitHub / Slack / Google keys, private keys, JWTs, live DB URLs, committed `.env` files — values are always redacted in reports |
| **AI code patterns** | The mistakes AI assistants make: string-built SQL, `eval()` on dynamic data, wildcard CORS, debug mode, disabled TLS verification, weak JWT verification, MD5 passwords, command injection, path traversal, `Math.random()` tokens, logged credentials |
| **Auth & API** | No auth layer on declared routes, unprotected write endpoints, mass assignment from `req.body`, missing rate limiting on login/signup, missing security headers |
| **Prompt security** | Prompt injection via string concatenation, LLM output rendered as HTML or executed, secrets in system prompts, missing token limits |
| **Supply chain** | Known vulnerabilities via the [OSV.dev](https://osv.dev) database, missing lockfiles, unpinned Python dependencies |
| **Config & Docker** | Committed `.env`/database files, `.gitignore` hygiene, root containers, secrets baked into images, `privileged: true`, mounted Docker sockets, `:latest` base images |

**Scoring:** category scores are weighted (secrets 24%, AI patterns 22%, auth/API 20%,
supply chain 14%, config 12%, prompt security 8%) with diminishing per-finding penalties —
and hard caps so a single critical can never hide behind a good average
(any critical ⇒ ≤ 49, any high ⇒ ≤ 74).

## Quick start (local)

Requires Node.js ≥ 20.

```bash
npm install
npm run dev          # http://localhost:3000
```

Click **"Scan the built-in vulnerable demo app"** on the scan page to see a full NO-GO
report immediately — no repo needed. The demo project in `samples/vulnerable-demo/`
is intentionally insecure and every credential in it is fake.

Production build:

```bash
npm run build
npm start
```

## Deploy with Docker

```bash
docker compose up --build -d      # serves on :3000
```

The image is multi-stage, runs as a non-root user, uses Next.js standalone output, and the
compose file sets `read_only: true` + `no-new-privileges`. Reports persist in the
`preflight-data` volume. Put a TLS-terminating reverse proxy (Caddy, nginx, Traefik) in
front for production.

## Configuration

Copy `.env.example` to `.env`:

| Variable | Required | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | no | Enables the **"Generate AI fix plan"** button (Claude-powered tailored remediation). Without it the button returns a friendly "not configured" message; the built-in fix guidance always works. |
| `DATA_DIR` | no | Where scan reports are stored (default `./data`) |

## How a scan works

1. A public GitHub repo is downloaded as a tarball (read-only — nothing is cloned with
   credentials, nothing is executed) into an isolated temp directory with hard limits:
   80 MB compressed, 512 KB/file, 4,000 files, symlinks skipped.
2. Six analyzers run in parallel over the extracted source.
3. The temp directory is deleted; only the (redacted) report JSON is stored.
4. Reports are served at `/reports/<id>` with one-click **PDF export** (print-optimized
   stylesheet) — an executive summary and the full developer detail in one document.

## Security of the platform itself

- Strict CSP (`default-src 'self'`, no external origins), `X-Frame-Options: DENY`,
  `nosniff`, HSTS, referrer and permissions policies on every response
- All API input validated with zod; GitHub URLs matched against a strict pattern
- Per-IP rate limiting on scan and remediation endpoints; max 2 concurrent scans
- Scan IDs are random and pattern-checked before any filesystem access (no traversal)
- Secrets found in scanned code are **redacted before storage** — full values never leave
  the scanner
- Tarball extraction is size-capped and symlinks are never followed
- Non-root container, read-only root filesystem, `no-new-privileges`

See [SECURITY.md](SECURITY.md) for the threat model and reporting policy.

## Project structure

```
app/                  Next.js App Router pages + API routes
  api/scans           create/list scans, per-scan get/delete
  api/jobs/[id]       scan job status polling
  api/remediate       optional Claude-powered fix plans
lib/engine/           the scan engine
  fetch.ts            GitHub tarball fetch + sandboxed file collection
  rules/              secrets, aipatterns, authapi, promptsec, deps, config
  scoring.ts          weighted Trust Score + verdict
lib/store.ts          JSON-on-disk report persistence (swap for Postgres at scale)
components/           gauge, finding cards, print export
samples/              intentionally vulnerable demo project (fake credentials)
```

## Roadmap (from the product plan)

- **Phase 1 (this build):** GitHub/URL scan, Trust Score, AI anti-patterns, secrets,
  PDF report ✅
- **Phase 2:** GitHub App + pull-request comments, continuous rescanning, AI auto-fix PRs
- **Phase 3:** browser extension, compliance mapping (SOC 2 / OWASP ASVS), team
  dashboards, SSO
