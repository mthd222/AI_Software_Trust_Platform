# Security Policy

## Threat model

Preflight downloads and statically analyzes untrusted third-party code. The design
assumes every scanned repository is hostile.

**Scanned code is never executed.** The engine only reads files as text. Specific
mitigations:

| Threat | Mitigation |
|---|---|
| Zip-bomb / oversized repos | 80 MB compressed cap enforced while streaming; 512 KB per-file and 4,000-file caps during collection |
| Path traversal via archive entries | Extraction uses `tar`'s strict mode inside a dedicated temp dir that is always deleted; the collector never follows symlinks |
| Path traversal via API input | Scan/report IDs must match `^[a-f0-9]{12}$` before any filesystem access; GitHub URLs must match a strict owner/repo pattern |
| Secret exposure through reports | Detected secret values are redacted (first/last 4 chars) before the report is written to disk; full values are never stored or transmitted |
| Scanner abuse / DoS | Per-IP sliding-window rate limits on scan (6/min) and remediation (10/min) endpoints; max 2 concurrent scan jobs; 60s fetch timeout |
| XSS via scanned content | All finding text is rendered through React's default escaping; CSP blocks inline script execution and all external origins |
| Clickjacking / MIME sniffing | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` |
| Container escape | Non-root user, read-only root filesystem, `no-new-privileges`, no Docker socket, no privileged mode |
| Prompt injection against AI remediation | Only redacted, length-capped fields from the stored report are sent to the model — never raw repository content; responses are rendered as plain text |

## Known limitations (single-node MVP)

- Rate limiting and the job queue are in-memory: behind a load balancer with multiple
  replicas, move them to Redis or an edge limiter.
- Report storage is JSON-on-disk without authentication: deploy behind your own auth
  (reverse-proxy basic auth, Cloudflare Access, etc.) if reports are sensitive, or add
  the Team-tier auth layer before multi-tenant use.
- Private repositories are intentionally unsupported (no credential handling surface).

## Reporting a vulnerability

Open a private security advisory or email the maintainer. Please do not open public
issues for exploitable findings. You can expect an acknowledgement within 72 hours.
