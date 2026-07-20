import type { RawFinding, ScannedFile } from "../types";

const JS = /\.(js|jsx|ts|tsx|mjs|cjs)$/;
const PY = /\.py$/;

/**
 * Authentication & API surface review. These are structural checks rather than
 * single-line greps: they look at how routes are declared across the codebase
 * and whether any authentication layer exists at all.
 */
export function scanAuthApi(files: ScannedFile[]): RawFinding[] {
  const findings: RawFinding[] = [];
  const codeFiles = files.filter((f) => JS.test(f.path) || PY.test(f.path));

  // --- Detect route declarations and auth signals ---
  const routeRx =
    /\b(app|router|api)\.(get|post|put|delete|patch)\s*\(|@(app|router|api_view|bp)\.(get|post|put|delete|patch|route)|export\s+(async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\b/;
  const authSignal =
    /\b(auth|authenticate|requireAuth|isAuthenticated|login_required|jwt_required|verifyToken|passport|next-auth|nextauth|clerk|lucia|getServerSession|getSession|withAuth|Depends\s*\(\s*(get_current_user|oauth2)|bearer|api[_-]?key)\b/i;

  let routeCount = 0;
  let filesWithRoutes: string[] = [];
  let anyAuthSignal = false;
  const mutatingUnprotected: { file: string; line: number; evidence: string }[] = [];

  for (const f of codeFiles) {
    const hasRoutes = routeRx.test(f.content);
    if (hasRoutes) {
      routeCount++;
      filesWithRoutes.push(f.path);
    }
    if (authSignal.test(f.content)) anyAuthSignal = true;

    if (hasRoutes && !authSignal.test(f.content)) {
      for (let i = 0; i < f.lines.length; i++) {
        const line = f.lines[i];
        if (/\b(app|router)\.(post|put|delete|patch)\s*\(|@(app|bp)\.(post|put|delete|patch)|export\s+(async\s+)?function\s+(POST|PUT|DELETE|PATCH)\b/.test(line)) {
          mutatingUnprotected.push({ file: f.path, line: i + 1, evidence: line.trim().slice(0, 160) });
          break;
        }
      }
    }
  }

  if (routeCount > 0 && !anyAuthSignal) {
    findings.push({
      ruleId: "AUTH-NONE",
      category: "auth_api",
      title: "No authentication layer detected on API routes",
      severity: "critical",
      explanation: `This project declares HTTP routes in ${routeCount} file(s) but no recognizable authentication mechanism (sessions, JWT verification, auth middleware, or an auth provider SDK) was found anywhere. If any of these endpoints read or write user data, they are open to the entire internet the moment you deploy.`,
      fix: "Add an authentication layer before launch: NextAuth/Auth.js, Clerk or Lucia for Next.js; `Depends(get_current_user)` with OAuth2/JWT for FastAPI; or at minimum a shared API key checked in middleware for machine-to-machine APIs.",
      fixMinutes: 120,
      file: filesWithRoutes[0] ?? "",
      line: 1,
      evidence: `${routeCount} route file(s), 0 auth signals`,
    });
  } else {
    for (const m of mutatingUnprotected.slice(0, 5)) {
      findings.push({
        ruleId: "AUTH-UNPROTECTED-MUTATION",
        category: "auth_api",
        title: "State-changing endpoint without visible auth check",
        severity: "high",
        explanation:
          "This file declares POST/PUT/DELETE endpoints but contains no authentication or authorization check. Write endpoints without auth let anyone create, modify or delete data.",
        fix: "Apply your auth middleware to this router, or check the session/token at the top of the handler and return 401 before any data access.",
        fixMinutes: 30,
        file: m.file,
        line: m.line,
        evidence: m.evidence,
      });
    }
  }

  // --- Missing rate limiting on auth-ish endpoints ---
  const hasLoginRoute = codeFiles.some((f) => /\/(login|signin|sign-in|auth|register|signup)["'`]/i.test(f.content));
  const hasRateLimit = codeFiles.some((f) =>
    /(rate[-_ ]?limit|slowapi|express-rate-limit|limiter|upstash\/ratelimit|throttle)/i.test(f.content)
  );
  if (hasLoginRoute && !hasRateLimit) {
    const f = codeFiles.find((x) => /\/(login|signin|sign-in|register|signup)["'`]/i.test(x.content))!;
    const line = f.lines.findIndex((l) => /\/(login|signin|sign-in|register|signup)["'`]/i.test(l)) + 1;
    findings.push({
      ruleId: "AUTH-NO-RATELIMIT",
      category: "auth_api",
      title: "Login/signup endpoints without rate limiting",
      severity: "medium",
      explanation:
        "Authentication endpoints with no rate limiting allow unlimited password guessing and mass account creation by bots.",
      fix: "Add a limiter in front of auth routes: `express-rate-limit` (Node), `slowapi` (FastAPI), or your platform's edge rate limiting. 5–10 attempts per minute per IP is a sane start.",
      fixMinutes: 25,
      file: f.path,
      line: Math.max(line, 1),
      evidence: "auth routes present, no rate-limiter dependency or middleware found",
    });
  }

  // --- Security headers / helmet ---
  const isExpress = codeFiles.some((f) => /require\(["']express["']\)|from\s+["']express["']/.test(f.content));
  const hasHelmet = codeFiles.some((f) => /helmet/i.test(f.content));
  if (isExpress && !hasHelmet) {
    const f = codeFiles.find((x) => /require\(["']express["']\)|from\s+["']express["']/.test(x.content))!;
    findings.push({
      ruleId: "API-NO-SECURITY-HEADERS",
      category: "auth_api",
      title: "Express app without security headers (helmet)",
      severity: "low",
      explanation:
        "Without security headers the app is more exposed to clickjacking, MIME sniffing and content injection in browsers.",
      fix: "`npm i helmet` and add `app.use(helmet())` before your routes.",
      fixMinutes: 10,
      file: f.path,
      line: 1,
      evidence: "express detected without helmet",
    });
  }

  // --- Mass assignment ---
  for (const f of codeFiles) {
    if (!JS.test(f.path)) continue;
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i];
      if (/\.(create|update|insertOne|updateOne|save)\s*\(\s*(\{\s*\.\.\.)?\s*req\.body\s*[)}]/.test(line)) {
        findings.push({
          ruleId: "API-MASS-ASSIGNMENT",
          category: "auth_api",
          title: "Request body written to database unfiltered",
          severity: "high",
          explanation:
            "Passing `req.body` straight into a create/update lets clients set fields you never intended — `isAdmin: true`, `credits: 99999`. AI-generated CRUD handlers do this by default.",
          fix: "Validate and pick allowed fields explicitly: parse with zod (`schema.parse(req.body)`) or destructure only the expected properties before writing.",
          fixMinutes: 20,
          file: f.path,
          line: i + 1,
          evidence: line.trim().slice(0, 160),
        });
        break;
      }
    }
  }

  return findings;
}
