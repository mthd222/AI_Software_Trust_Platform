import type { RawFinding, ScannedFile, Severity } from "../types";

interface PatternRule {
  id: string;
  title: string;
  severity: Severity;
  /** File filter — only run on matching paths. */
  files?: RegExp;
  pattern: RegExp;
  /** Skip if the matching line also matches this (comment guards etc.). */
  unless?: RegExp;
  explanation: string;
  fix: string;
  fixMinutes: number;
}

const CODE = /\.(js|jsx|ts|tsx|mjs|cjs|py|rb|php|go|java)$/;
const JS = /\.(js|jsx|ts|tsx|mjs|cjs)$/;
const PY = /\.py$/;

// Insecure patterns that show up disproportionately in AI-generated code:
// assistants optimise for "it runs" — permissive CORS, debug flags, string-built
// SQL, eval on model output, disabled TLS verification.
const RULES: PatternRule[] = [
  {
    id: "AI-SQL-CONCAT",
    title: "SQL query built with string concatenation",
    severity: "critical",
    files: CODE,
    pattern:
      /(query|execute|raw)\s*\(\s*(["'`])\s*(SELECT|INSERT|UPDATE|DELETE)[^"'`]*\2\s*\+|(SELECT|INSERT|UPDATE|DELETE)[^"'`\n]*(\$\{|%s['"]\s*%|"\s*\+\s*\w|'\s*\+\s*\w|\+\s*req\.|f["'](SELECT|INSERT))/i,
    unless: /^\s*(#|\/\/|\*)/,
    explanation:
      "User input concatenated into SQL is the classic injection hole. AI assistants often produce template-string queries because they read naturally — one crafted input can dump or destroy your whole database.",
    fix: "Use parameterized queries: `db.query('SELECT * FROM users WHERE id = $1', [id])` (or your ORM's bound parameters). Never interpolate request data into the SQL string.",
    fixMinutes: 20,
  },
  {
    id: "AI-EVAL",
    title: "eval()/exec() on dynamic data",
    severity: "critical",
    files: CODE,
    pattern: /\b(eval|exec)\s*\(\s*(?!["'`]\s*["'`])[^)]*\b(req|request|input|body|params|query|response|output|result|message|content|text)\b/i,
    unless: /^\s*(#|\/\/|\*)/,
    explanation:
      "Passing dynamic data — especially user input or LLM output — to eval/exec means anyone who controls that data can run arbitrary code on your server.",
    fix: "Remove eval/exec entirely. Parse structured data with JSON.parse / a schema validator, and dispatch behaviour through an explicit allowlist of functions.",
    fixMinutes: 30,
  },
  {
    id: "AI-CORS-WILDCARD",
    title: "CORS allows any origin",
    severity: "high",
    files: CODE,
    pattern: /(Access-Control-Allow-Origin["'\s:,]+\*|cors\(\s*\{[^}]*origin\s*:\s*["']?\*|allow_origins\s*=\s*\[\s*["']\*)/i,
    explanation:
      "A wildcard CORS policy lets any website in the world call your API from a visitor's browser. Combined with cookie or token auth this enables data theft; AI assistants add `origin: '*'` to silence CORS errors during development.",
    fix: "List your real frontend origins explicitly, e.g. `cors({ origin: ['https://app.example.com'] })`, and keep credentials disabled for cross-origin requests unless required.",
    fixMinutes: 10,
  },
  {
    id: "AI-DEBUG-ON",
    title: "Debug mode enabled",
    severity: "high",
    files: CODE,
    pattern: /(debug\s*=\s*True|DEBUG\s*[:=]\s*(true|True|1)\b|app\.run\([^)]*debug\s*=\s*True)/,
    unless: /^\s*(#|\/\/|\*)|process\.env|os\.environ|getenv/,
    explanation:
      "Debug mode in production leaks stack traces, environment details and sometimes an interactive debugger (Flask/Werkzeug's console allows remote code execution).",
    fix: "Drive debug from the environment: `debug=os.environ.get('FLASK_DEBUG') == '1'` and make sure production sets it off. For Django, `DEBUG = os.environ.get('DEBUG', 'False') == 'True'`.",
    fixMinutes: 10,
  },
  {
    id: "AI-TLS-VERIFY-OFF",
    title: "TLS certificate verification disabled",
    severity: "high",
    files: CODE,
    pattern: /(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[^=\n]*=\s*["']?0|InsecureSkipVerify\s*:\s*true)/,
    unless: /^\s*(#|\/\/|\*)/,
    explanation:
      "Disabling certificate verification makes every HTTPS call interceptable. Assistants suggest it to get past local certificate errors, and it quietly ships to production.",
    fix: "Remove the override. If you need to trust an internal CA, add its certificate to the trust store (`REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`) instead of disabling verification.",
    fixMinutes: 15,
  },
  {
    id: "AI-JWT-NONE-OR-WEAK",
    title: "Weak JWT verification",
    severity: "critical",
    files: CODE,
    pattern: /(algorithms?\s*[:=]\s*\[?\s*["']none["']|jwt\.decode\([^)]*verify\s*=\s*False|\.decode\([^)]*options\s*=\s*\{[^}]*["']verify_signature["']\s*:\s*False)/i,
    explanation:
      "Accepting the 'none' algorithm or skipping signature verification means anyone can forge a token and become any user, including admin.",
    fix: "Always verify: `jwt.verify(token, secret, { algorithms: ['HS256'] })` / `jwt.decode(token, key, algorithms=['HS256'])`. Pin the algorithm list server-side.",
    fixMinutes: 15,
  },
  {
    id: "AI-WEAK-HASH-PASSWORD",
    title: "Passwords hashed with MD5/SHA — or not at all",
    severity: "critical",
    files: CODE,
    pattern: /(md5|sha1|sha256)\s*\([^)]*password|password[^=\n]{0,20}=\s*.{0,30}(md5|sha1)\(|hashlib\.(md5|sha1|sha256)\([^)]*(password|pwd)/i,
    unless: /bcrypt|scrypt|argon2|pbkdf2/i,
    explanation:
      "Plain MD5/SHA digests are crackable at billions of guesses per second. If your user table leaks, every password is recoverable.",
    fix: "Use a purpose-built password hash: bcrypt, scrypt or argon2 (`bcrypt.hash(password, 12)`, `argon2.hash(password)`). These are deliberately slow and salted.",
    fixMinutes: 25,
  },
  {
    id: "AI-COMMAND-INJECTION",
    title: "Shell command built from user input",
    severity: "critical",
    files: CODE,
    pattern: /(child_process|exec(Sync)?|spawn(Sync)?|os\.system|subprocess\.(run|call|Popen))\s*\([^)]*(\$\{|\+\s*(req|input|body|params|query|filename|args)|shell\s*=\s*True[^)]*\+|f["'][^"']*\{)/i,
    unless: /^\s*(#|\/\/|\*)/,
    explanation:
      "Interpolating request data into a shell command lets attackers append `; rm -rf /` or exfiltrate secrets. AI-generated file-conversion and git-helper endpoints do this constantly.",
    fix: "Use argument arrays with no shell: `execFile('convert', [safePath])` / `subprocess.run(['convert', safe_path], shell=False)`, and validate the input against an allowlist first.",
    fixMinutes: 25,
  },
  {
    id: "AI-PICKLE-UNTRUSTED",
    title: "Deserializing untrusted data",
    severity: "high",
    files: PY,
    pattern: /(pickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)(?![^)]*safe_load))/,
    unless: /^\s*(#|\/\/|\*)/,
    explanation:
      "pickle and unsafe yaml.load execute arbitrary code embedded in the payload. If the data ever comes from a user, an upload, or a model, this is remote code execution.",
    fix: "Use `json` for data interchange, or `yaml.safe_load`. If you must unpickle, only from files you created and signed.",
    fixMinutes: 20,
  },
  {
    id: "AI-PATH-TRAVERSAL",
    title: "File path built from request input",
    severity: "high",
    files: CODE,
    pattern: /(readFile(Sync)?|createReadStream|sendFile|open|send_file)\s*\([^)]*(req\.(params|query|body)|request\.(args|form|GET|POST)\b)[^)]*\)/i,
    unless: /^\s*(#|\/\/|\*)|(basename|resolve.*startsWith|secure_filename|safe_join)/,
    explanation:
      "Serving a file whose path comes straight from the request lets attackers walk out of the intended directory with `../../` and read .env files, source code or system files.",
    fix: "Normalise and contain the path: `const p = path.resolve(BASE, name); if (!p.startsWith(BASE + path.sep)) reject();` — or use `secure_filename`/`safe_join` in Flask.",
    fixMinutes: 20,
  },
  {
    id: "AI-MATH-RANDOM-TOKEN",
    title: "Security token generated with weak randomness",
    severity: "high",
    files: JS,
    pattern: /(token|secret|otp|code|session|reset)[^=\n]{0,20}=[^=\n]{0,40}Math\.random\(\)/i,
    explanation:
      "Math.random() is predictable — attackers can reconstruct its state and guess password-reset codes or session tokens.",
    fix: "Use `crypto.randomBytes(32).toString('hex')` or `crypto.randomUUID()` for anything security-relevant.",
    fixMinutes: 10,
  },
  {
    id: "AI-CONSOLE-SECRETS",
    title: "Credentials written to logs",
    severity: "medium",
    files: CODE,
    pattern: /(console\.(log|info|debug)|print|logger?\.(info|debug))\s*\([^)]*\b(password|token|secret|api[_-]?key|authorization)\b/i,
    unless: /^\s*(#|\/\/|\*)|(redact|mask|\*\*\*)/i,
    explanation:
      "Logged credentials end up in log aggregators, crash reports and terminal scrollback — places with far weaker access control than your database.",
    fix: "Remove the log line or log a redacted form (`token.slice(0,4) + '…'`). Add a lint rule to keep them out.",
    fixMinutes: 5,
  },
];

export function scanAiPatterns(files: ScannedFile[]): RawFinding[] {
  const findings: RawFinding[] = [];
  for (const file of files) {
    for (const rule of RULES) {
      if (rule.files && !rule.files.test(file.path)) continue;
      for (let i = 0; i < file.lines.length; i++) {
        const lineText = file.lines[i];
        if (lineText.length > 500) continue;
        rule.pattern.lastIndex = 0;
        if (!rule.pattern.test(lineText)) continue;
        if (rule.unless && rule.unless.test(lineText)) continue;
        findings.push({
          ruleId: rule.id,
          category: "ai_patterns",
          title: rule.title,
          severity: rule.severity,
          explanation: rule.explanation,
          fix: rule.fix,
          fixMinutes: rule.fixMinutes,
          file: file.path,
          line: i + 1,
          evidence: lineText.trim().slice(0, 160),
        });
        break; // one finding per rule per file keeps reports readable
      }
    }
  }
  return findings;
}
