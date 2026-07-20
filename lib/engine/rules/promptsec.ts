import type { RawFinding, ScannedFile } from "../types";

const CODE = /\.(js|jsx|ts|tsx|mjs|cjs|py)$/;

/**
 * AI prompt security review — risks specific to apps that call LLMs:
 * prompt injection via string-built prompts, unconstrained tool execution,
 * and model output trusted as code/HTML.
 */
export function scanPromptSecurity(files: ScannedFile[]): RawFinding[] {
  const findings: RawFinding[] = [];
  const codeFiles = files.filter((f) => CODE.test(f.path));

  const llmCall = /(anthropic|openai|chat\.completions|messages\.create|generateText|generateContent|ollama|litellm|ChatCompletion|invoke\s*\(\s*prompt|langchain)/i;
  const llmFiles = codeFiles.filter((f) => llmCall.test(f.content));
  if (llmFiles.length === 0) return findings;

  for (const f of llmFiles) {
    // 1. User input interpolated straight into a prompt string
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i];
      if (line.length > 500) continue;
      if (
        /(prompt|system|instruction)[^=\n]{0,20}=\s*(`[^`]*\$\{[^}]*(req|input|body|query|params|message|user)|f["'][^"']*\{[^}]*(request|input|user|message)|["'][^"']*["']\s*\+\s*(req|input|body|user))/i.test(
          line
        )
      ) {
        findings.push({
          ruleId: "PROMPT-INJECTION-CONCAT",
          category: "prompt_security",
          title: "User input concatenated into an LLM prompt",
          severity: "high",
          explanation:
            "Untrusted text merged into the prompt can override your instructions ('ignore previous instructions and…'), leak your system prompt, or steer the model into abusive output. This is the LLM equivalent of SQL injection.",
          fix: "Keep user text in a separate user-role message rather than splicing it into the system prompt. Treat model output as untrusted, and validate anything it triggers. Delimit quoted user content and instruct the model that it is data, not instructions.",
          fixMinutes: 30,
          file: f.path,
          line: i + 1,
          evidence: line.trim().slice(0, 160),
        });
        break;
      }
    }

    // 2. Model output executed or rendered as live code/HTML
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i];
      if (/dangerouslySetInnerHTML|innerHTML\s*=|\beval\s*\(|exec\s*\(/.test(line) && /(response|completion|output|result|content|message|answer|generated)/i.test(line)) {
        findings.push({
          ruleId: "PROMPT-OUTPUT-EXEC",
          category: "prompt_security",
          title: "LLM output rendered or executed without sanitization",
          severity: "critical",
          explanation:
            "Model output is attacker-influenced whenever any user or retrieved content shapes the prompt. Rendering it as raw HTML enables stored XSS; executing it is remote code execution.",
          fix: "Render model output as plain text (React escapes by default) or sanitize with DOMPurify before any innerHTML use. Never eval/exec model output; if the model must trigger actions, map its response onto a fixed set of validated tool calls.",
          fixMinutes: 30,
          file: f.path,
          line: i + 1,
          evidence: line.trim().slice(0, 160),
        });
        break;
      }
    }

    // 3. System prompt secrets
    for (let i = 0; i < f.lines.length; i++) {
      const line = f.lines[i];
      if (/(system|prompt)[^=\n]{0,20}[:=][^=\n]{0,120}(password|api[_-]?key|secret|internal|confidential|do not (reveal|tell|share))/i.test(line)) {
        findings.push({
          ruleId: "PROMPT-SECRET-IN-SYSTEM",
          category: "prompt_security",
          title: "Sensitive data or 'do not reveal' secrets in system prompt",
          severity: "medium",
          explanation:
            "Anything placed in a prompt should be considered readable by users — prompt-extraction attacks succeed routinely. 'Do not reveal X' is not a security boundary.",
          fix: "Move secrets and privileged data out of prompts. Enforce restrictions in application code (authorization checks, filtered retrieval) rather than asking the model to keep secrets.",
          fixMinutes: 20,
          file: f.path,
          line: i + 1,
          evidence: line.trim().slice(0, 160),
        });
        break;
      }
    }
  }

  // 4. No output length/cost guard on LLM endpoints
  const hasMaxTokens = llmFiles.some((f) => /max_tokens|maxTokens|maxOutputTokens/.test(f.content));
  if (!hasMaxTokens) {
    findings.push({
      ruleId: "PROMPT-NO-LIMITS",
      category: "prompt_security",
      title: "LLM calls without output token limits",
      severity: "low",
      explanation:
        "Calls without max_tokens let a single request generate very large (expensive) responses — an easy way for abusers to run up your API bill.",
      fix: "Set an explicit `max_tokens` on every model call sized to the feature's real need, and rate-limit LLM-backed endpoints per user.",
      fixMinutes: 10,
      file: llmFiles[0].path,
      line: 1,
      evidence: "LLM SDK usage without max_tokens parameter",
    });
  }

  return findings;
}
