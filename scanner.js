"use strict";

const RULES = [
  {
    id: "PY001",
    language: "Python",
    severity: "High",
    title: "Dynamic code execution",
    pattern: /\b(eval|exec)\s*\(/,
    explanation: "eval() and exec() execute strings as code. If any part of the string is untrusted, an attacker may run arbitrary Python code.",
    fix: "Avoid evaluating input. Use a safe parser for the expected data format, or map allowed choices to predefined functions."
  },
  {
    id: "PY002",
    language: "Python",
    severity: "High",
    title: "Unsafe pickle deserialization",
    pattern: /\b(?:pickle|cPickle)\s*\.\s*loads?\s*\(/,
    explanation: "Loading a pickle from an untrusted source can execute attacker-controlled code during deserialization.",
    fix: "Do not unpickle untrusted data. Prefer JSON for simple data, or use a format with a safe, explicit schema."
  },
  {
    id: "PY003",
    language: "Python",
    severity: "High",
    title: "Subprocess uses a shell",
    pattern: /\bsubprocess\.(?:run|call|Popen|check_call|check_output)\s*\([^)]*\bshell\s*=\s*True/,
    explanation: "Passing data to a shell command can allow shell injection if that data is attacker-controlled.",
    fix: "Pass a list of arguments (for example, subprocess.run([\"tool\", user_value], check=True)) and keep shell=False."
  },
  {
    id: "PY004",
    language: "Python",
    severity: "High",
    title: "Possible hard-coded secret",
    pattern: /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*(['"])(?!\s*(?:|changeme|example|placeholder|your[_ -].*|<.*>)\1)[^'"]{8,}\1/i,
    explanation: "A credential embedded in source can be exposed through source control, packages, or logs.",
    fix: "Revoke and rotate the exposed credential. Load secrets from a secret manager or environment variable, and keep them out of source control."
  },
  {
    id: "PY005",
    language: "Python",
    severity: "High",
    title: "Possible SQL injection",
    pattern: /\.(?:execute|executemany)\s*\(\s*(?:f['"]|['"][^'"]*%s?[^'"]*['"]\s*%|\s*['"][^'"]*['"]\s*\+)/i,
    explanation: "Building a SQL statement with string formatting or concatenation can let input change the query.",
    fix: "Use parameterized queries, such as cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))."
  },
  {
    id: "PY006",
    language: "Python",
    severity: "Medium",
    title: "Potentially unsafe YAML loading",
    pattern: /\byaml\.load\s*\(/,
    explanation: "yaml.load() can construct unsafe Python objects when processing untrusted YAML, depending on the PyYAML version and loader.",
    fix: "Use yaml.safe_load() for untrusted input, or explicitly select SafeLoader."
  },
  {
    id: "HTML001",
    language: "HTML",
    severity: "High",
    title: "JavaScript URL",
    pattern: /\b(?:href|src)\s*=\s*(['"])\s*javascript\s*:/i,
    explanation: "A javascript: URL can execute script when followed or loaded. This is especially dangerous when the URL is assembled from untrusted input.",
    fix: "Remove the javascript: URL. Use a real button with an event handler, and validate any user-provided URL against an allowlist of safe schemes."
  },
  {
    id: "HTML002",
    language: "HTML",
    severity: "Medium",
    title: "Inline event handler",
    pattern: /\bon[a-z]+\s*=\s*(['"])/i,
    explanation: "Inline event handlers mix executable JavaScript into markup and make unsafe HTML injection more likely to become cross-site scripting (XSS).",
    fix: "Move behavior to a separate script and register event listeners. When displaying user content, insert it as text rather than HTML."
  },
  {
    id: "HTML003",
    language: "HTML",
    severity: "Medium",
    title: "New tab link may allow tabnabbing",
    pattern: /<a\b[^>]*\btarget\s*=\s*(['"]?)_blank\1[^>]*>/i,
    explanation: "A link opened in a new tab can give the destination page access to window.opener in some browser configurations.",
    fix: "Add rel=\"noopener noreferrer\" to the link (for example, target=\"_blank\" rel=\"noopener noreferrer\")."
  },
  {
    id: "CSS001",
    language: "CSS",
    severity: "High",
    title: "JavaScript URL in CSS",
    pattern: /url\s*\(\s*(['"]?)\s*javascript\s*:/i,
    explanation: "A javascript: URL in a CSS resource reference is unsafe and may execute in some parsing contexts or legacy browsers.",
    fix: "Remove the javascript: URL and use a static, trusted resource URL."
  },
  {
    id: "CSS002",
    language: "CSS",
    severity: "Medium",
    title: "Legacy CSS expression",
    pattern: /\bexpression\s*\(/i,
    explanation: "The legacy expression() feature can execute script-like expressions in old Internet Explorer versions.",
    fix: "Remove expression() and use standard CSS properties or safe JavaScript outside the stylesheet."
  },
  {
    id: "CSS003",
    language: "CSS",
    severity: "Low",
    title: "Insecure HTTP stylesheet import",
    pattern: /@import\s+(?:url\s*\()?\s*(['"]?)http:\/\//i,
    explanation: "An HTTP stylesheet can be modified in transit and may be blocked as mixed content on HTTPS pages.",
    fix: "Use HTTPS for the imported stylesheet, or serve a reviewed copy from your own trusted origin."
  }
];

const LANGUAGE_BY_EXTENSION = Object.freeze({
  ".html": "HTML",
  ".htm": "HTML",
  ".css": "CSS",
  ".py": "Python"
});

function languageForFile(name) {
  const match = /\.[^.\\/]+$/.exec(name);
  return match ? LANGUAGE_BY_EXTENSION[match[0].toLowerCase()] || null : null;
}

function scanSource(name, source, language) {
  const findings = [];
  const lines = source.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    for (const rule of RULES) {
      if (rule.language !== language || !rule.pattern.test(lines[index])) {
        continue;
      }

      if (rule.id === "HTML003" && /\brel\s*=\s*(['"])[^'"]*\b(?:noopener|noreferrer)\b/i.test(lines[index])) {
        continue;
      }

      findings.push({
        id: rule.id,
        language: rule.language,
        severity: rule.severity,
        title: rule.title,
        file: name,
        line: index + 1,
        code: lines[index].trim().slice(0, 240),
        explanation: rule.explanation,
        fix: rule.fix
      });
    }
  }
  return findings;
}

function scanFiles(files) {
  const findings = [];
  for (const file of files) {
    const language = languageForFile(file.name);
    if (language) {
      findings.push(...scanSource(file.name, file.content, language));
    }
  }
  const severityOrder = { Critical: 0, High: 1, Medium: 2, Low: 3 };
  findings.sort((a, b) =>
    severityOrder[a.severity] - severityOrder[b.severity] ||
    a.file.localeCompare(b.file) ||
    a.line - b.line
  );
  return findings;
}

const CodeShieldScanner = { languageForFile, scanSource, scanFiles };

if (typeof module !== "undefined" && module.exports) {
  module.exports = CodeShieldScanner;
}
if (typeof window !== "undefined") {
  window.CodeShieldScanner = CodeShieldScanner;
}
