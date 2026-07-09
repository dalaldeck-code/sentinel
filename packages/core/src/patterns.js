import { lineAt, lineText, toGlobal } from './util.js';

// High-signal risky-code heuristics. Deliberately narrow — we do NOT claim to
// cover the OWASP Top 10; these are concrete, defensible checks a static pass
// can make honestly.
export const PATTERN_RULES = [
  {
    id: 'eval-usage',
    title: 'Use of eval()',
    severity: 'high',
    regex: /\beval\s*\(/,
    remediation: 'Avoid eval — it executes arbitrary code. Parse data (JSON.parse) or refactor the logic.',
  },
  {
    id: 'function-constructor',
    title: 'Dynamic code via new Function()',
    severity: 'medium',
    regex: /\bnew\s+Function\s*\(/,
    remediation: 'The Function constructor evaluates strings as code. Replace with a concrete function.',
  },
  {
    id: 'command-injection',
    title: 'Shell command built from interpolation',
    severity: 'high',
    regex: /\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*`[^`]*\$\{/,
    remediation: 'Interpolating into a shell command invites injection. Pass args as an array, or validate/escape input.',
  },
  {
    id: 'tls-verification-disabled',
    title: 'TLS certificate verification disabled',
    severity: 'high',
    regex: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/,
    remediation: 'Disabling TLS verification exposes you to MITM. Trust a proper CA instead.',
  },
  {
    id: 'weak-hash',
    title: 'Weak hash algorithm (MD5/SHA-1)',
    severity: 'medium',
    regex: /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/i,
    remediation: 'MD5/SHA-1 are broken for security use. Use SHA-256+, and bcrypt/argon2 for passwords.',
  },
  {
    id: 'dangerous-inner-html',
    title: 'dangerouslySetInnerHTML',
    severity: 'medium',
    regex: /dangerouslySetInnerHTML/,
    remediation: 'Renders raw HTML — an XSS vector if the value is user-controlled. Sanitize (e.g. DOMPurify) first.',
  },
  {
    id: 'inner-html-assignment',
    title: 'Assignment to innerHTML',
    severity: 'medium',
    regex: /\.innerHTML\s*=\s*(?!['"`]\s*['"`])/,
    remediation: 'Setting innerHTML with dynamic data risks XSS. Use textContent or sanitize the HTML.',
  },
  {
    id: 'document-write',
    title: 'document.write()',
    severity: 'low',
    regex: /\bdocument\.write\s*\(/,
    remediation: 'document.write can enable XSS and blocks parsing. Use DOM APIs instead.',
  },
  {
    id: 'insecure-random-secret',
    title: 'Math.random() used for a secret/token',
    severity: 'medium',
    regex: /(?:token|secret|password|otp|nonce|salt)[^\n]{0,40}Math\.random\s*\(\)|Math\.random\s*\(\)[^\n]{0,40}(?:token|secret|password|otp|nonce|salt)/i,
    remediation: 'Math.random() is not cryptographically secure. Use crypto.randomBytes / crypto.getRandomValues.',
  },
];

export function scanPatterns(files) {
  const findings = [];
  for (const { path, content } of files) {
    if (typeof content !== 'string' || !content) continue;
    for (const rule of PATTERN_RULES) {
      const re = toGlobal(rule.regex);
      let m;
      while ((m = re.exec(content)) !== null) {
        findings.push({
          category: 'pattern',
          ruleId: rule.id,
          title: rule.title,
          severity: rule.severity,
          file: path,
          line: lineAt(content, m.index),
          excerpt: lineText(content, m.index),
          remediation: rule.remediation,
        });
        if (m.index === re.lastIndex) re.lastIndex++;
      }
    }
  }
  return findings;
}
