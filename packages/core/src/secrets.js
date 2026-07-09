import { lineAt, lineText, redact, toGlobal } from './util.js';

// Curated, low-false-positive secret signatures. `capture` = which regex group
// holds the actual secret (for redaction); defaults to the whole match.
export const SECRET_RULES = [
  {
    id: 'aws-access-key-id',
    title: 'AWS Access Key ID',
    severity: 'critical',
    regex: /\bAKIA[0-9A-Z]{16}\b/,
    remediation: 'Revoke the key in IAM immediately and rotate. Never commit AWS credentials — use env vars or a secrets manager.',
  },
  {
    id: 'aws-secret-access-key',
    title: 'AWS Secret Access Key',
    severity: 'critical',
    regex: /aws_secret_access_key\s*[:=]\s*['"]?([A-Za-z0-9/+]{40})['"]?/i,
    capture: 1,
    remediation: 'Rotate the AWS secret key and remove it from source. Purge it from git history.',
  },
  {
    id: 'private-key',
    title: 'Private key block',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
    remediation: 'Remove the private key from the repo, rotate the key pair, and store keys outside version control.',
  },
  {
    id: 'github-pat',
    title: 'GitHub personal access token',
    severity: 'critical',
    regex: /\bgh[pousr]_[A-Za-z0-9]{36}\b/,
    remediation: 'Revoke the token in GitHub settings and rotate. Scope tokens minimally.',
  },
  {
    id: 'github-fine-grained-pat',
    title: 'GitHub fine-grained token',
    severity: 'critical',
    regex: /\bgithub_pat_[A-Za-z0-9_]{82}\b/,
    remediation: 'Revoke the fine-grained token in GitHub settings and rotate.',
  },
  {
    id: 'stripe-secret-key',
    title: 'Stripe secret key',
    severity: 'critical',
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/,
    remediation: 'Roll the key in the Stripe dashboard immediately — live keys can move real money.',
  },
  {
    id: 'google-api-key',
    title: 'Google API key',
    severity: 'high',
    regex: /\bAIza[0-9A-Za-z_\-]{35}\b/,
    remediation: 'Restrict or regenerate the key in Google Cloud console; add HTTP referrer/IP restrictions.',
  },
  {
    id: 'slack-token',
    title: 'Slack token',
    severity: 'high',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
    remediation: 'Revoke the token in the Slack app settings and rotate.',
  },
  {
    id: 'sendgrid-key',
    title: 'SendGrid API key',
    severity: 'high',
    regex: /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/,
    remediation: 'Delete the key in SendGrid and issue a new one.',
  },
  {
    id: 'npm-token',
    title: 'npm access token',
    severity: 'high',
    regex: /\bnpm_[A-Za-z0-9]{36}\b/,
    remediation: 'Revoke the token with `npm token revoke` and rotate.',
  },
  {
    id: 'slack-webhook',
    title: 'Slack incoming webhook URL',
    severity: 'medium',
    regex: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/,
    remediation: 'Regenerate the webhook — anyone with the URL can post to your channel.',
  },
  {
    id: 'jwt',
    title: 'JSON Web Token',
    severity: 'medium',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    remediation: 'If this is a real signed token, treat it as a credential — rotate the signing secret.',
  },
  {
    id: 'generic-secret',
    title: 'Hardcoded secret assignment',
    severity: 'medium',
    regex: /\b(?:api[_-]?key|secret|passwd|password|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*['"]([^'"]{8,})['"]/i,
    capture: 1,
    remediation: 'Move the value to an environment variable or secrets manager; never hardcode credentials.',
  },
];

// Values that look like placeholders / env references — not real leaks.
const PLACEHOLDER = /^(?:\$\{|process\.env|import\.meta|<|\{\{)|your[_-]?|example|changeme|placeholder|dummy|xxxx+|\*{4,}|\.{3,}/i;

export function scanSecrets(files) {
  const findings = [];
  for (const { path, content } of files) {
    if (typeof content !== 'string' || !content) continue;
    for (const rule of SECRET_RULES) {
      const re = toGlobal(rule.regex);
      let m;
      while ((m = re.exec(content)) !== null) {
        const value = rule.capture ? m[rule.capture] : m[0];
        if (rule.id === 'generic-secret' && PLACEHOLDER.test(value)) {
          if (m.index === re.lastIndex) re.lastIndex++;
          continue;
        }
        findings.push({
          category: 'secret',
          ruleId: rule.id,
          title: rule.title,
          severity: rule.severity,
          file: path,
          line: lineAt(content, m.index),
          match: redact(value),
          excerpt: lineText(content, m.index),
          remediation: rule.remediation,
        });
        if (m.index === re.lastIndex) re.lastIndex++;
      }
    }
  }
  return findings;
}
