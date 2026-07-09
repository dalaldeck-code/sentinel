'use client';

import {
  scanSecrets,
  scanPatterns,
  parseDependencies,
  summarize,
  sortBySeverity,
} from '@sentinel/core';

/**
 * Run the full scan from the browser. Secrets + patterns + manifest parsing
 * happen locally (code never leaves the page); only the resolved dependency
 * list is POSTed to /api/osv for the CVE lookup.
 */
export async function scanInBrowser(files) {
  const secrets = scanSecrets(files);
  const patterns = scanPatterns(files);
  const deps = parseDependencies(files);

  let dependencies = [];
  let osvError = null;
  if (deps.packages.length) {
    try {
      const res = await fetch('/api/osv', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ deps }),
      });
      const data = await res.json();
      dependencies = data.findings || [];
      osvError = data.error || null;
    } catch (err) {
      osvError = String(err?.message || err);
    }
  }

  const findings = sortBySeverity([...secrets, ...patterns, ...dependencies]);
  return {
    generatedAt: new Date().toISOString(),
    stats: {
      filesScanned: files.length,
      dependenciesChecked: deps.packages.length,
    },
    summary: summarize(findings),
    findings,
    osvError,
  };
}

// A ready-made vulnerable sample so visitors can try it in one click.
export const SAMPLE_FILES = [
  {
    path: 'package.json',
    content: `{
  "name": "demo-app",
  "dependencies": {
    "lodash": "4.17.4",
    "minimist": "1.2.0"
  },
  "devDependencies": {
    "handlebars": "4.0.11"
  }
}
`,
  },
  {
    path: 'src/config.js',
    content: `import { execSync } from 'node:child_process';
import crypto from 'node:crypto';

const AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
const apiKey = 'prod-9f8a7b6c5d4e3f2a1b0c';
const password = 'hunter2hunter2';

export function run(userInput, dir) {
  eval(userInput);
  execSync(\`rm -rf \${dir}\`);
  const token = 'tok_' + Math.random();
  return crypto.createHash('md5').update(password).digest('hex');
}
`,
  },
];
