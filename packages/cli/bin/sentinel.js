#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { runScan } from '@sentinel/core';

const VERSION = '0.1.0';
const MAX_FILE_BYTES = 1_000_000;
const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'out',
  'coverage', '.turbo', '.vercel', '.cache',
]);
const SCAN_EXT = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.yml', '.yaml',
  '.sh', '.py', '.rb', '.go', '.java', '.php', '.env', '.ini', '.xml',
  '.html', '.vue', '.svelte', '.txt', '.config', '.toml', '.properties',
]);

const c = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', yellow: '\x1b[33m', cyan: '\x1b[36m',
  gray: '\x1b[90m', green: '\x1b[32m', white: '\x1b[97m',
  bgRed: '\x1b[41m',
};

const SEV_STYLE = {
  critical: (s) => `${c.bgRed}${c.white}${c.bold} ${s} ${c.reset}`,
  high: (s) => `${c.red}${c.bold}${s}${c.reset}`,
  medium: (s) => `${c.yellow}${s}${c.reset}`,
  low: (s) => `${c.cyan}${s}${c.reset}`,
  info: (s) => `${c.gray}${s}${c.reset}`,
};

function parseArgs(argv) {
  const args = { path: '.', json: false, deps: true, help: false };
  for (const a of argv) {
    if (a === '--json') args.json = true;
    else if (a === '--no-deps') args.deps = false;
    else if (a === '-h' || a === '--help') args.help = true;
    else if (!a.startsWith('-')) args.path = a;
  }
  return args;
}

function collectFiles(root) {
  const files = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(full);
      } else if (e.isFile()) {
        const ext = path.extname(e.name);
        const isDotEnv = e.name === '.env' || e.name.startsWith('.env.');
        const isManifest = e.name === 'package.json' || e.name === 'package-lock.json';
        if (!SCAN_EXT.has(ext) && !isDotEnv && !isManifest) continue;
        try {
          if (fs.statSync(full).size > MAX_FILE_BYTES) continue;
          files.push({ path: path.relative(root, full), content: fs.readFileSync(full, 'utf8') });
        } catch {
          /* unreadable — skip */
        }
      }
    }
  };
  walk(root);
  return files;
}

function bar(summary) {
  const parts = [];
  for (const sev of ['critical', 'high', 'medium', 'low', 'info']) {
    const n = summary[sev];
    if (n) parts.push(SEV_STYLE[sev](`${sev.toUpperCase()} ${n}`));
  }
  return parts.length ? parts.join('   ') : `${c.green}${c.bold}No issues found ✓${c.reset}`;
}

function printReport(report, root) {
  const groups = { secret: [], dependency: [], pattern: [] };
  for (const f of report.findings) (groups[f.category] ||= []).push(f);

  console.log(`\n${c.bold}Sentinel v${VERSION}${c.reset} ${c.dim}— ${root}${c.reset}`);
  console.log(
    `${c.dim}Scanned ${report.stats.filesScanned} files · ${report.stats.dependenciesChecked} dependencies${c.reset}\n`
  );
  console.log('  ' + bar(report.summary) + '\n');

  const sections = [
    ['secret', 'SECRETS'],
    ['dependency', 'DEPENDENCIES'],
    ['pattern', 'RISKY PATTERNS'],
  ];
  for (const [key, label] of sections) {
    const items = groups[key] || [];
    if (!items.length) continue;
    console.log(`${c.bold}${label}${c.reset} ${c.dim}(${items.length})${c.reset}`);
    for (const f of items) {
      const tag = SEV_STYLE[f.severity](f.severity.toUpperCase());
      const loc = f.file ? ` ${c.dim}${f.file}${f.line ? ':' + f.line : ''}${c.reset}` : '';
      const extra = f.package ? ` ${c.dim}${f.package}@${f.version}${c.reset}` : '';
      console.log(`  ${tag} ${f.title}${extra}${loc}`);
      if (f.match) console.log(`      ${c.gray}match: ${f.match}${c.reset}`);
      else if (f.excerpt) console.log(`      ${c.gray}${f.excerpt}${c.reset}`);
      if (f.fixed) console.log(`      ${c.green}fix: upgrade to ${f.fixed}+${c.reset}`);
      if (f.reference) console.log(`      ${c.dim}${f.reference}${c.reset}`);
      console.log(`      ${c.dim}→ ${f.remediation}${c.reset}`);
    }
    console.log('');
  }
}

function help() {
  console.log(`
${c.bold}Sentinel${c.reset} — repository security scanner

${c.bold}Usage${c.reset}
  sentinel [path] [options]

${c.bold}Options${c.reset}
  --json        Output the raw JSON report
  --no-deps     Skip the OSV.dev dependency vulnerability lookup
  -h, --help    Show this help

${c.bold}Exit codes${c.reset}
  0   no critical or high findings
  1   at least one critical or high finding
`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) return help();

  const root = path.resolve(args.path);
  if (!fs.existsSync(root)) {
    console.error(`Path not found: ${root}`);
    process.exit(2);
  }

  const files = collectFiles(root);
  const report = await runScan(files, { skipDependencies: !args.deps });

  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printReport(report, path.relative(process.cwd(), root) || '.');
  }

  const failing = report.summary.critical + report.summary.high;
  process.exit(failing > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(2);
});
