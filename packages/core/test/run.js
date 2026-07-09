// Minimal assertion runner (no test framework). Verifies the engine end-to-end
// against the vulnerable fixture, including a live OSV.dev lookup.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScan } from '../src/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fixtureDir = path.join(here, 'fixtures', 'vuln-project');
const names = ['package.json', 'config.js', '.env'];
const files = names.map((n) => ({
  path: n,
  content: fs.readFileSync(path.join(fixtureDir, n), 'utf8'),
}));

let failures = 0;
const check = (label, cond) => {
  console.log(`${cond ? '✓' : '✗'} ${label}`);
  if (!cond) failures++;
};

const report = await runScan(files);
const byRule = (id) => report.findings.filter((f) => f.ruleId === id);
const byCategory = (cat) => report.findings.filter((f) => f.category === cat);

console.log('\nSummary:', report.summary, '\n');

check('detects the AWS access key id', byRule('aws-access-key-id').length >= 1);
check('detects the GitHub token in .env', byRule('github-pat').length >= 1);

// Stripe rule is exercised with a string built at runtime, so no literal Stripe
// key lives in the repo (which would trip GitHub push protection).
const stripeKey = 'sk' + '_live_' + '0123456789abcdefghijABCDEF';
const stripeReport = await runScan(
  [{ path: 'pay.js', content: 'const k = "' + stripeKey + '";' }],
  { skipDependencies: true }
);
check(
  'detects a Stripe secret key (constructed)',
  stripeReport.findings.some((f) => f.ruleId === 'stripe-secret-key')
);
check('flags eval()', byRule('eval-usage').length >= 1);
check('flags shell command injection', byRule('command-injection').length >= 1);
check('flags weak hash (md5)', byRule('weak-hash').length >= 1);
check('never leaks a raw secret', byCategory('secret').every((f) => !/EXAMPLE|hunter2hunter2/.test(f.match || '')));

// Live OSV lookup — soft check so the suite still passes offline.
const deps = byCategory('dependency').filter((f) => f.ruleId !== 'osv-unavailable');
if (byRule('osv-unavailable').length) {
  console.log('⚠ OSV.dev unreachable — dependency check skipped (offline?)');
} else {
  check('finds known vulns in lodash@4.17.4 via OSV', deps.some((f) => f.package === 'lodash'));
  console.log(`  (OSV returned ${deps.length} dependency findings)`);
}

console.log(`\n${failures === 0 ? 'PASS' : failures + ' FAILED'}`);
process.exit(failures === 0 ? 0 : 1);
