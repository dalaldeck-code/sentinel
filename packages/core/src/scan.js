import { scanSecrets } from './secrets.js';
import { scanPatterns } from './patterns.js';
import { parseDependencies } from './deps.js';
import { scanDependencies } from './osv.js';

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * Run every scanner over an in-memory file set.
 * @param {{path:string, content:string}[]} files
 * @param {{ fetchImpl?: Function, skipDependencies?: boolean }} [options]
 */
export async function runScan(files, options = {}) {
  const { fetchImpl, skipDependencies = false } = options;
  const list = Array.isArray(files) ? files : [];

  const secrets = scanSecrets(list);
  const patterns = scanPatterns(list);
  const deps = parseDependencies(list);

  let dependencies = [];
  if (!skipDependencies && deps.packages.length) {
    dependencies = await scanDependencies(deps, { fetchImpl });
  }

  const findings = [...secrets, ...patterns, ...dependencies];
  return {
    generatedAt: new Date().toISOString(),
    stats: {
      filesScanned: list.length,
      dependenciesChecked: skipDependencies ? 0 : deps.packages.length,
    },
    summary: summarize(findings),
    findings: sortBySeverity(findings),
  };
}

export function summarize(findings) {
  const s = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length };
  for (const f of findings) if (f.severity in s) s[f.severity]++;
  return s;
}

export function sortBySeverity(findings) {
  return [...findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  );
}
