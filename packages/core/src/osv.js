// Query OSV.dev for known vulnerabilities in the resolved dependency set.
// OSV is free and needs no API key. `fetchImpl` is injected so the CLI can use
// Node's global fetch directly while the web app routes through a serverless
// proxy (browsers can't call OSV cross-origin).

const OSV_BATCH = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN = 'https://api.osv.dev/v1/vulns/';

export async function scanDependencies(deps, options = {}) {
  const { fetchImpl = fetch, fetchDetails = true } = options;
  const pkgs = deps.packages.filter((p) => p.version);
  if (!pkgs.length) return [];

  let results;
  try {
    const res = await fetchImpl(OSV_BATCH, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        queries: pkgs.map((p) => ({
          package: { name: p.name, ecosystem: 'npm' },
          version: p.version,
        })),
      }),
    });
    if (!res.ok) throw new Error(`OSV responded ${res.status}`);
    results = (await res.json()).results || [];
  } catch (err) {
    return [
      {
        category: 'dependency',
        ruleId: 'osv-unavailable',
        severity: 'info',
        title: 'Dependency vulnerability lookup unavailable',
        excerpt: String(err.message || err),
        remediation: 'Retry when OSV.dev is reachable, or run `npm audit` locally.',
      },
    ];
  }

  const affected = [];
  const idSet = new Set();
  results.forEach((r, i) => {
    const vulns = r?.vulns || [];
    if (vulns.length) {
      affected.push({ pkg: pkgs[i], ids: vulns.map((v) => v.id) });
      if (fetchDetails) vulns.forEach((v) => idSet.add(v.id));
    }
  });

  const details = {};
  if (fetchDetails && idSet.size) {
    await Promise.all(
      [...idSet].map(async (id) => {
        try {
          const r = await fetchImpl(OSV_VULN + id);
          if (r.ok) details[id] = await r.json();
        } catch {
          /* leave details missing; we degrade gracefully */
        }
      })
    );
  }

  const findings = [];
  for (const { pkg, ids } of affected) {
    for (const id of ids) {
      const d = details[id];
      const fixed = fixedVersion(d, pkg.name);
      findings.push({
        category: 'dependency',
        ruleId: id,
        title: d?.summary || `${pkg.name}@${pkg.version} has a known vulnerability`,
        severity: severityFromOsv(d),
        package: pkg.name,
        version: pkg.version,
        dev: pkg.dev,
        aliases: d?.aliases || [],
        fixed,
        reference: `https://osv.dev/vulnerability/${id}`,
        remediation: fixed
          ? `Upgrade ${pkg.name} to ${fixed} or later.`
          : `Review ${id} and upgrade ${pkg.name} to a patched release.`,
      });
    }
  }
  return findings;
}

function severityFromOsv(d) {
  if (!d) return 'medium';
  const label = d.database_specific?.severity || d.affected?.[0]?.database_specific?.severity;
  if (label) {
    const l = String(label).toLowerCase();
    if (l.startsWith('crit')) return 'critical';
    if (l.startsWith('high')) return 'high';
    if (l.startsWith('mod') || l.startsWith('med')) return 'medium';
    if (l.startsWith('low')) return 'low';
  }
  const cvss = cvssScore(d.severity);
  if (cvss != null) {
    if (cvss >= 9) return 'critical';
    if (cvss >= 7) return 'high';
    if (cvss >= 4) return 'medium';
    return 'low';
  }
  return 'medium';
}

// OSV severity entries are CVSS vectors, not numbers; grab a score if present.
function cvssScore(severity) {
  if (!Array.isArray(severity)) return null;
  for (const s of severity) {
    const m = String(s.score || '').match(/(\d+(?:\.\d+)?)\s*$/);
    if (m) return parseFloat(m[1]);
  }
  return null;
}

function fixedVersion(d, name) {
  if (!d?.affected) return null;
  for (const a of d.affected) {
    if (a.package?.name && a.package.name !== name) continue;
    for (const range of a.ranges || []) {
      for (const ev of range.events || []) {
        if (ev.fixed) return ev.fixed;
      }
    }
  }
  return null;
}
