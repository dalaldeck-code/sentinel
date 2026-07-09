// Parse an npm project's declared dependencies. Prefers exact versions from a
// lockfile when one is provided, otherwise falls back to the manifest range.

export function parseDependencies(files) {
  const result = { ecosystem: 'npm', packages: [], manifest: null };
  const pkgFile = files.find((f) => /(^|\/)package\.json$/.test(f.path));
  if (!pkgFile) return result;

  let pkg;
  try {
    pkg = JSON.parse(pkgFile.content);
  } catch {
    return result;
  }
  result.manifest = pkgFile.path;

  const seen = new Set();
  const collect = (obj, dev) => {
    for (const [name, range] of Object.entries(obj || {})) {
      if (seen.has(name)) continue;
      seen.add(name);
      result.packages.push({ name, range, version: cleanVersion(range), dev });
    }
  };
  collect(pkg.dependencies, false);
  collect(pkg.devDependencies, true);
  collect(pkg.optionalDependencies, false);

  const lockFile = files.find((f) => /(^|\/)package-lock\.json$/.test(f.path));
  if (lockFile) {
    const exact = lockVersions(lockFile.content);
    for (const p of result.packages) {
      if (exact[p.name]) p.version = exact[p.name];
    }
  }
  return result;
}

// Strip range operators (^ ~ >= etc.) down to a concrete x.y.z when possible.
function cleanVersion(range) {
  if (!range) return null;
  const m = String(range).match(/\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?/);
  return m ? m[0] : null;
}

function lockVersions(content) {
  const out = {};
  let lock;
  try {
    lock = JSON.parse(content);
  } catch {
    return out;
  }
  // npm v7+ lockfile format
  if (lock.packages) {
    for (const [key, val] of Object.entries(lock.packages)) {
      if (!key) continue; // root
      const name = key.replace(/^.*node_modules\//, '');
      if (name && val.version) out[name] = val.version;
    }
  }
  // npm v6 fallback
  if (lock.dependencies) {
    for (const [name, val] of Object.entries(lock.dependencies)) {
      if (val.version && !out[name]) out[name] = val.version;
    }
  }
  return out;
}
