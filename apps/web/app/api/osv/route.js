import { scanDependencies } from '@sentinel/core';

// Browsers can't call OSV.dev cross-origin, so this thin serverless proxy runs
// the dependency lookup server-side. Only package names + versions arrive here
// — never the user's source code (that's scanned in the browser).
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request) {
  try {
    const { deps } = await request.json();
    if (!deps?.packages?.length) {
      return Response.json({ findings: [] });
    }
    // Cap to keep the free tier honest.
    const trimmed = { ...deps, packages: deps.packages.slice(0, 400) };
    const findings = await scanDependencies(trimmed, { fetchImpl: fetch });
    return Response.json({ findings });
  } catch (err) {
    return Response.json(
      { findings: [], error: String(err?.message || err) },
      { status: 200 }
    );
  }
}
