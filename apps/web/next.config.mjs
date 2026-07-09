import path from 'node:path';

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Fully static export — no server, no functions (OSV is queried from the
  // browser). Produces `out/`, which is drag-and-drop deployable to any host.
  output: 'export',
  images: { unoptimized: true },
  // The core engine ships as untranspiled ESM in the monorepo.
  transpilePackages: ['@sentinel/core'],
  // Dependencies are hoisted to the monorepo root, so point Turbopack there.
  turbopack: { root: path.resolve(import.meta.dirname, '..', '..') },
};

export default nextConfig;
