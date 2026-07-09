import path from 'node:path';

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // The core engine ships as untranspiled ESM in the monorepo.
  transpilePackages: ['@sentinel/core'],
  // Dependencies are hoisted to the monorepo root, so point Turbopack there.
  turbopack: { root: path.resolve(import.meta.dirname, '..', '..') },
};

export default nextConfig;
