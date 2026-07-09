# Sentinel — repository security scanner

Scans a codebase for three classes of problem and reports them with severity and fix guidance:

- **Exposed secrets** — AWS/GCP/Stripe/GitHub/Slack keys, private keys, hardcoded credentials (matched values are **redacted** in output — the tool never echoes the raw secret).
- **Vulnerable dependencies** — resolves your `package.json` / lockfile and looks up **real, current CVEs from [OSV.dev](https://osv.dev)**, with the fixed version for each.
- **Risky code patterns** — a deliberately narrow, honest set: `eval`, shell-command injection, disabled TLS verification, weak hashes (MD5/SHA-1), `dangerouslySetInnerHTML`, insecure randomness for secrets, and more.

One engine, two front-ends.

## Monorepo layout

```
packages/core   @sentinel/core  — the scanning engine (pure, environment-agnostic, no filesystem access)
packages/cli    sentinel-scan   — Node CLI that walks a repo and prints a report (CI-friendly exit codes)
apps/web        @sentinel/web    — Next.js dashboard: paste / upload / drop a folder → interactive report
```

## CLI

```bash
npm run scan -- <path>        # scan a directory (defaults to cwd)
npm run scan -- <path> --json # machine-readable report
npm run scan -- <path> --no-deps
```

Exit code is **1** when any critical/high finding is present (**0** otherwise), so it drops straight into CI.

## Web app

```bash
npm run dev:web    # http://localhost:3005
npm run build:web
```

**Privacy by design:** secrets and pattern scanning run entirely **in the browser** — your source never leaves the page. Only the resolved dependency **names + versions** are sent to a thin serverless proxy (`app/api/osv`) that queries OSV.dev (browsers can't call OSV cross-origin).

Deploy target: **Vercel** (the `/api/osv` route needs a serverless function). Point Vercel at `apps/web`; no env vars required.

## Tests

```bash
npm test   # runs the engine against a deliberately vulnerable fixture, incl. a live OSV lookup
```
