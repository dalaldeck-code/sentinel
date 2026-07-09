'use client';

import { useRef, useState } from 'react';
import {
  Shield, ShieldAlert, ShieldCheck, Key, Package, Code2, Upload, FileText,
  ExternalLink, Loader2, X, PlayCircle, FolderUp, ArrowDown, Lock, Github,
} from 'lucide-react';
import { scanInBrowser, SAMPLE_FILES } from './lib/scan-client';

const SKIP = /(^|\/)(node_modules|\.git|dist|build|\.next|out|coverage)\//;
const SCAN_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|json|ya?ml|sh|py|rb|go|java|php|env|ini|xml|html|vue|svelte|txt|toml)$/i;
const KEEP = (name) => SCAN_EXT.test(name) || /(^|\/)\.env/.test(name) || /package(-lock)?\.json$/.test(name);
const MAX_BYTES = 1_000_000;

const SEV = {
  critical: { c: 'text-critical', b: 'bg-critical/15 border-critical/40', label: 'Critical' },
  high: { c: 'text-high', b: 'bg-high/15 border-high/40', label: 'High' },
  medium: { c: 'text-medium', b: 'bg-medium/15 border-medium/40', label: 'Medium' },
  low: { c: 'text-low', b: 'bg-low/15 border-low/40', label: 'Low' },
  info: { c: 'text-muted', b: 'bg-white/5 border-edge', label: 'Info' },
};
const CAT_ICON = { secret: Key, dependency: Package, pattern: Code2 };

const FEATURES = [
  {
    icon: Key,
    title: 'Exposed secrets',
    body: 'API keys, tokens, and private keys — detected and redacted, never echoed back.',
    accent: 'text-critical',
  },
  {
    icon: Package,
    title: 'Vulnerable dependencies',
    body: 'Live CVE data from OSV.dev, with the exact fixed version for every finding.',
    accent: 'text-high',
  },
  {
    icon: Code2,
    title: 'Risky patterns',
    body: 'eval, shell injection, weak crypto, unsafe HTML rendering, and more.',
    accent: 'text-medium',
  },
];

export default function Page() {
  const [paste, setPaste] = useState('');
  const [files, setFiles] = useState([]);
  const [report, setReport] = useState(null);
  const [busy, setBusy] = useState(false);
  const fileInput = useRef(null);
  const dirInput = useRef(null);
  const scanner = useRef(null);

  const scrollToScanner = () =>
    scanner.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });

  async function readFileList(list) {
    const out = [];
    for (const f of Array.from(list)) {
      const rel = f.webkitRelativePath || f.name;
      if (SKIP.test(rel) || !KEEP(rel) || f.size > MAX_BYTES) continue;
      out.push({ path: rel, content: await f.text() });
    }
    setFiles((prev) => dedupe([...prev, ...out]));
  }

  function pasteAsFile() {
    if (!paste.trim()) return [];
    let path = 'snippet.js';
    try {
      const j = JSON.parse(paste);
      if (j && (j.dependencies || j.devDependencies)) path = 'package.json';
    } catch {
      /* not json */
    }
    return [{ path, content: paste }];
  }

  async function run(extra = []) {
    const all = dedupe([...files, ...extra, ...pasteAsFile()]);
    if (!all.length) return;
    setBusy(true);
    try {
      const r = await scanInBrowser(all);
      setReport(r);
      setTimeout(() => scanner.current?.querySelector('#results')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
    } finally {
      setBusy(false);
    }
  }

  function loadSample() {
    setFiles(SAMPLE_FILES);
    setPaste('');
    setReport(null);
    scrollToScanner();
    setTimeout(() => run(SAMPLE_FILES), 400);
  }

  function reset() {
    setFiles([]);
    setPaste('');
    setReport(null);
  }

  return (
    <main>
      {/* nav */}
      <nav className="sticky top-0 z-30 border-b border-edge/60 bg-bg/80 backdrop-blur">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-5 py-3">
          <button onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })} className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-ok" />
            <span className="font-semibold tracking-tight">Sentinel</span>
          </button>
          <div className="flex items-center gap-4">
            <button onClick={scrollToScanner} className="text-sm text-muted transition hover:text-ink">
              Scan
            </button>
            <a
              href="https://github.com/dalaldeck-code"
              target="_blank"
              rel="noreferrer"
              className="text-muted transition hover:text-ink"
              aria-label="GitHub"
            >
              <Github className="h-5 w-5" />
            </a>
          </div>
        </div>
      </nav>

      {/* hero */}
      <section className="relative overflow-hidden">
        <div
          aria-hidden
          className="pointer-events-none absolute left-1/2 top-[-10rem] h-[32rem] w-[32rem] -translate-x-1/2 rounded-full bg-ok/10 blur-[120px]"
        />
        <div className="relative mx-auto max-w-3xl px-5 pb-16 pt-20 text-center sm:pt-28">
          <span className="mb-5 inline-flex items-center gap-2 rounded-full border border-edge bg-panel px-3 py-1 font-mono text-xs text-muted">
            <ShieldCheck className="h-3.5 w-3.5 text-ok" /> open-source security scanner
          </span>
          <h1 className="text-balance text-4xl font-bold leading-[1.05] tracking-tight sm:text-6xl">
            Catch what&apos;s hiding
            <br />
            <span className="text-ok">in your code.</span>
          </h1>
          <p className="mx-auto mt-5 max-w-xl text-balance text-base leading-relaxed text-muted sm:text-lg">
            Sentinel scans any repository for exposed secrets, vulnerable dependencies, and risky
            patterns — in seconds, right in your browser.
          </p>

          <div className="mt-8 flex items-center justify-center gap-3">
            <button
              onClick={scrollToScanner}
              className="inline-flex items-center gap-2 rounded-lg bg-ok px-5 py-3 text-sm font-semibold text-bg transition hover:opacity-90"
            >
              Scan your code <ArrowDown className="h-4 w-4" />
            </button>
            <button
              onClick={loadSample}
              className="inline-flex items-center gap-2 rounded-lg border border-edge px-5 py-3 text-sm font-medium text-ink transition hover:border-ok/50"
            >
              <PlayCircle className="h-4 w-4" /> Try a sample
            </button>
          </div>

          {/* what it checks */}
          <div className="mt-16 grid gap-4 text-left sm:grid-cols-3">
            {FEATURES.map((f) => (
              <div key={f.title} className="rounded-xl border border-edge bg-panel p-5">
                <f.icon className={`h-6 w-6 ${f.accent}`} />
                <h3 className="mt-3 font-semibold">{f.title}</h3>
                <p className="mt-1.5 text-sm leading-relaxed text-muted">{f.body}</p>
              </div>
            ))}
          </div>

          <div className="mt-8 inline-flex items-center gap-2.5 rounded-lg border border-ok/30 bg-ok/5 px-4 py-2.5 text-sm text-muted">
            <Lock className="h-4 w-4 shrink-0 text-ok" />
            <span>
              Your code is scanned <b className="text-ink">in your browser</b> — it never leaves this
              page. Only dependency names are sent to look up CVEs.
            </span>
          </div>
        </div>
      </section>

      {/* scanner */}
      <section ref={scanner} className="scroll-mt-16 border-t border-edge/60 bg-bg">
        <div className="mx-auto max-w-5xl px-5 py-14">
          <h2 className="mb-1 text-2xl font-bold tracking-tight">Scan a repository</h2>
          <p className="mb-6 text-sm text-muted">
            Paste a <span className="font-mono text-ink">package.json</span> or code, or drop in
            files or a whole folder.
          </p>

          <div className="rounded-xl border border-edge bg-panel p-4">
            <textarea
              value={paste}
              onChange={(e) => setPaste(e.target.value)}
              placeholder="Paste a package.json or a code snippet here…"
              spellCheck={false}
              className="h-40 w-full resize-y rounded-lg border border-edge bg-bg p-3 font-mono text-[13px] text-ink outline-none placeholder:text-muted/60 focus:border-ok/50"
            />

            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button
                onClick={() => run()}
                disabled={busy}
                className="inline-flex items-center gap-2 rounded-lg bg-ok px-4 py-2 text-sm font-semibold text-bg transition hover:opacity-90 disabled:opacity-50"
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Shield className="h-4 w-4" />}
                {busy ? 'Scanning…' : 'Scan'}
              </button>
              <button
                onClick={() => fileInput.current?.click()}
                className="inline-flex items-center gap-2 rounded-lg border border-edge px-3 py-2 text-sm text-ink transition hover:border-ok/50"
              >
                <Upload className="h-4 w-4" /> Add files
              </button>
              <button
                onClick={() => dirInput.current?.click()}
                className="inline-flex items-center gap-2 rounded-lg border border-edge px-3 py-2 text-sm text-ink transition hover:border-ok/50"
              >
                <FolderUp className="h-4 w-4" /> Add folder
              </button>
              <button
                onClick={loadSample}
                className="inline-flex items-center gap-2 rounded-lg border border-edge px-3 py-2 text-sm text-muted transition hover:text-ink"
              >
                <PlayCircle className="h-4 w-4" /> Vulnerable sample
              </button>
              {(files.length > 0 || report) && (
                <button onClick={reset} className="ml-auto text-sm text-muted transition hover:text-ink">
                  Clear
                </button>
              )}
              <input ref={fileInput} type="file" multiple hidden onChange={(e) => readFileList(e.target.files)} />
              <input ref={dirInput} type="file" hidden webkitdirectory="" directory="" onChange={(e) => readFileList(e.target.files)} />
            </div>

            {files.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-2">
                {files.map((f) => (
                  <span
                    key={f.path}
                    className="inline-flex items-center gap-1.5 rounded-md border border-edge bg-bg px-2 py-1 font-mono text-xs text-muted"
                  >
                    <FileText className="h-3 w-3" /> {f.path}
                    <button
                      onClick={() => setFiles((p) => p.filter((x) => x.path !== f.path))}
                      className="text-muted hover:text-critical"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>

          {report && <Report report={report} />}
        </div>
      </section>

      <footer className="border-t border-edge/60">
        <div className="mx-auto max-w-5xl px-5 py-6 text-center text-xs text-muted">
          Sentinel · scans in-browser · dependency data from{' '}
          <a href="https://osv.dev" target="_blank" rel="noreferrer" className="text-low hover:underline">
            OSV.dev
          </a>
        </div>
      </footer>
    </main>
  );
}

function Report({ report }) {
  const { summary, findings, stats, osvError } = report;
  const groups = { secret: [], dependency: [], pattern: [] };
  for (const f of findings) (groups[f.category] ||= []).push(f);
  const clean = summary.total === 0;

  return (
    <section id="results" className="mt-8 scroll-mt-16">
      <div className="mb-5 flex flex-wrap items-center gap-3">
        {clean ? (
          <span className="inline-flex items-center gap-2 rounded-lg border border-ok/40 bg-ok/15 px-3 py-1.5 text-sm font-semibold text-ok">
            <Shield className="h-4 w-4" /> No issues found
          </span>
        ) : (
          ['critical', 'high', 'medium', 'low', 'info'].map((s) =>
            summary[s] ? (
              <span
                key={s}
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-sm font-semibold ${SEV[s].b} ${SEV[s].c}`}
              >
                <ShieldAlert className="h-4 w-4" /> {summary[s]} {SEV[s].label}
              </span>
            ) : null
          )
        )}
        <span className="ml-auto font-mono text-xs text-muted">
          {stats.filesScanned} files · {stats.dependenciesChecked} deps
        </span>
      </div>

      {osvError && (
        <p className="mb-4 rounded-lg border border-medium/40 bg-medium/10 px-3 py-2 text-sm text-medium">
          Dependency lookup issue: {osvError}
        </p>
      )}

      {[
        ['secret', 'Secrets'],
        ['dependency', 'Dependencies'],
        ['pattern', 'Risky patterns'],
      ].map(([cat, label]) =>
        groups[cat]?.length ? (
          <div key={cat} className="mb-6">
            <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold uppercase tracking-wide text-muted">
              {label} <span className="font-mono text-xs">({groups[cat].length})</span>
            </h3>
            <div className="space-y-2">
              {groups[cat].map((f, i) => (
                <Finding key={cat + i} f={f} />
              ))}
            </div>
          </div>
        ) : null
      )}
    </section>
  );
}

function Finding({ f }) {
  const sev = SEV[f.severity] || SEV.info;
  const Icon = CAT_ICON[f.category] || Code2;
  return (
    <div className="rounded-lg border border-edge bg-panel p-3.5">
      <div className="flex items-start gap-3">
        <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${sev.c}`} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase ${sev.b} ${sev.c}`}>
              {f.severity}
            </span>
            <span className="text-sm font-medium text-ink">{f.title}</span>
            {f.package && (
              <span className="font-mono text-xs text-muted">
                {f.package}@{f.version}
              </span>
            )}
            {f.file && (
              <span className="font-mono text-xs text-muted">
                {f.file}
                {f.line ? `:${f.line}` : ''}
              </span>
            )}
          </div>

          {f.match && <div className="mt-1.5 font-mono text-xs text-muted">match: {f.match}</div>}
          {!f.match && f.excerpt && (
            <pre className="mt-1.5 overflow-x-auto rounded bg-bg px-2 py-1 font-mono text-xs text-muted">
              {f.excerpt}
            </pre>
          )}

          <div className="mt-1.5 text-xs leading-relaxed text-muted">
            {f.fixed && <span className="mr-2 font-semibold text-ok">Fix: upgrade to {f.fixed}+</span>}
            {f.remediation}
          </div>

          {f.reference && (
            <a
              href={f.reference}
              target="_blank"
              rel="noreferrer"
              className="mt-1.5 inline-flex items-center gap-1 text-xs text-low hover:underline"
            >
              {f.ruleId} <ExternalLink className="h-3 w-3" />
            </a>
          )}
        </div>
      </div>
    </div>
  );
}

function dedupe(items) {
  const seen = new Set();
  return items.filter((f) => (seen.has(f.path) ? false : seen.add(f.path)));
}
