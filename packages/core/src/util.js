// Small helpers shared across the scanners. Pure — no I/O.

/** 1-based line number of a character offset within `content`. */
export function lineAt(content, index) {
  let line = 1;
  const end = Math.min(index, content.length);
  for (let i = 0; i < end; i++) {
    if (content.charCodeAt(i) === 10 /* \n */) line++;
  }
  return line;
}

/** The trimmed source line containing `index`, capped so reports stay tidy. */
export function lineText(content, index) {
  const start = content.lastIndexOf('\n', index - 1) + 1;
  let end = content.indexOf('\n', index);
  if (end === -1) end = content.length;
  return content.slice(start, end).trim().slice(0, 240);
}

/**
 * Never echo a full secret in a report. Keep enough to recognise it, mask
 * the rest. A security tool that leaks the secret it found is worse than none.
 */
export function redact(value) {
  const v = String(value ?? '');
  if (v.length <= 6) return '•'.repeat(v.length || 3);
  return `${v.slice(0, 3)}…${v.slice(-2)} (${v.length} chars)`;
}

/** Build a global-flagged clone of a regex so exec() can iterate matches. */
export function toGlobal(re) {
  const flags = re.flags.includes('g') ? re.flags : re.flags + 'g';
  return new RegExp(re.source, flags);
}
