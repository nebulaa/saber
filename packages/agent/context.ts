import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding } from "../core/types.ts";

const SOURCE = /\.(py|jsx?|mjs|cjs|tsx?|java|go|c|h|cpp|cs|scala)$/;
const BUILTIN = new Set(["if", "for", "while", "switch", "return", "function", "print", "str", "int", "len", "require", "catch"]);

// A JWT (the last form) is only tried at the first `eyJ` of an unbroken run of its characters. If that
// one is not a JWT, no later one in the run is, and trying them all takes seconds on a crafted line.
const TOKEN =
  /((?:AKIA|ASIA)[0-9A-Z]{16}|github_pat_[A-Za-z0-9_]{50,}|npm_[A-Za-z0-9]{36}|[sr]k_live_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35}|(?<=:\/\/[^\s/:@'"]+:)[^\s/@'"$<{]+(?=@)|eyJ(?<!eyJ[A-Za-z0-9_-]*?eyJ)[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g;
const ASSIGNED = /((?:password|passwd|secret|token|api_?key|private_?key)\w{0,40}["']?\s*[:=]\s*)(["'])[^"']{4,}\2/gi;

/** Best effort: lines flagged by the secret scanner are dropped whole, plus common token shapes. */
export function redact(lines: string[], secretLines: Set<number>): string[] {
  let inKey = false;
  return lines.map((line, i) => {
    if (line.includes("-----BEGIN") && line.includes("PRIVATE KEY")) inKey = true;
    const hide = inKey || secretLines.has(i + 1);
    if (line.includes("-----END")) inKey = false;
    // Twice, because a token found in the first pass can hide the start of a JWT that follows it.
    return hide ? "[REDACTED LINE]" : line.replace(TOKEN, "[REDACTED]").replace(TOKEN, "[REDACTED]").replace(ASSIGNED, "$1$2[REDACTED]$2");
  });
}

export function secretLines(findings: Finding[], path: string): Set<number> {
  const out = new Set<number>();
  for (const f of findings)
    if (f.category === "secret" && f.path === path && f.line)
      for (let l = f.line; l <= (f.endLine ?? f.line); l++) out.add(l);
  return out;
}

export interface Snippet {
  file: string;
  start: number;
  lines: string[];
}

/**
 * The flagged code, plus the bodies of functions it calls that are defined in this
 * project. Judging a sanitizer by its name alone is how triage gets fooled.
 */
export function buildContext(root: string, files: string[], finding: Finding, all: Finding[]): Snippet[] {
  const cache = new Map<string, string[]>();
  const read = (path: string) => {
    if (!cache.has(path)) cache.set(path, redact(readFileSync(join(root, path), "utf8").split("\n"), secretLines(all, path)));
    return cache.get(path)!;
  };
  if (!files.includes(finding.path)) return [];
  const lines = read(finding.path);
  const line = finding.line ?? 1;
  const from = lines.length <= 250 ? 0 : Math.max(0, line - 60);
  const to = lines.length <= 250 ? lines.length : Math.min(lines.length, line + 60);
  const snippets: Snippet[] = [{ file: finding.path, start: from + 1, lines: lines.slice(from, to) }];

  const flagged = lines.slice(line - 1, finding.endLine ?? line).join("\n");
  const around = lines.slice(Math.max(0, line - 8), line).join("\n") + "\n" + flagged;
  const called = [...new Set([...around.matchAll(/\b([A-Za-z_]\w{2,})\s*\(/g)].map((m) => m[1]))].filter((n) => !BUILTIN.has(n));
  for (const path of files.filter((f) => SOURCE.test(f)).slice(0, 2000)) {
    if (snippets.length >= 8 || !called.length) break;
    const body = read(path);
    body.forEach((text, i) => {
      const name = /(?:\bdef|\bfunction|\bfunc)\s+([A-Za-z_]\w*)|\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:\(|function)/.exec(text);
      const found = name?.[1] ?? name?.[2];
      const shown = path === finding.path && i >= from && i < to;
      if (found && called.includes(found) && !shown && snippets.length < 8)
        snippets.push({ file: path, start: i + 1, lines: body.slice(i, i + 30) });
    });
  }
  return snippets;
}
