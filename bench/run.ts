/**
 * node bench/run.ts <label> [corpus...]
 * Fetches pinned vulnerable apps outside this repo, scans them and scores the result.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { walk } from "../packages/core/files.ts";
import { rank } from "../packages/core/findings.ts";
import { home } from "../packages/core/lock.ts";
import { scan } from "../packages/core/scan.ts";
import { TOOLS } from "../packages/tools/index.ts";
import { parseAnswers, scoreLines, scoreOwasp, testId, type Known } from "./score.ts";

const corpus: Record<string, { url: string; commit: string; kind: string; scan: string; answers?: string }> =
  JSON.parse(readFileSync(join(import.meta.dirname, "corpus.json"), "utf8"));

function fetch(name: string): string {
  const dir = join(home(), "bench", name);
  if (existsSync(dir)) return dir;
  const tmp = `${dir}.part`;
  mkdirSync(tmp, { recursive: true });
  const git = (...a: string[]) => execFileSync("git", ["-C", tmp, ...a], { stdio: "ignore" });
  git("init", "-q");
  git("fetch", "-q", "--depth", "1", corpus[name].url, corpus[name].commit);
  git("checkout", "-q", "FETCH_HEAD");
  renameSync(tmp, dir);
  return dir;
}

/** Juice Shop marks its own vulnerable lines. */
function markers(root: string): Known[] {
  return walk(root).files
    .filter((f) => /\.(ts|js)$/.test(f) && !f.startsWith("test/") && !f.endsWith("codingChallenges.ts"))
    .flatMap((path) =>
      readFileSync(join(root, path), "utf8").split("\n").flatMap((text, i) => {
        const m = /vuln-code-snippet vuln-line\s+(\S+)/.exec(text);
        return m ? [{ path, line: i + 1, name: m[1] }] : [];
      }),
    );
}

const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
const [label = "run", ...only] = process.argv.slice(2);
const results: Record<string, unknown> = {};

for (const name of only.length ? only : Object.keys(corpus)) {
  const c = corpus[name];
  const root = fetch(name);
  const keyFile = join(import.meta.dirname, "keys", `${name}.json`);
  if (c.kind === "key" && !existsSync(keyFile)) {
    console.log(`${name}: no answer key yet, skipped`);
    continue;
  }
  const started = Date.now();
  const { findings, tools } = await scan(TOOLS, join(root, c.scan), { offline: true });
  const seconds = Math.round((Date.now() - started) / 1000);
  const problems = tools.filter((t) => t.status === "failed" || t.status === "partial").map((t) => `${t.tool} ${t.status}: ${t.detail}`);
  if (c.kind === "owasp") {
    const cases = parseAnswers(readFileSync(join(root, c.answers!), "utf8"));
    // Even-numbered cases may be inspected while tuning; odd ones are held out.
    const split = (parity: number, from = findings) => scoreOwasp(cases.filter((x) => x.id % 2 === parity), from.filter((f) => testId(f.path) % 2 === parity));
    const ranked = findings.filter((f) => rank(f.severity) <= rank("medium"));
    const dev = split(0);
    const holdout = split(1);
    const devMedium = split(0, ranked);
    const holdoutMedium = split(1, ranked);
    results[name] = { dev, holdout, devMedium, holdoutMedium, seconds, problems };
    for (const [part, s] of [["dev", dev], ["holdout", holdout], ["dev medium+", devMedium], ["holdout medium+", holdoutMedium]] as const)
      console.log(`${name} ${part}: score ${pct(s.score)}  recall ${pct(s.recall)}  false-positive rate ${pct(s.falsePositiveRate)}  precision ${pct(s.precision)}`);
  } else {
    const known: Known[] = c.kind === "markers" ? markers(root) : JSON.parse(readFileSync(keyFile, "utf8"));
    const s = scoreLines(known, findings);
    results[name] = { ...s, seconds, problems };
    console.log(`${name}: found ${s.found}/${s.known} (${pct(s.recall)}), ${s.reported} code findings reported`);
  }
  for (const p of problems) console.log(`  ${p.slice(0, 200)}`);
}

mkdirSync(join(import.meta.dirname, "results"), { recursive: true });
writeFileSync(join(import.meta.dirname, "results", `${label}.json`), JSON.stringify(results, null, 2));
