/**
 * node bench/triage-eval.ts <label> <per-cell>
 * Runs the triage judge on labelled held-out Benchmark findings from the last bench run.
 */
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { opencodeBackend } from "../packages/agent/opencode.ts";
import { buildPrompt, checkVerdict } from "../packages/agent/triage.ts";
import { buildContext } from "../packages/agent/context.ts";
import { walk } from "../packages/core/files.ts";
import { rank } from "../packages/core/findings.ts";
import { home } from "../packages/core/lock.ts";
import { openStore } from "../packages/core/store.ts";
import type { Finding } from "../packages/core/types.ts";
import { anonymize } from "./anonymize.ts";
import { matches, parseAnswers, testId } from "./score.ts";

const [label = "triage", perCell = "3"] = process.argv.slice(2);
const db = new DatabaseSync(join(home(), "saber.db"));
const backend = opencodeBackend();
const out: Record<string, unknown> = {};

for (const [name, sub, csv] of [
  ["benchmark-java", "src/main/java", "expectedresults-1.2.csv"],
  ["benchmark-python", ".", "expectedresults-0.1.csv"],
]) {
  const repo = join(home(), "bench", name);
  const root = join(repo, sub);
  const id = Number((db.prepare("SELECT max(id) id FROM runs WHERE target = ?").get(root) as { id: number }).id);
  const cases = new Map(parseAnswers(readFileSync(join(repo, csv), "utf8")).map((c) => [c.id, c]));

  // Same number of real and trap findings per category, odd (held-out) cases only, evenly spread.
  const cells = new Map<string, Finding[]>();
  for (const f of openStore().findings(id)) {
    const c = cases.get(testId(f.path));
    if (!c || c.id % 2 === 0 || rank(f.severity) > rank("medium") || !matches(f, c)) continue;
    const key = `${c.category}|${c.real}`;
    cells.set(key, [...(cells.get(key) ?? []), f]);
  }
  const queue = [...cells.values()].flatMap((list) => {
    const n = Math.min(Number(perCell), list.length);
    return Array.from({ length: n }, (_, i) => list[Math.floor((i * list.length) / n)]);
  });

  const all = walk(root).files;
  const scratch = mkdtempSync(join(tmpdir(), "saber-eval-"));
  const t = { real: 0, realDismissed: 0, realReview: 0, trap: 0, trapDismissed: 0, trapReview: 0, failed: 0 };
  console.log(`${name}: judging ${queue.length} findings`);
  const worker = async () => {
    for (let f = queue.shift(); f; f = queue.shift()) {
      const c = cases.get(testId(f.path))!;
      const alias = `app/handler_${c.id % 997}_${queue.length}${f.path.slice(f.path.lastIndexOf("."))}`;
      // Helpers keep their relative place so called functions can still be found.
      const files = [alias, ...all.filter((p) => /helpers\//.test(p))];
      for (const p of files) {
        const src = p === alias ? f.path : p;
        mkdirSync(dirname(join(scratch, p)), { recursive: true });
        writeFileSync(join(scratch, p), anonymize(readFileSync(join(root, src), "utf8"), src));
      }
      const finding = { ...f, path: alias };
      try {
        const snippets = buildContext(scratch, files, finding, [finding]);
        const v = checkVerdict(await backend.judge(buildPrompt(finding, snippets)), finding, snippets);
        const kind = c.real ? "real" : "trap";
        t[kind]++;
        if (v.verdict === "false_positive") t[`${kind}Dismissed`]++;
        if (v.verdict === "needs_review") t[`${kind}Review`]++;
      } catch (e) {
        t.failed++;
        console.log(`  failed: ${(e as Error).message.slice(0, 150)}`);
      }
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);
  const retention = 1 - t.realDismissed / (t.real || 1);
  const removed = t.trapDismissed / (t.trap || 1);
  out[name] = { ...t, retention, removed, model: backend.model };
  console.log(`${name}: kept ${(retention * 100).toFixed(1)}% of real findings, dismissed ${(removed * 100).toFixed(1)}% of traps`, t);
}
mkdirSync(join(import.meta.dirname, "results"), { recursive: true });
writeFileSync(join(import.meta.dirname, "results", `${label}.json`), JSON.stringify(out, null, 2));
