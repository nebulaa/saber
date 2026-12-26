/**
 * node bench/review-eval.ts <label> <chunks> <corpus...>
 * Runs AI review on an anonymized copy and reports recall alone and combined with scanners.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { opencodeBackend } from "../packages/agent/opencode.ts";
import { review, selectChunks } from "../packages/agent/review.ts";
import { walk } from "../packages/core/files.ts";
import { home } from "../packages/core/lock.ts";
import { openStore } from "../packages/core/store.ts";
import type { Finding } from "../packages/core/types.ts";
import { anonymize } from "./anonymize.ts";
import { scoreLines, type Known } from "./score.ts";

const [label = "review", limit = "40", ...names] = process.argv.slice(2);
const db = new DatabaseSync(join(home(), "saber.db"));
const out: Record<string, unknown> = {};

for (const name of names) {
  const root = join(home(), "bench", name);
  const key = join(import.meta.dirname, "keys", `${name}.json`);
  const known: Known[] = existsSync(key)
    ? JSON.parse(readFileSync(key, "utf8"))
    : walk(root).files.filter((f) => /\.(ts|js)$/.test(f) && !f.startsWith("test/") && !f.endsWith("codingChallenges.ts")).flatMap((path) =>
        readFileSync(join(root, path), "utf8").split("\n").flatMap((text, i) => (text.includes("vuln-code-snippet vuln-line") ? [{ path, line: i + 1, name: "" }] : [])),
      );

  const clean = mkdtempSync(join(tmpdir(), "saber-review-"));
  const files = walk(root).files;
  for (const f of files) {
    mkdirSync(dirname(join(clean, f)), { recursive: true });
    writeFileSync(join(clean, f), anonymize(readFileSync(join(root, f), "utf8"), f));
  }
  const chunks = selectChunks(clean, files);
  console.log(`${name}: reviewing ${Math.min(chunks.length, Number(limit))} of ${chunks.length} chunks`);
  const r = await review(opencodeBackend(), chunks.slice(0, Number(limit)), () => {});

  const row = db.prepare("SELECT max(id) id FROM runs WHERE target = ?").get(root) as { id: number };
  const scanners = openStore().findings(Number(row.id));
  const ai = r.findings.map((f) => ({ ...f, tools: ["ai-review"], domain: "code", fingerprint: "" })) as Finding[];
  const alone = scoreLines(known, ai);
  const combined = scoreLines(known, [...scanners, ...ai]);
  const scannersOnly = scoreLines(known, scanners);
  out[name] = { scannersOnly: { ...scannersOnly, missed: undefined }, aiOnly: { ...alone, missed: undefined }, combined, failed: r.failed, rejected: r.rejected, findings: r.findings };
  console.log(`${name}: scanners ${scannersOnly.found}/${known.length}, AI review ${alone.found}/${known.length} (${ai.length} reported, ${r.rejected} rejected, ${r.failed} failed), combined ${combined.found}/${known.length}`);
}
mkdirSync(join(import.meta.dirname, "results"), { recursive: true });
writeFileSync(join(import.meta.dirname, "results", `${label}.json`), JSON.stringify(out, null, 2));
