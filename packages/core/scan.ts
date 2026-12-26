import { readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { detect } from "./detect.ts";
import { snapshot, walk } from "./files.ts";
import { merge } from "./findings.ts";
import { home, loadLock } from "./lock.ts";
import { makePlan } from "./plan.ts";
import { runTool } from "./runner.ts";
import { openStore } from "./store.ts";
import type { Finding, RawFinding, ToolAdapter, ToolRun } from "./types.ts";

export function prepare(tools: ToolAdapter[], target: string, offline: boolean) {
  const root = realpathSync(target);
  if (!statSync(root).isDirectory()) throw new Error("only source directories are supported in this version");
  const { files, skipped } = walk(root);
  const lock = loadLock();
  const fingerprint = detect(root, files);
  const plan = makePlan(tools, fingerprint, lock, offline);
  if (skipped.length) plan.uncovered.push(`${skipped.length} file(s) not scanned: ${skipped.slice(0, 5).join(", ")}`);
  plan.uncovered.push("git history, node_modules and virtualenvs are not scanned");
  return { root, files, lock, fingerprint, plan };
}

export async function scan(
  tools: ToolAdapter[], target: string, offline: boolean, progress: (r: ToolRun) => void,
): Promise<{ runId: number; tools: ToolRun[]; findings: Finding[] }> {
  const startedAt = new Date().toISOString();
  const { root, files, lock, fingerprint, plan } = prepare(tools, target, offline);
  const work = join(home(), "runs", startedAt.replace(/[:.]/g, "-"));
  const src = join(work, "src");
  const dropped = snapshot(root, files, src);
  try {
    const results = await Promise.all(
      tools.map(async (t) => {
        const step = plan.steps.find((s) => s.tool === t.id)!;
        const result = await runTool(t, step, { fingerprint, offline }, lock, src, join(work, "out"));
        progress(result.run);
        return result;
      }),
    );
    const own: RawFinding[] = [...dropped, ...suppressionMarkers(root, fingerprint.iac.concat(fingerprint.dockerfiles))];
    const cache = new Map<string, string[]>();
    const findings = merge(
      [
        ...results.map((r) => ({ tool: r.run.tool, domain: r.run.domain, findings: r.findings })),
        { tool: "saber", domain: "code" as const, findings: own },
      ],
      (path, line) => {
        if (!files.includes(path)) return "";
        if (!cache.has(path)) cache.set(path, readFileSync(join(root, path), "utf8").split("\n"));
        return cache.get(path)![line - 1] ?? "";
      },
    );
    const runs = results.map((r) => r.run);
    const runId = openStore().saveRun(root, startedAt, plan, runs, findings);
    return { runId, tools: runs, findings };
  } finally {
    // The snapshot and raw tool output both quote source, including secrets.
    rmSync(process.env.SABER_KEEP_RAW ? src : work, { recursive: true, force: true });
  }
}

/** Checkov has no switch to disable inline skips, so they are surfaced instead. */
function suppressionMarkers(root: string, files: string[]): RawFinding[] {
  return files.flatMap((path) =>
    readFileSync(join(root, path), "utf8").split("\n").flatMap((text, i) =>
      /checkov:skip|bridgecrew:skip/.test(text)
        ? [{ category: "suppression" as const, ruleId: "saber/inline-skip", title: "Inline comment suppresses an IaC check", severity: "low" as const, path, line: i + 1 }]
        : [],
    ),
  );
}
