import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { loadLicensePolicy, parseLicenses, type LicensePolicy } from "../tools/license.ts";
import { detect } from "./detect.ts";
import { enrich, loadIntel } from "./intel.ts";
import { snapshot, walk } from "./files.ts";
import { merge, rank } from "./findings.ts";
import { dockerProblem, home, loadLock } from "./lock.ts";
import { rankByContext } from "./noise.ts";
import { makePlan } from "./plan.ts";
import { startRelay } from "./relay.ts";
import { runTool } from "./runner.ts";
import { openStore } from "./store.ts";
import { parseTarget, saveImage } from "./target.ts";
import type { Finding, RawFinding, Target, ToolAdapter, ToolContext, ToolRun } from "./types.ts";

export interface ScanOptions {
  offline?: boolean;
  source?: string;
  scope?: string;
  /** JSON licence policy outside the scanned directory. Amends the built-in lists. */
  licensePolicy?: string;
  /** False for verification scans that must not become the latest run. */
  save?: boolean;
}

export function prepare(tools: ToolAdapter[], input: string, options: ScanOptions = {}) {
  const target = parseTarget(input, options);
  const { files, skipped } = target.dir ? walk(target.dir) : { files: [], skipped: [] };
  const lock = loadLock();
  const fingerprint = detect(target.dir ?? "", files);
  const ctx: ToolContext & { fingerprint: typeof fingerprint } = { target, fingerprint, offline: options.offline ?? false };
  const plan = makePlan(tools, ctx, lock);
  if (skipped.length) plan.uncovered.push(`${skipped.length} file(s) not scanned: ${skipped.slice(0, 5).join(", ")}`);
  if (target.dir) plan.uncovered.push("git history, node_modules and virtualenvs are not scanned");
  // Reject a planted policy before any tool runs. The default needs no file.
  const licensePolicy = loadLicensePolicy(options.licensePolicy, target.dir);
  return { target, files, lock, ctx, plan, licensePolicy, oversized: skipped.filter((s) => s.endsWith("(too large)")).length, virtualenvs: skipped.filter((s) => s.endsWith("(virtualenv)")).length };
}

/** The key under which runs and verdicts for a target are stored. */
export const targetKey = (t: Target) => (t.kind === "source" ? t.ref : `${t.kind}:${t.ref}`);

export async function scan(
  tools: ToolAdapter[], input: string, options: ScanOptions = {}, progress: (r: ToolRun) => void = () => {},
): Promise<{ runId: number; target: string; tools: ToolRun[]; findings: Finding[]; oversized: number; virtualenvs: number }> {
  const startedAt = new Date().toISOString();
  const { target, files, lock, ctx, plan, licensePolicy, oversized, virtualenvs } = prepare(tools, input, options);
  // Without Docker every tool fails. Saving that would replace the latest run with an empty one.
  const docker = plan.steps.some((s) => s.action === "run") ? dockerProblem() : undefined;
  if (docker) throw new Error(docker);
  const work = join(home(), "runs", `${startedAt.replace(/[:.]/g, "-")}-${process.pid}`);
  const dirs = { src: join(work, "src"), out: join(work, "out"), shared: join(work, "shared") };
  for (const dir of Object.values(dirs)) mkdirSync(dir, { recursive: true, mode: 0o700 });
  let stopRelay = () => {};
  try {
    const dropped = target.dir ? snapshot(target.dir, files, dirs.src) : [];
    if (target.kind === "image" && plan.steps.some((s) => s.action === "run")) saveImage(target.ref, dirs.src);

    const planned = tools.filter((t) => plan.steps.some((s) => s.tool === t.id));
    for (const t of planned)
      for (const [name, text] of Object.entries(plan.steps.find((s) => s.tool === t.id)!.action === "run" ? (t.inputs?.(ctx) ?? {}) : {})) {
        mkdirSync(dirname(join(dirs.src, name)), { recursive: true });
        writeFileSync(join(dirs.src, name), text);
      }

    if (plan.steps.some((s) => s.action === "run")) stopRelay = await startRelay(target, lock);

    const results: Awaited<ReturnType<typeof runTool>>[] = [];
    for (const stage of [...new Set(planned.map((t) => t.stage ?? 0))].sort((a, b) => a - b)) {
      results.push(...(await Promise.all(
        planned.filter((t) => (t.stage ?? 0) === stage).map(async (t) => {
          const step = plan.steps.find((s) => s.tool === t.id)!;
          const result = await runTool(t, step, ctx, lock, dirs);
          progress(result.run);
          return result;
        }),
      )));
    }

    const license = licenseCheck(tools, results, licensePolicy);
    if (license) {
      results.push(license);
      plan.uncovered.push(...license.gaps);
      progress(license.run);
    }

    const own: RawFinding[] = [...dropped, ...(target.dir ? suppressionMarkers(target.dir, ctx.fingerprint.iac.concat(ctx.fingerprint.dockerfiles)) : [])];
    const cache = new Map<string, string[]>();
    const findings = merge(
      [
        ...results.map((r) => ({ tool: r.run.tool, domain: r.run.domain, findings: r.findings })),
        { tool: "saber", domain: "code" as const, findings: own },
      ],
      (path, line) => {
        if (!target.dir || !files.includes(path)) return "";
        if (!cache.has(path)) cache.set(path, readFileSync(join(target.dir, path), "utf8").split("\n"));
        return cache.get(path)![line - 1] ?? "";
      },
    );
    const { intel, problem, usable } = await loadIntel(options.offline ?? false);
    // Only advisories carry a CVE, so a run without any has nothing to rank.
    if (problem && findings.some((f) => f.category === "dependency")) plan.uncovered.push(problem);
    if (intel) plan.intel = intel.info;
    // Exploitation is looked up first: context ranking must not push a known-exploited flaw down.
    const ranked = findings.map((f) => rankByContext(intel ? enrich(f, intel) : f))
      .sort((a, b) => Number(!!b.kev) - Number(!!a.kev) || rank(a.severity) - rank(b.severity) || (b.epss ?? 0) - (a.epss ?? 0));
    const runs = results.map((r) => r.run);
    // Without this data a known-exploited package could sit unnoticed in a baseline.
    if (!usable && findings.some((f) => f.category === "dependency"))
      runs.push({ tool: "exploit-data", domain: "supply-chain", status: "failed", detail: problem, findings: 0, ms: 0 });
    const runId = options.save === false ? 0 : openStore().saveRun(targetKey(target), startedAt, plan, runs, ranked,
      results.flatMap((r) => (r.sbom ? [{ tool: r.run.tool, data: r.sbom }] : [])));
    return { runId, target: targetKey(target), tools: runs, findings: ranked, oversized, virtualenvs };
  } finally {
    stopRelay();
    // The snapshot and raw tool output both quote source, including secrets.
    rmSync(process.env.SABER_KEEP_RAW ? dirs.src : work, { recursive: true, force: true });
  }
}

/**
 * Apply the licence policy to every SBOM this run produced. A missing or unrecognised
 * licence is listed as not covered, never treated as allowed. It does not make the run
 * incomplete: most lockfiles record no licences, which would fail every such scan.
 */
function licenseCheck(
  tools: ToolAdapter[], results: { run: ToolRun; sbom?: string }[], policy: LicensePolicy,
): { run: ToolRun; findings: RawFinding[]; gaps: string[] } | undefined {
  const applicable = results.filter((r) => {
    const tool = tools.find((t) => t.id === r.run.tool);
    return tool?.sbom && r.run.status !== "not-applicable" && r.run.status !== "skipped";
  });
  if (!applicable.length) return;
  const started = Date.now();
  const findings: RawFinding[] = [];
  const problems: string[] = [];
  let parsedOk = false;
  for (const r of applicable) {
    if (!r.sbom || r.run.status === "failed") {
      problems.push(`${r.run.tool} produced no SBOM`);
      continue;
    }
    try {
      const parsed = parseLicenses(r.sbom, policy);
      findings.push(...parsed.findings);
      problems.push(...parsed.problems);
      parsedOk = true;
    } catch (e) {
      problems.push(`${r.run.tool}: ${(e as Error).message}`);
    }
  }
  const run: ToolRun = {
    tool: "license",
    domain: "supply-chain",
    status: parsedOk ? "ran" : "failed",
    detail: parsedOk ? undefined : problems.join("; ").slice(0, 300),
    findings: findings.length,
    ms: Date.now() - started,
  };
  return { run, findings, gaps: problems.map((p) => `licence check: ${p.slice(0, 300)}`) };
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
