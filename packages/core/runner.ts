import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assetPath, assetProblem, imageProblem, type Lock } from "./lock.ts";
import type { PlanStep, RawFinding, ToolAdapter, ToolContext, ToolRun } from "./types.ts";

const TIMEOUT_MS = 10 * 60_000;
const MAX_OUTPUT = 100 * 1024 * 1024;

function docker(args: string[], name: string): Promise<{ code: number; stdout: string; stderr: string; timedOut: boolean }> {
  return new Promise((resolve) => {
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      execFile("docker", ["rm", "-f", name], () => {});
    }, TIMEOUT_MS);
    execFile("docker", args, { maxBuffer: MAX_OUTPUT, encoding: "utf8" }, (err, stdout, stderr) => {
      clearTimeout(timer);
      const code = !err ? 0 : typeof err.code === "number" ? err.code : -1;
      resolve({ code, stdout, stderr, timedOut });
    });
  });
}

export function dockerArgs(t: ToolAdapter, step: PlanStep, lock: Lock, src: string, out: string, name: string): string[] {
  const mounts = Object.entries(t.mounts ?? {}).flatMap(([key, at]) => ["-v", `${assetPath(key, lock)}:${at}:ro`]);
  return [
    "run", "--rm", "--name", name, "--pull", "never",
    "--network", t.network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--read-only", "--tmpfs", "/tmp:rw,exec,size=1g", "--pids-limit", "512", "--memory", "4g",
    "--user", `${process.getuid!()}:${process.getgid!()}`, "-e", "HOME=/tmp", "-w", "/tmp",
    "-v", `${src}:/src:ro`, "-v", `${out}:/out`, ...mounts,
    ...(t.entrypoint ? ["--entrypoint", t.entrypoint] : []),
    step.image!, ...step.args!,
  ];
}

/** Run one planned step. Anything unexpected is `failed`, never an empty success. */
export async function runTool(
  t: ToolAdapter, step: PlanStep, ctx: ToolContext, lock: Lock, src: string, outRoot: string,
): Promise<{ run: ToolRun; findings: RawFinding[] }> {
  const started = Date.now();
  const done = (status: ToolRun["status"], detail?: string, findings: RawFinding[] = []) => ({
    run: { tool: t.id, domain: t.domain, status, detail, findings: findings.length, ms: Date.now() - started },
    findings,
  });
  if (step.action !== "run") return done(step.action === "skip" ? "skipped" : "not-applicable", step.reason);

  const missing = imageProblem(step.image!) ?? Object.keys(t.mounts ?? {}).map((k) => assetProblem(k, lock)).find(Boolean);
  if (missing) return done("failed", missing);

  const out = join(outRoot, t.id);
  mkdirSync(out, { recursive: true, mode: 0o700 });
  const name = `saber-${t.id}-${randomUUID().slice(0, 8)}`;
  const res = await docker(dockerArgs(t, step, lock, src, out, name), name);
  writeFileSync(join(out, "stderr.log"), res.stderr);
  if (t.stdout) writeFileSync(join(out, t.output), res.stdout);

  if (res.timedOut) return done("failed", `timed out after ${TIMEOUT_MS / 60000} min`);
  const tail = res.stderr.trim().split("\n").slice(-3).join(" ").slice(-300);
  if (!t.okExitCodes.includes(res.code)) return done("failed", `exit ${res.code}: ${tail}`);
  const file = join(out, t.output);
  if (!existsSync(file) || statSync(file).size > MAX_OUTPUT) return done("failed", `no usable output (exit ${res.code})`);
  try {
    const parsed = t.parse(readFileSync(file, "utf8"), res.code);
    return done(parsed.problems.length ? "partial" : "ran", parsed.problems.join("; ").slice(0, 300) || undefined, parsed.findings);
  } catch (e) {
    return done("failed", `could not parse output: ${(e as Error).message}`);
  }
}
