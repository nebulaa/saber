import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assetPath, assetProblem, home, imageProblem, type Lock } from "./lock.ts";
import { isLoopback } from "./target.ts";
import type { PlanStep, RawFinding, ToolAdapter, ToolContext, ToolRun } from "./types.ts";

const TIMEOUT_MS = 10 * 60_000;
const MAX_OUTPUT = 100 * 1024 * 1024;

function docker(args: string[], name: string, timeoutMs: number): Promise<{ code: number; stdout: string; stderr: string; timedOut: boolean }> {
  return new Promise((resolve) => {
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      execFile("docker", ["rm", "-f", name], () => {});
    }, timeoutMs);
    execFile("docker", args, { maxBuffer: MAX_OUTPUT, encoding: "utf8" }, (err, stdout, stderr) => {
      clearTimeout(timer);
      const code = !err ? 0 : typeof err.code === "number" ? err.code : -1;
      resolve({ code, stdout, stderr, timedOut });
    });
  });
}

export interface Dirs {
  src: string;
  out: string;
  shared?: string;
}

export function dockerArgs(t: ToolAdapter, step: PlanStep, ctx: ToolContext, lock: Lock, dirs: Dirs, name: string): string[] {
  const mounts = Object.entries(t.mounts ?? {}).flatMap(([key, at]) => ["-v", `${assetPath(key, lock)}:${at}:ro`]);
  const host = (t.hostMounts?.(ctx) ?? []).flatMap(([from, to]) => ["-v", `${from}:${to}:ro`]);
  // By name only: values never appear in the process list.
  const env = (t.env ?? []).filter((k) => process.env[k] !== undefined).flatMap((k) => ["-e", k]);
  const network = t.network !== "target" ? t.network : (ctx.target.kind === "web" || ctx.target.kind === "llm") && isLoopback(ctx.target.ref) ? "host" : "bridge";
  const cache: string[] = [];
  if (t.cache) {
    const from = join(home(), "cache", t.cache.name);
    mkdirSync(from, { recursive: true, mode: 0o700 }); // or Docker creates it as root
    cache.push("-v", `${from}:/cache${t.cache.write ? "" : ":ro"}`);
  }
  return [
    "run", "--rm", "--name", name, "--pull", "never",
    "--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--read-only", "--tmpfs", "/tmp:rw,exec,size=2g,mode=1777", "--pids-limit", "1024", "--memory", "4g",
    "--user", `${process.getuid!()}:${process.getgid!()}`, "-e", "HOME=/tmp", "-w", "/tmp", ...env,
    "-v", `${dirs.src}:/src:ro`, "-v", `${dirs.out}:/out`, ...(dirs.shared ? ["-v", `${dirs.shared}:/shared`] : []), ...mounts, ...host, ...cache,
    ...(t.entrypoint !== undefined ? ["--entrypoint", t.entrypoint] : []),
    step.image!, ...step.args!,
  ];
}

/** Run one planned step. Anything unexpected is `failed`, never an empty success. */
export async function runTool(
  t: ToolAdapter, step: PlanStep, ctx: ToolContext, lock: Lock, work: { src: string; out: string; shared?: string },
): Promise<{ run: ToolRun; findings: RawFinding[]; sbom?: string }> {
  const started = Date.now();
  const done = (status: ToolRun["status"], detail?: string, findings: RawFinding[] = []) => ({
    run: { tool: t.id, domain: t.domain, status, detail, findings: findings.length, ms: Date.now() - started } as ToolRun,
    findings,
  });
  if (step.action !== "run") return done(step.action === "skip" ? "skipped" : "not-applicable", step.reason);

  const missing = imageProblem(step.image!) ?? Object.keys(t.mounts ?? {}).map((k) => assetProblem(k, lock)).find(Boolean);
  if (missing) return done("failed", missing);

  const out = join(work.out, t.id);
  mkdirSync(out, { recursive: true, mode: 0o700 });
  const name = `saber-${t.id}-${randomUUID().slice(0, 8)}`;
  const timeout = (t.timeoutMinutes ?? Math.min(ctx.target.scope?.maxMinutes ?? Infinity, TIMEOUT_MS / 60000)) * 60000;
  const res = await docker(dockerArgs(t, step, ctx, lock, { src: work.src, out, shared: work.shared }, name), name, timeout);
  writeFileSync(join(out, "stderr.log"), res.stderr);
  if (t.stdout) writeFileSync(join(out, t.output), res.stdout);

  if (res.timedOut) return done("failed", `timed out after ${timeout / 60000} min`);
  const tail = res.stderr.trim().split("\n").slice(-3).join(" ").slice(-300);
  if (!t.okExitCodes.includes(res.code)) return done("failed", `exit ${res.code}: ${tail}`);
  const file = join(out, t.output);
  if (!existsSync(file) || statSync(file).size > MAX_OUTPUT) return done("failed", `no usable output (exit ${res.code})`);
  try {
    const raw = readFileSync(file, "utf8");
    const parsed = t.parse(raw, res.code);
    const result = done(parsed.problems.length ? "partial" : "ran", parsed.problems.join("; ").slice(0, 300) || undefined, parsed.findings);
    if (parsed.problems.length) result.run.problems = createHash("sha256").update(JSON.stringify([...parsed.problems].sort())).digest("hex");
    return { ...result, sbom: t.sbom ? raw : undefined };
  } catch (e) {
    return done("failed", `could not parse output: ${(e as Error).message}`);
  }
}
