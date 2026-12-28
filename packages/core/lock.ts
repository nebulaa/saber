import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export interface Lock {
  images: Record<string, string>;
  files: Record<string, { url: string; sha256: string }>;
  repos: Record<string, { url: string; commit: string }>;
}

export const ROOT = join(import.meta.dirname, "../..");
export const home = () => process.env.SABER_HOME ?? join(homedir(), ".local/share/saber");
/** Merges locks/*.json, one file per tool group. A key may be defined only once. */
export function loadLock(): Lock {
  const lock: Lock = { images: {}, files: {}, repos: {} };
  for (const file of readdirSync(join(ROOT, "locks")).filter((f) => f.endsWith(".json")).sort()) {
    const part = JSON.parse(readFileSync(join(ROOT, "locks", file), "utf8")) as Partial<Lock>;
    for (const section of ["images", "files", "repos"] as const)
      for (const [key, value] of Object.entries(part[section] ?? {})) {
        if (lock[section][key]) throw new Error(`${key} is locked twice`);
        (lock[section] as Record<string, unknown>)[key] = value;
      }
  }
  return lock;
}

const sha256 = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");

/** Host path of a locked file or repo, or of a rules directory shipped with Saber. */
export function assetPath(key: string, lock: Lock): string {
  if (key === "saber-rules") return join(ROOT, "rules");
  if (lock.files[key]) return join(home(), "assets", `${key}-${lock.files[key].sha256.slice(0, 12)}`);
  if (lock.repos[key]) return join(home(), "assets", `${key}-${lock.repos[key].commit.slice(0, 12)}`);
  throw new Error(`unknown asset: ${key}`);
}

/** Returns a reason when the asset is missing or does not match the lock. */
export function assetProblem(key: string, lock: Lock): string | undefined {
  const path = assetPath(key, lock);
  if (!existsSync(path)) return `${key} not downloaded; run: saber tools pull`;
  if (lock.files[key] && sha256(path) !== lock.files[key].sha256) return `${key} checksum mismatch`;
}

/**
 * Returns a reason when Docker cannot run anything. Asks the server for its version, so a
 * client without a daemon counts as a problem. So does the stub that WSL has on its PATH
 * while Docker Desktop is stopped.
 */
export function dockerProblem(): string | undefined {
  try {
    execFileSync("docker", ["version", "--format", "{{.Server.Version}}"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000 });
  } catch (e) {
    const { code, stdout, stderr } = e as { code?: string; stdout?: string; stderr?: string };
    if (code === "ETIMEDOUT") return "Docker did not answer within 30 seconds; restart it and try again";
    const said = `${stdout ?? ""}${stderr ?? ""}`;
    if (/WSL integration/i.test(said)) return "Docker Desktop is not running, or its WSL integration is off for this distro; start it and try again";
    if (code === "ENOENT") return "Docker is not installed, or not on PATH";
    const last = said.trim().split("\n").at(-1)?.slice(0, 300);
    return `Docker is not reachable; is it running?${last ? ` (${last})` : ""}`;
  }
}

export function imageProblem(ref: string): string | undefined {
  try {
    execFileSync("docker", ["image", "inspect", ref], { stdio: "ignore" });
  } catch {
    // The same failure as a missing image, but pulling would not help.
    const docker = dockerProblem();
    if (docker) return docker;
    return "image not pulled; run: saber tools pull";
  }
}

/**
 * Download pinned scanners. `groups` are lock file names (`core` is `locks/core.json`).
 * Omit them to pull every group. A name that is not a lock file is an error, so a typo
 * cannot quietly pull nothing.
 */
export async function pull(log: (s: string) => void, groups?: readonly string[]): Promise<void> {
  const lock = groups?.length ? lockFor(groups) : loadLock();
  if (groups?.length) log(`groups ${[...new Set(groups)].join(", ")}`);
  const docker = Object.keys(lock.images).length ? dockerProblem() : undefined;
  if (docker) throw new Error(docker);
  mkdirSync(join(home(), "assets"), { recursive: true, mode: 0o700 });
  for (const [key, ref] of Object.entries(lock.images)) {
    if (!ref.includes("@sha256:")) throw new Error(`${key} is not pinned by digest`);
    log(`image ${key}`);
    execFileSync("docker", ["pull", "-q", ref], { stdio: ["ignore", "ignore", "inherit"] });
  }
  for (const [key, { url, sha256: want }] of Object.entries(lock.files)) {
    const path = assetPath(key, lock);
    if (!assetProblem(key, lock)) continue;
    log(`download ${key}`);
    const res = await fetch(url);
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    writeFileSync(`${path}.part`, Buffer.from(await res.arrayBuffer()));
    const got = sha256(`${path}.part`);
    if (got !== want) {
      rmSync(`${path}.part`);
      throw new Error(`${key}: checksum mismatch, got ${got}`);
    }
    chmodSync(`${path}.part`, 0o755);
    renameSync(`${path}.part`, path);
  }
  for (const [key, { url, commit }] of Object.entries(lock.repos)) {
    const path = assetPath(key, lock);
    if (existsSync(path)) continue;
    log(`fetch ${key}`);
    const tmp = `${path}.part`;
    rmSync(tmp, { recursive: true, force: true });
    const git = (...args: string[]) => execFileSync("git", ["-C", tmp, ...args], { stdio: ["ignore", "ignore", "inherit"] });
    mkdirSync(tmp);
    git("init", "-q");
    git("fetch", "-q", "--depth", "1", url, commit);
    git("checkout", "-q", "FETCH_HEAD");
    renameSync(tmp, path);
  }
}

/** One lock file per group. The name is a file stem, never a path. */
function lockFor(groups: readonly string[]): Lock {
  const lock: Lock = { images: {}, files: {}, repos: {} };
  const seen = new Set<string>();
  for (const name of groups) {
    if (seen.has(name)) continue;
    seen.add(name);
    if (!/^[a-z][a-z0-9-]*$/.test(name)) throw new Error(`bad tool group: ${name}`);
    const file = join(ROOT, "locks", `${name}.json`);
    if (!existsSync(file)) throw new Error(`unknown tool group: ${name}`);
    const part = JSON.parse(readFileSync(file, "utf8")) as Partial<Lock>;
    for (const section of ["images", "files", "repos"] as const)
      for (const [key, value] of Object.entries(part[section] ?? {})) {
        if (lock[section][key]) throw new Error(`${key} is locked twice`);
        (lock[section] as Record<string, unknown>)[key] = value;
      }
  }
  return lock;
}
