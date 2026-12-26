import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";
import type { Scope, Target, TargetKind } from "./types.ts";

export const PREFIXES: TargetKind[] = ["source", "image", "web", "llm", "k8s", "cloud"];

export function parseTarget(input: string, options: { source?: string; scope?: string } = {}): Target {
  const prefix = PREFIXES.find((p) => input.startsWith(`${p}:`));
  const kind: TargetKind = prefix ?? (/^https?:\/\//i.test(input) ? "web" : "source");
  let ref = prefix ? input.slice(prefix.length + 1) : input;
  let dir: string | undefined;
  if (kind === "source") {
    dir = ref = realpathSync(ref);
    if (!statSync(dir).isDirectory()) throw new Error(`not a directory: ${ref}`);
  } else if (options.source) dir = realpathSync(options.source);
  if ((kind === "web" || kind === "llm") && !/^https?:\/\//i.test(ref)) throw new Error(`${kind} targets need an http or https URL`);
  if ((kind === "web" || kind === "llm") && new URL(ref).username) throw new Error("do not put credentials in the URL");
  if (!ref || ref.startsWith("-")) throw new Error(`bad target: ${input}`);
  return { kind, ref, dir, scope: options.scope ? loadScope(options.scope, dir) : undefined };
}

export function loadScope(path: string, scannedDir?: string): Scope {
  const real = realpathSync(path);
  const rel = scannedDir ? relative(scannedDir, real) : "..";
  // `..scope.json` is a file name inside the directory, not a way out of it.
  const inside = !(rel === ".." || rel.startsWith("../") || isAbsolute(rel));
  // A scanned project must never be able to authorize testing.
  if (inside) throw new Error("the scope file must not be inside the scanned directory");
  const s = JSON.parse(readFileSync(real, "utf8"));
  if (typeof s.authorization !== "string" || s.authorization.trim().length < 10)
    throw new Error("scope file needs an `authorization` statement saying why you may test this target");
  if (!Array.isArray(s.allow) || !s.allow.length || !s.allow.every((h: unknown) => typeof h === "string" && /^[a-z0-9.\-]+(:\d+)?$|^\[[0-9a-f:]+\](:\d+)?$/i.test(h)))
    throw new Error("scope file needs `allow`: a list of host or host:port entries");
  for (const key of ["maxMinutes", "rateLimit"] as const)
    if (s[key] !== undefined && !(Number.isInteger(s[key]) && s[key] > 0)) throw new Error(`scope ${key} must be a positive whole number`);
  return s as Scope;
}

/** Cloud metadata services hand out credentials and are never a legitimate test target here. */
const METADATA = /^(169\.254\.|metadata\.google\.internal|\[?fd00:ec2::254\]?)/i;

export function inScope(url: string, scope: Scope): boolean {
  const u = new URL(url);
  if (METADATA.test(u.hostname)) return false;
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  return scope.allow.some((a) => a.toLowerCase() === u.hostname || a.toLowerCase() === `${u.hostname}:${port}`);
}

export const isLoopback = (url: string) => /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(new URL(url).hostname);

/** Save an image as an archive, so no scanner needs the Docker socket. */
export function saveImage(ref: string, dest: string): string {
  try {
    execFileSync("docker", ["image", "inspect", ref], { stdio: "ignore" });
  } catch {
    execFileSync("docker", ["pull", "-q", ref], { stdio: ["ignore", "ignore", "inherit"] });
  }
  execFileSync("docker", ["save", "-o", join(dest, "image.tar"), ref], { stdio: ["ignore", "ignore", "inherit"] });
  return execFileSync("docker", ["image", "inspect", ref, "--format", "{{.Id}}"], { encoding: "utf8" }).trim();
}
