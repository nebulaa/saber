import { readFileSync } from "node:fs";
import { basename, extname, join } from "node:path";
import type { Fingerprint } from "./types.ts";

const LANGUAGES: Record<string, string> = {
  ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
  ".ts": "javascript", ".tsx": "javascript", ".java": "java", ".go": "go", ".c": "c", ".h": "c",
  ".cpp": "c", ".cs": "csharp", ".scala": "scala",
};

const MANIFEST =
  /^(requirements.*\.txt|poetry\.lock|Pipfile\.lock|uv\.lock|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.mod|Cargo\.lock|Gemfile\.lock|composer\.lock|pom\.xml|gradle\.lockfile|packages\.lock\.json)$/;
/** Declares dependencies but pins nothing, so it cannot be checked alone. */
const UNLOCKED = /^(package\.json|pyproject\.toml|Gemfile|Cargo\.toml|composer\.json)$/;
export const MODEL = /\.(pkl|pickle|pt|pth|bin|h5|keras|onnx|safetensors|joblib)$/i;

export function detect(root: string, files: string[]): Fingerprint & { unlocked: string[] } {
  const languages = new Set<string>();
  const manifests: string[] = [];
  const unlocked: string[] = [];
  const dockerfiles: string[] = [];
  const iac: string[] = [];
  const workflows: string[] = [];
  const models: string[] = [];
  for (const f of files) {
    const name = basename(f);
    const ext = extname(f).toLowerCase();
    if (LANGUAGES[ext]) languages.add(LANGUAGES[ext]);
    if (MANIFEST.test(name)) manifests.push(f);
    else if (UNLOCKED.test(name)) unlocked.push(f);
    if (/^Dockerfile(\..+)?$|\.Dockerfile$/i.test(name)) dockerfiles.push(f);
    else if (/\.(tf|bicep)$/.test(f)) iac.push(f);
    else if (/^\.github\/workflows\/[^/]+\.ya?ml$|(^|\/)action\.ya?ml$/.test(f)) workflows.push(f);
    else if (/\.(ya?ml|json)$/.test(f) && looksLikeIac(join(root, f))) iac.push(f);
    if (MODEL.test(f)) models.push(f);
  }
  return {
    root, files: files.length, languages: [...languages].sort(),
    manifests, unlocked, dockerfiles, iac, workflows, models,
  };
}

/** Kubernetes and CloudFormation have no distinctive file name. */
function looksLikeIac(path: string): boolean {
  // The whole file (walk() caps its size): a long leading comment must not hide a manifest.
  const text = readFileSync(path, "utf8");
  const has = (key: string) => new RegExp(`^["']?${key}["']?\\s*:|[{,]\\s*"${key}"\\s*:`, "m").test(text);
  return (has("apiVersion") && has("kind")) || text.includes("AWSTemplateFormatVersion");
}
