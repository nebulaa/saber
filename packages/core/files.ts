import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { MODEL } from "./detect.ts";
import type { RawFinding } from "./types.ts";

export const EXCLUDED_DIRS = new Set([".git", "node_modules", "__pycache__"]);
const VENV = new Set([".venv", "venv"]);

/** Config files a target could use to silence a scanner or change what it loads. */
const SCANNER_CONFIG =
  /(^|\/)(\.semgrepignore|\.semgrep\.ya?ml|\.checkov\.ya?ml|\.hadolint\.ya?ml|\.bandit|zizmor\.ya?ml|osv-scanner\.toml|\.syft\.ya?ml|\.betterleaks(ignore|\.toml)|\.gitleaks(ignore|\.toml)|\.kingfisherignore|kingfisher\.ya?ml)$/;

const MAX_FILE = 5 * 1024 * 1024;
const MAX_FILES = 50_000;
/** Model files are routinely large and only the model scanner needs to read them. */
const MAX_MODEL = 2 * 1024 * 1024 * 1024;

/** Regular files under root, relative paths, sorted. Symlinks are never followed. */
export function walk(root: string): { files: string[]; skipped: string[] } {
  const files: string[] = [];
  const skipped: string[] = [];
  const visit = (rel: string) => {
    for (const e of readdirSync(join(root, rel), { withFileTypes: true })) {
      const path = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (VENV.has(e.name) && existsSync(join(root, path, "pyvenv.cfg"))) skipped.push(`${path} (virtualenv)`);
        else if (!EXCLUDED_DIRS.has(e.name)) visit(path);
      } else if (!e.isFile()) {
        skipped.push(`${path} (not a regular file)`);
      } else if (lstatSync(join(root, path)).size > (MODEL.test(path) ? MAX_MODEL : MAX_FILE)) {
        skipped.push(`${path} (too large)`);
      } else {
        files.push(path);
        if (files.length > MAX_FILES) throw new Error(`target has more than ${MAX_FILES} files`);
      }
    }
  };
  visit("");
  return { files: files.sort(), skipped };
}

/**
 * Copy the target to `dest` without scanner config, so the target cannot configure
 * the scanners. Returns what was dropped as findings.
 */
export function snapshot(root: string, files: string[], dest: string): RawFinding[] {
  const dropped: RawFinding[] = [];
  mkdirSync(dest, { recursive: true, mode: 0o700 });
  for (const f of files) {
    // A workflow that happens to be named after a scanner is something to scan, not its config.
    if (SCANNER_CONFIG.test(f) && !/^\.github\/workflows\/[^/]+$/.test(f)) {
      dropped.push({
        category: "suppression",
        ruleId: "saber/scanner-config-ignored",
        title: "Scanner config in the target was ignored",
        severity: "info",
        path: f,
      });
      continue;
    }
    mkdirSync(dirname(join(dest, f)), { recursive: true });
    copyFileSync(join(root, f), join(dest, f));
  }
  // Replaces the scanner's built-in default, which skips test directories.
  writeFileSync(join(dest, ".semgrepignore"), "");
  return dropped;
}
