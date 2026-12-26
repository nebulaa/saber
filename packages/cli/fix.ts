import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { createInterface } from "node:readline/promises";
import { bumpRequirements, compareScans, pinActions, proposeFix } from "../agent/fix.ts";
import type { LlmBackend } from "../agent/backend.ts";
import { rank } from "../core/findings.ts";
import { home } from "../core/lock.ts";
import { scan } from "../core/scan.ts";
import { openStore, type Run } from "../core/store.ts";
import type { Finding, ToolAdapter } from "../core/types.ts";

/** Hooks and fsmonitor are commands a repository can configure; never run them. */
const SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"];
const git = (dir: string, ...args: string[]) => execFileSync("git", ["-C", dir, ...SAFE, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

function checkRepo(dir: string): { top: string; prefix: string } {
  let top: string;
  try {
    top = git(dir, "rev-parse", "--show-toplevel");
    git(dir, "rev-parse", "HEAD");
  } catch {
    throw new Error("fix needs a git repository with at least one commit");
  }
  const config = git(dir, "config", "--local", "--list");
  // These run commands during checkout or push.
  const risky = config.split("\n").find((l) => /^(filter\.(?!lfs\.)|core\.sshcommand|core\.gitproxy|credential\.helper|remote\..*\.(receivepack|uploadpack))/i.test(l));
  if (risky) throw new Error(`repository config runs commands (${risky.split("=")[0]}); not running git here`);
  return { top, prefix: relative(top, dir) };
}

function resolveTag(repo: string, ref: string): string | undefined {
  try {
    const out = execFileSync("git", ["ls-remote", `https://github.com/${repo}`, `refs/tags/${ref}`, `refs/tags/${ref}^{}`, `refs/heads/${ref}`], {
      encoding: "utf8", timeout: 30_000, env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    });
    const lines = out.trim().split("\n").filter(Boolean);
    // An annotated tag's commit is the dereferenced ^{} entry.
    return (lines.find((l) => l.endsWith("^{}")) ?? lines[0])?.split("\t")[0];
  } catch {
    return undefined;
  }
}

/** Parse without executing. Unknown languages are only covered by the rescan. */
function syntaxProblem(path: string): string | undefined {
  const check = /\.py$/.test(path)
    ? ["python3", ["-I", "-c", "import sys;compile(open(sys.argv[1],'rb').read(),sys.argv[1],'exec')", path]] as const
    : /\.(c|m)?js$/.test(path) ? ["node", ["--check", path]] as const : undefined;
  if (!check) return;
  try {
    execFileSync(check[0], [...check[1]], { stdio: "ignore", timeout: 30_000 });
  } catch {
    return "the change does not parse";
  }
}

export interface FixOptions {
  ids: string[];
  pr: boolean;
  limit: number;
  offline: boolean;
  backend?: LlmBackend;
  log: (s: string) => void;
  out: (s: string) => void;
}

function select(run: Run, findings: Finding[], ids: string[]): Finding[] {
  const store = openStore();
  if (ids.length) {
    return ids.map((id) => {
      const matches = findings.filter((f) => f.fingerprint.startsWith(id));
      if (matches.length !== 1) throw new Error(`finding ${id}: ${matches.length ? "ambiguous" : "not found"}`);
      return matches[0];
    });
  }
  return findings.filter((f) => rank(f.severity) <= rank("high") && !f.context && store.verdict(run.id, f.fingerprint)?.verdict !== "false_positive");
}

export async function fix(tools: ToolAdapter[], run: Run, findings: Finding[], o: FixOptions): Promise<number> {
  if (!existsSync(run.target)) throw new Error("fix works on source directory scans only");
  const { top, prefix } = checkRepo(run.target);
  const chosen = select(run, findings, o.ids);
  const secrets = chosen.filter((f) => f.category === "secret");
  if (secrets.length) o.log(`${secrets.length} secret finding(s) cannot be fixed by code: revoke and rotate the credential.`);
  const work = chosen.filter((f) => f.category !== "secret" && f.category !== "suppression");
  if (!work.length) {
    o.out("nothing to fix");
    return 0;
  }

  const id = createHash("sha256").update(`${run.id}|${Date.now()}`).digest("hex").slice(0, 8);
  const branch = `saber/fix-${id}`;
  const tree = join(home(), "fix", id);
  mkdirSync(join(home(), "fix"), { recursive: true, mode: 0o700 });
  git(top, "worktree", "add", "-q", "-b", branch, tree, "HEAD");
  let keep = false;
  try {
    const root = join(tree, prefix);
    const byFile = Map.groupBy(work, (f) => f.path);
    const notes = new Map<string, string[]>();
    const skipped: string[] = [];
    let modelCalls = 0;

    for (const [path, list] of byFile) {
      const file = join(root, path);
      if (!existsSync(file) || !lstatSync(file).isFile()) {
        skipped.push(`${path}: not in the last commit`);
        continue;
      }
      const original = readFileSync(file, "utf8");
      let text = original;
      const applied: string[] = [];
      const deps = list.filter((f) => f.category === "dependency");
      if (deps.length) {
        // A requirements bump clears every advisory for a package, so use them all.
        const all = findings.filter((f) => f.path === path && f.category === "dependency" && deps.some((d) => d.package?.name === f.package?.name));
        if (/(^|\/)requirements[^/]*\.txt$/.test(path)) {
          const r = bumpRequirements(text, all);
          text = r.text;
          applied.push(...r.bumped);
          if (!r.bumped.length) skipped.push(`${path}: no exact pin with a fixed version to raise`);
        } else skipped.push(`${path}: upgrade by hand (automatic bumps cover requirements files only)`);
      }
      const code = list.filter((f) => f.category !== "dependency" && !(f.category === "ci" && /unpinned/i.test(f.title)) && f.line !== undefined);
      if (code.length) {
        if (!o.backend) skipped.push(`${path}: ${code.length} finding(s) need the model`);
        else if (modelCalls++ >= o.limit) skipped.push(`${path}: over --limit`);
        else
          try {
            o.log(`asking ${o.backend.model} to fix ${path}`);
            const r = await proposeFix(o.backend, path, text, code);
            text = r.fixed;
            applied.push(r.explanation);
          } catch (e) {
            skipped.push(`${path}: ${(e as Error).message.slice(0, 150)}`);
          }
      }
      if (list.some((f) => f.category === "ci" && /unpinned/i.test(f.title))) {
        const r = pinActions(text, resolveTag);
        text = r.text;
        applied.push(...r.pinned.map((p) => `pinned ${p}`));
      }
      if (text === original) continue;
      writeFileSync(file, text);
      const problem = syntaxProblem(file);
      if (problem) {
        writeFileSync(file, original);
        skipped.push(`${path}: ${problem}`);
      } else notes.set(path, applied);
    }

    // Verify: the targeted findings are gone and nothing new appeared.
    const verify = async () => compareScans(findings, (await scan(tools, root, { offline: o.offline, save: false })).findings, work);
    let result = notes.size ? await verify() : { fixed: [], introduced: [] };
    const bad = new Map<string, string>();
    for (const f of result.introduced)
      if (rank(f.severity) <= rank("medium") && notes.has(f.path)) bad.set(f.path, `the change introduced "${f.title.slice(0, 80)}" at line ${f.line ?? "?"}`);
    for (const path of notes.keys())
      if (!result.fixed.some((f) => f.path === path)) bad.set(path, "the rescan still reports the findings");
    for (const [path, why] of bad) {
      git(tree, "checkout", "-q", "--", join(prefix, path));
      notes.delete(path);
      skipped.push(`${path}: reverted, ${why}`);
    }
    if (bad.size && notes.size) result = await verify();

    for (const s of skipped) o.out(`skipped  ${s}`);
    if (!notes.size) {
      o.out("no verified fixes");
      return 2;
    }
    const fixed = result.fixed.filter((f) => notes.has(f.path));
    const unfixed = work.length - fixed.length;
    git(tree, "add", "--", ...[...notes.keys()].map((p) => join(prefix, p)));
    git(tree, "commit", "-q", "--no-verify", "-m", `Fix ${fixed.length} security finding(s)`);
    keep = true;
    o.out(git(tree, "show", "--stat", "--patch", "--format=", "HEAD"));
    const body = [
      "Automated security fixes proposed by Saber. Review them before merging.",
      "",
      ...fixed.map((f) => `- \`${f.path}${f.line ? `:${f.line}` : ""}\` ${f.title.replace(/[`\r\n<>@]/g, " ").slice(0, 120)}`),
      "",
      "Checked: the files parse (Python and JavaScript) and a rescan no longer reports these findings.",
      "Not checked: tests were not run, and behaviour may have changed.",
      ...([...notes.keys()].some((p) => p.startsWith(".github/") || /auth/i.test(p)) ? ["", "**This touches CI or authentication code. Review with extra care.**"] : []),
    ].join("\n");
    o.out(`\n${fixed.length} fixed, ${unfixed} not fixed. Branch ${branch} holds the commit; your working tree is unchanged.`);
    if (o.pr) await openPr(tree, branch, body, fixed.length, o);
    return 0;
  } finally {
    git(top, "worktree", "remove", "--force", tree);
    rmSync(tree, { recursive: true, force: true });
    if (!keep) git(top, "branch", "-q", "-D", branch);
  }
}

/** Publishing needs a person at a terminal. There is deliberately no flag to skip this. */
async function openPr(tree: string, branch: string, body: string, count: number, o: FixOptions): Promise<void> {
  if (!process.stdin.isTTY || !process.stderr.isTTY) throw new Error(`opening a PR needs an interactive terminal. The fix is on branch ${branch}.`);
  const remote = git(tree, "remote", "get-url", "origin");
  let visibility = "unknown";
  try {
    visibility = execFileSync("gh", ["repo", "view", "--json", "visibility", "-q", ".visibility"], { cwd: tree, encoding: "utf8" }).trim().toLowerCase();
  } catch {}
  if (visibility !== "private") o.log(`Warning: repository visibility is ${visibility}. A pull request can disclose these vulnerabilities before they are fixed.`);
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const answer = await rl.question(`Push ${branch} to ${remote.replace(/\/\/[^@]*@/, "//")} and open a draft PR? Type yes: `);
  rl.close();
  if (answer.trim() !== "yes") return o.out(`not pushed; the fix is on branch ${branch}`);
  git(tree, "push", "-q", "origin", `${branch}:${branch}`);
  const url = execFileSync("gh", ["pr", "create", "--draft", "--head", branch, "--title", `Fix ${count} security finding(s)`, "--body", body], { cwd: tree, encoding: "utf8" });
  o.out(url.trim());
}
