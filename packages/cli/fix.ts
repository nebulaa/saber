import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { createInterface } from "node:readline/promises";
import { redact, secretLines } from "../agent/context.ts";
import { bumpRequirements, compareScans, confirmable, indirectPackages, pinActions, proposeFix } from "../agent/fix.ts";
import type { LlmBackend } from "../agent/backend.ts";
import { walk } from "../core/files.ts";
import { rank } from "../core/findings.ts";
import { home } from "../core/lock.ts";
import { scan } from "../core/scan.ts";
import { openStore, type Run } from "../core/store.ts";
import type { Finding, ToolAdapter } from "../core/types.ts";

/** Hooks and fsmonitor are commands a repository can configure; never run them. */
const SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.alternateRefsCommand=true"];
const git = (dir: string, ...args: string[]) => execFileSync("git", ["-C", dir, ...SAFE, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

/**
 * The scanned repository's config can name commands that git runs (filters, diff
 * drivers, hooks, includes). So only read from it, and do all work in a fresh clone.
 */
export function cloneTarget(dir: string, dest: string): { prefix: string; origin?: string; scanned?: string; identity: string[] } {
  let top: string;
  try {
    top = git(dir, "rev-parse", "--show-toplevel");
    git(dir, "rev-parse", "HEAD");
  } catch {
    throw new Error("fix needs a git repository with at least one commit");
  }
  const prefix = relative(top, dir);
  if (prefix === ".." || prefix.startsWith("../")) throw new Error("the repository's work tree does not contain the scanned directory");
  const read = (key: string) => {
    try {
      return git(dir, "config", "--get", key);
    } catch {
      return undefined;
    }
  };
  const origin = read("remote.origin.url");
  // An identity set only in this repository does not travel with a clone.
  const identity = ["user.name", "user.email"].flatMap((key) => {
    const value = read(key);
    return value ? ["-c", `${key}=${value}`] : [];
  });
  execFileSync("git", [...SAFE, "clone", "-q", "--no-local", "--upload-pack", `git ${SAFE.join(" ")} upload-pack`, "--", top, dest], { stdio: ["ignore", "ignore", "pipe"] });
  let scanned: string | undefined;
  try {
    scanned = git(dir, "symbolic-ref", "--short", "-q", "HEAD");
  } catch {} // a detached HEAD is on no branch
  return { prefix, origin, scanned, identity };
}

/** A local path as a remote would run that repository's hooks on push. */
export const networkRemote = (url: string | undefined) => !!url && /^(https:\/\/|ssh:\/\/|[\w.-]+@[\w.-]+:)[!-~]+$/.test(url) && !/(\/\/|@)-/.test(url);

function resolveTag(repo: string, ref: string): string | undefined {
  try {
    const out = execFileSync("git", ["ls-remote", `https://github.com/${repo}`, `refs/tags/${ref}`, `refs/tags/${ref}^{}`, `refs/heads/${ref}`], {
      // Not inside the target, whose config could rewrite this URL into a command.
      cwd: home(), encoding: "utf8", timeout: 30_000, env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_ALLOW_PROTOCOL: "https" },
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
  /** true: fail if no PR can be raised. false: keep the fix local. Unset: offer one where possible. */
  pr?: boolean;
  limit: number;
  offline: boolean;
  licensePolicy?: string;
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
  const chosen = select(run, findings, o.ids);
  const secrets = chosen.filter((f) => f.category === "secret");
  if (secrets.length) o.log(`${secrets.length} secret finding(s) cannot be fixed by code: revoke and rotate the credential.`);
  const work = chosen.filter((f) => !["secret", "suppression", "license"].includes(f.category));
  if (!work.length) {
    o.out("nothing to fix");
    return 0;
  }

  const id = createHash("sha256").update(`${run.id}|${Date.now()}`).digest("hex").slice(0, 8);
  const branch = `saber/fix-${id}`;
  const tree = join(home(), "fix", id);
  mkdirSync(join(home(), "fix"), { recursive: true, mode: 0o700 });
  let keep = false;
  try {
    const { prefix, origin, scanned: scannedBranch, identity } = cloneTarget(run.target, tree);
    git(tree, "checkout", "-q", "-b", branch);
    const root = join(tree, prefix);
    // walk() never follows symlinks, so nothing outside the clone can be read or written.
    const inClone = new Set(walk(root).files);
    const byFile = Map.groupBy(work, (f) => f.path);
    const notes = new Map<string, string[]>();
    const skipped: string[] = [];
    let modelCalls = 0;

    for (const [path, list] of byFile) {
      const file = join(root, path);
      if (!inClone.has(path)) {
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
        const lines = original.split("\n");
        if (redact(lines, secretLines(findings, path)).join("\n") !== original) skipped.push(`${path}: looks like it holds a secret, so it is not sent to the model`);
        else if (!o.backend) skipped.push(`${path}: ${code.length} finding(s) need the model`);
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

    // Verify: the targeted findings are gone and nothing new appeared. AI review is
    // not repeated by a rescan, so it can neither confirm nor deny its own findings.
    const scanned = (f: Finding) => !f.tools.every((t) => t === "ai-review");
    const verify = async () => {
      const again = await scan(tools, root, { offline: o.offline, licensePolicy: o.licensePolicy, save: false });
      const r = compareScans(findings.filter(scanned), again.findings, work.filter(scanned));
      return { introduced: r.introduced, fixed: r.fixed.filter((f) => confirmable(f, run.tools, again.tools)) };
    };
    let result = notes.size ? await verify() : { fixed: [], introduced: [] };
    const unverifiable = (path: string) => work.filter((f) => f.path === path).every((f) => !scanned(f));
    const bad = new Map<string, string>();
    for (const f of result.introduced)
      if (rank(f.severity) <= rank("medium") && notes.has(f.path)) bad.set(f.path, `the change introduced "${f.title.slice(0, 80)}" at line ${f.line ?? "?"}`);
    for (const path of notes.keys())
      if (!unverifiable(path) && !result.fixed.some((f) => f.path === path)) bad.set(path, "the rescan did not confirm the fix");
    for (const [path, why] of bad) {
      git(tree, "checkout", "-q", "--", join(prefix, path));
      notes.delete(path);
      skipped.push(`${path}: reverted, ${why}`);
    }
    if (bad.size && notes.size) result = await verify();

    for (const s of skipped) o.out(`skipped  ${s.replace(/[\r\n]+/g, " ")}`);
    if (!notes.size) {
      o.out("no verified fixes");
      return 2;
    }
    const fixed = result.fixed.filter((f) => notes.has(f.path));
    const unverified = work.filter((f) => !scanned(f) && notes.has(f.path));
    const unfixed = work.length - fixed.length - unverified.length;
    const item = (f: Finding) => `- \`${f.path.replace(/[`\r\n]/g, " ")}${f.line ? `:${f.line}` : ""}\` ${f.title.replace(/[`\r\n<>@]/g, " ").slice(0, 120)}`;
    git(tree, "add", "--", ...[...notes.keys()].map((p) => join(prefix, p)));
    git(tree, ...identity, "commit", "-q", "--no-verify", "-m", `Fix ${fixed.length} security finding(s)${unverified.length ? `, attempt ${unverified.length} unverified` : ""}`);
    keep = true;
    // --text: a committed .gitattributes must not be able to hide what is being approved.
    o.out(git(tree, "show", "--stat", "--patch", "--text", "--no-textconv", "--no-ext-diff", "--format=", "HEAD"));
    const indirect = indirectPackages(fixed, (path) => readFileSync(join(root, path), "utf8"));
    const note = indirect.length ? `Indirect packages (${indirect.join(", ").replace(/[`\r\n<>@]/g, " ")}) are cleared only if your install picks up newer versions. Upgrade or pin them too.` : "";
    if (note) o.out(`\n${note}`);
    const body = [
      "Automated security fixes proposed by Saber. Review them before merging.",
      "",
      ...fixed.map(item),
      ...(note ? ["", note] : []),
      ...(unverified.length ? ["", "**Unverified** (found by AI review, which a rescan cannot confirm):", ...unverified.map(item)] : []),
      "",
      "Checked: the files parse (Python and JavaScript) and a rescan no longer reports the findings not marked unverified.",
      "Not checked: tests were not run, and behaviour may have changed.",
      ...([...notes.keys()].some((p) => p.startsWith(".github/") || /auth/i.test(p)) ? ["", "**This touches CI or authentication code. Review with extra care.**"] : []),
    ].join("\n");
    o.out(`\n${fixed.length} fixed, ${unverified.length} changed but unverified, ${unfixed} not fixed. Your repository is unchanged.`);
    o.out(`The commit is on branch ${branch} in ${tree}\nTo take it:  git fetch ${tree} ${branch}:${branch}`);
    if (o.pr !== false) await openPr({ tree, origin, scanned: scannedBranch, branch, title: `Fix ${fixed.length} security finding(s)`, body }, o);
    return 0;
  } finally {
    if (!keep) rmSync(tree, { recursive: true, force: true });
  }
}

/** The GitHub repository a remote URL names, as host/owner/name, without any credentials in the URL. */
export function repoOf(url: string): string | undefined {
  const m = /^(https:\/\/|ssh:\/\/)?(?:[^@/]*@)?([\w.-]+)(?::\d+\/|[:/])([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(url);
  if (!m) return;
  let host = m[2];
  // An ssh host can be an alias from the user's own ssh config, which gh would not know.
  if (m[1] !== "https://")
    try {
      host = /^hostname (\S+)$/m.exec(execFileSync("ssh", ["-G", "--", host], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }))?.[1] ?? host;
    } catch {}
  return `${host === "ssh.github.com" ? "github.com" : host}/${m[3]}`;
}

/**
 * The branch on origin to open the PR against: the scanned one, or else the default.
 * It must already contain the scanned commit, or pushing the fix would also publish
 * commits the user has not pushed.
 */
export function prBase(tree: string, scanned: string | undefined): string {
  let refs: string;
  try {
    refs = git(tree, "ls-remote", "--symref", "origin", "HEAD", ...(scanned ? [`refs/heads/${scanned}`] : []));
  } catch {
    throw new Error("could not read the branches of origin");
  }
  const main = /^ref: refs\/heads\/(\S+)\tHEAD$/m.exec(refs)?.[1];
  const onOrigin = refs.split("\n").some((l) => l.endsWith(`\trefs/heads/${scanned}`));
  for (const base of new Set([onOrigin ? scanned : undefined, main])) {
    if (!base) continue;
    try {
      git(tree, "fetch", "-q", "--no-tags", "origin", `+refs/heads/${base}:refs/saber/base`);
      git(tree, "merge-base", "--is-ancestor", "HEAD~1", "refs/saber/base");
      return base;
    } catch {}
  }
  throw new Error("the scanned commit is not on origin yet, so push it first");
}

interface Proposal {
  tree: string;
  origin?: string;
  scanned?: string;
  branch: string;
  title: string;
  body: string;
}

const askAtTerminal = async (question: string) => {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return await rl.question(question);
  } finally {
    rl.close();
  }
};

/**
 * Raise the fix as a draft PR on the repository it was scanned from.
 * Publishing needs a person at a terminal. There is deliberately no flag to skip this.
 */
export async function openPr(p: Proposal, o: Pick<FixOptions, "pr" | "log" | "out">, ask = process.stdin.isTTY && process.stderr.isTTY ? askAtTerminal : undefined): Promise<void> {
  let repo: string | undefined;
  let base: string;
  let visibility: string;
  try {
    if (!ask) throw new Error("opening one needs an interactive terminal");
    if (!networkRemote(p.origin)) throw new Error("origin is not an https or ssh remote");
    repo = repoOf(p.origin!);
    if (!repo) throw new Error("origin does not name a GitHub repository");
    try {
      visibility = execFileSync("gh", ["repo", "view", repo, "--json", "visibility", "-q", ".visibility"], { cwd: p.tree, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim().toLowerCase();
    } catch {
      throw new Error(`the GitHub CLI cannot read ${repo}; check that gh is installed and \`gh auth status\` is good`);
    }
    git(p.tree, "remote", "set-url", "origin", p.origin!);
    base = prBase(p.tree, p.scanned);
  } catch (e) {
    const why = `no pull request: ${(e as Error).message}. The fix is on branch ${p.branch} in the clone.`;
    if (o.pr) throw new Error(why);
    return o.out(why);
  }
  if (visibility !== "private") o.log(`Warning: repository visibility is ${visibility || "unknown"}. A pull request can disclose these vulnerabilities before they are fixed.`);
  const answer = await ask(`Push ${p.branch} to ${repo} and open a draft PR against ${base}? Type yes: `);
  if (answer.trim() !== "yes") return o.out(`not pushed; the fix is on branch ${p.branch}`);
  git(p.tree, "push", "-q", "origin", `${p.branch}:${p.branch}`);
  let url: string;
  try {
    // --repo: in a fork, gh would otherwise open the PR on the parent repository.
    url = execFileSync("gh", ["pr", "create", "--repo", repo, "--draft", "--base", base, "--head", p.branch, "--title", p.title, "--body", p.body], { cwd: p.tree, encoding: "utf8" });
  } catch {
    throw new Error(`pushed ${p.branch} to ${repo}, but gh could not open the pull request`);
  }
  o.out(url.trim());
}
