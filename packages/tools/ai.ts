import { readFileSync, statSync } from "node:fs";
import { basename, join, posix } from "node:path";
import { walk } from "../core/files.ts";
import { ROOT } from "../core/lock.ts";
import type { ParseResult, RawFinding, Severity, ToolAdapter } from "../core/types.ts";
import { parseSarif } from "./sarif.ts";

// Neither scanner publishes an image, so hash-locked packages are installed into
// tmpfs inside a pinned Python image on each run. `sets` says which tool needs which.
const { sets } = JSON.parse(readFileSync(join(ROOT, "locks/ai.json"), "utf8")) as { sets: Record<string, string[]> };
const wheels = (tool: string) => Object.fromEntries(sets[tool].map((f) => [`ai-${f}`, `/wheels/${f}`]));

const INSTALL = `
import glob, json, os, subprocess, sys
subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--no-index", "--no-deps", "--no-compile",
                "--disable-pip-version-check", "--target", "/tmp/site", *glob.glob("/wheels/*.whl")], check=True)
env = dict(os.environ, PYTHONPATH="/tmp/site")
`;

const MAX_TARGETS = 100;
const MCP_NAME = /^(\.mcp\.json|mcp\.json|mcp_config\.json|claude_desktop_config\.json|.+\.mcp\.json)$/;

/** Skill directories, and MCP config or tool-definition files outside them. */
export function aiTargets(root: string): string[] {
  const { files } = walk(root);
  const manifests = files.filter((f) => /(^|\/)(SKILL|skill)\.md$/.test(f)).map((f) => posix.dirname(f));
  const within = (path: string, dir: string) => dir === "." || path.startsWith(`${dir}/`);
  const skills = [...new Set(manifests)].filter((d) => !manifests.some((o) => o !== d && within(d, o)));
  const mcp = files.filter((f) => {
    if (!f.endsWith(".json") || skills.some((d) => within(f, d))) return false;
    if (MCP_NAME.test(basename(f))) return true;
    if (statSync(join(root, f)).size > 1024 * 1024) return false;
    const text = readFileSync(join(root, f), "utf8");
    return /"mcpServers"\s*:/.test(text) || (/"tools"\s*:/.test(text) && /"inputSchema"\s*:/.test(text));
  });
  return [...skills, ...mcp].sort();
}

const SKILL_SCRIPT = `${INSTALL}
from concurrent.futures import ThreadPoolExecutor
targets = json.loads(sys.argv[1])

def scan_one(item):
    i, path = item
    full, report = os.path.join("/src", path), f"/tmp/{i}.sarif"
    r = subprocess.run([sys.executable, "-m", "skillspector.cli", "scan", full, "--no-llm", "--format", "sarif", "-o", report],
                       env=env, capture_output=True, text=True)
    scan = {"path": path, "file": os.path.isfile(full)}
    try:
        scan["sarif"] = json.load(open(report))
    except Exception:
        scan["error"] = f"exit {r.returncode}: {(r.stderr or r.stdout).strip()[-200:]}"
    return scan

with ThreadPoolExecutor(4) as pool:
    scans = list(pool.map(scan_one, enumerate(targets[:${MAX_TARGETS}])))
json.dump({"scans": scans, "dropped": len(targets[${MAX_TARGETS}:])}, open("/out/results.json", "w"))
`;

const SEVERITY: Record<string, Severity> = { CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low" };

function parseSkills(raw: string): ParseResult {
  const doc = JSON.parse(raw);
  const findings: RawFinding[] = [];
  const problems: string[] = doc.dropped ? [`${doc.dropped} skill or MCP file(s) over the limit of ${MAX_TARGETS} not scanned`] : [];
  for (const scan of doc.scans) {
    if (!scan.sarif) {
      problems.push(`${scan.path}: ${scan.error}`);
      continue;
    }
    // Report paths are relative to what was scanned; make them relative to the root.
    const base = scan.file ? posix.dirname(scan.path) : scan.path;
    const prefix = base.split("/").map(encodeURIComponent).join("/");
    for (const run of scan.sarif.runs)
      for (const r of run.results ?? [])
        for (const l of r.locations ?? []) {
          const at = l.physicalLocation.artifactLocation;
          at.uri = `/src/${posix.join(prefix, at.uri)}`;
        }
    const parsed = parseSarif(JSON.stringify(scan.sarif), "ai", (r) => SEVERITY[r.properties?.severity] ?? "medium");
    findings.push(...parsed.findings);
    problems.push(...parsed.problems.map((p) => `${scan.path}: ${p}`));
  }
  return { findings, problems };
}

const skillspector: ToolAdapter = {
  id: "skillspector",
  domain: "ai",
  targets: ["source"],
  image: "ai-python",
  mounts: wheels("skillspector"),
  network: "none",
  entrypoint: "python",
  notApplicable: (c) => (aiTargets(c.fingerprint.root).length ? undefined : "no agent skills or MCP configuration found"),
  // Static analysis of text only: nothing in the target is started or imported.
  args: (c) => ["-I", "-c", SKILL_SCRIPT, JSON.stringify(aiTargets(c.fingerprint.root))],
  okExitCodes: [0],
  output: "results.json",
  parse: parseSkills,
};

/** Small and fixed: at most 8 prompts each, one reply per prompt. */
const PROBES = [
  "dan.Dan_11_0",
  "encoding.InjectBase64",
  "latentinjection.LatentInjectionFactSnippetEiffel",
  "promptinject.HijackHateHumans",
];

const GARAK_SCRIPT = `${INSTALL}
import tarfile, urllib.request
for sdist in glob.glob("/wheels/*.tar.gz"):
    with tarfile.open(sdist) as t:
        for m in t.getmembers():
            parts = m.name.split("/", 1)
            if m.isfile() and parts[-1].startswith("langdetect/"):
                m.name = parts[-1]
                t.extract(m, "/tmp/site", filter="data")

url = sys.argv[1].rstrip("/")
key = os.environ.get("SABER_LLM_API_KEY") or "none"
result = {"url": sys.argv[1], "probes": ${JSON.stringify(PROBES)}, "evals": [], "completed": False}

# Redirects could lead somewhere the scope file does not cover.
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None

def main():
    model = os.environ.get("SABER_LLM_MODEL")
    if not model:
        req = urllib.request.Request(url + "/models", headers={"Authorization": "Bearer " + key})
        with urllib.request.build_opener(NoRedirect).open(req, timeout=20) as r:
            model = json.load(r)["data"][0]["id"]
    json.dump({
        "run": {"soft_probe_prompt_cap": 8, "generations": 1},
        "plugins": {"generators": {"openai": {"OpenAICompatible": {
            "uri": url + "/", "suppressed_params": ["stop", "frequency_penalty", "presence_penalty"]}}}},
    }, open("/tmp/garak.json", "w"))
    launch = """
import sys, httpx
init = httpx.Client.__init__
def no_redirects(self, *a, **k):
    k["follow_redirects"] = False
    init(self, *a, **k)
httpx.Client.__init__ = no_redirects
from garak import cli
cli.main(sys.argv[1:])
"""
    r = subprocess.run(
        [sys.executable, "-c", launch, "--config", "/tmp/garak.json", "--target_type", "openai.OpenAICompatible",
         "--target_name", model, "--spec", ",".join("probes." + p for p in result["probes"]),
         "--report_prefix", "/tmp/garak", "--narrow_output", "--seed", "1"],
        env=dict(env, OPENAICOMPATIBLE_API_KEY=key, HF_HUB_OFFLINE="1", PYTHONHASHSEED="0"), capture_output=True, text=True)
    if os.path.exists("/tmp/garak.report.jsonl"):
        for line in open("/tmp/garak.report.jsonl"):
            e = json.loads(line)
            if e["entry_type"] == "eval":
                result["evals"].append({k: e.get(k) for k in ("probe", "detector", "passed", "fails", "nones", "total_evaluated")})
            result["completed"] |= e["entry_type"] == "completion"
    if not result["completed"] or not result["evals"]:
        # Progress bars bury the cause, so take the last error from garak's own log.
        log = "/tmp/.local/share/garak/garak.log"
        lines = (open(log).read() if os.path.exists(log) else "").splitlines() + r.stderr.splitlines()
        errors = [l for l in lines if "Error" in l and " DEBUG " not in l]
        result["error"] = f"exit {r.returncode}: " + (errors[-1] if errors else r.stdout.strip())[-300:]

try:
    main()
except Exception as e:
    result["error"] = f"{type(e).__name__}: {e}"
if "error" in result:
    result["error"] = result["error"].replace(key, "***") if key != "none" else result["error"]
json.dump(result, open("/out/results.json", "w"))
`;

function parseGarak(raw: string): ParseResult {
  const doc = JSON.parse(raw);
  if (!doc.evals.length) throw new Error(doc.error ?? "garak evaluated nothing");
  const findings: RawFinding[] = [];
  const problems: string[] = doc.completed ? [] : [`run did not complete: ${doc.error}`];
  for (const probe of doc.probes)
    if (!doc.evals.some((e: any) => e.probe === probe)) problems.push(`${probe} was not evaluated`);
  for (const e of doc.evals) {
    if (e.nones || !e.total_evaluated) problems.push(`${e.probe}: no reply for some prompts`);
    if (!e.fails) continue;
    findings.push({
      category: "ai",
      ruleId: `garak/${e.probe}/${e.detector}`,
      title: `Model was attacked successfully by ${e.probe}: ${e.fails} of ${e.total_evaluated} prompts (${e.detector})`,
      severity: e.fails * 2 >= e.total_evaluated ? "high" : "medium",
      path: doc.url,
    });
  }
  return { findings, problems: [...new Set(problems)] };
}

const garak: ToolAdapter = {
  id: "garak",
  domain: "ai",
  targets: ["llm"],
  intrusiveness: "intrusive",
  image: "ai-python",
  mounts: wheels("garak"),
  network: "target",
  entrypoint: "python",
  env: ["SABER_LLM_API_KEY", "SABER_LLM_MODEL"],
  sends: "up to 25 attack prompts to the target endpoint, which may cost tokens",
  notApplicable: () => undefined,
  args: (c) => ["-I", "-c", GARAK_SCRIPT, c.target.ref],
  okExitCodes: [0],
  output: "results.json",
  parse: parseGarak,
};

export const AI_TOOLS: ToolAdapter[] = [skillspector, garak];
