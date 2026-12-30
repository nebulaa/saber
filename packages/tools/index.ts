import { compareVersions } from "../core/group.ts";
import type { ParseResult, RawFinding, Severity, ToolAdapter } from "../core/types.ts";
import { AI_TOOLS } from "./ai.ts";
import { CLOUD_TOOLS } from "./cloud.ts";
import { IMAGE_TOOLS } from "./image.ts";
import { parseSarif, relative } from "./sarif.ts";
import { WEB_TOOLS } from "./web.ts";

const none = (items: unknown[], what: string) => (items.length ? undefined : `no ${what} found`);

/** GitLab rule folders for the languages Saber can detect. */
const RULE_DIRS = ["c", "csharp", "go", "java", "javascript", "python", "scala"];

/**
 * GitLab rules that match the shape of a call whatever flows into it. Saber's data-flow
 * rules cover the same weaknesses, so these are kept (input may not arrive over HTTP)
 * but ranked low. When both fire on a line, the merged finding takes the higher rank.
 */
const PATTERN_ONLY =
  /(python_sql_rule-hardcoded-sql-expression|python_deserialization_rule-(pickle|yaml-load)|java_inject_rule-(CommandInjection|LDAPInjection|SpotbugsPathTraversalAbsolute)|java_xss_rule-XSSReqParamToServletWriter|python_eval_rule-eval|python_exec_rule-(exec-used|subprocess-popen-shell-true|subprocess-call|start-process-with-no-shell)|python_xml_rule-(minidom|sax)|javascript_pathtraversal_rule-non-literal-fs-filename)$/;

export const hasPom = (manifests: string[]) => manifests.some((m) => /(^|\/)pom\.xml$/.test(m));

const opengrep: ToolAdapter = {
  targets: ["source"],
  id: "opengrep",
  domain: "code",
  image: "debian",
  mounts: { opengrep: "/usr/local/bin/opengrep", "gitlab-rules": "/rules/gitlab", "saber-rules": "/rules/saber" },
  network: "none",
  notApplicable: (c) => none(c.fingerprint.languages, "supported source code"),
  args: (c) => [
    "opengrep", "scan",
    ...RULE_DIRS.filter((d) => c.fingerprint.languages.includes(d)).flatMap((d) => ["-f", `/rules/gitlab/${d}`]),
    "-f", "/rules/saber", "--disable-nosem", "--no-git-ignore", "--max-target-bytes=0", "--sarif-output=/out/results.sarif", "/src",
  ],
  okExitCodes: [0, 1],
  output: "results.sarif",
  parse(raw) {
    const parsed = parseSarif(raw, "sast");
    for (const f of parsed.findings) {
      if (PATTERN_ONLY.test(f.ruleId)) f.severity = "low";
      // Every test suite asserts. Kept, but below the default display level.
      if (f.ruleId.endsWith("python_assert_rule-assert-used")) f.severity = "info";
    }
    return parsed;
  },
};

const bandit: ToolAdapter = {
  targets: ["source"],
  id: "bandit",
  domain: "code",
  image: "bandit",
  network: "none",
  notApplicable: (c) => (c.fingerprint.languages.includes("python") ? undefined : "no Python found"),
  args: () => ["-r", "/src", "--ignore-nosec", "-f", "json", "-o", "/out/results.json"],
  okExitCodes: [0, 1],
  output: "results.json",
  parse(raw): ParseResult {
    const doc = JSON.parse(raw);
    return {
      problems: doc.errors.map((e: any) => `${relative(e.filename)}: ${e.reason}`),
      findings: doc.results
        // B4xx only says a module was imported.
        .filter((r: any) => !r.test_id.startsWith("B4"))
        .map((r: any): RawFinding => ({
          // B105-B107 are hardcoded passwords, and their message quotes the value.
          category: /^B10[567]$/.test(r.test_id) ? "secret" : "sast",
          ruleId: r.test_id,
          title: /^B10[567]$/.test(r.test_id) ? "Possible hardcoded password" : r.issue_text,
          // These fire on the call itself; the data-flow rules say whether input reaches it.
          severity: r.test_id === "B101" ? "info" : /^B(102|301|307|31\d|506|60[0-9])$/.test(r.test_id) ? "low" : (r.issue_severity.toLowerCase() as Severity),
          // Bandit files unsafe YAML loading under input validation.
          cwe: r.test_id === "B506" ? "CWE-502" : r.issue_cwe?.id ? `CWE-${r.issue_cwe.id}` : undefined,
          path: relative(r.filename),
          line: r.line_number,
          endLine: r.line_range?.at(-1),
        })),
    };
  },
};

const kingfisher: ToolAdapter = {
  targets: ["source"],
  id: "kingfisher",
  domain: "code",
  image: "kingfisher",
  network: "none",
  notApplicable: () => undefined,
  args: () => [
    "scan", "/src", "--git-history", "none", "--no-ignore", "--no-validate", "--no-dedup", "--redact", "--no-update-check",
    "--format", "sarif", "--output", "/out/results.sarif",
  ],
  okExitCodes: [0, 200],
  output: "results.sarif",
  parse: (raw) => {
    const parsed = parseSarif(raw, "secret", () => "high");
    // The message repeats the file path; the rule name is the useful part.
    for (const f of parsed.findings) f.title = `Possible secret: ${f.ruleId}`;
    return parsed;
  },
};

/**
 * The release that fixes the range the installed version is in. A package patched on several
 * branches lists one fix per branch, and the first one can be older than what is installed.
 * If no range can be matched to the version, the nearest fix above it.
 */
function osvFix(ranges: any[], version: string): string | undefined {
  const containing: (string | undefined)[] = [];
  const later: string[] = [];
  const at = (e: any): string => e.introduced ?? e.fixed ?? e.last_affected ?? e.limit;
  for (const range of ranges) {
    if (range.type === "GIT") continue;
    let from: string | undefined;
    const within = (end: any) => {
      if (from === undefined || (from !== "0" && compareVersions(version, from) < 0)) return;
      if (end.fixed ? compareVersions(version, end.fixed) < 0 : !end.last_affected || compareVersions(version, end.last_affected) <= 0) containing.push(end.fixed);
    };
    for (const e of [...range.events].sort((a, b) => Number(at(b) === "0") - Number(at(a) === "0") || compareVersions(at(a), at(b)))) {
      if (e.fixed && compareVersions(e.fixed, version) > 0) later.push(e.fixed);
      if (e.introduced !== undefined) from = e.introduced;
      else {
        within(e);
        from = undefined;
      }
    }
    within({});
  }
  // Databases can disagree about one flaw: take the highest fix any of them gives for this version.
  if (containing.length) return containing.filter((f) => f !== undefined).sort(compareVersions).at(-1);
  return later.sort(compareVersions)[0];
}

const osv: ToolAdapter = {
  targets: ["source"],
  id: "osv-scanner",
  domain: "supply-chain",
  image: "osv-scanner",
  network: "bridge",
  sends: "package names and versions to api.osv.dev",
  notApplicable: (c) => none(c.fingerprint.manifests, "lockfiles"),
  // Resolving a pom.xml fetches whatever repository URLs it names, including internal ones.
  args: (c) => ["scan", "source", "-r", "/src", "--no-ignore", ...(hasPom(c.fingerprint.manifests) ? ["--no-resolve"] : []), "--config", "/dev/null", "--format", "json", "--output-file", "/out/results.json"],
  okExitCodes: [0, 1, 128],
  output: "results.json",
  parse(raw, code): ParseResult {
    if (code === 128) return { findings: [], problems: ["no packages recognised in the lockfiles"] };
    const findings: RawFinding[] = [];
    for (const result of JSON.parse(raw).results ?? []) {
      for (const p of result.packages) {
        for (const group of p.groups ?? []) {
          const vulns = p.vulnerabilities.filter((v: any) => group.ids.includes(v.id));
          const id: string = group.ids.find((i: string) => i.startsWith("MAL-")) ?? group.aliases?.find((a: string) => a.startsWith("CVE-")) ?? group.ids[0];
          const score = Number(group.max_severity);
          const ranges = vulns
            .flatMap((v: any) => v.affected ?? [])
            .filter((a: any) => a.package?.name?.toLowerCase() === p.package.name.toLowerCase())
            .flatMap((a: any) => a.ranges ?? []);
          const fixed = osvFix(ranges, p.package.version);
          findings.push({
            category: "dependency",
            ruleId: id,
            title: `${p.package.name} ${p.package.version}: ${vulns.find((v: any) => v.summary)?.summary ?? id}`.slice(0, 200),
            severity: id.startsWith("MAL-") || score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 || !score ? "medium" : "low",
            path: relative(result.source.path),
            package: { name: p.package.name, version: p.package.version, ecosystem: p.package.ecosystem, fixed },
            context: p.dependency_groups?.includes("dev") ? "development dependency" : undefined,
            aliases: group.aliases,
          });
        }
      }
    }
    return { findings, problems: [] };
  },
};

const syft: ToolAdapter = {
  targets: ["source"],
  id: "syft",
  domain: "supply-chain",
  image: "syft",
  network: "none",
  notApplicable: (c) => none(c.fingerprint.manifests, "lockfiles"),
  args: () => ["scan", "dir:/src", "-o", "cyclonedx-json=/out/sbom.cdx.json", "-q"],
  okExitCodes: [0],
  output: "sbom.cdx.json",
  sbom: true,
  parse: (raw) => ({ findings: [], problems: JSON.parse(raw).components ? [] : ["SBOM has no components"] }),
};

const checkov: ToolAdapter = {
  targets: ["source"],
  id: "checkov",
  domain: "build",
  image: "checkov",
  network: "none",
  notApplicable: (c) => none([...c.fingerprint.iac, ...c.fingerprint.dockerfiles], "infrastructure files"),
  args: () => ["-d", "/src", "-o", "sarif", "--output-file-path", "/out", "--skip-download", "--quiet", "--framework",
    "terraform", "kubernetes", "cloudformation", "helm", "kustomize", "dockerfile", "bicep", "arm", "serverless"],
  okExitCodes: [0, 1],
  output: "results_sarif.sarif",
  parse(raw) {
    const parsed = parseSarif(raw, "iac", () => "medium");
    for (const f of parsed.findings) {
      if (!f.ruleId.startsWith("CKV_DOCKER_")) continue;
      f.category = "dockerfile";
      // A missing HEALTHCHECK or a floating tag is hygiene.
      if (f.ruleId === "CKV_DOCKER_2" || f.ruleId === "CKV_DOCKER_7") f.severity = "low";
    }
    return parsed;
  },
};

const hadolint: ToolAdapter = {
  targets: ["source"],
  id: "hadolint",
  domain: "build",
  image: "hadolint",
  network: "none",
  notApplicable: (c) => none(c.fingerprint.dockerfiles, "Dockerfiles"),
  args: (c) => ["hadolint", "-f", "sarif", "--disable-ignore-pragma", ...c.fingerprint.dockerfiles.map((f) => `/src/${f}`)],
  okExitCodes: [0, 1],
  output: "results.sarif",
  stdout: true,
  // Lint results are hygiene, not vulnerabilities.
  parse: (raw) => parseSarif(raw, "dockerfile", (r) => (r.level === "error" ? "medium" : r.level === "warning" ? "low" : "info")),
};

/**
 * zizmor calls every unpinned action an error. A version tag can be moved, but is not in
 * the same class as following a branch, so only the latter stays high.
 */
function zizmorSeverity(result: any): Severity {
  if (result.ruleId === "zizmor/dependabot-cooldown") return "low";
  const snippet: string = result.locations?.[0]?.physicalLocation?.region?.snippet?.text ?? "";
  if (result.ruleId === "zizmor/unpinned-uses" && /@v?\d+(\.\d+)*["']?\s*(#.*)?$/.test(snippet.trim())) return "medium";
  return ({ error: "high", warning: "medium", note: "low" } as Record<string, Severity>)[result.level] ?? "medium";
}

const zizmor: ToolAdapter = {
  targets: ["source"],
  id: "zizmor",
  domain: "build",
  image: "zizmor",
  network: "none",
  notApplicable: (c) => none(c.fingerprint.workflows, "GitHub Actions files"),
  args: () => ["--offline", "--no-progress", "--no-config", "--no-ignores", "--collect=all", "--format=sarif", "/src"],
  okExitCodes: [0],
  output: "results.sarif",
  stdout: true,
  parse: (raw) => parseSarif(raw, "ci", zizmorSeverity),
};

export const TOOLS: ToolAdapter[] = [opengrep, bandit, kingfisher, osv, syft, checkov, hadolint, zizmor, ...IMAGE_TOOLS, ...WEB_TOOLS, ...AI_TOOLS, ...CLOUD_TOOLS];
