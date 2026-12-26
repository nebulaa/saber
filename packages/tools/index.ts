import type { ParseResult, RawFinding, Severity, ToolAdapter } from "../core/types.ts";
import { parseSarif, relative } from "./sarif.ts";

const none = (items: unknown[], what: string) => (items.length ? undefined : `no ${what} found`);

/** GitLab rule folders for the languages Saber can detect. */
const RULE_DIRS = ["c", "csharp", "go", "java", "javascript", "python", "scala"];

const opengrep: ToolAdapter = {
  id: "opengrep",
  domain: "code",
  image: "debian",
  mounts: { opengrep: "/usr/local/bin/opengrep", "gitlab-rules": "/rules/gitlab", "saber-rules": "/rules/saber" },
  network: "none",
  notApplicable: (c) => none(c.fingerprint.languages, "supported source code"),
  args: (c) => [
    "opengrep", "scan",
    ...RULE_DIRS.filter((d) => c.fingerprint.languages.includes(d)).flatMap((d) => ["-f", `/rules/gitlab/${d}`]),
    "-f", "/rules/saber", "--disable-nosem", "--no-git-ignore", "--sarif-output=/out/results.sarif", "/src",
  ],
  okExitCodes: [0, 1],
  output: "results.sarif",
  parse: (raw) => parseSarif(raw, "sast"),
};

const bandit: ToolAdapter = {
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
          severity: r.issue_severity.toLowerCase() as Severity,
          cwe: r.issue_cwe?.id ? `CWE-${r.issue_cwe.id}` : undefined,
          path: relative(r.filename),
          line: r.line_number,
          endLine: r.line_range?.at(-1),
        })),
    };
  },
};

const kingfisher: ToolAdapter = {
  id: "kingfisher",
  domain: "code",
  image: "kingfisher",
  network: "none",
  notApplicable: () => undefined,
  args: () => [
    "scan", "/src", "--git-history", "none", "--no-ignore", "--no-validate", "--redact", "--no-update-check",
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

const osv: ToolAdapter = {
  id: "osv-scanner",
  domain: "supply-chain",
  image: "osv-scanner",
  network: "bridge",
  sends: "package names and versions to api.osv.dev",
  notApplicable: (c) => none(c.fingerprint.manifests, "lockfiles"),
  args: () => ["scan", "source", "-r", "/src", "--no-ignore", "--config", "/dev/null", "--format", "json", "--output-file", "/out/results.json"],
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
          const fixed = vulns
            .flatMap((v: any) => v.affected ?? [])
            .filter((a: any) => a.package?.name?.toLowerCase() === p.package.name.toLowerCase())
            .flatMap((a: any) => a.ranges ?? [])
            .filter((r: any) => r.type !== "GIT")
            .flatMap((r: any) => r.events)
            .find((e: any) => e.fixed)?.fixed;
          findings.push({
            category: "dependency",
            ruleId: id,
            title: `${p.package.name} ${p.package.version}: ${vulns.find((v: any) => v.summary)?.summary ?? id}`.slice(0, 200),
            severity: id.startsWith("MAL-") || score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 || !score ? "medium" : "low",
            path: relative(result.source.path),
            package: { name: p.package.name, version: p.package.version, ecosystem: p.package.ecosystem, fixed },
            aliases: group.aliases,
          });
        }
      }
    }
    return { findings, problems: [] };
  },
};

const syft: ToolAdapter = {
  id: "syft",
  domain: "supply-chain",
  image: "syft",
  network: "none",
  notApplicable: (c) => none(c.fingerprint.manifests, "lockfiles"),
  args: () => ["scan", "dir:/src", "-o", "cyclonedx-json=/out/sbom.cdx.json", "-q"],
  okExitCodes: [0],
  output: "sbom.cdx.json",
  parse: (raw) => ({ findings: [], problems: JSON.parse(raw).components ? [] : ["SBOM has no components"] }),
};

const checkov: ToolAdapter = {
  id: "checkov",
  domain: "build",
  image: "checkov",
  network: "none",
  notApplicable: (c) => none([...c.fingerprint.iac, ...c.fingerprint.dockerfiles], "infrastructure files"),
  args: () => ["-d", "/src", "-o", "sarif", "--output-file-path", "/out", "--skip-download", "--quiet", "--framework",
    "terraform", "kubernetes", "cloudformation", "helm", "kustomize", "dockerfile", "bicep", "arm", "serverless"],
  okExitCodes: [0, 1],
  output: "results_sarif.sarif",
  parse: (raw) => parseSarif(raw, "iac", () => "medium"),
};

const hadolint: ToolAdapter = {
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

const zizmor: ToolAdapter = {
  id: "zizmor",
  domain: "build",
  image: "zizmor",
  network: "none",
  notApplicable: (c) => none(c.fingerprint.workflows, "GitHub Actions files"),
  args: () => ["--offline", "--no-progress", "--no-config", "--no-ignores", "--collect=all", "--format=sarif", "/src"],
  okExitCodes: [0],
  output: "results.sarif",
  stdout: true,
  parse: (raw) => parseSarif(raw, "ci"),
};

export const TOOLS: ToolAdapter[] = [opengrep, bandit, kingfisher, osv, syft, checkov, hadolint, zizmor];
