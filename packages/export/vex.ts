/** CycloneDX VEX for dependency findings. A model verdict is not a person's decision. */
import { createHash } from "node:crypto";
import { isActive } from "../core/gate.ts";
import type { RunView } from "../core/view.ts";
import { SEVERITIES, type Finding, type Severity } from "../core/types.ts";
import { toSbom } from "./sbom.ts";

const controls = /[\u0000-\u001F\u007F-\u009F]/g;
const atom = (value: unknown): string => (typeof value === "string" ? value : "").replace(controls, "").trim();
const human = (value: unknown, fallback = ""): string => {
  const text = (typeof value === "string" ? value : "").replace(controls, " ").replace(/\s+/g, " ").trim();
  return text || fallback;
};

const PURL_TYPE: Record<string, string> = {
  npm: "npm", pypi: "pypi", pip: "pypi", python: "pypi", go: "golang", golang: "golang",
  "go-module": "golang", cargo: "cargo", "crates.io": "cargo", "rust-crate": "cargo",
  gem: "gem", rubygems: "gem", nuget: "nuget", composer: "composer", packagist: "composer",
  hex: "hex", pub: "pub", hackage: "hackage", swift: "swift",
};

interface Component {
  type: string;
  name: string;
  "bom-ref": string;
  version?: string;
  purl?: string;
  group?: string;
  properties?: { name: string; value?: string }[];
  evidence?: { occurrences?: { location?: string }[] };
}

function dateTime(value: string | undefined): string | undefined {
  if (!value || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value)) return;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? undefined : new Date(parsed).toISOString();
}

function urn(seed: string): string {
  const hex = createHash("sha256").update(seed).digest("hex");
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function cwe(value: string | undefined): number | undefined {
  const n = Number(/^CWE-(\d+)$/i.exec(atom(value ?? ""))?.[1]);
  return Number.isInteger(n) && n >= 1 ? n : undefined;
}

function purlBase(purl: string): string {
  return purl.split("?")[0]?.split("#")[0] ?? purl;
}

/** Package URL for ecosystems whose identity is just type, name and version. */
function packageUrl(pkg: { name: string; version: string; ecosystem: string }): string | undefined {
  const type = PURL_TYPE[atom(pkg.ecosystem).toLowerCase()];
  const name = atom(pkg.name);
  const version = atom(pkg.version);
  if (!type || !name || !version) return;
  if (type === "npm" && name.startsWith("@")) {
    const slash = name.indexOf("/");
    if (slash > 1) {
      return `pkg:npm/${encodeURIComponent(name.slice(0, slash))}/${encodeURIComponent(name.slice(slash + 1))}@${encodeURIComponent(version)}`;
    }
  }
  if (type === "pypi") return `pkg:pypi/${encodeURIComponent(name.toLowerCase().replace(/_/g, "-"))}@${encodeURIComponent(version)}`;
  if (type === "golang") {
    return `pkg:golang/${name.split("/").map(encodeURIComponent).join("/")}@${encodeURIComponent(version)}`;
  }
  return `pkg:${type}/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
}

function parsePurl(purl: string): { name: string; path: string; version: string } | undefined {
  const body = purlBase(purl);
  const rest = body.startsWith("pkg:") ? body.slice(4) : "";
  const slash = rest.indexOf("/");
  if (slash < 0) return;
  const path = rest.slice(slash + 1);
  const at = path.lastIndexOf("@");
  if (at < 0) return;
  let decoded = path.slice(0, at);
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    // Keep the raw path; a broken escape is still a string we can compare.
  }
  return { path: decoded, name: decoded.split("/").pop() ?? decoded, version: path.slice(at + 1) };
}

function repoPath(path: string): string {
  let p = atom(path).replace(/\\/g, "/");
  if (p === "/src" || p === "/src/") return "";
  if (p.startsWith("/src/")) p = p.slice("/src/".length);
  if (p.startsWith("file:///src/")) p = p.slice("file:///src/".length);
  return p.replace(/^\.\//, "").replace(/^\/+/, "");
}

function severityOf(value: string): Severity | "unknown" {
  return (SEVERITIES as string[]).includes(value) ? value as Severity : "unknown";
}

function pathsOf(comp: Component): string[] {
  const paths = [];
  for (const prop of comp.properties ?? []) {
    if (prop.value && /path|location/i.test(prop.name)) paths.push(prop.value);
  }
  for (const occurrence of comp.evidence?.occurrences ?? []) {
    if (occurrence.location) paths.push(occurrence.location);
  }
  return paths;
}

function indexComponents(components: Component[]): Map<string, Component[]> {
  const index = new Map<string, Component[]>();
  const add = (key: string, comp: Component) => {
    const list = index.get(key) ?? [];
    if (!list.includes(comp)) list.push(comp);
    index.set(key, list);
  };
  for (const comp of components) {
    if (comp.purl) {
      add(`purl:${purlBase(comp.purl)}`, comp);
      const id = parsePurl(comp.purl);
      if (id) {
        add(`nv:${id.name.toLowerCase()}@${id.version}`, comp);
        add(`pv:${id.path.toLowerCase()}@${id.version}`, comp);
      }
    }
    if (comp.name && comp.version) add(`nv:${comp.name.toLowerCase()}@${comp.version}`, comp);
  }
  return index;
}

function findingKeys(pkg: NonNullable<Finding["package"]>): string[] {
  const name = atom(pkg.name);
  const version = atom(pkg.version);
  const keys = [`nv:${name.toLowerCase()}@${version}`];
  const purl = packageUrl(pkg);
  if (purl) keys.push(`purl:${purl}`);
  if (name.includes(":")) keys.push(`pv:${name.replace(/:/g, "/").toLowerCase()}@${version}`);
  if (name.includes("/")) keys.push(`pv:${name.toLowerCase()}@${version}`);
  return keys;
}

function preferPath(candidates: Component[], path: string): Component {
  const wanted = repoPath(path);
  const hit = candidates.find((c) => pathsOf(c).some((p) => p === wanted || p.endsWith(`/${wanted}`) || wanted.endsWith(`/${p}`)));
  return hit ?? candidates[0]!;
}

function props(pairs: [string, string | undefined][]): { name: string; value: string }[] {
  return pairs.filter((pair): pair is [string, string] => Boolean(pair[1])).map(([name, value]) => ({ name, value }));
}

function analysis(finding: Finding, view: RunView, now: Date): Record<string, unknown> {
  const decision = view.decisions.get(finding.fingerprint);
  const reason = human(decision?.reason);
  // Expired and revoked decisions are not a person's current decision.
  if (isActive(decision, now) && decision.kind === "false_positive") {
    // No justification enum: the record does not say why the code is unaffected.
    return reason ? { state: "not_affected", detail: reason } : { state: "not_affected" };
  }
  if (isActive(decision, now) && decision.kind === "accepted") {
    const out: Record<string, unknown> = { state: "exploitable", response: ["will_not_fix"] };
    if (reason) out.detail = reason;
    return out;
  }
  return { state: "in_triage" };
}

export function toVex(view: RunView, now?: Date): object {
  const at = now ?? new Date();
  const findings = view.findings.filter((f) => f.category === "dependency");
  let specVersion = "1.6";
  let indexed = new Map<string, Component[]>();
  if (view.sboms.length) {
    const bom = toSbom(view) as { specVersion?: string; metadata?: { component?: Component }; components?: Component[] };
    specVersion = bom.specVersion === "1.7" ? "1.7" : "1.6";
    const all = [bom.metadata?.component, ...(bom.components ?? [])].filter((c): c is Component => !!c?.["bom-ref"] && !!c.name);
    indexed = indexComponents(all);
  }

  const components = new Map<string, Component>();
  const vulnerabilities = findings.map((finding) => {
    const pkg = finding.package;
    const matched = pkg
      ? findingKeys(pkg).flatMap((key) => indexed.get(key) ?? []).filter((comp, i, list) => list.indexOf(comp) === i)
      : [];
    const chosen = matched.length ? preferPath(matched, finding.path) : undefined;
    const version = atom(pkg?.version).slice(0, 1024);
    const name = atom(pkg?.name) || atom(finding.path).split("/").filter(Boolean).pop() || "unknown";
    const purl = pkg ? packageUrl(pkg) : undefined;
    const ref = chosen?.["bom-ref"] ?? purl ?? `saber:${atom(finding.fingerprint) || "unknown"}`;
    if (!components.has(ref)) {
      components.set(ref, chosen
        ? {
          type: chosen.type || "library",
          name: chosen.name,
          "bom-ref": ref,
          ...(chosen.version ? { version: chosen.version } : {}),
          ...(chosen.purl ? { purl: chosen.purl } : {}),
          ...(chosen.group ? { group: chosen.group } : {}),
        }
        : {
          type: pkg ? "library" : "file",
          name,
          "bom-ref": ref,
          ...(version ? { version } : {}),
          ...(purl ? { purl } : {}),
        });
    }
    const verdict = view.verdicts.get(finding.fingerprint);
    const decision = view.decisions.get(finding.fingerprint);
    const fixed = atom(pkg?.fixed);
    const id = atom(finding.ruleId) || "unknown";
    const weakness = cwe(finding.cwe);
    const vulnerability: Record<string, unknown> = {
      "bom-ref": `vuln:${atom(finding.fingerprint) || id}`,
      id,
      source: { name: atom(finding.tools[0]) || "Saber" },
      ratings: [{ source: { name: "Saber" }, severity: severityOf(finding.severity) }],
      description: human(finding.title, id),
      affects: [{ ref, ...(version ? { versions: [{ version }] } : {}) }],
      analysis: analysis(finding, view, at),
      properties: props([
        ["saber:fingerprint", atom(finding.fingerprint) || undefined],
        ["saber:path", repoPath(finding.path) || undefined],
        ["saber:kev", finding.kev === true ? "true" : undefined],
        ["saber:epss", typeof finding.epss === "number" && Number.isFinite(finding.epss) && finding.epss >= 0 && finding.epss <= 1 ? String(finding.epss) : undefined],
        ["saber:fixed", fixed || undefined],
        ["saber:aliases", (finding.aliases ?? []).map(atom).filter(Boolean).join(", ") || undefined],
        ["saber:verdict", verdict?.verdict],
        ["saber:verdict:reasoning", verdict ? human(verdict.reasoning) || undefined : undefined],
        ["saber:verdict:model", verdict ? atom(verdict.model) || undefined : undefined],
        ["saber:decision", decision?.kind],
        ["saber:decision-active", decision ? String(isActive(decision, at)) : undefined],
      ]),
    };
    if (weakness) vulnerability.cwes = [weakness];
    if (fixed) vulnerability.recommendation = `Upgrade ${name} to ${fixed}.`;
    return vulnerability;
  });

  const gaps = view.run.tools.some((t) => t.status === "failed" || t.status === "partial" || t.status === "skipped")
    || view.run.plan.uncovered.some((item) => human(item));
  const timestamp = (now ? dateTime(now.toISOString()) : undefined) ?? dateTime(view.run.startedAt);
  return {
    $schema: `http://cyclonedx.org/schema/bom-${specVersion}.schema.json`,
    bomFormat: "CycloneDX",
    specVersion,
    serialNumber: urn(`saber:vex:${view.run.id}:${view.run.startedAt}:${findings.map((f) => f.fingerprint).join(",")}`),
    version: 1,
    metadata: {
      ...(timestamp ? { timestamp } : {}),
      tools: { components: [{ type: "application", name: "Saber", version: "0.1.0", "bom-ref": "saber" }] },
      properties: [{
        name: "saber:kind",
        value: "vex",
      }, {
        name: "saber:coverage",
        value: gaps
          ? "incomplete: dependency findings may be missing because coverage was incomplete"
          : "unknown: statements cover dependency findings from this run only",
      }],
    },
    components: [...components.values()],
    vulnerabilities,
  };
}
