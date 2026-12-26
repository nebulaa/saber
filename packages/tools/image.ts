import type { ParseResult, RawFinding, Severity, ToolAdapter } from "../core/types.ts";
import { parseSarif } from "./sarif.ts";

const ARCHIVE = "docker-archive:/src/image.tar";

/** JSON is valid YAML. Also keeps grype off the network except when asked to update. */
const grypeConfig = () => ({
  "grype.yaml": JSON.stringify({ "check-for-app-update": false, db: { "cache-dir": "/cache", "auto-update": false } }),
});

/** Downloads the vulnerability database. It never sees the image; the scan itself has no network. */
const grypeDb: ToolAdapter = {
  id: "grype-db",
  domain: "supply-chain",
  image: "grype",
  network: "bridge",
  targets: ["image"],
  cache: { name: "grype-db", write: true },
  timeoutMinutes: 30,
  inputs: grypeConfig,
  notApplicable: () => undefined,
  args: () => ["-c", "/src/grype.yaml", "db", "update"],
  okExitCodes: [0],
  output: "update.log",
  stdout: true,
  parse(raw) {
    if (!/database/i.test(raw)) throw new Error("unexpected output from grype db update");
    return { findings: [], problems: [] };
  },
};

const GRYPE_SEVERITY: Record<string, Severity> = {
  Critical: "critical", High: "high", Medium: "medium", Low: "low", Negligible: "info", Unknown: "medium",
};

const grype: ToolAdapter = {
  id: "grype",
  domain: "supply-chain",
  image: "grype",
  network: "none",
  targets: ["image"],
  stage: 1,
  cache: { name: "grype-db" },
  inputs: grypeConfig,
  notApplicable: () => undefined,
  args: () => ["-c", "/src/grype.yaml", ARCHIVE, "-o", "json", "--file", "/out/results.json"],
  okExitCodes: [0],
  output: "results.json",
  parse(raw): ParseResult {
    const doc = JSON.parse(raw);
    const findings = doc.matches.map((m: any): RawFinding => {
      const { artifact: a, vulnerability: v } = m;
      const aliases: string[] = [v.id, ...(m.relatedVulnerabilities ?? []).map((r: any) => r.id)];
      const id = aliases.find((i) => i.startsWith("CVE-")) ?? v.id;
      return {
        category: "dependency",
        ruleId: id,
        title: `${a.name} ${a.version}: ${v.description ?? m.relatedVulnerabilities?.[0]?.description ?? id}`.replace(/\s+/g, " ").slice(0, 200),
        severity: GRYPE_SEVERITY[v.severity] ?? "medium",
        path: String(a.locations?.[0]?.path ?? "image").replace(/^\//, ""),
        package: { name: a.name, version: a.version, ecosystem: a.type, fixed: v.fix?.versions?.[0] },
        aliases: [...new Set(aliases)],
      };
    });
    // An end-of-life distribution gets no new advisories, so an empty list proves little.
    const eol = (doc.alertsByPackage ?? []).some((p: any) => (p.alerts ?? []).some((x: any) => x.type === "distro-eol"));
    return { findings, problems: eol ? ["end-of-life distribution: vulnerability data may be incomplete"] : [] };
  },
};

const syftImage: ToolAdapter = {
  id: "syft-image",
  domain: "supply-chain",
  image: "syft",
  network: "none",
  targets: ["image"],
  notApplicable: () => undefined,
  args: () => ["scan", ARCHIVE, "-o", "cyclonedx-json=/out/sbom.cdx.json", "-q"],
  okExitCodes: [0],
  output: "sbom.cdx.json",
  sbom: true,
  parse: (raw) => ({ findings: [], problems: JSON.parse(raw).components ? [] : ["SBOM has no components"] }),
};

/**
 * Kingfisher reads compressed layers inside the archive only when they are files named by
 * type, so they are unpacked and renamed first. Its image has a shell and tar.
 */
const UNPACK_AND_SCAN = `
set -eu
mkdir /tmp/x /tmp/layers
tar -xf /src/image.tar -C /tmp/x
for f in /tmp/x/blobs/sha256/* /tmp/x/*/layer.tar /tmp/x/*.json; do
  [ -f "$f" ] || continue
  case "$(od -An -tx1 -N4 "$f" | tr -d ' \\n')" in
    1f8b*) ext=tar.gz ;;
    28b52ffd) ext=tar.zst ;;
    7b*|5b*) ext=json ;;
    *) ext=tar ;;
  esac
  n=\${f#/tmp/x/}; n=\${n#blobs/sha256/}; n=\${n%/layer.tar}; n=\${n%.json}
  mv "$f" "/tmp/layers/$(printf %.12s "$n").$ext"
done
exec kingfisher scan /tmp/layers --git-history none --no-ignore --no-validate --redact --no-update-check \\
  --extraction-depth 3 --max-file-size 0 --format sarif --output /out/results.sarif
`;

const imageSecrets: ToolAdapter = {
  id: "kingfisher-image",
  domain: "code",
  image: "kingfisher",
  network: "none",
  targets: ["image"],
  entrypoint: "/bin/sh",
  notApplicable: () => undefined,
  args: () => ["-c", UNPACK_AND_SCAN],
  okExitCodes: [0, 200],
  output: "results.sarif",
  parse(raw) {
    const parsed = parseSarif(raw, "secret", () => "high");
    for (const f of parsed.findings) {
      // "/tmp/layers/<digest>.tar.gz!app/config.py", or a bare .json for image config (ENV, history).
      const [, layer, inner] = /layers\/([^./!]+)[^!]*(?:!(.*))?$/.exec(f.path) ?? [];
      f.path = inner ?? (layer ? `image-metadata/${layer}.json` : f.path);
      f.title = `Possible secret: ${f.ruleId}${inner ? ` (layer ${layer})` : ""}`;
      // Line numbers inside an image cannot be opened by anyone.
      if (!inner) delete f.line, delete f.endLine;
    }
    return parsed;
  },
};

const MODEL_SEVERITY: Record<string, Severity> = { critical: "critical", warning: "medium" };

const modelaudit: ToolAdapter = {
  id: "modelaudit",
  domain: "artifact",
  image: "modelaudit",
  network: "none",
  targets: ["source"],
  notApplicable: (c) => (c.fingerprint.models.length ? undefined : "no model files found"),
  args: (c) => ["scan", ...c.fingerprint.models.map((m) => `/src/${m}`), "--format", "json", "--output", "/out/results.json", "--no-cache"],
  // 1: issues found. 2: something could not be scanned.
  okExitCodes: [0, 1, 2],
  output: "results.json",
  parse(raw, code): ParseResult {
    const doc = JSON.parse(raw);
    const findings: RawFinding[] = doc.issues
      // info and debug are licence and format notes.
      .filter((i: any) => MODEL_SEVERITY[i.severity])
      .map((i: any): RawFinding => ({
        category: "model",
        ruleId: i.rule_code ?? i.type,
        title: String(i.message).replace(/\/src\//g, "").slice(0, 200),
        severity: MODEL_SEVERITY[i.severity],
        cwe: /pickle/.test(i.type) ? "CWE-502" : undefined,
        path: String(i.location ?? "").replace(/^\/src\//, "").replace(/( \(pos \d+\)|:.*)$/, ""),
      }));
    return { findings, problems: code === 2 || doc.has_errors ? ["some model files could not be fully scanned"] : [] };
  },
};

export const IMAGE_TOOLS: ToolAdapter[] = [grypeDb, grype, syftImage, imageSecrets, modelaudit];
