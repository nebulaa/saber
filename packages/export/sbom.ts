/** One CycloneDX document from the run's SBOMs. Pure: no clock, no random ids. */
import { createHash } from "node:crypto";
import type { RunView } from "../core/view.ts";
import type { ToolStatus } from "../core/types.ts";

const GAPS = new Set<ToolStatus>(["failed", "partial", "skipped"]);
const COMPONENT_TYPES = new Set([
  "application", "framework", "library", "container", "platform", "operating-system", "device",
  "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset",
]);
const PASS = [
  "group", "description", "author", "publisher", "copyright", "cpe", "hashes", "licenses",
  "externalReferences", "evidence", "supplier", "manufacturer", "authors", "swid", "pedigree", "tags",
] as const;
const controls = /[\u0000-\u001F\u007F-\u009F]/g;
const DANGER = new Set(["__proto__", "constructor", "prototype"]);

type Comp = Record<string, unknown>;

const atom = (value: unknown): string => (typeof value === "string" ? value : "").replace(controls, "").trim();

function human(value: unknown): string {
  return (typeof value === "string" ? value : "").replace(controls, " ").replace(/\s+/g, " ").trim();
}

/** Syft scans a mount at /src. Those paths are not paths in the repository or the image. */
function stripContainer(value: string): string {
  const p = value.replace(/\\/g, "/");
  if (p === "/src" || p === "/src/" || p === "file:///src" || p === "file:///src/") return ".";
  if (p.startsWith("/src/")) return p.slice("/src/".length) || ".";
  if (p.startsWith("file:///src/")) return p.slice("file:///src/".length) || ".";
  if (p === "dir:/src" || p === "docker-archive:/src") return ".";
  if (p.startsWith("dir:/src/")) return p.slice("dir:/src/".length) || ".";
  if (p.startsWith("docker-archive:/src/")) return `docker-archive:${p.slice("docker-archive:/src/".length)}`;
  return value;
}

function cleanString(value: string): string {
  return stripContainer(value.replace(controls, "").trim());
}

function clean(value: unknown): unknown {
  if (typeof value === "string") return cleanString(value);
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined;
  if (typeof value === "boolean" || value === null) return value;
  if (Array.isArray(value)) return value.map(clean).filter((v) => v !== undefined);
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, inner] of Object.entries(value)) {
      if (DANGER.has(key)) continue;
      const name = atom(key);
      if (!name) continue;
      const cleaned = clean(inner);
      if (cleaned !== undefined) out[name] = cleaned;
    }
    return out;
  }
  return undefined;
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

function propertiesOf(value: unknown): { name: string; value?: string }[] {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const name = atom((item as { name?: unknown }).name);
    if (!name) continue;
    const raw = (item as { value?: unknown }).value;
    const prop: { name: string; value?: string } = { name };
    if (raw != null) {
      const value = cleanString(String(raw));
      if (value) prop.value = value;
    }
    out.push(prop);
  }
  return out;
}

function targetName(target: string): string {
  const base = atom(target).split("/").filter(Boolean).pop();
  return base && base !== "src" ? stripContainer(base) : "target";
}

function sanitize(raw: unknown, fallback: string): Comp | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return;
  const source = raw as Record<string, unknown>;
  const name = cleanString(atom(source.name));
  const purl = cleanString(atom(source.purl));
  const ref = cleanString(atom(source["bom-ref"]));
  // A mount point is not a component name. The bom-ref stays an id, not a display name.
  const resolved = (name && name !== "." ? name : "") || purlName(purl) || fallback;
  if (!resolved) return;
  const comp: Comp = {
    type: COMPONENT_TYPES.has(String(source.type)) ? source.type : "library",
    name: resolved,
  };
  if (ref && ref !== ".") comp["bom-ref"] = ref;
  if (purl) comp.purl = purl;
  const version = cleanString(atom(source.version)).slice(0, 1024);
  if (version && version !== ".") comp.version = version;
  const group = atom(source.group);
  if (group) comp.group = group;
  for (const key of PASS) {
    if (source[key] == null || comp[key] != null) continue;
    const cleaned = clean(source[key]);
    if (cleaned !== undefined && !(Array.isArray(cleaned) && cleaned.length === 0)) comp[key] = cleaned;
  }
  const props = propertiesOf(source.properties);
  if (props.length) comp.properties = props;
  if (typeof source.modified === "boolean") comp.modified = source.modified;
  const scope = atom(source.scope);
  if (scope === "required" || scope === "optional" || scope === "excluded") comp.scope = scope;
  return comp;
}

function purlName(purl: string): string {
  const body = purl.split("?")[0]?.split("#")[0] ?? "";
  const rest = body.startsWith("pkg:") ? body.slice(4) : "";
  const slash = rest.indexOf("/");
  if (slash < 0) return "";
  const path = rest.slice(slash + 1);
  const at = path.lastIndexOf("@");
  const name = (at >= 0 ? path.slice(0, at) : path).split("/").pop() ?? "";
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
}

function parseOne(tool: string, data: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(data);
  } catch {
    throw new Error(`SBOM from ${tool} is not valid JSON`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error(`SBOM from ${tool} is not a CycloneDX document`);
  const doc = parsed as Record<string, unknown>;
  if (doc.bomFormat != null && doc.bomFormat !== "CycloneDX") throw new Error(`SBOM from ${tool} is not CycloneDX`);
  return doc;
}

function collect(node: unknown, fallback: string, parent: string | undefined, comps: Comp[], edges: [string, string][]): void {
  const comp = sanitize(node, fallback);
  if (!comp) return;
  const nested = (node as { components?: unknown }).components;
  if (!comp["bom-ref"]) comp["bom-ref"] = typeof comp.purl === "string" && comp.purl ? comp.purl : `component-${comps.length + 1}`;
  const ref = String(comp["bom-ref"]);
  comps.push(comp);
  if (parent && parent !== ref) edges.push([parent, ref]);
  if (Array.isArray(nested)) for (const child of nested) collect(child, fallback, ref, comps, edges);
}

function keysOf(comp: Comp): string[] {
  const keys = [];
  if (typeof comp.purl === "string" && comp.purl) keys.push(`purl:${comp.purl.split("?")[0]?.split("#")[0]}`);
  if (typeof comp["bom-ref"] === "string" && comp["bom-ref"]) keys.push(`ref:${comp["bom-ref"]}`);
  return keys;
}

function mergeGroup(group: Comp[]): Comp {
  const merged: Comp = {};
  for (const comp of group) {
    for (const [key, value] of Object.entries(comp)) {
      if (key === "properties") continue;
      const current = merged[key];
      // A stripped mount point is not a better name than the package's own.
      const weak = current == null || current === "" || current === ".";
      if (weak && value !== "" && value != null) merged[key] = value;
    }
  }
  if (typeof merged.type !== "string") merged.type = "library";
  if (typeof merged.name !== "string" || merged.name === "." || merged.name === "") merged.name = "unknown";
  const purl = group.map((c) => c.purl).find((p) => typeof p === "string" && p) as string | undefined;
  const refs = group.map((c) => c["bom-ref"]).filter((r): r is string => typeof r === "string" && r.length > 0);
  merged["bom-ref"] = (purl && refs.includes(purl) ? purl : refs[0]) || purl || "component";
  if (purl) merged.purl = purl;
  const seen = new Set<string>();
  const props = [];
  for (const comp of group) {
    for (const prop of (comp.properties as { name: string; value?: string }[] | undefined) ?? []) {
      const key = `${prop.name}=${prop.value ?? ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      props.push(prop);
    }
  }
  if (props.length) merged.properties = props;
  else delete merged.properties;
  return merged;
}

function dedupe(comps: Comp[]): { components: Comp[]; rewrite: Map<string, string> } {
  const parent = comps.map((_, i) => i);
  const find = (i: number): number => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const byKey = new Map<string, number>();
  comps.forEach((comp, i) => {
    for (const key of keysOf(comp)) {
      const prev = byKey.get(key);
      if (prev === undefined) byKey.set(key, i);
      else parent[find(prev)] = find(i);
    }
  });
  const groups = new Map<number, Comp[]>();
  comps.forEach((comp, i) => {
    const root = find(i);
    const group = groups.get(root) ?? [];
    group.push(comp);
    groups.set(root, group);
  });
  const rewrite = new Map<string, string>();
  const components = [];
  for (const group of groups.values()) {
    const merged = mergeGroup(group);
    const ref = String(merged["bom-ref"]);
    for (const comp of group) {
      const old = comp["bom-ref"];
      if (typeof old === "string" && old && old !== ref) rewrite.set(old, ref);
    }
    components.push(merged);
  }
  return { components, rewrite };
}

function mapRef(ref: string, rewrite: Map<string, string>): string {
  let current = cleanString(atom(ref));
  const seen = new Set<string>();
  while (rewrite.has(current) && !seen.has(current)) {
    seen.add(current);
    current = rewrite.get(current)!;
  }
  return current;
}

function toolComponents(doc: Record<string, unknown>): Comp[] {
  const tools = (doc.metadata as { tools?: unknown } | undefined)?.tools;
  if (Array.isArray(tools)) {
    return tools.flatMap((tool) => {
      const name = atom((tool as { name?: unknown })?.name);
      if (!name) return [];
      const comp: Comp = { type: "application", name, "bom-ref": `tool:${name}` };
      const version = atom((tool as { version?: unknown }).version).slice(0, 1024);
      if (version) comp.version = version;
      const author = atom((tool as { vendor?: unknown }).vendor);
      if (author) comp.author = author;
      return [comp];
    });
  }
  const components = (tools as { components?: unknown } | undefined)?.components;
  if (!Array.isArray(components)) return [];
  return components.flatMap((tool) => {
    const comp = sanitize(tool, "tool");
    if (!comp) return [];
    if (!comp["bom-ref"]) comp["bom-ref"] = `tool:${comp.name}`;
    return [comp];
  });
}

function coverage(view: RunView): { incomplete: boolean; detail: string } {
  const parts = [];
  for (const tool of view.run.tools) {
    if (!GAPS.has(tool.status)) continue;
    const detail = human(tool.detail);
    const name = atom(tool.tool) || "tool";
    parts.push(detail ? `${name} ${tool.status}: ${detail}` : `${name} ${tool.status}`);
  }
  for (const item of view.run.plan.uncovered) {
    const detail = human(item);
    if (detail) parts.push(`not covered: ${detail}`);
  }
  return {
    incomplete: parts.length > 0,
    // Syft listing what it found is not proof that nothing else exists.
    detail: parts.length
      ? `incomplete: ${parts.join("; ")}`
      : "unknown: no coverage gap was recorded; this is not a claim that every component was found",
  };
}

export function toSbom(view: RunView): object {
  if (!view.sboms.length) {
    throw new Error("no SBOM in this run: syft only runs when lockfiles exist, or when scanning an image");
  }
  const docs = view.sboms.map((sbom) => parseOne(atom(sbom.tool) || "syft", sbom.data));
  const fallback = targetName(view.run.target);
  const comps: Comp[] = [];
  const edges: [string, string][] = [];
  const rootRefs: string[] = [];
  for (const doc of docs) {
    const metadata = doc.metadata as { component?: unknown } | undefined;
    const before = comps.length;
    if (metadata?.component) collect(metadata.component, fallback, undefined, comps, edges);
    if (comps.length > before) rootRefs.push(String(comps[before]!["bom-ref"]));
    const list = doc.components;
    if (list != null && !Array.isArray(list)) throw new Error("SBOM component list is not an array");
    for (const comp of list ?? []) collect(comp, fallback, undefined, comps, edges);
    for (const dep of Array.isArray(doc.dependencies) ? doc.dependencies : []) {
      if (!dep || typeof dep !== "object") continue;
      const ref = atom((dep as { ref?: unknown }).ref);
      if (!ref) continue;
      const children = Array.isArray((dep as { dependsOn?: unknown }).dependsOn) ? (dep as { dependsOn: unknown[] }).dependsOn : [];
      for (const child of children) {
        const to = atom(child);
        if (to) edges.push([ref, to]);
      }
    }
  }
  const { components, rewrite } = dedupe(comps);
  const byRef = new Map(components.map((c) => [String(c["bom-ref"]), c]));
  const resolve = (ref: string) => {
    const mapped = mapRef(ref, rewrite);
    return byRef.has(mapped) ? mapped : "";
  };
  const rootRef = rootRefs.map(resolve).find(Boolean) || "";
  const root = rootRef ? byRef.get(rootRef) : undefined;
  if (root && root.name === ".") root.name = fallback;

  const depends = new Map<string, string[]>();
  const add = (from: string, to: string) => {
    if (!from || !to || from === to || !byRef.has(from) || !byRef.has(to)) return;
    const list = depends.get(from) ?? [];
    if (!list.includes(to)) list.push(to);
    depends.set(from, list);
  };
  for (const [from, to] of edges) add(resolve(from), resolve(to));
  const extraRoots = rootRefs.map(resolve).filter((ref) => ref && ref !== rootRef);
  for (const ref of extraRoots) add(rootRef, ref);
  for (const comp of components) if (!depends.has(String(comp["bom-ref"]))) depends.set(String(comp["bom-ref"]), []);

  const specVersion = docs.some((d) => d.specVersion === "1.7") ? "1.7" : "1.6";
  const tools = new Map<string, Comp>();
  tools.set("Saber@0.1.0", { type: "application", name: "Saber", version: "0.1.0", "bom-ref": "saber" });
  for (const doc of docs) {
    for (const tool of toolComponents(doc)) {
      const key = `${tool.name}@${tool.version ?? ""}`;
      if (!tools.has(key)) tools.set(key, tool);
    }
  }
  const { incomplete, detail } = coverage(view);
  const timestamp = dateTime(view.run.startedAt)
    ?? docs.map((d) => dateTime(atom((d.metadata as { timestamp?: unknown } | undefined)?.timestamp))).find(Boolean);
  const composition: Record<string, unknown> = { aggregate: incomplete ? "incomplete" : "unknown", "bom-ref": "saber:composition" };
  if (rootRef) composition.assemblies = [rootRef];

  const listed = components.filter((c) => String(c["bom-ref"]) !== rootRef);
  return {
    $schema: `http://cyclonedx.org/schema/bom-${specVersion}.schema.json`,
    bomFormat: "CycloneDX",
    specVersion,
    serialNumber: urn(`saber:sbom:${view.run.id}:${view.run.startedAt}:${components.map((c) => c["bom-ref"]).join(",")}`),
    version: 1,
    metadata: {
      ...(timestamp ? { timestamp } : {}),
      tools: { components: [...tools.values()] },
      ...(root ? { component: root } : {}),
      properties: [{ name: "saber:coverage", value: detail }],
    },
    components: listed,
    dependencies: [...depends.entries()].map(([ref, dependsOn]) => (dependsOn.length ? { ref, dependsOn } : { ref })),
    compositions: [composition],
  };
}
