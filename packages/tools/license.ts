import { readFileSync, realpathSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import { SEVERITIES, type ParseResult, type RawFinding, type Severity } from "../core/types.ts";
import { relative as relPath } from "./sarif.ts";

/**
 * Licence policy over a Syft CycloneDX SBOM.
 *
 * Grant 0.8.1 was run with `--network none` on lockfile-only trees. It reports the
 * same licence strings Syft already put in the SBOM — present in package-lock.json
 * only when the lockfile itself records them, and absent for yarn.lock,
 * requirements.txt, go.mod, pom.xml dependencies and poetry.lock. A `.grant.yaml`
 * in the scanned tree (`allow: ["*"]`) made `grant check` exit 0. Unknown licences
 * are a coverage gap here: never a finding, and never treated as allowed.
 */

type LicenseClass = "strong-copyleft" | "network-copyleft" | "non-commercial";

interface Flagged {
  /** Canonical SPDX id, used as the rule id. */
  id: string;
  severity: Severity;
  why: string;
  class?: LicenseClass;
}

export interface LicensePolicy {
  /** Lower-cased id → flag. Checked before `allow`. */
  deny: Map<string, Flagged>;
  /** Lower-cased ids that are known and acceptable. */
  allow: Set<string>;
}

const keyOf = (id: string) => id.trim().replace(/\s+/g, " ").toLowerCase();

const flag = (ids: string[], severity: Severity, why: string, cls: LicenseClass): [string, Flagged][] =>
  ids.map((id) => [keyOf(id), { id, severity, why, class: cls }]);

/** Strong copyleft: distribution can require releasing source. Low, so the default gate does not fail. */
const STRONG = [
  "GPL-1.0", "GPL-1.0+", "GPL-1.0-only", "GPL-1.0-or-later",
  "GPL-2.0", "GPL-2.0+", "GPL-2.0-only", "GPL-2.0-or-later",
  "GPL-3.0", "GPL-3.0+", "GPL-3.0-only", "GPL-3.0-or-later",
  "OSL-1.0", "OSL-1.1", "OSL-2.0", "OSL-2.1", "OSL-3.0",
  "Sleepycat", "QPL-1.0", "SISSL", "SISSL-1.2", "Watcom-1.0", "Aladdin",
  "CECILL-1.0", "CECILL-1.1", "CECILL-2.0", "CECILL-2.1",
  "EUPL-1.0", "EUPL-1.1", "EUPL-1.2",
  "APSL-1.0", "APSL-1.1", "APSL-1.2", "APSL-2.0",
  "CC-BY-SA-1.0", "CC-BY-SA-2.0", "CC-BY-SA-2.5", "CC-BY-SA-3.0", "CC-BY-SA-4.0",
  "GFDL-1.1", "GFDL-1.1-only", "GFDL-1.1-or-later",
  "GFDL-1.2", "GFDL-1.2-only", "GFDL-1.2-or-later",
  "GFDL-1.3", "GFDL-1.3-only", "GFDL-1.3-or-later",
];

/** Network / service copyleft: offering the software as a service can require releasing source. */
const NETWORK = [
  "AGPL-1.0", "AGPL-1.0-only", "AGPL-1.0-or-later",
  "AGPL-3.0", "AGPL-3.0+", "AGPL-3.0-only", "AGPL-3.0-or-later",
  "SSPL-1.0", "RPL-1.1", "RPL-1.5", "Parity-6.0.0", "Parity-7.0.0", "CAL-1.0", "CPAL-1.0",
];

const NON_COMMERCIAL = [
  "CC-BY-NC-1.0", "CC-BY-NC-2.0", "CC-BY-NC-2.5", "CC-BY-NC-3.0", "CC-BY-NC-4.0",
  "CC-BY-NC-SA-1.0", "CC-BY-NC-SA-2.0", "CC-BY-NC-SA-2.5", "CC-BY-NC-SA-3.0", "CC-BY-NC-SA-4.0",
  "CC-BY-NC-ND-1.0", "CC-BY-NC-ND-2.0", "CC-BY-NC-ND-2.5", "CC-BY-NC-ND-3.0", "CC-BY-NC-ND-4.0",
  "PolyForm-Noncommercial-1.0.0", "Commons-Clause",
];

/** Permissive and weak copyleft. Anything not listed here or in the deny set is unknown. */
const ALLOWED = [
  "MIT", "MIT-0", "Apache-1.0", "Apache-1.1", "Apache-2.0",
  "BSD-1-Clause", "BSD-2-Clause", "BSD-2-Clause-Patent", "BSD-3-Clause", "BSD-3-Clause-Clear", "BSD-4-Clause",
  "0BSD", "ISC", "Unlicense", "CC0-1.0", "Zlib", "BSL-1.0", "PostgreSQL", "Python-2.0", "PSF-2.0",
  "Artistic-2.0", "AFL-1.1", "AFL-1.2", "AFL-2.0", "AFL-2.1", "AFL-3.0", "NCSA", "X11", "HPND", "WTFPL",
  "Unicode-DFS-2016", "Unicode-3.0", "ZPL-2.0", "ZPL-2.1", "BlueOak-1.0.0", "UPL-1.0", "MS-PL", "OpenSSL",
  "NTP", "libpng-2.0", "FTL", "IJG", "JSON", "TCL", "OFL-1.0", "OFL-1.1",
  "CC-BY-1.0", "CC-BY-2.0", "CC-BY-2.5", "CC-BY-3.0", "CC-BY-4.0",
  "LGPL-2.0", "LGPL-2.0+", "LGPL-2.0-only", "LGPL-2.0-or-later",
  "LGPL-2.1", "LGPL-2.1+", "LGPL-2.1-only", "LGPL-2.1-or-later",
  "LGPL-3.0", "LGPL-3.0+", "LGPL-3.0-only", "LGPL-3.0-or-later",
  "MPL-1.0", "MPL-1.1", "MPL-2.0", "MPL-2.0-no-copyleft-exception",
  "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "CPL-1.0", "Eclipse-1.0", "Eclipse-2.0",
  "MS-RL", "IPL-1.0", "CECILL-B", "CECILL-C", "Nokia",
  // Linking exceptions that take the base licence out of strong copyleft.
  "Apache-2.0 WITH LLVM-exception",
  "GPL-2.0 WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0",
  "GPL-2.0-or-later WITH Classpath-exception-2.0",
  "GPL-3.0 WITH GCC-exception-3.1", "GPL-3.0-only WITH GCC-exception-3.1",
  "GPL-3.0-or-later WITH GCC-exception-3.1",
];

export function defaultLicensePolicy(): LicensePolicy {
  return {
    deny: new Map([
      ...flag(STRONG, "low", "strong copyleft", "strong-copyleft"),
      ...flag(NETWORK, "medium", "network copyleft", "network-copyleft"),
      ...flag(NON_COMMERCIAL, "medium", "non-commercial", "non-commercial"),
    ]),
    allow: new Set(ALLOWED.map(keyOf)),
  };
}

const CLASSES = new Set(["strong-copyleft", "network-copyleft", "non-commercial"]);

/**
 * A policy file replaces nothing by default: `allow` stops flagging those ids,
 * `deny` flags them, `ignore` drops a whole class. It must not live in the scanned tree.
 */
export function loadLicensePolicy(path: string | undefined, scannedDir?: string): LicensePolicy {
  const policy = defaultLicensePolicy();
  if (!path) return policy;
  const real = realpathSync(path);
  const rel = scannedDir ? relative(scannedDir, real) : "..";
  // `..policy.json` is a file name inside the directory, not a way out of it.
  const inside = !(rel === ".." || rel.startsWith("../") || isAbsolute(rel));
  if (inside) throw new Error("the licence policy file must not be inside the scanned directory");
  const doc = JSON.parse(readFileSync(real, "utf8"));
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) throw new Error("licence policy must be a JSON object");
  for (const key of Object.keys(doc))
    if (key !== "allow" && key !== "deny" && key !== "ignore") throw new Error(`licence policy has unknown field ${key}`);
  const allow = stringList(doc.allow, "allow");
  const ignore = stringList(doc.ignore, "ignore");
  for (const name of ignore)
    if (!CLASSES.has(name)) throw new Error(`licence policy ignore has unknown class ${name}`);
  const deny = doc.deny ?? {};
  if (deny === null || typeof deny !== "object" || Array.isArray(deny)) throw new Error("licence policy deny must be an object");
  const denied = new Map<string, { id: string; severity: Severity }>();
  for (const [id, severity] of Object.entries(deny)) {
    checkId(id);
    if (typeof severity !== "string" || !SEVERITIES.includes(severity as Severity))
      throw new Error(`licence policy severity for ${id} must be one of ${SEVERITIES.join(", ")}`);
    denied.set(keyOf(id), { id: id.trim(), severity: severity as Severity });
  }
  for (const id of allow)
    if (denied.has(keyOf(id))) throw new Error(`licence policy lists ${id} in both allow and deny`);
  // A dropped class is a known licence the user accepts, not an unclassified string.
  for (const [id, info] of [...policy.deny])
    if (info.class && ignore.includes(info.class)) {
      policy.deny.delete(id);
      policy.allow.add(id);
    }
  for (const id of allow) {
    checkId(id);
    const key = keyOf(id);
    policy.deny.delete(key);
    policy.allow.add(key);
  }
  for (const [key, { id, severity }] of denied) {
    policy.allow.delete(key);
    policy.deny.set(key, { id, severity, why: "denied by policy" });
  }
  return policy;
}

function stringList(value: unknown, field: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.every((x) => typeof x === "string")) throw new Error(`licence policy ${field} must be a list of strings`);
  return value;
}

function checkId(id: string): void {
  if (!id.trim() || /[\r\n\0]/.test(id)) throw new Error("licence policy has an empty id or one with a newline");
}

type Node =
  | { op: "id"; id: string }
  | { op: "with"; id: string; exception: string }
  | { op: "and"; args: Node[] }
  | { op: "or"; args: Node[] };

interface ExprResult {
  /** True when a permitted way to comply uses only known allowed licences. */
  ok: boolean;
  /** Denied licences that cannot be avoided. */
  denied: string[];
  /** Licences that block a conclusion. Not treated as allowed. */
  unknown: string[];
}

const uniq = (xs: string[]) => [...new Set(xs)];

function classify(id: string, policy: LicensePolicy): ExprResult {
  const key = keyOf(id);
  const denied = policy.deny.get(key);
  if (denied) return { ok: false, denied: [denied.id], unknown: [] };
  if (policy.allow.has(key)) return { ok: true, denied: [], unknown: [] };
  return { ok: false, denied: [], unknown: [id.trim().replace(/\s+/g, " ")] };
}

function evalOr(parts: ExprResult[]): ExprResult {
  if (parts.some((p) => p.ok)) return { ok: true, denied: [], unknown: [] };
  const unknown = uniq(parts.flatMap((p) => p.unknown));
  // An unclassified alternative is not an allowed one: anyone can write one into a lockfile.
  return { ok: false, denied: uniq(parts.flatMap((p) => p.denied)), unknown };
}

function evalAnd(parts: ExprResult[]): ExprResult {
  if (parts.every((p) => p.ok)) return { ok: true, denied: [], unknown: [] };
  return {
    ok: false,
    denied: uniq(parts.flatMap((p) => p.denied)),
    unknown: uniq(parts.flatMap((p) => p.unknown)),
  };
}

function evalNode(node: Node, policy: LicensePolicy): ExprResult {
  if (node.op === "id") return classify(node.id, policy);
  if (node.op === "with") {
    const pair = classify(`${node.id} WITH ${node.exception}`, policy);
    // An exception nobody recognises does not lift the base licence.
    const base = classify(node.id, policy);
    return !pair.ok && !pair.denied.length && base.denied.length ? { ...pair, denied: base.denied } : pair;
  }
  const parts = node.args.map((n) => evalNode(n, policy));
  return node.op === "or" ? evalOr(parts) : evalAnd(parts);
}

/** SPDX licence expression. AND binds tighter than OR. Undefined when the text is not an expression. */
export function parseExpression(input: string): Node | undefined {
  const tokens = tokenize(input);
  if (!tokens?.length) return undefined;
  let i = 0;
  const peek = () => tokens[i];
  const eat = (want?: string) => {
    const t = tokens[i];
    if (t === undefined) return;
    if (want && t.toUpperCase() !== want) return;
    i++;
    return t;
  };
  const parseOr = (): Node | undefined => {
    let node = parseAnd();
    if (!node) return;
    while (eat("OR")) {
      const right = parseAnd();
      if (!right) return;
      node = { op: "or", args: [node, right] };
    }
    return node;
  };
  const parseAnd = (): Node | undefined => {
    let node = parsePrimary();
    if (!node) return;
    while (eat("AND")) {
      const right = parsePrimary();
      if (!right) return;
      node = { op: "and", args: [node, right] };
    }
    return node;
  };
  const parsePrimary = (): Node | undefined => {
    if (eat("(")) {
      const node = parseOr();
      if (!node || !eat(")")) return;
      return node;
    }
    const id = eat();
    if (!id || id === "(" || id === ")" || /^(OR|AND|WITH)$/i.test(id)) return;
    if (peek()?.toUpperCase() === "WITH") {
      eat("WITH");
      const exception = eat();
      if (!exception || /^(OR|AND|WITH|\(|\))$/i.test(exception)) return;
      return { op: "with", id, exception };
    }
    return { op: "id", id };
  };
  const node = parseOr();
  return node && i === tokens.length ? node : undefined;
}

function tokenize(input: string): string[] | undefined {
  const tokens: string[] = [];
  const re = /\s+|\(|\)|[A-Za-z0-9.+-]+(?::[A-Za-z0-9.+-]+)*/y;
  let i = 0;
  while (i < input.length) {
    re.lastIndex = i;
    const m = re.exec(input);
    if (!m || m.index !== i) return;
    if (!/^\s+$/.test(m[0])) tokens.push(m[0]);
    i = re.lastIndex;
  }
  return tokens;
}

const oneLine = (s: string) => s.replace(/[\r\n\t\u2028\u2029]+/g, " ").replace(/[\x00-\x1f\x7f]/g, "").trim();

function entryNode(entry: unknown): Node | "none" | undefined {
  if (!entry || typeof entry !== "object") return;
  const e = entry as { expression?: unknown; license?: { id?: unknown; name?: unknown } };
  if (typeof e.expression === "string") return parseExpression(e.expression) ?? { op: "id", id: e.expression };
  const id = typeof e.license?.id === "string" ? e.license.id : typeof e.license?.name === "string" ? e.license.name : "";
  if (!id.trim()) return;
  if (/^(NOASSERTION|NONE)$/i.test(id.trim())) return "none";
  // Some tools put a whole expression where a single id belongs.
  return (/\s(OR|AND|WITH)\s/i.test(id) && parseExpression(id)) || { op: "id", id };
}

function componentPath(comp: { properties?: { name?: string; value?: string }[] }): string {
  const loc = comp.properties?.find((p) => p.name === "syft:location:0:path")?.value;
  if (!loc) return "sbom";
  return relPath(loc).replace(/^\//, "") || "sbom";
}

function ecosystem(comp: { purl?: string; properties?: { name?: string; value?: string }[] }): string {
  const purl = /^pkg:([^/]+)/.exec(comp.purl ?? "");
  if (purl) return purl[1];
  return comp.properties?.find((p) => p.name === "syft:package:type")?.value || "unknown";
}

function summarize(what: string, items: string[]): string {
  const shown = items.slice(0, 8).join(", ");
  const more = items.length > 8 ? `, +${items.length - 8} more` : "";
  return `${what} for ${items.length} package(s): ${shown}${more}`;
}

/**
 * One finding per package and denied licence. An `OR` is allowed when any side is a
 * known allowed licence (`MIT OR GPL-3.0`). Separate licence objects, with no
 * expression, are all in force. Packages with no version are the lockfile root, not
 * a resolved dependency.
 */
export function parseLicenses(raw: string, policy: LicensePolicy = defaultLicensePolicy()): ParseResult {
  const doc = JSON.parse(raw);
  if (doc?.bomFormat !== "CycloneDX" || !Array.isArray(doc.components)) throw new Error("not a CycloneDX SBOM");
  const findings: RawFinding[] = [];
  const missing: string[] = [];
  const unknown: string[] = [];
  const seen = new Set<string>();
  for (const comp of doc.components) {
    const type = String(comp?.type ?? "");
    if (type === "file" || type === "operating-system" || type === "device") continue;
    // CI actions are run by the build, not shipped with the product.
    if (String(comp?.purl ?? "").startsWith("pkg:github/")) continue;
    const version = oneLine(String(comp?.version ?? ""));
    if (!version || version === "UNKNOWN" || version === "None") continue;
    const group = oneLine(String(comp?.group ?? ""));
    const name = oneLine(String(comp?.name ?? "")) || "unknown";
    const pkg = group ? `${group}/${name}` : name;
    const label = `${pkg}@${version}`.slice(0, 120);
    const path = componentPath(comp);
    const licenses = comp.licenses;
    const nodes: Node[] = [];
    if (Array.isArray(licenses)) {
      for (const entry of licenses) {
        const node = entryNode(entry);
        if (node && node !== "none") nodes.push(node);
      }
    }
    if (!nodes.length) {
      missing.push(label);
      continue;
    }
    const result = nodes.length === 1 ? evalNode(nodes[0], policy) : evalAnd(nodes.map((n) => evalNode(n, policy)));
    if (result.ok) continue;
    for (const id of result.denied) {
      const key = `${path}|${pkg}|${version}|${id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const info = policy.deny.get(keyOf(id));
      findings.push({
        category: "license",
        ruleId: id,
        title: `${label} is ${id} (${info?.why ?? "denied by policy"})`.slice(0, 200),
        severity: info?.severity ?? "medium",
        path,
        package: { name: pkg, version, ecosystem: ecosystem(comp) },
      });
    }
    for (const id of result.unknown) unknown.push(`${label} (${oneLine(id).slice(0, 80)})`);
  }
  const problems: string[] = [];
  if (missing.length) problems.push(summarize("no licence recorded", missing));
  if (unknown.length) problems.push(summarize("unrecognised licence", unknown));
  return { findings, problems };
}
