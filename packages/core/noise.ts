import type { Finding } from "./types.ts";

const BUILT = "vendored or built code";

const CONTEXTS: [string, RegExp][] = [
  ["test code", /(^|\/)(test|tests|__tests__|spec|specs|e2e|cypress|fixtures|testdata)\/|(^|\/)test_[^/]*\.py$|_test\.(go|py)$|\.(test|spec)\.[jt]sx?$/],
  // Only names that are always build output: `build` and `out` can be source directories.
  [BUILT, /(^|\/)(vendor|vendors|third_party|bower_components|dist|\.next|\.nuxt|\.output|\.svelte-kit|\.angular|\.vercel)\/|\.min\.(js|css)$/],
  ["example code", /(^|\/)_?(examples?|samples?|docs)\//],
];

/**
 * Rank down, never hide. Secrets keep their rank: a leaked key is leaked wherever it sits.
 */
export function rankByContext(f: Finding): Finding {
  if (f.category === "secret" || f.category === "suppression" || f.category === "dast" || f.category === "cloud") return f;
  // A package found in build output is what gets deployed, such as `.output/server/node_modules` in an image.
  const context = f.context ?? CONTEXTS.find(([name, re]) => !(name === BUILT && f.category === "dependency") && re.test(f.path))?.[0];
  // Known-malicious packages run on a developer machine too.
  if (!context || f.kev || f.ruleId.startsWith("MAL-")) return f;
  return { ...f, context, severity: f.severity === "info" ? "info" : "low" };
}
