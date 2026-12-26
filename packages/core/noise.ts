import type { Finding } from "./types.ts";

const CONTEXTS: [string, RegExp][] = [
  ["test code", /(^|\/)(test|tests|__tests__|spec|specs|e2e|cypress|fixtures|testdata)\/|(^|\/)test_[^/]*\.py$|_test\.(go|py)$|\.(test|spec)\.[jt]sx?$/],
  ["vendored or built code", /(^|\/)(vendor|vendors|third_party|bower_components|dist)\/|\.min\.(js|css)$/],
  ["example code", /(^|\/)_?(examples?|samples?|docs)\//],
];

/**
 * Rank down, never hide. Secrets keep their rank: a leaked key is leaked wherever it sits.
 */
export function rankByContext(f: Finding): Finding {
  if (f.category === "secret" || f.category === "suppression" || f.category === "dast" || f.category === "cloud") return f;
  const context = f.context ?? CONTEXTS.find(([, re]) => re.test(f.path))?.[0];
  // Known-malicious packages run on a developer machine too.
  if (!context || f.kev || f.ruleId.startsWith("MAL-")) return f;
  return { ...f, context, severity: f.severity === "info" ? "info" : "low" };
}
