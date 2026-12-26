import { createHash } from "node:crypto";
import type { Lock } from "./lock.ts";
import { inScope } from "./target.ts";
import type { Fingerprint, Plan, PlanStep, ToolAdapter, ToolContext } from "./types.ts";

type Detected = Fingerprint & { unlocked?: string[] };

/** Why scope rules forbid this tool, if they do. Enforced in code, never by a model. */
function forbidden(t: ToolAdapter, ctx: ToolContext): string | undefined {
  const level = t.intrusiveness ?? "passive";
  if (level === "passive") return;
  const { kind, ref, scope } = ctx.target;
  if (kind !== "web" && kind !== "llm") return;
  if (!scope) return "needs a scope file (--scope)";
  if (!inScope(ref, scope)) return "target is not in the scope file";
  if (level === "intrusive" && !scope.intrusive) return "scope file does not allow intrusive tests";
}

/** Pure: the same target, lock and options always give the same plan. No LLM involved. */
export function makePlan(tools: ToolAdapter[], ctx: ToolContext & { fingerprint: Detected }, lock: Lock): Plan {
  const fp = ctx.fingerprint;
  const { kind } = ctx.target;
  const steps: PlanStep[] = tools.filter((t) => t.targets.includes(kind)).map((t) => {
    const base = { tool: t.id, domain: t.domain };
    const reason = t.notApplicable(ctx);
    if (reason) return { ...base, action: "not-applicable", reason };
    const denied = forbidden(t, ctx);
    if (denied) return { ...base, action: "skip", reason: denied };
    if (ctx.offline && t.network !== "none") return { ...base, action: "skip", reason: "needs network (--offline)" };
    return { ...base, action: "run", image: lock.images[t.image], args: t.args(ctx) };
  });

  const uncovered: string[] = [];
  if (kind === "source") {
    if (fp.unlocked?.length && !fp.manifests.length)
      uncovered.push(`dependencies declared without a lockfile: ${fp.unlocked.join(", ")}`);
    uncovered.push("running systems (web, image, cloud, LLM) are separate targets and are not covered by a source scan");
  }
  if (kind === "k8s") uncovered.push("node and control-plane host settings (need the Kubescape operator or kube-bench)");
  if (kind === "source" && fp.manifests.some((m) => /(^|\/)pom\.xml$/.test(m)))
    uncovered.push("indirect dependencies are not resolved in projects with a pom.xml (resolving would contact URLs it names)");
  if (kind === "web") uncovered.push("pages behind a login are only tested if the tool can reach them without one");

  const stable = JSON.stringify({
    kind, steps, assets: { files: lock.files, repos: lock.repos },
    target: { languages: fp.languages, manifests: fp.manifests, dockerfiles: fp.dockerfiles, iac: fp.iac, workflows: fp.workflows, models: fp.models },
  });
  return { hash: createHash("sha256").update(stable).digest("hex").slice(0, 16), steps, uncovered };
}
