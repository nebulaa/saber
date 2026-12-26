import { createHash } from "node:crypto";
import type { Lock } from "./lock.ts";
import type { Plan, PlanStep, ToolAdapter, ToolContext } from "./types.ts";
import type { detect } from "./detect.ts";

/** Pure: the same fingerprint, lock and options always give the same plan. No LLM involved. */
export function makePlan(tools: ToolAdapter[], fp: ReturnType<typeof detect>, lock: Lock, offline: boolean): Plan {
  const ctx: ToolContext = { fingerprint: fp, offline };
  const steps: PlanStep[] = tools.map((t) => {
    const base = { tool: t.id, domain: t.domain };
    const reason = t.notApplicable(ctx);
    if (reason) return { ...base, action: "not-applicable", reason };
    if (offline && t.network !== "none") return { ...base, action: "skip", reason: "needs network (--offline)" };
    return { ...base, action: "run", image: lock.images[t.image], args: t.args(ctx) };
  });

  const uncovered: string[] = [];
  if (fp.unlocked.length && !fp.manifests.length)
    uncovered.push(`dependencies declared without a lockfile: ${fp.unlocked.join(", ")}`);
  if (fp.models.length) uncovered.push(`${fp.models.length} ML model file(s): model auditing is not built yet`);
  uncovered.push("design (threat model), DAST, cloud and AI testing are not built yet");

  const stable = JSON.stringify({
    steps, assets: { files: lock.files, repos: lock.repos },
    target: { languages: fp.languages, manifests: fp.manifests, dockerfiles: fp.dockerfiles, iac: fp.iac, workflows: fp.workflows },
  });
  return { hash: createHash("sha256").update(stable).digest("hex").slice(0, 16), steps, uncovered };
}
