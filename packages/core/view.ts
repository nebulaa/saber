/** Everything stored about one run, in the shape the exporters and reports read. */
import type { Decision } from "./gate.ts";
import { openStore, type Run, type Sbom, type Verdict } from "./store.ts";
import type { Finding } from "./types.ts";

export interface RunView {
  run: Run;
  findings: Finding[];
  /** Latest model verdict, by fingerprint. */
  verdicts: Map<string, Verdict>;
  /** Latest decision by a person, by fingerprint. May be revoked or expired: check `isActive`. */
  decisions: Map<string, Decision>;
  /** When each fingerprint was first seen for this target, ISO time. */
  firstSeen: Map<string, string>;
  sboms: Sbom[];
}

export function loadView(runId?: number): RunView {
  const store = openStore();
  const run = store.run(runId);
  if (!run) throw new Error("no such run; scan something first");
  const findings = store.findings(run.id);
  const verdicts = new Map(findings.flatMap((f) => {
    const v = store.verdict(run.id, f.fingerprint);
    return v ? [[f.fingerprint, v] as const] : [];
  }));
  return { run, findings, verdicts, decisions: store.decisions(run.target), firstSeen: store.firstSeen(run.target, run.id), sboms: store.sboms(run.id) };
}
