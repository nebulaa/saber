import { notFound } from "next/navigation";
import { finding } from "../../../../../lib/db.ts";
import { loadRun, RunHeader, Sev, VerdictBadge } from "../../../../../lib/ui.tsx";

export default async function Detail({ params }: { params: Promise<{ id: string; fp: string }> }) {
  const run = await loadRun(params);
  const { finding: f, verdicts } = finding(run.id, (await params).fp) ?? notFound();
  const [v, ...older] = verdicts;
  const fields: [string, string | undefined][] = [
    ["Location", `${f.path}${f.line ? `:${f.line}${f.endLine && f.endLine !== f.line ? `-${f.endLine}` : ""}` : ""}`],
    ["Rule", f.ruleId],
    ["Tools", f.tools.join(", ")],
    ["Category", `${f.category} (${f.domain})`],
    ["CWE", f.cwe],
    ["Package", f.package && `${f.package.name} ${f.package.version} (${f.package.ecosystem})`],
    ["Fixed in", f.package?.fixed],
    ["Aliases", f.aliases?.join(", ")],
    ["Ranked down", f.context],
    ["Fingerprint", f.fingerprint],
  ];
  return (
    <>
      <RunHeader run={run} tab="findings" />
      <h2><Sev s={f.severity} /> <span className="wrap">{f.title}</span></h2>
      <dl>
        {fields.filter(([, value]) => value).map(([name, value]) => (
          <div key={name} className="contents"><dt>{name}</dt><dd>{value}</dd></div>
        ))}
      </dl>
      <h2>Verdict: <VerdictBadge v={v?.verdict} /></h2>
      {v ? (
        <>
          <p className="muted">A model opinion from {v.model} at {v.at}. Check it before acting.</p>
          {v.override && <p className="warn">Saber overrode the model: {v.override}</p>}
          <h2>Reasoning</h2>
          <pre>{v.reasoning || "none given"}</pre>
          <h2>Evidence</h2>
          {v.evidence.length ? v.evidence.map((e, i) => (
            <div key={i}>
              <code>{e.file}:{e.line}</code>
              <pre>{e.quote}</pre>
            </div>
          )) : <p className="muted">No lines cited.</p>}
          {v.unresolved_symbols.length > 0 && <p>Unresolved symbols: <code>{v.unresolved_symbols.join(", ")}</code></p>}
          {older.length > 0 && <p className="muted">Earlier verdicts in this run: {older.map((o) => `${o.verdict} (${o.at})`).join(", ")}</p>}
        </>
      ) : <p className="muted">Run <code>saber triage --run {run.id}</code> to have the model judge it.</p>}
    </>
  );
}
