import Link from "next/link";
import type { Run } from "../../../../packages/core/store.ts";
import type { Action, Kind, Work } from "../../lib/actions.ts";
import { ago, Command, Fix, Hidden, Nothing, Places, Tags, urgent, Where } from "./parts.tsx";
import { Sev } from "../../lib/ui.tsx";
import { Panel } from "./panel.tsx";

const LANES: [kind: Kind, title: string, about: string, none: string][] = [
  ["credentials", "Rotate", "Exposed credentials", "credentials to rotate"],
  ["dependencies", "Upgrade", "Vulnerable packages", "packages to upgrade"],
  ["code", "Change code", "Flaws in the source", "code to change"],
  ["config", "Harden", "Pipelines and infrastructure", "configuration to harden"],
  ["licences", "Check licences", "Terms that may not suit you", "licences to check"],
];
const href = (id: string) => `/?${new URLSearchParams({ item: id })}`;
const or = new Intl.ListFormat("en", { type: "disjunction" });

/** Sorted by the kind of work, so it can be split between people or sittings. */
export function Lanes({ run, name, work, item }: { run: Run; name: string; work: Work; /** Id of the open action, from the URL. */ item: string }) {
  const { actions } = work;
  if (!actions.length) return <Nothing run={run} work={work} />;
  const now = actions.filter(urgent).length;
  const later = actions.length - now;
  const open = actions.find((a) => a.id === item);
  const lanes = LANES.map(([kind, title, about, none]) => ({ kind, title, about, none, list: actions.filter((a) => a.kind === kind) }));
  const idle = lanes.filter((l) => !l.list.length).map((l) => l.none);
  return (
    <div className="lanes-page">
      <div className="lanes-head">
        <div>
          <h1>{name}</h1>
          <p className="lead">{now ? `${now} to fix now` : "Nothing urgent"}{later > 0 && `, ${later} ${now ? "after that" : "to fix"}`}. Scanned {ago(run.startedAt)}.</p>
        </div>
        {actions.length > 1 && <p className="lead">Start with <Link href={href(actions[0].id)} scroll={false} prefetch={false}>{actions[0].title}</Link></p>}
      </div>
      <div className="lanes">
        {lanes.filter((l) => l.list.length).map((l) => (
          <section key={l.kind}>
            <h2>{l.title}<span>{l.list.length}</span></h2>
            <p className="about">{l.about}</p>
            <ul className="rows">
              {l.list.map((a) => (
                <li key={a.id}>
                  <Link className="row" href={href(a.id)} scroll={false} prefetch={false}>
                    <b>{a.title}</b>
                    <small>{a.kev ? <span className="badge kev">known exploited</span> : <Sev s={a.severity} />} <span><Where a={a} /></span></small>
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
      {idle.length > 0 && <p className="idle">No {or.format(idle)} made this list.</p>}
      <Hidden run={run} work={work} />
      {open && <Panel id={open.id} title={open.title} close="/" tags={<Tags a={open} />}><Detail a={open} run={run} /></Panel>}
    </div>
  );
}

function Detail({ a, run }: { a: Action; run: Run }) {
  const single = a.places.length === 1 && /^[0-9a-f]+$/.test(a.id);
  return (
    <>
      <h2>{a.title}</h2>
      <p className="step">{a.step}</p>
      <Fix a={a} />
      <h3>{a.kind === "dependencies" ? `Advisories in ${a.places[0].path}` : a.kind === "licences" ? "Packages" : "Where"}</h3>
      <Places a={a} run={run} max={12} />
      {a.detail && <><h3>What the scanner said</h3><p className="said">{a.detail}</p></>}
      {single && <><h3>Not a real problem?</h3><Command text={`saber accept ${a.id} --run ${run.id} --false-positive --reason "why"`} /></>}
    </>
  );
}
