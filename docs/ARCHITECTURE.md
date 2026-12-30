# Saber architecture (draft for review)

Status: milestone 1 (source scanning) and a first version of triage (milestone 2) are built; see the README. The rest is design. Items marked **(test)** depend on behaviour that was read in docs but not run.

## 1. What it is

A local, CLI-first security suite. You point it at a target; it works out what the target is, runs every applicable scanner from a fixed catalog, uses an LLM to triage the results, and can open pull requests with fixes. A local Next.js dashboard and agent skills sit on the same core.

Settled decisions: TypeScript core, pluggable LLM backend (Claude first), design docs before code, open-source project that the author also uses.

## 2. Principles

1. **Scanning is deterministic; judgement is agentic.** The same target fingerprint, catalog lock and policy produce the same scan plan. The LLM never removes a scanner from a plan.
2. **No silent gaps.** Every run reports each domain as `ran`, `partial`, `failed`, `skipped (reason)` or `not applicable`. A crashed scanner is never shown as a clean result.
3. **Everything from a target is hostile**: code, config, HTTP responses, resource names, scanner messages.
4. **The component that reads hostile data has no tools.** The component with tools sees validated structured fields.
5. **Active testing needs written scope**, enforced by code, not by prompts.
6. **Local by default.** What leaves the machine is listed per run and can be turned off.

Determinism has a limit: live targets change, and vulnerability feeds update daily. Saber guarantees the same tools, versions, arguments and data snapshot, and records them so a run can be explained and repeated. It cannot guarantee identical network-scan results.

### Open-source distribution

- **Licence:** Apache-2.0 proposed, for its patent grant. MIT also works.
- **Saber ships adapters, not scanners.** Tools are pulled from their upstream images or release files onto the user's machine. The toolbox is a Dockerfile the user builds. Saber publishes no image containing third-party tools.
- **AGPL and GPL tools** run unmodified as separate processes and are never imported as libraries.
- **Restricted tools** (Nmap, sqlmap, WPScan, CodeQL, Brakeman) are user-installed, with their terms shown first. Rules and data with use limits are not copied into the repo.
- **Users differ from the author:** nothing is hard-coded to one machine, cloud or LLM account. `--no-llm` must give a useful scan.
- **Project files:** README with authorized-use statement, `SECURITY.md`, `CONTRIBUTING.md`, third-party licence list.

## 3. Pipeline

```mermaid
flowchart LR
  T[Target] --> D[Detect]
  D --> P[Plan]
  P --> G{Scope and policy gate}
  G --> R[Run scanners in sandboxes]
  R --> N[Normalize, dedupe, enrich]
  N --> A[Agent triage]
  A --> S[(Finding store)]
  S --> CLI
  S --> UI[Dashboard]
  S --> FIX[Fix agent] --> PR[Draft PR]
```

| Stage | Deterministic | Notes |
|---|---|---|
| Detect | yes | File, manifest and protocol signatures produce a target fingerprint |
| Plan | yes | Pure function of fingerprint, catalog lock and policy. Saved and hashed |
| Run | yes (invocation) | Parallel, with per-tool timeouts and resource limits |
| Normalize | yes | SARIF, OCSF, CycloneDX and native JSON into one schema |
| Enrich | yes | KEV, EPSS, OSV from a cached snapshot |
| Triage | no | LLM verdicts, checked by code, reversible |
| Fix | no | Validated by rescan before a PR is offered |

## 4. Domains and target types

Domains follow the SSDLC. Each is a folder of tool adapters.

| Domain | Covers |
|---|---|
| `design` | Threat modeling (grill-threat-model), security requirements |
| `code` | SAST, secrets, AI code review |
| `supply-chain` | SCA, SBOM, licenses, malicious packages, reachability |
| `build` | Containers, IaC, Dockerfiles, CI/CD pipelines |
| `artifact` | Binaries, firmware, mobile packages, ML model files, reverse engineering |
| `test` | DAST, API, fuzzing, TLS |
| `recon` | Attack surface, subdomains, takeover checks |
| `release` | Signing, attestation, provenance, gates |
| `cloud` | Cloud posture, Kubernetes, identity |
| `operate` | Runtime detection (deployed agents, opt-in) |
| `ai` | LLM, agent, MCP and skill testing |
| `pentest` | Autonomous pentest engines (opt-in) |
| `offensive` | Kali-class enumeration, exploitation checks and credential auditing (opt-in) |

| Target | Example | Domains |
|---|---|---|
| Source directory or git repo | `saber scan ./app` | design, code, supply-chain, build, ai |
| Container image | `saber scan image:nginx@sha256:...` | build, supply-chain, release |
| Artifact | `saber scan ./app.apk` | artifact, supply-chain |
| Web app or API | `saber scan https://staging.example.test` | test, recon |
| Domain | `saber scan domain:example.test` | recon, test |
| Cloud account | `saber scan aws:profile/audit` | cloud |
| Kubernetes cluster | `saber scan k8s:context` | cloud |
| LLM, agent or MCP server | `saber scan llm:config.yaml` | ai |

Targets can be combined into one **project** (repo, image, staging URL, cloud account) so findings can be correlated across them, for example Noir routes from source feeding ZAP, or an image digest linking a CVE to a running workload.

## 5. Components

```
saber/
  packages/
    core/      schema, detector, planner, runner, normalizers, store, scope gate
    tools/     one folder per tool: manifest, parser, fixtures
    agent/     LLM backends, triage, code review, fix
    cli/       commands
  apps/
    dashboard/ Next.js
  skills/      SKILL.md packages
```

### 5.1 Tool adapter

A tool is data plus a parser, so adding one does not touch the core.

```ts
export default defineTool({
  id: "opengrep",
  domain: "code",
  image: "registry/name@sha256:...",   // digest required
  license: "LGPL-2.1",
  intrusiveness: "passive",            // passive | light | intrusive
  accepts: ["source"],
  needs: [],                           // credentials, outputs of other tools
  network: "none",
  command: (ctx) => ["scan", "--sarif", "-o", ctx.out("r.sarif"), ctx.src],
  exitCodes: { ok: [0], findings: [1] },  // anything else = failed
  parse: sarif,
});
```

Adapters also set a minimum version and an allowed-flag list. Each adapter ships recorded output fixtures and a contract test. A tool without a passing test is not in the default profile.

### 5.2 Runner

- Docker by default. Images pinned by digest in `saber.lock`; upgrades are explicit (`saber tools update`) and show a diff.
- Static scanners: source mounted read-only, `--network none`, non-root, capabilities dropped, no Docker socket, no host credentials.
- Image scanning uses a registry pull or a saved tarball, not a mounted socket.
- User-installed tools (restrictive licenses such as Nmap or sqlmap) run from `PATH` and are marked in the run record.
- Intrusive tools run on an isolated Docker network with egress limited to the scoped hosts. An HTTP proxy does not cover raw-socket tools, so this needs network-level rules **(test, especially on WSL2)**.

### 5.3 Risk tiers and the toolbox image

| Tier | Meaning | Needs |
|---|---|---|
| passive | No traffic to the target | nothing |
| light | Normal-looking requests | scope file |
| intrusive | Attack payloads or heavy enumeration | scope file with `intrusive: true` |
| exploit | Exploitation or credential guessing | the above plus approval of each run at a terminal |

Tools without a good image of their own come from a digest-pinned `saber-toolbox` built from `kalilinux/kali-rolling`. Each still has its own adapter, tier and parser; the agent gets no free shell in the toolbox.

Not included: denial-of-service, antivirus or EDR evasion, phishing, command-and-control and persistence tools.

### 5.4 Finding model

One record: `fingerprint`, `ruleId`, `tools[]`, `domain`, `category`, `cwe`, `severity`, `location` (file and line, URL and parameter, resource ID, package URL or image digest), `evidence`, `enrichment` (KEV, EPSS with model version, reachability), `verdict`, `status`, `history`.

- Store: SQLite under the user's data directory, never inside the scanned repo.
- Export: SARIF, OCSF, CycloneDX (SBOM and VEX), HTML.
- Priority: known-exploited first, then exposure and reachability, then EPSS, then severity.
- Suppressions live in the store or a user-owned file. A suppression file found inside a scanned repo is reported, not obeyed, unless the user passes `--trust-repo-config`.

## 6. Agent layer

### 6.1 Backends

```ts
interface LlmBackend {
  judge<T>(prompt: string, schema: JsonSchema): Promise<T>;            // no tools
  explore<T>(prompt: string, root: string, schema: JsonSchema): Promise<T>; // read and search only
  patch(task: FixTask, worktree: string): Promise<PatchResult>;        // edit inside one worktree
}
```

First backend (built): `opencode run --standalone` with a generated agent that denies every permission, run from Saber's own empty directory. It has no schema flag, so Saber validates replies itself and aborts if a tool call appears. With the Claude provider, account details are visible to the model; only schema fields are stored and email addresses are stripped. Later backends: `claude -p`, Codex, local models.

A repo's own `CLAUDE.md`, `AGENTS.md`, hooks and MCP config are never loaded.

### 6.2 Triage

1. Deterministic dedupe, baseline and enrichment first.
2. Build a context pack: flagged code, dataflow, **bodies of called sanitizers**, route and auth config, rule text.
3. Judge with no tools. Output: `true_positive | false_positive | needs_review`, quoted evidence with file and line, unresolved symbols.
4. Code checks every citation. Missing evidence or unresolved symbols turns `false_positive` into `needs_review`.
5. Nothing is deleted. Secrets and critical findings are never auto-closed.
6. Secrets are redacted before any model call.

Quality is measured, not assumed: an eval set with planted fake sanitizers and injected comments, tracking retention of true findings first and false-positive reduction second.

### 6.3 AI code review

Scanners find known patterns. A review pass looks for logic and authorization flaws, seeded by SAST results, Noir routes and the threat model. Its findings are labelled as model-generated and go through the same evidence check.

### 6.4 Fix PRs

`saber fix <finding...>`:

1. Deterministic fixers first: dependency bumps, action SHA pinning, tool autofixes.
2. Otherwise the fix agent edits an isolated git worktree. It gets the structured finding and code, not raw scanner text.
3. Verify: the finding is gone on rescan, no new findings appear, and, if opted in, tests pass inside a sandbox (running a repo's tests runs its code).
4. Show the diff. On confirmation, push a `saber/...` branch and open a **draft** PR on the scanned repository. `--no-pr` stops before this. Never push to the default branch, never merge.
5. For public repos, warn that the PR discloses the vulnerability and offer a private advisory or patch file.

Diffs touching CI workflows, auth code or lockfiles beyond the intended bump are flagged for extra review.

### 6.5 Pentest engines

Off by default. Strix first (scoped, budget cap, telemetry off); Shannon and PentAGI optional. Requires a scope file with an authorization statement and an explicit flag. ARTEX is not bundled; see `TOOL-CATALOG.md`.

## 7. Scope and authorization

```yaml
# ~/.config/saber/scopes/staging.yaml  (outside any scanned repo)
authorization: "Owned by us; approved by <name> on <date>"
allow: ["staging.example.test"]
deny:  ["/admin/delete*"]
methods: [GET, HEAD, OPTIONS, POST]
rateLimit: 20/s
window: { maxMinutes: 60 }
intrusive: false
```

- Passive scans of local files need no scope file.
- `light` and `intrusive` tools refuse to run without one.
- The agent cannot create or edit scope, approvals or suppression policy.
- DELETE, cloud metadata addresses and private ranges are blocked unless listed.

## 8. CLI

```
saber init                       # config, backend check, tool pull
saber plan <target>              # what would run, and why; no scanning
saber scan <target> [--profile quick|standard|deep] [--scope f] [--no-llm]
saber findings [--severity high --verdict true_positive]
saber triage <id>
saber fix [id...] [--no-pr]
saber report --format sarif|html|ocsf|cyclonedx
saber dashboard
saber mcp --target <t>|--all    # read-only results for other apps
saber tools list|update|verify
saber doctor                     # what can and cannot run on this machine
saber skill install --agent claude|codex|opencode
```

`--json` on every command, data on stdout, logs on stderr. Exit codes: 0 clean, 1 error, 2 findings at or above threshold, 3 scope denied, 4 incomplete coverage.

## 9. Skills

`saber-scan`, `saber-triage`, `saber-fix`, `saber-threat-model` (wraps grill-threat-model). Each is a `SKILL.md` that drives the CLI, so the logic lives in one place. Skills do not pre-approve intrusive commands.

### 9.1 MCP server

Built. `saber mcp` serves stored results over stdio only, so there is no listener to authenticate. It opens the database read-only, has no tool that scans, fixes or writes, so it cannot change scope, and shows only targets named with `--target` unless given `--all`. It is written against the protocol directly, to keep the CLI free of runtime dependencies, and supports both the per-request revision (2026-07-28) and the `initialize` ones. See `MCP.md`.

## 10. Dashboard

Next.js, reading through `core`. Started by `saber dashboard`.

- Opens on what to fix in the repository it was started from: the latest scan of that directory, or of a parent up to the repository root. Findings with one remedy are one action (`lib/actions.ts`). What is left out is counted and linked, and known-exploited or malicious packages are never left out for being minor. Other targets are at `/runs`.
- Views: overview by domain, **coverage** (what did not run), finding list and detail with evidence and verdict, assets, runs, fix and PR status.
- Speed: server-side filtering and pagination, indexed SQLite, virtualized lists.
- Safety: binds to 127.0.0.1, per-launch token, Host and Origin checks against DNS rebinding, findings rendered as text, no remote images or fonts.
- It reads and triages. Starting intrusive scans stays in the CLI for the first version.

## 11. Proposed build order

All phases were requested, so each milestone ends in something you can run.

| # | Milestone | Done when |
|---|---|---|
| 1 | Skeleton: schema, store, runner, lockfile, `plan`, `scan` for source (SAST, SCA, secrets, IaC) | Results on a known-vulnerable repo, with coverage report |
| 2 | Triage with Claude backend and eval set | Measured true-finding retention and noise reduction |
| 3 | Dashboard | Browse and filter real runs |
| 4 | Fix PRs and skills | A verified draft PR on a test repo |
| 5 | Images, CI pipelines, artifacts, model files | Each target type runs end to end |
| 6 | Web/API: Noir, ZAP, nuclei, Schemathesis, recon, takeover, behind the scope gate | Scoped run against a local vulnerable app |
| 7 | Cloud and Kubernetes | Read-only scan of a test account |
| 8 | AI targets, pentest engines, signing, runtime | Each behind its own opt-in |

## 12. Known gaps against Aikido and Wiz

Open-source tools do not cover these well, and Saber will not claim to: data security posture, effective cloud permissions across providers, rich cross-cloud attack paths, agentless VM scanning, managed runtime rules and response, curated vendor threat intelligence, multi-user access control and compliance attestations.

## 13. Questions for you

1. API key or subscription login for the LLM?
2. May code snippets go to a hosted model? If not, a local backend moves up the order.
3. Apache-2.0 or MIT?
4. Which cloud do you use first?
5. Which "Artex" did you mean?
