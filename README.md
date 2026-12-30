<div align="center">
  <img src="assets/logo.svg" alt="Saber logo: a saber-toothed cat" width="160" />
  <h1>Saber</h1>
  <p><strong>Deterministic scanners find it. Your model judges it. You merge the fix.</strong></p>
  <p>An open-source security suite for your terminal, covering code, dependencies, containers, web apps, models, agent skills and more.</p>
  <p>
    <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-f08c00" /></a>
    <img alt="Node 24+" src="https://img.shields.io/badge/node-24%2B-fab005" />
    <img alt="Status: 0.1, early" src="https://img.shields.io/badge/status-0.1%20early-d9480f" />
  </p>
  <p>
    <a href="#quick-start"><strong>Quick start</strong></a> ·
    <a href="#what-it-scans">Targets</a> ·
    <a href="#how-it-works">How it works</a> ·
    <a href="docs/BENCHMARK.md">Benchmark</a> ·
    <a href="#agent-skills">Agent skills</a>
  </p>
  <img src="assets/dashboard.png" alt="Saber's dashboard for a demo app: what to fix, sorted into packages to upgrade, code to change and pipelines to harden" width="900" />
</div>

## Why Saber

Scanners are thorough and noisy. Models read code well but are not repeatable. Saber keeps the two apart:

- **Same input, same plan.** Which tools run, at which pinned versions, is decided by code, never by a model.
- **Silence is not safety.** Every scan ends with a coverage report. A tool that failed, timed out or was skipped is shown, and the exit code says so.
- **The model is on a short lead.** It gets no tools. A dismissal only stands if the lines it cites exist, and nothing is ever deleted.
- **Fixes are checked.** `saber fix` rescans, rolls back what it cannot confirm, and works in a separate clone, so your working copy is never written to. Nothing is pushed until you type `yes`.
- **Targets are treated as hostile.** Scanners run in containers, and a scanned project cannot configure or silence them.

## Quick start

You need Linux x86-64, Node 24+, Docker and git. Triage, review and model-written fixes also need [OpenCode](https://opencode.ai) with a model connected.

```sh
git clone https://github.com/nebulaa/saber && cd saber
./install.sh                # puts `saber` on your PATH, pulls pinned scanners and rules (several GB)
saber scan ./your-app       # scans, has the model judge the findings, opens the dashboard
saber fix                   # fixes in a separate clone, then raises a draft pull request
```

`./install.sh --skip-tools` leaves the scanners out; `saber tools pull` gets them later.

At a terminal, `saber scan` goes on to triage source findings, which sends code to your model, and then opens the dashboard until you press Ctrl+C. `--no-llm` or `--offline` skips triage, and `--scan-only` skips both. Scripts, CI jobs, `--json` and baseline scans only scan.

`saber fix` raises its pull request with the [GitHub CLI](https://cli.github.com), against the branch you scanned if it is on `origin`, or else the default branch. The scanned commit has to be on `origin` already. Without a terminal, with `--no-pr` or with `--offline`, the fix stays on a branch in the clone and Saber prints the `git fetch` command for it.

`saber triage` and `saber dashboard` do each step on its own. The dashboard is local only, read-only and token protected.

## What it scans

| Target | Command | Tools | State |
|---|---|---|---|
| Source code, secrets, dependencies, IaC, CI | `saber scan ./app` | Opengrep, Bandit, Kingfisher, OSV-Scanner, Syft, Checkov, Hadolint, zizmor | tested |
| Model files, agent skills, MCP config | part of a source scan | ModelAudit, SkillSpector | tested on samples |
| Container image | `saber scan image:alpine:3.20` | Grype, Syft, Kingfisher | tested on small images |
| Web app and API | `saber scan https://… --scope scope.json` | Noir, ZAP, Nuclei, Schemathesis | tested on a sample app |
| LLM endpoint | `saber scan llm:https://…/v1 --scope scope.json` | garak | **experimental**: mock only |
| Kubernetes | `saber scan k8s:<context>` | Kubescape | **experimental**: local test cluster only |
| Cloud account | `saber scan cloud:aws` | Prowler | **experimental**: never run with real credentials |

> **Only scan code and systems you own or are authorized to test.**

### Testing a live system

Web and LLM targets need a scope file that you write, kept outside the scanned code:

```json
{
  "authorization": "My staging app; I am allowed to test it",
  "allow": ["staging.example.com"],
  "intrusive": false,
  "rateLimit": 10
}
```

`intrusive: true` sends attacks. Use it only where that is acceptable. Add `--source ./app` to discover endpoints from the code. LLM endpoints read `SABER_LLM_API_KEY` and, optionally, `SABER_LLM_MODEL`.

## How it works

```mermaid
flowchart LR
  T[Target] --> P[Plan<br/>pinned and deterministic]
  P --> S[Scanners<br/>in containers]
  S --> M[Merge and rank]
  M --> C[Findings + coverage]
  C --> A[Triage and review<br/>optional model]
  A --> F[Fix, rescan, draft PR]
  C --> D[Local dashboard]
```

## Commands

| Command | Does |
|---|---|
| `saber plan <target>` | shows what would run |
| `saber scan <target>` | runs the scanners; at a terminal, then triages and opens the dashboard |
| `saber findings` | lists results |
| `saber triage` | the model judges findings |
| `saber review` | the model looks for logic flaws, such as missing authorization |
| `saber fix [id…]` | fixes findings, then opens a draft PR on the same repository after you type `yes`; `--no-pr` keeps the fix local |
| `saber dashboard [dir]` | what to fix in this repository, in a local web UI |
| `saber accept <id> --reason …` | records a risk decision (`--expires`, `--false-positive`); `saber revoke` undoes it |
| `saber baseline` | marks a run's findings as known, for `scan --new-only` |
| `saber report` | HTML report to hand to a customer or auditor |
| `saber sbom` | CycloneDX list of components |
| `saber export sarif\|vex` | SARIF for code scanning, or CycloneDX VEX |
| `saber mcp` | serves results to other apps over [MCP](docs/MCP.md), read-only |
| `saber doctor` | checks what can run here |

Exit codes: `0` clean, `1` error, `2` findings at or above `--fail-on`, `4` incomplete coverage.

## Gate pull requests

[`action.yml`](action.yml) scans the base and head of a pull request and fails only on new findings. The baseline comes from the base commit, so the change under test cannot supply it. Setup is in [`docs/CI.md`](docs/CI.md).

Locally, `saber baseline` then `saber scan ./app --new-only` does the same. Known-exploited and known-malicious packages fail even when they are in the baseline or below `--fail-on`; only `saber accept` excuses them. If the known-exploited list cannot be loaded or is over a week old, a scan with dependency findings reports incomplete coverage.

## Evidence for audits and customers

Each scan keeps its SBOM and ranks advisories by CISA's known-exploited list and EPSS. Decisions record who accepted what, why and until when. `saber report`, `saber sbom` and `saber export vex` turn that into files you can hand over. This is evidence from automated scanning. It does not make you compliant with SOC 2, ISO 27001 or the EU Cyber Resilience Act, and it is not a penetration test.

Scans also flag copyleft and non-commercial dependency licences. Many lockfiles record no licence; those packages are listed as not covered. `--license-policy <file>` changes what is flagged.

## Accuracy

Measured on held-out halves of the OWASP Benchmark, findings at medium and above, before any triage:

| | Recall | False-positive rate |
|---|---|---|
| Java | 90% | 15% |
| Python | 82% | 22% |

These are public benchmarks, and models have likely seen them in training. Expect worse on your own code. Method and caveats are in [`docs/BENCHMARK.md`](docs/BENCHMARK.md). Saber should not be your only security check.

## Use the results in other apps

`saber mcp` is a local [MCP](https://modelcontextprotocol.io) server, so a coding agent or chat app can ask about your findings and coverage. It is read-only, runs over stdio with no open port, and shares only the targets you name.

```sh
claude mcp add saber -- saber mcp --target "$PWD"
```

The app sends what it reads to its model. Setup for other apps and the security limits are in [`docs/MCP.md`](docs/MCP.md).

## Agent skills

Two skills let your coding agent drive the CLI:

| Skill | Use |
|---|---|
| [`saber`](skills/saber/SKILL.md) | scan a target, then triage or fix when you ask |
| [`saber-release`](skills/saber-release/SKILL.md) | pre-release gate: scan, fix, rescan, and end in pass, fail or incomplete |

```sh
for s in saber saber-release; do
  ln -s "$PWD/skills/$s" ~/.claude/skills/$s   # Claude Code, OpenCode
  ln -s "$PWD/skills/$s" ~/.agents/skills/$s   # Codex, OpenCode
done
```

Then ask: *"Scan this repository with Saber and tell me what was not covered."* Or, as a step in a release loop: *"Run the tests, then `/saber-release`; do not tag unless both pass."*

An unattended run needs permission for the commands the loop uses, including your tests. In Claude Code, for example:

```sh
claude -p "/saber-release . You may change code." \
  --permission-mode acceptEdits \
  --allowedTools "Bash(saber scan:*)" "Bash(saber doctor)" "Bash(npm test)"
```

Do not allow `Bash(saber:*)`: it includes `saber accept` and `saber baseline`, which make later scans pass. Upgrading dependencies also needs your package manager, such as `Bash(npm install --ignore-scripts:*)`.

The skill tells the agent not to accept, baseline or suppress findings to get a pass, but an agent can ignore instructions. Where a release must not ship on a failure, also run `saber scan . --scan-only` as its own step in CI, out of the agent's reach, and check the exit code.

## What leaves your machine

- `scan`: package names and versions go to api.osv.dev; vulnerability data, the known-exploited list, EPSS scores and Kubescape policies are downloaded. `--offline` skips tools that need the network.
- `triage`, and `scan` at a terminal: code around each finding, and functions it calls, go to your model. `scan --no-llm` avoids that.
- `review`: source files that handle input or access control go to your model, up to `--limit` chunks.
- `fix`: each file being fixed goes to your model in full. `--no-llm` avoids that.
- `mcp`: Saber sends nothing, but the app you connect usually sends what it reads to its model.
- Secret findings are not sent, and secrets are redacted on a best-effort basis. OpenCode keeps model sessions in its local database.

## Known limits

- A source scan skips git history, `node_modules` and virtualenvs. A skipped virtualenv makes the exit code 4 unless you pass `--skip-venv`.
- Web scans do not log in, and each tool stops after 10 minutes.
- The scope `rateLimit` is not applied to garak.
- Kubernetes API servers on `127.0.0.1` (kind, k3d) and kubeconfigs that call a login plugin do not work.
- Prowler runs only for user id 1000, and Azure only with service principal variables.
- Test, example, vendored and built code (`dist`, `.next` and similar) is ranked "low", not hidden. Dependency advisories found under vendored or built directories keep their rank, because that is often what gets deployed.
- Development dependencies in `uv.lock` are not ranked down, because OSV-Scanner does not mark them.
- Developed on WSL2 with Docker Desktop. The image vulnerability database takes about 4 GB.

## Project

- [Design](docs/ARCHITECTURE.md) · [MCP server](docs/MCP.md) · [Threat model](threat-model/) · [Launch checklist](docs/LAUNCH.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Third-party tools](THIRD-PARTY.md)

Licensed under [Apache-2.0](LICENSE).
