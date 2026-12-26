# System Model

## Scope

Saber as designed in `docs/ARCHITECTURE.md`. Source scanning and triage are built; verified controls are recorded per threat. Controls in the tables below include unbuilt ones.

## Assets

| Asset | Type | Sensitivity | Location / store |
|---|---|---|---|
| Cloud, registry, cluster and git credentials | Secret | Critical | User environment, passed to some tools |
| LLM API key | Secret | High | User environment |
| Scanned source and artifacts | Data | High | User filesystem |
| Findings, evidence, captured requests | Data | High | Local SQLite and report files |
| Scope and suppression policy | Config | Critical | User config directory |
| Operator's host and network | System | Critical | Where Saber runs |
| Targets and third parties | System | Critical | Anything reachable from the runner |

## Interactors

| Interactor | Trust level | Notes |
|---|---|---|
| Operator | Privileged | Runs the CLI and dashboard |
| Scanned repo, artifact or image | Untrusted | May be written by an attacker |
| Scanned live target | Untrusted | Controls response content |
| Scanner images and vulnerability feeds | Semi-trusted | Upstream supply chain |
| LLM provider | Semi-trusted | Receives code and finding context |
| Contributors to the Saber repo | Untrusted until reviewed | Can change adapters and pinned images |
| Web pages open in the operator's browser | Untrusted | Can send requests to localhost |

## Components

| Component | Role |
|---|---|
| CLI / skills | Entry point; a host agent may call it |
| Planner and scope gate | Chooses tools and enforces authorization |
| Runner | Starts containers and local tools |
| Normalizer and store | Parses hostile output, persists findings |
| Triage agent | Reads hostile data, no tools |
| Fix agent | Edits a worktree, opens PRs |
| Pentest engines | Active testing, opt-in |
| Dashboard | Local web UI |

## Trust boundaries

| Boundary | Separates | Proposed controls |
|---|---|---|
| TB-1 Target content to runner | Hostile files from host | Read-only mounts, no network, non-root |
| TB-2 Tool output to agent | Hostile text from reasoning | Tool-less judge, strict schema |
| TB-3 Agent to actions | Model output from git and network | Scope gate in code, user confirmation |
| TB-4 Runner to network | Scans from unintended hosts | Scope allowlist, egress rules |
| TB-5 Machine to external services | Private data from third parties | Redaction, offline mode, telemetry off |
| TB-6 Browser to dashboard | Web pages from local API | Loopback, token, Host check |

## Entry points

| ID | Entry | Auth |
|---|---|---|
| EP-1 | CLI arguments, including from a host agent | OS user |
| EP-2 | Files in the scanned target | None |
| EP-3 | Responses from live targets | None |
| EP-4 | Tool images, templates, rules, feeds | Digest or none |
| EP-5 | Dashboard HTTP | Per-launch token (proposed) |

## Exit points

| ID | Exit | Data leaving |
|---|---|---|
| XP-1 | LLM API | Code snippets, finding context |
| XP-2 | Scan traffic | Requests, payloads, test credentials |
| XP-3 | Git host | Branches, PR text |
| XP-4 | Tool lookups and telemetry | Package lists, target names |
| XP-5 | Public transparency logs | Signer identity on keyless signing |

## Data flow diagram

```mermaid
flowchart LR
  Op([Operator]) --> CLI
  Repo[(Untrusted target)] -->|TB-1| Run[Runner]
  CLI --> Gate[Scope gate] --> Run
  Run -->|TB-4| Net[Live targets]
  Run -->|TB-2| Judge[Triage agent]
  Judge --> Store[(Findings)]
  Judge -->|TB-3| Fix[Fix agent] --> Git[Git host]
  Judge -->|TB-5| LLM[LLM API]
  Store --> Dash[Dashboard]
  Browser([Browser]) -->|TB-6| Dash
```
