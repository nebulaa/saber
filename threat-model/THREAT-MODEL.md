# Threat Model — Saber

## Metadata

| Field | Value |
|---|---|
| Version | 1 |
| Architecture baseline | `docs/ARCHITECTURE.md` draft of 2026-12-26 (no commits yet) |
| Last full review | not yet reviewed |
| In-scope | CLI, runner, scanners, agents, store, dashboard, skills, fix PRs |
| Out of scope | Security of the LLM provider and git host; vulnerabilities in scanned targets |

## Risk profile

| Factor | Assessment |
|---|---|
| Exposure | Local tool; sends traffic to remote targets |
| Sensitive data | Source code, secrets, cloud credentials, findings |
| Compliance | Unknown (provisional: none) |
| Overall sensitivity | critical |

## System assumptions

- Open-source project; each user runs it on their own machine; no hosted or multi-user server.
- Docker is available.
- The operator is not malicious; scanned content may be.

**Provisional** assumptions (unconfirmed): all of the above, and compliance.

## Session

| Field | Value |
|---|---|
| Status | `paused` |
| Last reviewed | none |
| Next threat | TM-001 |

### Open questions

- Confirm scope and assumptions (skill Phase 1).

## Threat index

| ID | Title | Severity | STRIDE | Response | Implementation |
|---|---|---|---|---|---|
| [TM-001](./threats/TM-001-prompt-injection-agent.md) | Hostile content steers the agent into harmful actions | Critical | Elevation of privilege | Unset (mitigate recommended) | partially-mitigated |
| [TM-002](./threats/TM-002-repo-config-code-execution.md) | Scanning a repo executes code from that repo | Critical | Elevation of privilege | Unset (mitigate recommended) | partially-mitigated |
| [TM-003](./threats/TM-003-scanner-supply-chain.md) | Compromised scanner image or rules steals credentials | Critical | Tampering | Unset (mitigate recommended) | partially-mitigated |
| [TM-004](./threats/TM-004-out-of-scope-attack.md) | Active testing hits a system the operator may not test | Critical | Denial of service | Unset (mitigate recommended) | non-mitigated |
| [TM-005](./threats/TM-005-false-negative-by-manipulation.md) | Triage is manipulated into dismissing a real vulnerability | High | Tampering | Unset (mitigate recommended) | partially-mitigated |
| [TM-006](./threats/TM-006-data-leak-to-external-services.md) | Code, secrets or findings leave the machine unexpectedly | High | Information disclosure | Unset (mitigate recommended) | partially-mitigated |
| [TM-007](./threats/TM-007-credential-exposure.md) | Credentials leak through arguments, logs, reports or containers | High | Information disclosure | Unset (mitigate recommended) | partially-mitigated |
| [TM-008](./threats/TM-008-dashboard-web-attacks.md) | A web page or hostile finding attacks the local dashboard | High | Information disclosure | Unset (mitigate recommended) | non-mitigated |
| [TM-009](./threats/TM-009-malicious-fix-pr.md) | A fix PR introduces a vulnerability or backdoor | High | Tampering | Unset (mitigate recommended) | non-mitigated |
| [TM-010](./threats/TM-010-host-agent-bypasses-gates.md) | A host agent using the skill bypasses Saber's approvals | High | Elevation of privilege | Unset (mitigate recommended) | non-mitigated |
| [TM-011](./threats/TM-011-parser-and-resource-abuse.md) | Hostile input crashes or exhausts scanners and parsers | Medium | Denial of service | Unset (mitigate recommended) | partially-mitigated |
| [TM-012](./threats/TM-012-no-audit-trail.md) | No reliable record of what was tested and approved | Medium | Repudiation | Unset (mitigate recommended) | partially-mitigated |
| [TM-013](./threats/TM-013-saber-project-supply-chain.md) | Saber's own repo or release is compromised | Critical | Tampering | Unset (mitigate recommended) | non-mitigated |
| [TM-014](./threats/TM-014-mcp-results-exposure.md) | A connected app is steered by findings or reads more than intended | High | Information disclosure | Unset (mitigate recommended) | partially-mitigated |

## Summary

| Severity | Total | Non-mitigated | Partial | Full | Response open |
|---|---|---|---|---|---|
| Critical | 5 | 2 | 3 | 0 | 0 |
| High | 7 | 3 | 4 | 0 | 0 |
| Medium | 2 | 0 | 2 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Informational | 0 | 0 | 0 | 0 | 0 |

### Residual risk (stakeholder view)

Source scanning and triage are built; several threats are partly mitigated and none fully. Dashboard, fix PRs and active testing do not exist yet. The main risks are that Saber reads hostile content with an LLM, runs third-party tools next to credentials, and can send attack traffic.

## Version history

| Version | Date | Reason |
|---|---|---|
| 1 | 2026-12-26 | Initial draft from design |
