---
id: TM-010
title: A host agent using the skill bypasses Saber's approvals
severity: high
stride: Elevation of privilege
status: draft
response: unset
mitigation-state: non-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# A host agent using the skill bypasses Saber's approvals

## Summary

Saber is launched as a skill. The host agent, itself exposed to injection, passes approval flags, edits the scope file or runs scanners directly.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-3 |
| Entry point | EP-1 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

_No verified controls. Saber is not built._

## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Intrusive approval needs an interactive terminal confirmation | | none |
| 2 | Skills pre-approve read-only commands only | | none |
| 3 | Document that Saber cannot constrain a host agent with full shell access; sandbox the host | | none |

## Residual risk

The full scenario applies until the actions are implemented and verified.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
