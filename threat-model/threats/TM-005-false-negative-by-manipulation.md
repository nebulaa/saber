---
id: TM-005
title: Triage is manipulated into dismissing a real vulnerability
severity: high
stride: Tampering
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Triage is manipulated into dismissing a real vulnerability

## Summary

Code with a fake sanitizer name or a reassuring comment makes the judge mark a true finding as false positive, so it ships.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-2 |
| Entry point | EP-2 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

| Control | Addresses threat? | Evidence |
|---|---|---|
| Context includes called function bodies; citations are checked; unresolved symbols and critical findings block dismissal. No measured eval set yet | partial | `packages/agent/context.ts`, `packages/agent/triage.ts` |


## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Include bodies of called functions in context | | none |
| 2 | Check cited evidence in code; unresolved symbols give needs_review | | none |
| 3 | Never delete; never auto-close critical or secret findings | | none |
| 4 | Track true-finding retention per model | | none |

## Residual risk

The controls above reduce but do not remove the scenario.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
| 2026-12-26 | Milestone 1 controls verified in code; partially-mitigated |
