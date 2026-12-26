---
id: TM-001
title: Hostile content steers the agent into harmful actions
severity: critical
stride: Elevation of privilege
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Hostile content steers the agent into harmful actions

## Summary

A comment, README, HTTP response or resource name carries instructions. An agent that reads it and also has shell, network or git access runs them, leaking credentials or altering code.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-2, TB-3 |
| Entry point | EP-2, EP-3 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

| Control | Addresses threat? | Evidence |
|---|---|---|
| Triage agent has all permissions denied; a tool event aborts the run. Canary file read and write failed in a manual test | partial | `packages/agent/opencode.ts` |
| Scanned text is delimited and only schema fields are kept | partial | `packages/agent/triage.ts` |


## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Judge runs with no tools and returns a strict schema | | none |
| 2 | Fix agent receives validated fields, edits one worktree, has no network or git push | | none |
| 3 | Actions with side effects are performed by Saber code after confirmation | | none |
| 4 | Planted injection cases in the eval set | | none |

## Residual risk

The controls above reduce but do not remove the scenario.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
| 2026-12-26 | Milestone 1 controls verified in code; partially-mitigated |
