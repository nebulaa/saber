---
id: TM-012
title: No reliable record of what was tested and approved
severity: medium
stride: Repudiation
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# No reliable record of what was tested and approved

## Summary

After an incident nobody can show what Saber sent, which tools ran, who authorized it or why a finding was suppressed.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-3, TB-4 |
| Entry point | EP-1 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

| Control | Addresses threat? | Evidence |
|---|---|---|
| Each run stores plan and tool status; verdicts are appended with model and prompt version. No tamper protection or tool digests per run | partial | `packages/core/store.ts` |


## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Append-only run log with plan hash, tool digests, scope file hash and approvals | | none |
| 2 | Record model, prompt version and reason for every verdict | | none |

## Residual risk

The controls above reduce but do not remove the scenario.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
| 2026-12-26 | Milestone 1 controls verified in code; partially-mitigated |
