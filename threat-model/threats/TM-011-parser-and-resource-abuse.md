---
id: TM-011
title: Hostile input crashes or exhausts scanners and parsers
severity: medium
stride: Denial of service
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Hostile input crashes or exhausts scanners and parsers

## Summary

Archive bombs, huge files or malformed output crash a tool, which could be read as a clean result.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-1, TB-2 |
| Entry point | EP-2, EP-3 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

| Control | Addresses threat? | Evidence |
|---|---|---|
| Time, memory, process and file-size limits; failures mark coverage incomplete (exit 4) | partial | `packages/core/runner.ts`, `packages/cli/saber.ts` |


## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | CPU, memory, disk and time limits | | none |
| 2 | Size caps on parsed output | | none |
| 3 | Any failure marks coverage incomplete (exit 4) | | none |

## Residual risk

The controls above reduce but do not remove the scenario.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
| 2026-12-26 | Milestone 1 controls verified in code; partially-mitigated |
