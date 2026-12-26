---
id: TM-007
title: Credentials leak through arguments, logs, reports or containers
severity: high
stride: Information disclosure
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Credentials leak through arguments, logs, reports or containers

## Summary

Tokens appear in process lists, saved requests or HAR files, or a tool receives an admin credential it does not need.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-1 |
| Entry point | EP-1 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

| Control | Addresses threat? | Evidence |
|---|---|---|
| Raw output and snapshot deleted after each scan; password values removed from titles; data directory is mode 700 | partial | `packages/core/scan.ts`, `packages/tools/index.ts` |


## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Pass secrets by env or file, never argv | | none |
| 2 | Redact before storing evidence | | none |
| 3 | Require and document read-only roles | | none |
| 4 | Restrictive file permissions on the store | | none |

## Residual risk

The controls above reduce but do not remove the scenario.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
| 2026-12-26 | Milestone 1 controls verified in code; partially-mitigated |
