---
id: TM-002
title: Scanning a repo executes code from that repo
severity: critical
stride: Elevation of privilege
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Scanning a repo executes code from that repo

## Summary

A repo ships agent hooks, .mcp.json, build scripts or scanner config. A coding agent or scanner loads them and runs attacker code on the operator's host.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-1 |
| Entry point | EP-2 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

| Control | Addresses threat? | Evidence |
|---|---|---|
| Scanners run from a snapshot without scanner config, with read-only source and no network | partial | `packages/core/files.ts`, `packages/core/runner.ts` |
| Judge runs in Saber's own directory, so target agent config is not loaded | partial | `packages/agent/opencode.ts` |


## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Never load repo agent config (claude -p --bare, --strict-mcp-config) | | none |
| 2 | No install or build step during static scans | | none |
| 3 | Scanners run in containers with read-only source and no network | | none |
| 4 | Ignore repo scanner config and ignore-files unless --trust-repo-config, and report them | | none |
| 5 | Never start a scanned MCP server on the host | | none |

## Residual risk

The controls above reduce but do not remove the scenario.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
| 2026-12-26 | Milestone 1 controls verified in code; partially-mitigated |
