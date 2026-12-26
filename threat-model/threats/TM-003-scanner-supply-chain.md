---
id: TM-003
title: Compromised scanner image or rules steals credentials
severity: critical
stride: Tampering
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Compromised scanner image or rules steals credentials

## Summary

An upstream release is hijacked, as happened to Trivy in March 2026 (CVE-2026-33634). Saber pulls it and runs it next to source and credentials.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-1 |
| Entry point | EP-4 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

| Control | Addresses threat? | Evidence |
|---|---|---|
| Images pinned by digest, binary by SHA-256, rules by commit; no pull at scan time. Signatures are not verified | partial | `saber.lock.json`, `packages/core/lock.ts` |


## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Pin every image by digest in saber.lock | | none |
| 2 | Verify signatures where published | | none |
| 3 | Upgrades are explicit and reviewable | | none |
| 4 | Give each tool only the credentials and network it declares | | none |
| 5 | Pin rules and templates; disable tool self-update | | none |

## Residual risk

The controls above reduce but do not remove the scenario.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
| 2026-12-26 | Milestone 1 controls verified in code; partially-mitigated |
