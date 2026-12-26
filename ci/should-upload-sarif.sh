#!/usr/bin/env bash
# Decide whether code scanning can accept a SARIF file. Prints nothing from the
# pull request. Writes only upload=true or upload=false.
set -euo pipefail

upload=false
if [[ -f "${SARIF:-}" ]]; then
  if [[ "${EVENT_NAME:-}" != "pull_request" || "${HEAD_REPO:-}" == "${THIS_REPO:-}" ]]; then
    upload=true
  else
    echo "fork pull request: not uploading SARIF. The token cannot write security events. Findings still fail this check." >&2
  fi
else
  echo "no SARIF file; skipping code scanning upload" >&2
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'upload=%s\n' "$upload" >> "$GITHUB_OUTPUT"
fi
