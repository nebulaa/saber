#!/usr/bin/env bash
# Decide whether code scanning can accept a SARIF file. Prints nothing from the
# pull request. Writes only upload=true or upload=false.
set -euo pipefail

upload=false
case "${UPLOAD_SARIF:-auto}" in
  auto|true|false) ;;
  *) echo "error: upload-sarif must be auto, true or false" >&2; exit 1 ;;
esac

if [[ "${UPLOAD_SARIF:-auto}" == "false" ]]; then
  echo "upload-sarif is false; not uploading to code scanning" >&2
# Unknown visibility counts as private.
elif [[ "${UPLOAD_SARIF:-auto}" == "auto" && "${REPO_PRIVATE:-}" != "false" ]]; then
  echo "private repository: not uploading to code scanning. If it is enabled here, set upload-sarif: true. The check still fails on findings." >&2
elif [[ -f "${SARIF:-}" ]]; then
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
