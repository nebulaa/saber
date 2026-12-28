#!/usr/bin/env bash
# Pull-request gate.
#
# The baseline is produced by scanning the base commit in a directory under
# $RUNNER_TEMP, then passed to `saber scan --baseline`. It is never read from
# the tree under test. A base scan that errors (1) or has incomplete coverage
# (4) does not become a baseline: an empty or partial one would change which
# findings fail the head, without saying the comparison is missing.
set -euo pipefail
IFS=$' \t\n'

fail() {
  echo "error: $*" >&2
  exit 1
}

root="${GITHUB_ACTION_PATH:-${SABER_ROOT:-}}"
[[ -n "$root" ]] || fail "SABER_ROOT is unset"
[[ -f "$root/packages/cli/saber.ts" ]] || fail "saber CLI not found under $root"

command -v node >/dev/null || fail "node is not available"
command -v git >/dev/null || fail "git is not available"
command -v docker >/dev/null || fail "docker is not available"
node -e 'if (Number(process.versions.node.split(".")[0]) < 24) process.exit(1)' || fail "node 24 or newer is required"

saber() {
  node "$root/packages/cli/saber.ts" "$@"
}

is_true() { [[ "$1" == "true" ]]; }

: "${RUNNER_TEMP:=${TMPDIR:-/tmp}/saber-runner}"
mkdir -p "$RUNNER_TEMP"
[[ "$RUNNER_TEMP" == /* ]] || fail "RUNNER_TEMP must be absolute"

# --- inputs (already in the environment; never taken from the scanned tree) ---

case "${SABER_FAIL_ON:-high}" in
  critical|high|medium|low|info) ;;
  *) fail "fail-on must be critical, high, medium, low or info" ;;
esac

scan_args=(--fail-on "${SABER_FAIL_ON:-high}")
is_true "${SABER_OFFLINE:-false}" && scan_args+=(--offline)
is_true "${SABER_SKIP_VENV:-false}" && scan_args+=(--skip-venv)

head="${SABER_HEAD:-}"
if [[ -z "$head" ]]; then
  head="${GITHUB_WORKSPACE:-$PWD}"
elif [[ "$head" != /* ]]; then
  head="${GITHUB_WORKSPACE:-$PWD}/$head"
fi
[[ "$head" != *$'\n'* ]] || fail "head path contains a newline"
[[ -d "$head" ]] || fail "head directory does not exist"

# --- pull request: fetch the base commit outside the head tree ---

event="${SABER_EVENT_NAME:-}"
base_dir=""
baseline=""
if [[ "$event" == "pull_request" ]]; then
  sha="${SABER_BASE_SHA:-}"
  remote="${SABER_BASE_REMOTE:-}"
  [[ "$sha" =~ ^[0-9a-fA-F]{40}$ || "$sha" =~ ^[0-9a-fA-F]{64}$ ]] || fail "pull request has no base commit id; refusing to scan without a baseline"
  sha="${sha,,}"
  [[ -n "$remote" && "$remote" != -* && "$remote" != *$'\n'* && ! "$remote" =~ [[:space:]] ]] || fail "base remote is missing or not a single token"
  [[ "$remote" == https://* || "$remote" == /* ]] || fail "base remote must be an https URL or an absolute path"

  base_dir="$RUNNER_TEMP/saber-base"
  baseline="$RUNNER_TEMP/saber-baseline.json"
  rm -rf "$base_dir"
  rm -f "$baseline"
  mkdir -p "$base_dir"

  # Hooks and credential helpers from the runner or the commit must not run.
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
  git_c() { command git -c core.hooksPath=/dev/null -c safe.directory='*' -c advice.detachedHead=false "$@"; }

  askpass=""
  # Invoked from the EXIT trap, including when fetch fails.
  # shellcheck disable=SC2329
  cleanup_askpass() {
    if [[ -n "${askpass:-}" ]]; then rm -f "$askpass"; fi
  }
  trap cleanup_askpass EXIT
  if [[ "$remote" == https://* && -n "${GITHUB_TOKEN:-}" ]]; then
    askpass="$RUNNER_TEMP/saber-askpass"
    cat > "$askpass" << 'EOF'
#!/bin/sh
case "$1" in
  *Username*) printf '%s\n' x-access-token ;;
  *) printf '%s\n' "$GITHUB_TOKEN" ;;
esac
EOF
    chmod 700 "$askpass"
    export GIT_ASKPASS="$askpass"
  fi

  echo "fetching base $sha" >&2
  git_c -C "$base_dir" init -q
  git_c -C "$base_dir" remote add origin "$remote"
  if [[ "$remote" == /* ]]; then
    git_c -c protocol.file.allow=always -C "$base_dir" fetch --depth 1 origin "$sha"
  else
    git_c -C "$base_dir" fetch --depth 1 origin "$sha"
  fi
  git_c -C "$base_dir" checkout --detach FETCH_HEAD
  git_c -C "$base_dir" remote remove origin
  unset GIT_ASKPASS GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL GIT_TERMINAL_PROMPT
  rm -f "$askpass"

  got=$(git_c -C "$base_dir" rev-parse HEAD)
  [[ "$got" == "$sha" ]] || fail "base checkout is $got, not $sha"
  # -r does not follow symlinks. Credentials would be under .git, not in the tree.
  if [[ -n "${GITHUB_TOKEN:-}" ]] && grep -r -q -F -- "$GITHUB_TOKEN" "$base_dir/.git"; then
    rm -rf "$base_dir"
    fail "the base checkout contains the GitHub token; refusing to scan it"
  fi
fi

# --- tools, then a fresh database so a previous run's decisions cannot apply ---

pull_raw="${SABER_PULL_GROUPS:-core image ai}"
pull_raw="${pull_raw//,/ }"
groups=()
set -f
for g in $pull_raw; do
  case "$g" in
    core|image|web|ai|cloud) groups+=("$g") ;;
    *) fail "unknown pull group: $g (expected core, image, web, ai, cloud)" ;;
  esac
done
set +f
[[ ${#groups[@]} -gt 0 ]] || fail "no pull groups"

# The action sets SABER_ASSET_HOME, so a job-level variable cannot redirect the download.
asset_home="${SABER_ASSET_HOME:-$RUNNER_TEMP/saber-assets}"
[[ "$asset_home" == /* ]] || fail "SABER_ASSET_HOME must be absolute"
export SABER_HOME="$asset_home"
echo "pulling ${groups[*]}" >&2
saber tools pull "${groups[@]}"

scan_home="$RUNNER_TEMP/saber-scan"
rm -rf "$scan_home"
mkdir -m 700 "$scan_home"
[[ -d "$asset_home/assets" ]] || fail "scanners were not downloaded"
ln -s "$asset_home/assets" "$scan_home/assets"
export SABER_HOME="$scan_home"

# Decisions and stored baselines are keyed by the absolute target path. The file
# baseline is not, and fingerprints are relative paths, so the two directories match.
head_real=$(realpath "$head")
if [[ -n "$base_dir" ]]; then
  base_real=$(realpath "$base_dir")
  baseline_real=$(realpath -m "$baseline")
  [[ "$base_real" != "$head_real" && "$base_real" != "$head_real"/* && "$head_real" != "$base_real"/* ]] || fail "base and head trees overlap"
  [[ "$baseline_real" != "$head_real" && "$baseline_real" != "$head_real"/* ]] || fail "baseline path is inside the head tree"
fi

export_results() {
  local failed=0
  saber export sarif --out "$RUNNER_TEMP/saber.sarif" || failed=1
  saber report --out "$RUNNER_TEMP/saber-report.html" || failed=1
  # Syft does not run without a lockfile, so a source scan often has no SBOM.
  # Missing that file must not turn a clean scan into a failure; the artifact step ignores it.
  if ! saber sbom --out "$RUNNER_TEMP/saber-sbom.cdx.json"; then
    echo "warning: no SBOM written. The scan result is unchanged." >&2
  fi
  return "$failed"
}

finish() {
  local code="$1" exported="$2"
  if [[ "$code" -eq 4 ]] && is_true "${SABER_ALLOW_INCOMPLETE:-false}"; then
    echo "warning: coverage was incomplete (exit 4). allow-incomplete is set, so this job will not fail for that." >&2
    echo "warning: Saber returns 4 instead of 2 when coverage is incomplete, so findings at the threshold may also be present." >&2
    code=0
  fi
  if [[ "$exported" -ne 0 ]]; then
    echo "error: could not write the SARIF file, the HTML report or the SBOM" >&2
    [[ "$code" -eq 0 ]] && code=1
  fi
  exit "$code"
}

if [[ -n "$base_dir" ]]; then
  echo "scanning base commit in $base_real" >&2
  set +e
  saber scan "$base_real" "${scan_args[@]}"
  base_code=$?
  set -e
  if [[ "$base_code" -ne 0 && "$base_code" -ne 2 ]]; then
    echo "error: base scan exited $base_code." >&2
    echo "error: not writing a baseline. A failed or incomplete base scan must not become an empty or partial baseline; that would change the head result without saying the comparison is missing." >&2
    exit "$base_code"
  fi

  rm -f "$baseline"
  baseline_out=$(saber baseline --out "$baseline")
  printf '%s\n' "$baseline_out"
  if [[ "$baseline_out" == *"incomplete coverage"* ]]; then
    rm -f "$baseline"
    fail "baseline reported incomplete coverage; refusing to use it"
  fi
  [[ -s "$baseline" ]] || fail "baseline file was not written"
  if ! node "$root/ci/check-baseline.ts" "$baseline" "$head_real" "$base_code"; then
    rm -f "$baseline"
    exit 1
  fi

  echo "scanning head $head_real" >&2
  set +e
  saber scan "$head_real" --baseline "$baseline" "${scan_args[@]}"
  head_code=$?
  set -e
else
  echo "not a pull request; scanning $head_real with no baseline" >&2
  set +e
  saber scan "$head_real" "${scan_args[@]}"
  head_code=$?
  set -e
fi

exported=0
if [[ "$head_code" -eq 0 || "$head_code" -eq 2 || "$head_code" -eq 4 ]]; then
  export_results || exported=1
else
  echo "error: head scan exited $head_code; not exporting results (the last stored run may not be this scan)" >&2
fi
finish "$head_code" "$exported"
