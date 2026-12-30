#!/usr/bin/env bash
# Installs Saber from this checkout: dependencies, the `saber` command, the
# dashboard and the pinned scanners. Safe to run again, for example after a pull.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: ./install.sh [--skip-tools]

  --skip-tools   do not download the scanners (several GB); run `saber tools pull` later
  -h, --help     show this help
USAGE
}

fail() {
  echo "error: $*" >&2
  exit 1
}

step() { printf '\n==> %s\n' "$*"; }

tools=true
for arg in "$@"; do
  case "$arg" in
    --skip-tools) tools=false ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; fail "unknown option: $arg" ;;
  esac
done

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd -- "$root"

[[ "$(uname -s)/$(uname -m)" == "Linux/x86_64" ]] || fail "Saber needs Linux x86-64"
for cmd in git node npm; do
  command -v "$cmd" >/dev/null || fail "$cmd is not installed"
done
node -e 'if (Number(process.versions.node.split(".")[0]) < 24) process.exit(1)' \
  || fail "Node 24 or newer is required, found $(node --version)"
if $tools; then
  docker info >/dev/null 2>&1 \
    || fail "Docker is not running, or you may not use it. Fix that, or pass --skip-tools"
fi

# `npm link` writes here. Finding out now beats failing halfway, or needing sudo.
prefix="$(npm prefix -g)"
target="$prefix/lib/node_modules"
while [[ ! -e "$target" ]]; do target="$(dirname -- "$target")"; done
[[ -w "$target" ]] || fail "npm cannot write to $prefix. Use a Node version manager, or run:
  npm config set prefix ~/.local"

step "Installing dependencies"
npm ci

step "Linking the saber command"
npm link

step "Installing the dashboard"
npm ci --prefix apps/dashboard

if $tools; then
  step "Downloading the pinned scanners (several GB)"
  node packages/cli/saber.ts tools pull
fi

step "Saber is installed"
$tools || echo "Before the first scan, run: saber tools pull"
[[ "$(readlink -f -- "$(command -v saber || true)")" == "$root/packages/cli/saber.ts" ]] \
  || echo "Your shell does not find this saber. Put this first on your PATH: $prefix/bin"
echo "Check the setup with: saber doctor"
echo "Scan a project with:  saber scan ./your-app"
