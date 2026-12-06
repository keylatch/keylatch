#!/usr/bin/env bash
# The e2e-devtools feature of the desktop app opens the WebView2 DevTools port, which lets
# any local program drive the window. Only the desktop end-to-end test may build with it.
# This check fails when it could reach a shipped build:
#   - a workflow other than onboarding-e2e-desktop.yml names the feature;
#   - the release or desktop installer workflow builds with --all-features;
#   - src-tauri/Cargo.toml makes it, or any other e2e-* or test-* feature, a default feature
#     (single-line or multi-line default list);
#   - with --binary, the built app contains the remote debugging port flag.
#
# Usage: bash release-checks/e2e-devtools-unshipped.sh [repository root] [--binary <app binary>]
# Exit:  0 when the feature stays in the test build, 1 otherwise.
set -euo pipefail

root=""
binary=""
while (($#)); do
  case "$1" in
    --binary) binary="${2:?--binary needs a path}"; shift 2 ;;
    -*) echo "usage: $0 [repository root] [--binary app]" >&2; exit 2 ;;
    *) root="$1"; shift ;;
  esac
done
root="${root:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
workflows="$root/.github/workflows"
feature=e2e-devtools
allowed=onboarding-e2e-desktop.yml
problems=()

[[ -d $workflows ]] || { echo "e2e-devtools-unshipped: no workflows at $workflows" >&2; exit 1; }

for f in "$workflows"/*.yml "$workflows"/*.yaml; do
  [[ -f $f ]] || continue
  [[ $(basename "$f") == "$allowed" ]] && continue
  # The feature name on its own, not as the start of a longer name such as this check's.
  if grep -E -- "$feature([^-[:alnum:]_]|\$)" "$f" >/dev/null; then
    problems+=("$(basename "$f") names $feature: only $allowed may build with it")
  fi
done

for shipped in release.yml desktop-installers.yml; do
  f="$workflows/$shipped"
  [[ -f $f ]] || continue
  if grep -n -- "--all-features" "$f" >/dev/null; then
    problems+=("$shipped builds with --all-features, which includes $feature")
  fi
done

cargo="$root/src-tauri/Cargo.toml"
if [[ -f $cargo ]]; then
  default=$(awk '
    /^\[/ { infeat = ($0 == "[features]"); indef = 0 }
    infeat && /^[[:space:]]*default[[:space:]]*=/ { indef = 1 }
    indef { print; if ($0 ~ /\]/) indef = 0 }
  ' "$cargo")
  if grep -Eq '"(e2e|test)-[^"]*"' <<<"$default"; then
    problems+=("src-tauri/Cargo.toml enables a test feature by default, so every build has it")
  fi
fi

if [[ -n $binary ]]; then
  if [[ ! -f $binary ]]; then
    problems+=("$binary not found")
  elif grep -aq 'remote-debugging-port' "$binary"; then
    problems+=("$binary contains the remote debugging port flag; it was built with a test feature")
  fi
fi

if ((${#problems[@]})); then
  for p in "${problems[@]}"; do echo "FAIL: e2e-devtools-unshipped: $p" >&2; done
  exit 1
fi
echo "PASS: e2e-devtools-unshipped: only $allowed builds with $feature"
