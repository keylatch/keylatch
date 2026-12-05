#!/usr/bin/env bash
# The e2e-devtools feature of the desktop app opens the WebView2 DevTools port, which lets
# any local program drive the window. Only the desktop end-to-end test may build with it.
# This check fails when it could reach a shipped build:
#   - a workflow other than onboarding-e2e-desktop.yml names the feature;
#   - the release or desktop installer workflow builds with --all-features;
#   - src-tauri/Cargo.toml makes it a default feature.
#
# Usage: bash release-checks/e2e-devtools-unshipped.sh [repository root]
# Exit:  0 when the feature stays in the test build, 1 otherwise.
set -euo pipefail

root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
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
if [[ -f $cargo ]] && grep -E '^[[:space:]]*default[[:space:]]*=' "$cargo" | grep -q -- "\"$feature\""; then
  problems+=("src-tauri/Cargo.toml makes $feature a default feature, so every build has it")
fi

if ((${#problems[@]})); then
  for p in "${problems[@]}"; do echo "FAIL: e2e-devtools-unshipped: $p" >&2; done
  exit 1
fi
echo "PASS: e2e-devtools-unshipped: only $allowed builds with $feature"
