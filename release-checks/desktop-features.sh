#!/usr/bin/env bash
# Fails when a desktop test feature would ship.
#
#   desktop-features.sh [--manifest src-tauri/Cargo.toml] [--binary <app binary>]
#
# The manifest check fails if the default features name e2e-* or test-* (the
# devtools port feature belongs to the end-to-end test build alone). With
# --binary, the built app must also not contain the WebView2 debugging port flag.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
manifest="$here/../src-tauri/Cargo.toml"
binary=""
while (($#)); do
  case "$1" in
    --manifest) manifest="${2:?--manifest needs a path}"; shift 2 ;;
    --binary) binary="${2:?--binary needs a path}"; shift 2 ;;
    *) echo "usage: $0 [--manifest Cargo.toml] [--binary app]" >&2; exit 2 ;;
  esac
done

[[ -f "$manifest" ]] || { echo "::error::$manifest not found" >&2; exit 1; }

default=$(awk '
  /^\[/ { infeat = ($0 == "[features]"); indef = 0 }
  infeat && /^default[ ]*=/ { indef = 1 }
  indef { print; if ($0 ~ /\]/) indef = 0 }
' "$manifest")
if [[ -z "$default" ]]; then
  echo "::error::$manifest has no default feature list" >&2
  exit 1
fi
if grep -Eq '"(e2e|test)-[^"]*"' <<<"$default"; then
  echo "::error::the default features of $manifest enable a test feature: $default" >&2
  exit 1
fi

if [[ -n "$binary" ]]; then
  [[ -f "$binary" ]] || { echo "::error::$binary not found" >&2; exit 1; }
  if grep -aq 'remote-debugging-port' "$binary"; then
    echo "::error::$binary contains the remote debugging port flag; it was built with a test feature" >&2
    exit 1
  fi
fi
echo "desktop features: ok"
