#!/usr/bin/env bash
# Build the keylatchd sidecar that the Tauri desktop shell bundles.
#
# The WebView loads the UI from the sidecar's loopback origin, so the sidecar
# must embed the browser bundle: run scripts/sync-embedded-ui.sh first. Flags
# and tags match the keylatchd build in .goreleaser.yml; -trimpath and the
# commit timestamp as build date keep the sidecar reproducible from the tag.
#
# Usage: scripts/build-desktop-sidecar.sh <rust-target-triple> [version]
#   x86_64-unknown-linux-gnu | x86_64-pc-windows-msvc | aarch64-apple-darwin
#   x86_64-apple-darwin | universal-apple-darwin (lipo of both macOS slices)
# Output: src-tauri/binaries/keylatchd-<triple>[.exe] (the name Tauri's
# externalBin lookup expects).
set -euo pipefail

triple="${1:?usage: build-desktop-sidecar.sh <rust-target-triple> [version]}"
version="${2:-0.0.0}"
version="${version#v}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="$root/src-tauri/binaries"
mkdir -p "$out_dir"

[[ -f "$root/internal/ui/web/dist/index.html" ]] || {
  echo "build-desktop-sidecar: internal/ui/web/dist is missing; run scripts/sync-embedded-ui.sh first" >&2
  exit 1
}

commit="$(git -C "$root" rev-parse HEAD)"
build_date="$(git -C "$root" log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD)"
pkg=github.com/keylatch/keylatch/internal/version
ldflags="-s -w -X '$pkg.Version=$version' -X '$pkg.Commit=$commit' -X '$pkg.BuildDate=$build_date'"
# A signed macOS release stamps its Apple team, which the app's broker install
# checks the bundled program's signature against. Unset, nothing is stamped.
if [[ "$triple" == *apple-darwin && -n "${APPLE_TEAM_ID:-}" ]]; then
  ldflags="$ldflags -X 'github.com/keylatch/keylatch/internal/onboardsys.SigningTeamID=$APPLE_TEAM_ID'"
fi

build() { # <goos> <goarch> <cgo> <output>
  echo "build-desktop-sidecar: $1/$2 (cgo=$3) -> ${4#"$root"/}"
  (cd "$root" && TZ=UTC CGO_ENABLED="$3" GOOS="$1" GOARCH="$2" go build \
    -trimpath -tags embedded_ui,production,release \
    -ldflags "$ldflags" -o "$4" ./cmd/keylatchd)
}

case "$triple" in
  x86_64-unknown-linux-gnu) build linux amd64 0 "$out_dir/keylatchd-$triple" ;;
  aarch64-unknown-linux-gnu) build linux arm64 0 "$out_dir/keylatchd-$triple" ;;
  x86_64-pc-windows-msvc) build windows amd64 0 "$out_dir/keylatchd-$triple.exe" ;;
  # macOS needs cgo: presence uses LocalAuthentication (Touch ID).
  aarch64-apple-darwin) build darwin arm64 1 "$out_dir/keylatchd-$triple" ;;
  x86_64-apple-darwin) build darwin amd64 1 "$out_dir/keylatchd-$triple" ;;
  universal-apple-darwin)
    build darwin arm64 1 "$out_dir/keylatchd-aarch64-apple-darwin"
    build darwin amd64 1 "$out_dir/keylatchd-x86_64-apple-darwin"
    lipo -create -output "$out_dir/keylatchd-$triple" \
      "$out_dir/keylatchd-aarch64-apple-darwin" "$out_dir/keylatchd-x86_64-apple-darwin"
    lipo -info "$out_dir/keylatchd-$triple"
    ;;
  *)
    echo "build-desktop-sidecar: unsupported target $triple" >&2
    exit 2
    ;;
esac
