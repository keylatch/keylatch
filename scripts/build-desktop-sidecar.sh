#!/usr/bin/env bash
# Build the keylatchd sidecar and the keylatch command line tool that the Tauri
# desktop shell bundles.
#
# The WebView loads the UI from the sidecar's loopback origin, so the sidecar
# must embed the browser bundle: run scripts/sync-embedded-ui.sh first. Flags
# and tags match the keylatchd and keylatch builds in .goreleaser.yml (the two
# share them); -trimpath and the commit timestamp as build date keep both
# binaries reproducible from the tag.
#
# Usage: scripts/build-desktop-sidecar.sh <rust-target-triple> [version]
#   x86_64-unknown-linux-gnu | x86_64-pc-windows-msvc | aarch64-apple-darwin
#   x86_64-apple-darwin | universal-apple-darwin (lipo of both macOS slices)
# Output: src-tauri/binaries/keylatchd-<triple>[.exe] and
# src-tauri/binaries/keylatch-<triple>[.exe] (the names Tauri's externalBin
# lookup expects).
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
# then requires on the program it elevates. The caller sets SIDECAR_SIGNED=true
# only when this build is signed; a stamp on an unsigned app would make every
# broker install refuse. Without both, nothing is stamped.
if [[ "$triple" == *apple-darwin && "${SIDECAR_SIGNED:-}" == true && -n "${APPLE_TEAM_ID:-}" ]]; then
  ldflags="$ldflags -X 'github.com/keylatch/keylatch/internal/onboardsys.SigningTeamID=$APPLE_TEAM_ID'"
fi

build() { # <goos> <goarch> <cgo> <output> <package directory under cmd/>
  echo "build-desktop-sidecar: $1/$2 (cgo=$3) -> ${4#"$root"/}"
  (cd "$root" && TZ=UTC CGO_ENABLED="$3" GOOS="$1" GOARCH="$2" go build \
    -trimpath -tags embedded_ui,production,release \
    -ldflags "$ldflags" -o "$4" "./cmd/$5")
}

binaries=(keylatchd keylatch)

case "$triple" in
  x86_64-unknown-linux-gnu) goos=linux goarch=amd64 cgo=0 ext="" ;;
  aarch64-unknown-linux-gnu) goos=linux goarch=arm64 cgo=0 ext="" ;;
  x86_64-pc-windows-msvc) goos=windows goarch=amd64 cgo=0 ext=.exe ;;
  # macOS needs cgo: presence uses LocalAuthentication (Touch ID).
  aarch64-apple-darwin) goos=darwin goarch=arm64 cgo=1 ext="" ;;
  x86_64-apple-darwin) goos=darwin goarch=amd64 cgo=1 ext="" ;;
  universal-apple-darwin) ;;
  *)
    echo "build-desktop-sidecar: unsupported target $triple" >&2
    exit 2
    ;;
esac

for name in "${binaries[@]}"; do
  if [[ "$triple" == universal-apple-darwin ]]; then
    build darwin arm64 1 "$out_dir/$name-aarch64-apple-darwin" "$name"
    build darwin amd64 1 "$out_dir/$name-x86_64-apple-darwin" "$name"
    lipo -create -output "$out_dir/$name-$triple" \
      "$out_dir/$name-aarch64-apple-darwin" "$out_dir/$name-x86_64-apple-darwin"
    lipo -info "$out_dir/$name-$triple"
  else
    build "$goos" "$goarch" "$cgo" "$out_dir/$name-$triple$ext" "$name"
  fi
done
