#!/usr/bin/env bash
# Stand-in for the go binary in .goreleaser.yml. Linux builds pass straight
# through and stay static.
#
# macOS builds need cgo (the OS keychain and LocalAuthentication presence),
# which cannot be cross-compiled from Linux, so the release workflow builds
# them on a macOS runner (darwin-cli.yml, signed and notarized when
# RELEASE_MACOS_SIGNED is "true") and this script installs those binaries where
# goreleaser expects its own output. KEYLATCH_DARWIN_BINARIES holds
# <goarch>/<binary> files.
#
# Windows builds pass through too, unless KEYLATCH_WINDOWS_BINARIES is set: the
# release workflow sets it when RELEASE_WINDOWS_SIGNED is "true", and then
# the Authenticode-signed binaries built on a Windows runner (windows-cli.yml)
# are installed instead. It holds <goarch>/<binary>.exe files.
set -euo pipefail

if [[ "${1:-}" != "build" ]]; then
  exec go "$@"
fi

case "${GOOS:-}" in
  darwin) src_root="${KEYLATCH_DARWIN_BINARIES:?set KEYLATCH_DARWIN_BINARIES to the macOS build output}" ;;
  windows) src_root="${KEYLATCH_WINDOWS_BINARIES:-}" ;;
  *) src_root="" ;;
esac
[[ -n "$src_root" ]] || exec go "$@"

out=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  [[ "${args[i]}" == "-o" ]] && out="${args[i + 1]}"
done
[[ -n "$out" ]] || { echo "release-go: no -o in: $*" >&2; exit 2; }

src="$src_root/${GOARCH}/$(basename "$out")"
[[ -f "$src" ]] || { echo "release-go: missing prebuilt $GOOS binary $src" >&2; exit 1; }
mkdir -p "$(dirname "$out")"
cp "$src" "$out"
# Artifact downloads drop the executable bit; the archives must carry it.
chmod 0755 "$out"
