#!/usr/bin/env bash
# Builds keylatch for linux/amd64 and runs tests/distro/in-container.sh in one
# container per Linux distribution without systemd: Alpine (OpenRC) and Void
# (runit). Run from the repository root on a host with Docker; CI runs it.
#
# Usage: tests/distro/fallback.sh [image ...]
set -euo pipefail

images=("$@")
if [[ ${#images[@]} -eq 0 ]]; then
  images=(
    "${KEYLATCH_DISTRO_ALPINE:-alpine:3.20}"
    "${KEYLATCH_DISTRO_VOID:-ghcr.io/void-linux/void-musl-full:latest}"
  )
fi

root=$(git rev-parse --show-toplevel)
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$bin/keylatch" "$root/cmd/keylatch"

status=0
for image in "${images[@]}"; do
  echo "::group::$image"
  if ! docker run --rm \
    -v "$bin/keylatch:/usr/local/bin/keylatch:ro" \
    -v "$root/tests/distro/in-container.sh:/distro/in-container.sh:ro" \
    -v "$root/packaging/linux/scripts/postinstall.sh:/distro/postinstall.sh:ro" \
    -e HOME=/root \
    "$image" sh /distro/in-container.sh /usr/local/bin/keylatch /distro/postinstall.sh; then
    echo "::error::the in-user fallback failed on $image"
    status=1
  fi
  echo "::endgroup::"
done
exit "$status"
