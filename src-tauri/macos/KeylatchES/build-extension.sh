#!/usr/bin/env bash
# Builds the Endpoint Security system extension as a universal
# com.keylatch.app.endpointsecurity.systemextension bundle, and signs it when
# asked to.
#
# usage: build-extension.sh <output-dir> [--sign]
#
# environment:
#   VERSION             version stamped into the bundle (default 0.0.0)
#   BROKER_ACCOUNT      account the broker runs as (default _keylatch)
#   APPLE_TEAM_ID       ten-character team ID; names the Mach service and the
#                       broker requirement (default UNSIGNED, which no signed
#                       broker satisfies, so an unsigned build answers nobody)
# with --sign:
#   SIGNING_IDENTITY    Developer ID Application identity
#   PROVISIONING_PROFILE  path of the Endpoint Security provisioning profile
#   KEYCHAIN            keychain holding the identity (optional)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
pkg="$repo/packaging/macos"
out="${1:?usage: build-extension.sh <output-dir> [--sign]}"
sign=false
[[ "${2:-}" == "--sign" ]] && sign=true

version="${VERSION:-0.0.0}"
version="${version#v}"
team="${APPLE_TEAM_ID:-UNSIGNED}"
bundle_id="com.keylatch.app.endpointsecurity"
service="${team}.dev.keylatch.endpointsecurity"
account="${BROKER_ACCOUNT:-_keylatch}"
[[ "$account" =~ ^_?[a-z][a-z0-9_-]*$ ]] || { echo "error: BROKER_ACCOUNT is not an account name" >&2; exit 1; }

if "$sign"; then
  : "${APPLE_TEAM_ID:?APPLE_TEAM_ID is not set}"
  [[ "$APPLE_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]] || { echo "error: APPLE_TEAM_ID is not a ten-character team ID" >&2; exit 1; }
  : "${SIGNING_IDENTITY:?SIGNING_IDENTITY is not set}"
  : "${PROVISIONING_PROFILE:?PROVISIONING_PROFILE is not set}"
  [[ -f "$PROVISIONING_PROFILE" ]] || { echo "error: no provisioning profile at $PROVISIONING_PROFILE" >&2; exit 1; }
fi

cd "$here"
swift build -c release --arch arm64 --arch x86_64
bin="$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)/KeylatchES"
lipo "$bin" -verify_arch arm64 x86_64

bundle="$out/$bundle_id.systemextension"
rm -rf "$bundle"
mkdir -p "$bundle/Contents/MacOS"
cp "$bin" "$bundle/Contents/MacOS/KeylatchES"

requirement="$(sed "s/\$APPLE_TEAM_ID/${team}/g" "$pkg/endpoint-security.req" | tr '\n' ' ' | tr -s ' ' | sed 's/ $//')"
sed -e "s|{VERSION}|${version}|g" \
    -e "s|{SERVICE}|${service}|g" \
    -e "s|{BROKER_ACCOUNT}|${account}|g" \
    -e "s|{BROKER_REQUIREMENT}|${requirement}|g" \
    "$pkg/KeylatchES-Info.plist" >"$bundle/Contents/Info.plist"
plutil -lint "$bundle/Contents/Info.plist"

if "$sign"; then
  cp "$PROVISIONING_PROFILE" "$bundle/Contents/embedded.provisionprofile"
  entitlements="$(mktemp)"
  trap 'rm -f "$entitlements"' EXIT
  sed "s/\$APPLE_TEAM_ID/${team}/g" "$pkg/KeylatchES.entitlements" >"$entitlements"
  keychain=()
  [[ -n "${KEYCHAIN:-}" ]] && keychain=(--keychain "$KEYCHAIN")
  codesign --force --timestamp --options runtime \
    --entitlements "$entitlements" \
    --sign "$SIGNING_IDENTITY" ${keychain[@]+"${keychain[@]}"} "$bundle"
  codesign --verify --strict --verbose=2 "$bundle"
fi
echo "built $bundle"
