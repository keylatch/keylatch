#!/usr/bin/env bash
# Fails unless every signed macOS binary carries the Developer ID signature the
# release promises. Needs the macOS tools codesign, lipo and go (and spctl for
# --notarization).
#
# Usage: verify-darwin-signing.sh [--notarization] <dir>
#        verify-darwin-signing.sh --sidecar <path>
#   <dir>          holds arm64/ and amd64/, each with keylatch, keylatchd and
#                  docker-credential-keylatch
#   --notarization also require Apple's notarization, as Gatekeeper sees it
#   --sidecar      check one universal binary the desktop app bundles: keylatchd
#                  (the sidecar) or keylatch (the command line tool)
# Env:   APPLE_TEAM_ID  expected team ID
#        DESIGNATED_REQ path of packaging/macos/designated.req with the team ID
#                       substituted
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

notarization=0
sidecar=""
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --notarization) notarization=1 ;;
    --sidecar)
      sidecar="${2:?--sidecar needs a path}"
      shift
      ;;
    *) die "unknown flag: $1" ;;
  esac
  shift
done
team="${APPLE_TEAM_ID:?set APPLE_TEAM_ID}"
req="${DESIGNATED_REQ:?set DESIGNATED_REQ}"
[[ -f "$req" ]] || die "no such requirements file: $req"

# codesign prints "exists" as a comment and leaves some values unquoted, so
# both sides are compared with comments resolved and without quotes.
normalize() {
  sed -E 's#/\* *exists *\*/#exists#g; s#/\*[^*]*\*/##g' | tr -d ' \t\n"' | sed -E 's/^designated=>//'
}
want_req="$(normalize <"$req")"

# check_binary <path> <name> <archs> <cgo> [shared-req]: shared-req 1 (the
# default) requires the shared designated requirement; 0 leaves codesign's own.
check_binary() {
  local bin="$1" name="$2" archs="$3" cgo="$4" shared="${5:-1}" info got
  codesign --verify --strict --verbose=2 "$bin" || die "$bin: codesign --verify failed"
  info="$(codesign -dv --verbose=4 "$bin" 2>&1)"
  grep -qE 'flags=.*\(?runtime' <<<"$info" || die "$bin: not signed with the hardened runtime"
  grep -qx "TeamIdentifier=$team" <<<"$info" || die "$bin: team identifier is not $team"
  grep -qx "Identifier=dev.keylatch.$name" <<<"$info" || die "$bin: identifier is not dev.keylatch.$name"
  if ((shared)); then
    got="$(codesign -d -r- "$bin" 2>&1 | sed -n '/^designated =>/,$p' | normalize)"
    [[ "$got" == "$want_req" ]] || die "$bin: designated requirement differs from $req"
  fi
  [[ "$(lipo -archs "$bin")" == "$archs" ]] || die "$bin: architectures are '$(lipo -archs "$bin")', want '$archs'"
  if ((cgo)); then
    go version -m "$bin" | grep -q $'\tbuild\tCGO_ENABLED=1' || die "$bin: not built with cgo"
  fi
}

check_notarized() {
  local bin="$1" out usage
  # codesign can check the notary ticket itself where it knows the option;
  # otherwise Gatekeeper's install assessment names the notarized source.
  usage="$(codesign 2>&1 || true)"
  if grep -q -- '--check-notarization' <<<"$usage"; then
    codesign --verify --check-notarization "$bin" || die "$bin: not notarized"
  else
    out="$(spctl --assess --type install -vv "$bin" 2>&1)" || die "$bin: Gatekeeper rejects it: $out"
    grep -q 'Notarized Developer ID' <<<"$out" || die "$bin: Gatekeeper does not report it as notarized: $out"
  fi
}

if [[ -n "$sidecar" ]]; then
  case "$(basename "$sidecar")" in
    keylatch | keylatchd) ;;
    *) die "--sidecar takes the bundled keylatch or keylatchd, not $sidecar" ;;
  esac
  check_binary "$sidecar" "$(basename "$sidecar")" "arm64 x86_64" 0
  ((notarization == 0)) || check_notarized "$sidecar"
  echo "$sidecar: signature, identifier, team and requirement verified"
  exit 0
fi

dir="${1:?usage: verify-darwin-signing.sh [--notarization] <dir>}"
count=0
for goarch in arm64 amd64; do
  archs="$goarch"
  [[ "$goarch" == amd64 ]] && archs=x86_64
  for name in keylatch keylatchd docker-credential-keylatch; do
    [[ -f "$dir/$goarch/$name" ]] || die "missing $dir/$goarch/$name"
    if [[ "$name" == docker-credential-keylatch ]]; then
      check_binary "$dir/$goarch/$name" "$name" "$archs" 0 0
    else
      check_binary "$dir/$goarch/$name" "$name" "$archs" 1
    fi
    ((notarization == 0)) || check_notarized "$dir/$goarch/$name"
    count=$((count + 1))
  done
done
echo "$count macOS binaries: signature, identifier, team, requirement and architecture verified"
