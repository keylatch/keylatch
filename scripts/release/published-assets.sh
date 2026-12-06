#!/usr/bin/env bash
# Prints published-assets.json: for each platform and artefact, whether the
# release publishes it and whether it carries the operating system's code
# signature. The two switches are the repository variables RELEASE_MACOS_SIGNED
# and RELEASE_WINDOWS_SIGNED, so flipping a platform changes only its variable.
#
#   CLI archives         every platform, always; signed where the switch is on
#   Linux desktop        final releases, always (no vendor signature)
#   macOS, Windows app   final releases, only where the switch is on; an unsigned
#                        installer is never published
#
# Usage: published-assets.sh [--compact] <tag> <macos-signed> <windows-signed>
#   <macos-signed>, <windows-signed>  "true" turns the switch on; anything else is off
#   --compact  one line with no spaces, the form a release build passes to
#              -X github.com/keylatch/keylatch/internal/onboarding.PublishedAssetsJSON
#              (inside single quotes, as one ldflags field)
set -euo pipefail

usage="usage: published-assets.sh [--compact] <tag> <macos-signed> <windows-signed>"
jq_mode=()
if [[ "${1:-}" == --compact ]]; then
  jq_mode=(-c)
  shift
fi
tag="${1:?$usage}"
macos="${2:?$usage}"
windows="${3:?$usage}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]] || { echo "published-assets: invalid release tag: $tag" >&2; exit 1; }

jq -n "${jq_mode[@]}" --arg tag "$tag" --arg macos "$macos" --arg windows "$windows" '
  ($macos == "true") as $mac
  | ($windows == "true") as $win
  | ($tag | contains("-") | not) as $final
  | [
      {platform: "darwin",  artefact: "cli",     published: true,   signed: $mac},
      {platform: "darwin",  artefact: "desktop", published: ($final and $mac), signed: $mac},
      {platform: "linux",   artefact: "cli",     published: true,   signed: false},
      {platform: "linux",   artefact: "desktop", published: $final, signed: false},
      {platform: "windows", artefact: "cli",     published: true,   signed: $win},
      {platform: "windows", artefact: "desktop", published: ($final and $win), signed: $win}
    ]'
