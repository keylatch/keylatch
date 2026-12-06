#!/usr/bin/env bash
# Refuses release binaries built with the keylatch_ci_presence or the
# keylatch_ci_upstream tag. The first answers presence without a person, the
# second points a contained run's egress at a server a test names, so neither may
# ship. The markers are strings only those builds compile in: the directory the
# Windows prompt reads its answer from, the note the daemon adds to its presence
# method's name, and the name of the file the upstream override reads.
# ("test presence build" without the parentheses is also in doctor's check and
# appears in every macOS daemon, so it is not a marker.)
#
# Usage: presence-marker-scan.sh [dist-dir]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/lib.sh"

dist="${1:-dist}"
[[ -d "$dist" ]] || die "presence-marker-scan: directory not found: $dist"

markers=('keylatch-ci-presence' '(test presence build)' 'keylatch-ci-upstream')
checked=0
failed=0

# scan checks every <binary> goreleaser built for <platform>; finding none is a
# failure, so a changed layout cannot pass by scanning nothing.
scan() {
  local platform="$1" binary="$2" files=() f m
  mapfile -t files < <(find "$dist" -type f -path "*_${platform}*/*" -name "$binary")
  if ((${#files[@]} == 0)); then
    echo "presence-marker-scan: no $binary for $platform under $dist" >&2
    failed=1
    return
  fi
  for f in "${files[@]}"; do
    checked=$((checked + 1))
    for m in "${markers[@]}"; do
      if grep -a -q -F -- "$m" "$f"; then
        echo "[TEST PRESENCE] $f contains \"$m\": it was built with a test tag (keylatch_ci_presence or keylatch_ci_upstream)" >&2
        failed=1
      fi
    done
  done
}

for platform in "${RELEASE_PLATFORMS[@]}"; do
  case "$platform" in
    windows_*)
      scan "$platform" keylatch.exe
      scan "$platform" keylatchd.exe
      ;;
    *)
      # Both binaries carry the broker's code, so both are scanned everywhere.
      scan "$platform" keylatch
      scan "$platform" keylatchd
      ;;
  esac
done

((failed == 0)) || exit 1
echo "presence-marker-scan: $checked binaries carry no test presence marker"
