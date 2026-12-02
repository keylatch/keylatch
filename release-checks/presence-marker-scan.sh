#!/usr/bin/env bash
# Refuses release binaries built with the keylatch_ci_presence tag. That build
# answers presence without a person, so it must never ship. The markers are
# strings only that build compiles in: the directory the Windows prompt reads
# its answer from, and the note the daemon adds to its presence method's name.
# ("test presence build" without the parentheses is also in doctor's check and
# appears in every macOS daemon, so it is not a marker.)
#
# Usage: presence-marker-scan.sh [dist-dir]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/lib.sh"

dist="${1:-dist}"
[[ -d "$dist" ]] || die "presence-marker-scan: directory not found: $dist"

markers=('keylatch-ci-presence' '(test presence build)')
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
        echo "[TEST PRESENCE] $f contains \"$m\": it was built with the keylatch_ci_presence tag" >&2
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
    darwin_*) scan "$platform" keylatchd ;;
  esac
done

((failed == 0)) || exit 1
echo "presence-marker-scan: $checked binaries carry no test presence marker"
