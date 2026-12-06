#!/usr/bin/env bash
# The keylatch_testhooks build tag compiles in seams that let a test replace how the vault identity is
# read, such as the one that makes any platform behave like macOS with a keychain of the test's choosing.
# Only the unit tests may build with it. This check fails when it could reach a shipped build:
#   - .goreleaser.yml, the release or desktop installer workflow, or the desktop sidecar build script
#     names the tag;
#   - the Makefile names it anywhere but in the recipe of a test or coverage target;
#   - with --dist, a keylatch or keylatchd binary under that directory was built with it, as
#     `go version -m` reports.
#
# Usage: bash release-checks/testhooks-build-tag-unshipped.sh [repository root] [--dist dir]
# Exit:  0 when the tag stays in the test builds, 1 otherwise.
set -euo pipefail

root=""
dist=""
while (($#)); do
  case "$1" in
    --dist) dist="${2:?--dist needs a directory}"; shift 2 ;;
    -*) echo "usage: $0 [repository root] [--dist dir]" >&2; exit 2 ;;
    *) root="$1"; shift ;;
  esac
done
root="${root:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
tag=keylatch_testhooks
shipped=(.goreleaser.yml .github/workflows/release.yml .github/workflows/desktop-installers.yml scripts/build-desktop-sidecar.sh)
problems=()

[[ -d $root/.github/workflows ]] || { echo "testhooks-build-tag-unshipped: no workflows at $root/.github/workflows" >&2; exit 1; }

# tag_pattern matches the tag on its own, not as the start of a longer name.
tag_pattern="$tag([^[:alnum:]_]|\$)"

for rel in "${shipped[@]}"; do
  f="$root/$rel"
  [[ -f $f ]] || continue
  if grep -E -- "$tag_pattern" "$f" >/dev/null; then
    problems+=("$rel names $tag, so a shipped build could carry it")
  fi
done

# In the Makefile only the recipes of the test and coverage targets may name the tag: a variable,
# a prerequisite list or another target's recipe could reach a build that is shipped.
makefile="$root/Makefile"
if [[ -f $makefile ]]; then
  target=""
  n=0
  while IFS= read -r line || [[ -n $line ]]; do
    n=$((n + 1))
    if [[ $line =~ ^([A-Za-z0-9_./-]+)[[:space:]]*:([^=]|$) ]]; then
      target="${BASH_REMATCH[1]}"
    elif [[ $line != $'\t'* && -n ${line//[[:space:]]/} && $line != \#* ]]; then
      target=""
    fi
    grep -E -- "$tag_pattern" >/dev/null <<<"$line" || continue
    if [[ $line == $'\t'* ]] && [[ $target == test || $target == test-* || $target == coverage ]]; then
      continue
    fi
    problems+=("Makefile line $n names $tag outside a test or coverage recipe${target:+ (target $target)}")
  done <"$makefile"
fi

if [[ -n $dist ]]; then
  if [[ ! -d $dist ]]; then
    problems+=("$dist not found")
  else
    command -v go >/dev/null || { echo "testhooks-build-tag-unshipped: --dist needs go on PATH for go version -m" >&2; exit 1; }
    mapfile -t bins < <(find "$dist" -type f \( -name keylatch -o -name keylatchd -o -name keylatch.exe -o -name keylatchd.exe \) | sort)
    if ((${#bins[@]} == 0)); then
      problems+=("no keylatch or keylatchd binary under $dist")
    fi
    for b in "${bins[@]}"; do
      if ! info=$(go version -m "$b" 2>&1); then
        problems+=("$b: go version -m failed: $info")
        continue
      fi
      if grep -E -- "-tags=([^[:space:]]*,)?$tag(,|[[:space:]]|\$)" <<<"$info" >/dev/null; then
        problems+=("$b was built with -tags $tag")
      fi
    done
  fi
fi

if ((${#problems[@]})); then
  for p in "${problems[@]}"; do echo "FAIL: testhooks-build-tag-unshipped: $p" >&2; done
  exit 1
fi
if [[ -n $dist ]]; then
  echo "PASS: testhooks-build-tag-unshipped: ${#bins[@]} binaries under $dist were built without $tag"
else
  echo "PASS: testhooks-build-tag-unshipped: $tag stays in the test builds"
fi
