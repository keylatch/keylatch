#!/usr/bin/env bash
# Two build tags compile in switches that weaken a build for the end-to-end tests: keylatch_e2e turns the
# OS keyring off, and dockersmoke lets the Docker setup name its own image and project. Only the test
# workflow named for each may build with it. This check fails when a tag could reach a shipped build:
#   - a workflow other than the one allowed for the tag names it;
#   - .goreleaser.yml, the desktop sidecar build script or the Makefile names it;
#   - with --dist, a keylatch or keylatchd binary under that directory was built with it, as `go version -m`
#     reports, or contains the name of its switch.
#
# Usage: bash release-checks/e2e-build-tag-unshipped.sh [repository root] [--dist dir]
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
workflows="$root/.github/workflows"
# tag|workflow allowed to name it|a string only the tagged build compiles in
specs=(
  "keylatch_e2e|ci.yml|KEYLATCH_E2E_NO_OS_KEYRING"
  "dockersmoke|onboarding-e2e-docker.yml|KEYLATCH_SMOKE_IMAGE"
)
problems=()

[[ -d $workflows ]] || { echo "e2e-build-tag-unshipped: no workflows at $workflows" >&2; exit 1; }

# names_tag reports whether a file names the tag on its own, not as the start of a longer name.
names_tag() { grep -E -- "$tag([^[:alnum:]_]|\$)" "$1" >/dev/null; }

bins=()
for spec in "${specs[@]}"; do
  IFS='|' read -r tag allowed marker <<<"$spec"
  markers=("$marker")
  for f in "$workflows"/*.yml "$workflows"/*.yaml; do
    [[ -f $f ]] || continue
    name=$(basename "$f")
    ok=0
    [[ $name == "$allowed" ]] && ok=1
    ((ok)) && continue
    if names_tag "$f"; then
      problems+=("$name names $tag: only $allowed may build with it")
    fi
  done

  for shipped in .goreleaser.yml scripts/build-desktop-sidecar.sh Makefile; do
    f="$root/$shipped"
    [[ -f $f ]] || continue
    if names_tag "$f"; then
      problems+=("$shipped names $tag, so a shipped build could carry it")
    fi
  done

  if [[ -n $dist ]]; then
    if [[ ! -d $dist ]]; then
      problems+=("$dist not found")
    else
      command -v go >/dev/null || { echo "e2e-build-tag-unshipped: --dist needs go on PATH for go version -m" >&2; exit 1; }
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
        for m in "${markers[@]}"; do
          if grep -a -q -F -- "$m" "$b"; then
            problems+=("$b contains $m: it was built with $tag")
          fi
        done
      done
    fi
  fi
done

if ((${#problems[@]})); then
  for p in "${problems[@]}"; do echo "FAIL: e2e-build-tag-unshipped: $p" >&2; done
  exit 1
fi
if [[ -n $dist ]]; then
  echo "PASS: e2e-build-tag-unshipped: ${#bins[@]} binaries under $dist were built without the test tags"
else
  echo "PASS: e2e-build-tag-unshipped: only the test workflows name the test tags"
fi
