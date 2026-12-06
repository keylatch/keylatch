#!/usr/bin/env bash
# The keylatch_e2e build tag compiles in switches that weaken the build for the end-to-end tests: one turns the
# OS keyring off, one keeps the macOS vault identity in a keychain item that does not ask for the keychain
# password. Only the test workflows may build with it. This check fails when it could reach a shipped build:
#   - a workflow other than ci.yml and onboarding-e2e.yml names the tag;
#   - .goreleaser.yml, the desktop sidecar build script or the Makefile names it;
#   - with --dist, a keylatch or keylatchd binary under that directory was built with it, as `go version -m`
#     reports, or contains the name of one of its switches.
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
tag=keylatch_e2e
allowed=(ci.yml onboarding-e2e.yml)
# Strings only the tagged build compiles in.
markers=(KEYLATCH_E2E_NO_OS_KEYRING KEYLATCH_E2E_PLAIN_KEYCHAIN_IDENTITY)
problems=()

[[ -d $workflows ]] || { echo "e2e-build-tag-unshipped: no workflows at $workflows" >&2; exit 1; }

# names_tag reports whether a file names the tag on its own, not as the start of a longer name.
names_tag() { grep -E -- "$tag([^[:alnum:]_]|\$)" "$1" >/dev/null; }

for f in "$workflows"/*.yml "$workflows"/*.yaml; do
  [[ -f $f ]] || continue
  name=$(basename "$f")
  ok=0
  for a in "${allowed[@]}"; do [[ $name == "$a" ]] && ok=1; done
  ((ok)) && continue
  if names_tag "$f"; then
    problems+=("$name names $tag: only ${allowed[*]} may build with it")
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

if ((${#problems[@]})); then
  for p in "${problems[@]}"; do echo "FAIL: e2e-build-tag-unshipped: $p" >&2; done
  exit 1
fi
if [[ -n $dist ]]; then
  echo "PASS: e2e-build-tag-unshipped: ${#bins[@]} binaries under $dist were built without $tag"
else
  echo "PASS: e2e-build-tag-unshipped: only ${allowed[*]} build with $tag"
fi
