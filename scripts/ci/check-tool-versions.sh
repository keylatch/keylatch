#!/usr/bin/env bash
# Fail when a tool version pinned in the CI workflows differs from mise.toml.
#
# Usage:
#   scripts/ci/check-tool-versions.sh              golangci-lint (ci.yml action input vs mise.toml)
#   scripts/ci/check-tool-versions.sh --bun        also every bun-version in .github/workflows/*.yml
#   scripts/ci/check-tool-versions.sh --self-test  check the comparison on seeded temp trees
set -euo pipefail

mise_version() { # tool
  sed -n "s/^$1[[:space:]]*=[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p" mise.toml | head -n1
}

lint_pins() { # prints the golangci-lint-action version input of each workflow
  local f
  for f in .github/workflows/*.yml; do
    [ -f "$f" ] || continue
    awk -v f="$f" '
      /golangci-lint-action/ { seen = 1; next }
      seen && /^[[:space:]]*version:/ {
        v = $2; gsub(/["'\'']/, "", v); sub(/^v/, "", v); print f ": " v; seen = 0
      }
      /^[[:space:]]*-[[:space:]]*(name|uses):/ && !/golangci-lint-action/ { seen = 0 }
    ' "$f"
  done
}

bun_pins() {
  local f
  for f in .github/workflows/*.yml; do
    [ -f "$f" ] || continue
    awk -v f="$f" '
      /bun-version:/ { v = $2; gsub(/["'\'']/, "", v); sub(/^v/, "", v); print f ": " v }
    ' "$f"
  done
}

compare() { # tool want pins
  local tool=$1 want=$2 pins=$3 bad=0 line
  if [ -z "$want" ]; then
    echo "check-tool-versions: mise.toml has no $tool entry" >&2
    return 1
  fi
  if [ -z "$pins" ]; then
    echo "check-tool-versions: no $tool pin found in .github/workflows" >&2
    return 1
  fi
  while IFS= read -r line; do
    if [ "${line##*: }" != "$want" ]; then
      echo "check-tool-versions: $tool is $want in mise.toml but ${line%%: *} pins ${line##*: }" >&2
      bad=1
    fi
  done <<< "$pins"
  return "$bad"
}

check() {
  local rc=0
  cd "$(git rev-parse --show-toplevel)"
  compare golangci-lint "$(mise_version golangci-lint)" "$(lint_pins)" || rc=1
  if [ "${1:-}" = "--bun" ]; then
    compare bun "$(mise_version bun)" "$(bun_pins)" || rc=1
  fi
  return "$rc"
}

self_test() {
  local self tmp
  self=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
  tmp=$(mktemp -d)
  trap "rm -rf '$tmp'" EXIT
  git -C "$tmp" init -q
  mkdir -p "$tmp/.github/workflows"
  printf '[tools]\nbun = "1.4.4"\ngolangci-lint = "2.14.0"\n' > "$tmp/mise.toml"
  seed() { # lint-version bun-version
    printf 'jobs:\n  a:\n    steps:\n      - name: lint\n        uses: golangci/golangci-lint-action@abc # v7.0.1\n        with:\n          version: v%s\n          args: --timeout=10m\n      - uses: oven-sh/setup-bun@abc\n        with:\n          bun-version: "%s"\n' "$1" "$2" > "$tmp/.github/workflows/ci.yml"
  }
  expect() { # want(0|1) message args...
    local want=$1 msg=$2
    shift 2
    local rc=0
    (cd "$tmp" && bash "$self" "$@") >/dev/null 2>&1 || rc=1
    if [ "$rc" != "$want" ]; then
      echo "self-test: $msg" >&2
      exit 1
    fi
  }
  seed 2.14.0 1.4.4
  expect 0 "matching pins must pass" --bun
  seed 2.13.0 1.4.4
  expect 1 "a golangci-lint mismatch must fail"
  seed 2.14.0 1.3.14
  expect 0 "a bun mismatch must pass without --bun"
  expect 1 "a bun mismatch must fail with --bun" --bun
  echo "check-tool-versions self-test: ok"
}

case "${1:-}" in
  --self-test) self_test ;;
  ""|--bun) check "${1:-}" ;;
  *) echo "usage: $0 [--bun|--self-test]" >&2; exit 2 ;;
esac
