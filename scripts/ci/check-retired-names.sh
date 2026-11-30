#!/usr/bin/env bash
# Fails when tracked files carry a retired runtime-mode name. The product has
# five runtime modes (gateway, placeholder, adapter, minted, contained); the
# older names must not come back in code, docs, templates or tests.
#
#   check-retired-names.sh              scan every tracked file
#   check-retired-names.sh --self-test  check the rules against a temp repo
#
# Exceptions live in scripts/ci/retired-names-allow.txt, one per line:
#   path # reason
# A reason is mandatory, and adding an entry needs review. CHANGELOG.md is
# exempt: it records history.
set -euo pipefail

ALLOW_REL="scripts/ci/retired-names-allow.txt"
SELF_REL="scripts/ci/check-retired-names.sh"

# name|extended regex|path globs (empty: every tracked file)
RULES=(
  'retired mode name|gateway_typed|gateway_sdk|gateway_proxy|github_app_proxy|direct_classic|presence_for_D6|typed_action|gateway_session|'
  'retired --tier flag|--tier\b|'
  'retired tier id|\bD[1-6]\b|*.go *.md *.yaml *.json *.ts *.tsx *.rs'
)

die() { echo "check-retired-names: $*" >&2; exit 2; }

load_allow() {
  ALLOW_PATHS=()
  local file="$1" line reason n=0
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    [[ -z "${line//[[:space:]]/}" || "$line" == \#* ]] && continue
    [[ "$line" == *" # "* ]] || die "$file:$n: entry needs a ' # reason'"
    reason="${line#* # }"
    [[ -n "${reason//[[:space:]]/}" ]] || die "$file:$n: empty reason"
    ALLOW_PATHS+=("${line%% # *}")
  done <"$file"
}

allowed() {
  local path="$1" p
  for p in "${ALLOW_PATHS[@]+"${ALLOW_PATHS[@]}"}"; do
    [[ "$p" == "$path" ]] && return 0
  done
  return 1
}

scan_all() {
  local root rule name re globs hit path status=0 spec
  root="$(git rev-parse --show-toplevel)"
  cd "$root"
  load_allow "$root/$ALLOW_REL"
  for rule in "${RULES[@]}"; do
    # The regex may itself contain '|', so split from both ends.
    name="${rule%%|*}"
    rule="${rule#*|}"
    globs="${rule##*|}"
    re="${rule%|*}"
    spec=(. ":(exclude)$ALLOW_REL" ":(exclude)$SELF_REL" ":(exclude)CHANGELOG.md")
    if [[ -n "$globs" ]]; then
      read -ra spec <<<"$globs"
      spec+=(":(exclude)$ALLOW_REL" ":(exclude)$SELF_REL" ":(exclude)CHANGELOG.md")
    fi
    while IFS= read -r hit; do
      [[ -n "$hit" ]] || continue
      path="${hit%%:*}"
      allowed "$path" && continue
      echo "$hit  [$name]"
      status=1
    done < <(git grep -nIE -e "$re" -- "${spec[@]}" || true)
  done
  if [[ $status -ne 0 ]]; then
    echo "check-retired-names: retired runtime-mode names found" >&2
  else
    echo "check-retired-names: clean"
  fi
  return $status
}

self_test() {
  local script failed=0
  script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  git init -q "$tmp"

  gate() { ( cd "$tmp" && bash "$script" >/dev/null 2>&1 ) && echo pass || echo fail; }
  check() { # check pass|fail <description>
    local got
    got="$(gate)"
    if [[ "$got" != "$1" ]]; then
      echo "self-test FAIL: $2 (wanted $1, got $got)" >&2
      failed=1
    fi
  }
  seed() { mkdir -p "$(dirname "$tmp/$1")"; printf '%s\n' "$2" >"$tmp/$1"; git -C "$tmp" add "$1"; }
  unseed() { git -C "$tmp" rm -qf --cached "$1"; rm -f "$tmp/$1"; }
  case_run() { # case_run pass|fail <file> <content> <description>
    seed "$2" "$3"
    check "$1" "$4"
    unseed "$2"
  }

  seed clean.go '// runs with the gateway runtime'
  check pass "clean tree"
  unseed clean.go
  case_run fail sample.go '// uses gateway_sdk' "gateway_sdk"
  case_run fail sample.go 'const m = "gateway_typed"' "gateway_typed"
  case_run fail sample.go '// uses D5' "D5"
  case_run fail sample.md 'tier D3 is placeholder' "D3 in markdown"
  case_run fail sample.go '// presence_for_D6' "presence_for_D6"
  case_run fail sample.md 'run --tier D2' "--tier flag"
  case_run fail sample.go '// the gateway_session helper' "gateway_session"
  case_run pass sample.md 'use --tiers' "--tiers is a different word"
  case_run pass sample.txt 'D5' "D5 outside the scanned extensions"
  case_run pass sample.go 'var hexD5x = 1' "D5 inside a longer word"

  seed CHANGELOG.md 'Removed gateway_sdk and D5'
  check pass "CHANGELOG is exempt"
  unseed CHANGELOG.md

  seed a.go '// gateway_sdk kept'
  seed "$ALLOW_REL" 'a.go # third-party test vector keeps the name'
  check pass "allowlist entry is honoured"
  seed "$ALLOW_REL" 'a.go'
  check fail "allowlist entry without a reason is rejected"
  seed "$ALLOW_REL" 'b.go # other file'
  check fail "allowlist entry is scoped to its path"

  [[ $failed -eq 0 ]] || return 1
  echo "check-retired-names: self-test passed"
}

case "${1:-}" in
  "") scan_all ;;
  --self-test) self_test ;;
  *) echo "usage: $0 [--self-test]" >&2; exit 2 ;;
esac
