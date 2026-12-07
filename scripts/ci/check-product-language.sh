#!/usr/bin/env bash
# Fails when tracked files carry unfinished-work markers or internal planning
# vocabulary. Product code, docs, workflows and templates describe what the
# software does, not how it was planned.
#
#   check-product-language.sh --all         scan every tracked text file
#   check-product-language.sh --self-test   check the rules against a temp repo
#
# Exceptions live in scripts/ci/product-language-allow.txt, one per line:
#   path:regex # reason
# The regex is matched against the offending line; a reason is mandatory.
set -euo pipefail

ALLOW_REL="scripts/ci/product-language-allow.txt"
SELF_REL="scripts/ci/check-product-language.sh"
# The naming scan carries banned work labels as its own test fixtures.
NAMING_SCAN_REL="release-checks/naming-scan.sh"

# name|case-insensitive(0/1)|applies-to-changelog(0/1)|regex
RULES=(
  'unfinished marker|0|1|\b(TODO|FIXME|XXX|HACK)\b|KNOWN-FAILING'
  'unfinished phrase|1|1|not yet implemented|not implemented yet|\bcoming in\b|in a future release'
  'planning id|0|0|\bW[0-9]+[a-c]?\b|\bWP[0-9]+[a-z]?\b|\bT[0-9]+\b|\b[dp]-[0-9a-f]{8,}\b|\bO[0-9]{1,2}\b'
  'plan vocabulary|1|0|\b(wave|phase|stage)[[:space:]]+[0-9IVX]+\b|\b(next|later|future|upcoming|planned)[[:space:]]+(wave|phase|stage)\b|follow-up PR'
  'spec reference|0|0|state-audit-findings|audit-fix-plan|remaining-work-execution-plan|runtime-modes-production-ready|backend-support-bar-plan|macos-keychain-cgo-signing|op-sdk-transport|oss-onboarding|desktop-installers-release|onecli-|vault/specs/'
)

die() { echo "check-product-language: $*" >&2; exit 2; }

load_allow() {
  ALLOW_PATHS=()
  ALLOW_RES=()
  local file="$1" line entry reason n=0
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    [[ -z "${line//[[:space:]]/}" || "$line" == \#* ]] && continue
    [[ "$line" == *" # "* ]] || die "$file:$n: entry needs a ' # reason'"
    entry="${line%% # *}"
    reason="${line#* # }"
    [[ -n "${reason//[[:space:]]/}" ]] || die "$file:$n: empty reason"
    [[ "$entry" == *:* ]] || die "$file:$n: entry must be path:regex"
    ALLOW_PATHS+=("${entry%%:*}")
    ALLOW_RES+=("${entry#*:}")
  done <"$file"
}

allowed() {
  local path="$1" text="$2" i
  for i in "${!ALLOW_PATHS[@]}"; do
    if [[ "${ALLOW_PATHS[$i]}" == "$path" ]] && grep -qE -- "${ALLOW_RES[$i]}" <<<"$text"; then
      return 0
    fi
  done
  return 1
}

scan_all() {
  local root rule name icase changelog re flags pathspec hit path text status=0
  root="$(git rev-parse --show-toplevel)"
  cd "$root"
  load_allow "$root/$ALLOW_REL"
  for rule in "${RULES[@]}"; do
    # The regex is the last field and may itself contain '|'.
    IFS='|' read -r name icase changelog re <<<"$rule"
    flags=(-nIE)
    [[ "$icase" == 1 ]] && flags+=(-i)
    pathspec=(. ":(exclude)$ALLOW_REL" ":(exclude)$SELF_REL" ":(exclude)$NAMING_SCAN_REL")
    [[ "$changelog" == 0 ]] && pathspec+=(":(exclude)CHANGELOG.md")
    while IFS= read -r hit; do
      [[ -n "$hit" ]] || continue
      path="${hit%%:*}"
      text="${hit#*:}"
      text="${text#*:}"
      # Apple's T2 security chip is not a task id.
      text="${text//T2 chip/}"
      grep "${flags[@]}" -e "$re" <<<"$text" >/dev/null || continue
      allowed "$path" "$text" && continue
      echo "$hit  [$name]"
      status=1
    done < <(git grep "${flags[@]}" -e "$re" -- "${pathspec[@]}" || true)
  done
  if [[ $status -ne 0 ]]; then
    echo "check-product-language: unfinished-work markers or planning vocabulary found" >&2
  else
    echo "check-product-language: clean"
  fi
  return $status
}

self_test() {
  local script failed=0 f=sample.go
  script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  git init -q "$tmp"
  cd "$tmp"
  mkdir -p scripts/ci

  gate() { ( cd "$tmp" && bash "$script" --all >/dev/null 2>&1 ) && echo pass || echo fail; }
  check() { # check pass|fail <description>
    local got
    got="$(gate)"
    if [[ "$got" != "$1" ]]; then
      echo "self-test FAIL: $2 (wanted $1, got $got)" >&2
      failed=1
    fi
  }
  seed() { printf '%s\n' "$2" >"$tmp/$1"; git -C "$tmp" add "$1"; }
  unseed() { git -C "$tmp" rm -qf --cached "$1"; rm -f "$tmp/$1"; }
  case_run() { # case_run pass|fail <file> <content> <description>
    seed "$2" "$3"
    check "$1" "$4"
    unseed "$2"
  }

  case_run pass $f '// reads the config file' "plain comment"
  case_run fail $f '// TODO: later' "TODO"
  case_run fail $f '// FIXME' "FIXME"
  case_run fail $f '// XXX' "XXX"
  case_run fail $f '// HACK around it' "HACK"
  case_run fail $f '// not yet implemented' "not yet implemented"
  case_run fail $f '// not implemented yet' "not implemented yet"
  case_run fail $f '// coming in 0.2' "coming in"
  case_run fail $f '// arrives in a future release' "future release"
  case_run fail $f '// see W7' "W id"
  case_run fail $f '// WP12 owns this' "WP id"
  case_run fail $f '// T02 regression' "T id"
  case_run fail $f '// decision d-0123abcd' "decision id"
  case_run fail $f '// pad p-0123abcdef' "pad id"
  case_run fail $f '// owner O12' "owner id"
  case_run fail $f '// phase 3 only' "phase number"
  case_run fail $f '// in the next wave' "next wave"
  case_run fail $f '// stage II' "roman stage"
  case_run fail $f '// handled in a follow-up PR' "follow-up PR"
  case_run fail $f '// see audit-fix-plan' "spec name"
  case_run fail $f '// see vault/specs/x' "spec path"
  case_run fail $f '// KNOWN-FAILING: defect' "known-failing marker"
  case_run pass Dockerfile '# multi-stage build; the web stage feeds the runtime stage' "Dockerfile stages"
  case_run pass win.go 'r1, _, _ := procCreateProcessW.Call()' "Win32 W name"
  case_run pass notes.md 'Apple T2 chip support' "T2 chip"

  seed CHANGELOG.md 'Release W7 notes'
  check pass "CHANGELOG is exempt from planning ids"
  seed CHANGELOG.md 'TODO in changelog'
  check fail "CHANGELOG is not exempt from TODO"
  unseed CHANGELOG.md

  seed a.go '// TODO: kept'
  seed "$ALLOW_REL" 'a.go:TODO # fixture keeps the marker on purpose'
  check pass "allowlist entry is honoured"
  seed "$ALLOW_REL" 'a.go:TODO'
  check fail "allowlist entry without a reason is rejected"
  seed "$ALLOW_REL" 'b.go:TODO # other file'
  check fail "allowlist entry is scoped to its path"

  [[ $failed -eq 0 ]] || return 1
  echo "check-product-language: self-test passed"
}

case "${1:-}" in
  --all) scan_all ;;
  --self-test) self_test ;;
  *) echo "usage: $0 --all | --self-test" >&2; exit 2 ;;
esac
